package httpapi_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

// A sign-in that is renewed or made while it is ended (qits-5348). Each test holds the open transaction of
// ExchangeCode or Refresh, sees the end wait for it, and commits: the end must see the new token too.

const (
	anotherToken = `INSERT INTO idp_workstation_refresh_token
		(id, family_id, client_id, token_hash, user_id, created_at, expires_at, absolute_expires_at, peer_id, used_at)
		VALUES (gen_random_uuid(), $1, 'qits-android', $2, $3, now(), now() + interval '1 day', now() + interval '1 day', $4, $5)`
	aCode = `INSERT INTO idp_authorization_code (id, code_hash, client_id, user_id, redirect_uri, code_challenge, created_at, expires_at, peer_id)
		VALUES (gen_random_uuid(), $1, 'qits-android', $2, $3, $4, now(), now() + interval '1 minute', $5)`
)

// refreshing is a phone with a refresh under way: the token "spent" was used before, "current" is being used.
type refreshing struct {
	*admEnv
	alice, phone, family uuid.UUID
	name                 string
}

func newRefreshing(t *testing.T) (refreshing, pgx.Tx) {
	e := admStart(t)
	e.person("keeper-", idpcrypto.RoleAdmin)
	r := refreshing{admEnv: e, phone: uuid.New(), family: uuid.New()}
	r.alice, r.name = e.person("alice-")
	e.exec(anotherToken, r.family, idpcrypto.HashSecret("spent"), r.alice, r.phone, time.Now())
	e.exec(anotherToken, r.family, idpcrypto.HashSecret("current"), r.alice, r.phone, nil)
	tx := e.holding("SELECT 1 FROM idp_workstation_refresh_token WHERE token_hash = $1 FOR UPDATE", idpcrypto.HashSecret("current"))
	for sql, args := range map[string][]any{
		"UPDATE idp_workstation_refresh_token SET used_at = now() WHERE token_hash = $1": {idpcrypto.HashSecret("current")},
		anotherToken: {r.family, idpcrypto.HashSecret("next"), r.alice, r.phone, nil},
	} {
		if _, err := tx.Exec(context.Background(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	return r, tx
}

func (e *admEnv) commit(tx pgx.Tx) {
	e.t.Helper()
	if err := tx.Commit(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *admEnv) signIns(phone uuid.UUID) int {
	e.t.Helper()
	return e.count("SELECT count(*) FROM idp_workstation_refresh_token WHERE peer_id = $1 AND revoked_at IS NULL", phone)
}

func TestTheEndOfASignInBesideItsRefresh(t *testing.T) {
	ctx := context.Background()
	for how, end := range map[string]func(r refreshing) error{
		"the phone is removed in the old network": func(r refreshing) error {
			_, err := r.Workstations.RevokeByPeer(ctx, r.phone)
			return err
		},
		"the phone is removed at the nodes": func(r refreshing) error {
			_, err := r.Workstations.RevokeByDevice(ctx, r.phone, r.alice.String())
			return err
		},
		"the phone moved, but is not at the nodes": func(r refreshing) error {
			_, err := r.Workstations.RevokeFamilies(ctx, []domain.RevokedFamily{{FamilyID: r.family, UserID: r.alice, Phone: r.phone}})
			return err
		},
		"a sign-out": func(r refreshing) error {
			_, err := r.Workstations.Revoke(ctx, r.alice, r.family)
			return err
		},
		"a spent token comes again": func(r refreshing) error {
			if _, _, err := r.Workstations.Refresh(ctx, r.Cfg.AndroidClient, "spent"); domainCode(err) != "invalid_grant" {
				return fmt.Errorf("the spent token is answered with %v", err)
			}
			return nil
		},
		"the user is deleted": func(r refreshing) error {
			return r.Users.Delete(ctx, r.name, nil, "test")
		},
	} {
		t.Run(how, func(t *testing.T) {
			r, refresh := newRefreshing(t)
			ended := make(chan error, 1)
			go func() { ended <- end(r) }()
			r.waiting(1)
			r.commit(refresh)
			if err := <-ended; err != nil {
				t.Errorf("the end: %v", err)
			}
			if n := r.signIns(r.phone); n != 0 {
				t.Errorf("%d refresh tokens live on", n)
			}
			if _, _, err := r.Workstations.Refresh(ctx, r.Cfg.AndroidClient, "next"); domainCode(err) != "invalid_grant" {
				t.Errorf("the phone refreshes again: %v", err)
			}
		})
	}
}

func domainCode(err error) string {
	var refused *idpcrypto.OAuthError
	if errors.As(err, &refused) {
		return refused.Code
	}
	return ""
}

// removals are the two ways to remove a phone.
var removals = map[string]func(e *admEnv, phone, user uuid.UUID) error{
	"in the old network": func(e *admEnv, phone, _ uuid.UUID) error {
		_, err := e.Workstations.RevokeByPeer(context.Background(), phone)
		return err
	},
	"at the nodes": func(e *admEnv, phone, user uuid.UUID) error {
		_, err := e.Workstations.RevokeByDevice(context.Background(), phone, user.String())
		return err
	},
}

// The first sign-in on a phone, which no list of its sign-ins has yet.
func TestTheRemovalOfAPhoneBesideASignInOnIt(t *testing.T) {
	for how, remove := range removals {
		t.Run(how, func(t *testing.T) {
			e := admStart(t)
			alice, _ := e.person("alice-")
			phone := uuid.New()
			e.exec(aCode, "code", alice, config.AndroidRedirectURI, androidChallenge(), phone)
			exchange := e.holding("UPDATE idp_authorization_code SET consumed_at = now() WHERE peer_id = $1", phone)
			if _, err := exchange.Exec(t.Context(), anotherToken, uuid.New(), "first", alice, phone, nil); err != nil {
				t.Fatal(err)
			}
			removed := make(chan error, 1)
			go func() { removed <- remove(e, phone, alice) }()
			e.waitingOr(removed)
			e.commit(exchange)
			if err := <-removed; err != nil {
				t.Errorf("the removal: %v", err)
			}
			if n := e.signIns(phone); n != 0 {
				t.Errorf("%d refresh tokens live on", n)
			}
		})
	}
}

// A code from before the removal signs nobody in after it. One of another phone does.
func TestACodeOfARemovedPhoneIsRefused(t *testing.T) {
	for how, remove := range removals {
		t.Run(how, func(t *testing.T) {
			e := admStart(t)
			alice, _ := e.person("alice-")
			phone, other := uuid.New(), uuid.New()
			e.exec(aCode, idpcrypto.HashSecret("code"), alice, config.AndroidRedirectURI, androidChallenge(), phone)
			e.exec(aCode, idpcrypto.HashSecret("other"), alice, config.AndroidRedirectURI, androidChallenge(), other)
			if err := remove(e, phone, alice); err != nil {
				t.Fatal(err)
			}
			exchange := func(code string) error {
				_, _, err := e.Workstations.ExchangeCode(t.Context(), e.Cfg.AndroidClient, code, config.AndroidRedirectURI, androidVerifier)
				return err
			}
			if err := exchange("code"); domainCode(err) != "invalid_grant" {
				t.Errorf("the removed phone signs in: %v", err)
			}
			if err := exchange("other"); err != nil {
				t.Errorf("another phone: %v", err)
			}
		})
	}
}

// waitingOr returns once a statement waits for a lock. It fails when done comes first, and leaves it there.
func (e *admEnv) waitingOr(done chan error) {
	e.t.Helper()
	for e.count("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()") == 0 {
		select {
		case err := <-done:
			e.t.Errorf("ended without a wait: %v", err)
			done <- err
			return
		case <-time.After(5 * time.Millisecond):
		}
	}
}
