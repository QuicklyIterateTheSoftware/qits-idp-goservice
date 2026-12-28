package httpapi_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

// The order of the locks beside a deletion (qits-5621). Each test holds one row, sees both sides wait, and
// lets go: with a wrong order the two then wait for each other, and Postgres ends one of them.

// holding runs sql, which locks rows, in a transaction that stays open.
func (e *admEnv) holding(sql string, args ...any) pgx.Tx {
	e.t.Helper()
	tx, err := e.Pool.Begin(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	tag, err := tx.Exec(context.Background(), sql, args...)
	if err != nil {
		e.t.Fatal(err)
	}
	if tag.RowsAffected() != 1 {
		e.t.Fatalf("%d rows are held, want 1: %s", tag.RowsAffected(), sql)
	}
	return tx
}

func (e *admEnv) letGo(tx pgx.Tx) {
	e.t.Helper()
	if err := tx.Rollback(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

// waiting returns once n statements wait for a lock, whichever they are: the wrong order waits elsewhere.
func (e *admEnv) waiting(n int) {
	e.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		got := e.count("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()")
		if got == n {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("%d statements wait for a lock, want %d", got, n)
		}
	}
}

func (e *admEnv) asking(method, path, body string, by admOpt) <-chan admResp {
	out := make(chan admResp, 1)
	go func() { out <- e.do(method, path, body, by) }()
	return out
}

func (e *admEnv) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.Pool.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

// Criteria 1, 2, 3 and 7.
func TestADeletionBesideAMintForTheUser(t *testing.T) {
	const open = `SELECT count(*) FROM idp_register_token WHERE user_id = $1 AND purpose = 'DEVICE' AND revoked_at IS NULL`
	for _, maker := range []string{"their agent", "the user"} {
		for _, first := range []string{"deletion", "mint"} {
			t.Run(maker+", the "+first+" first", func(t *testing.T) {
				e := admStart(t)
				e.person("keeper-", idpcrypto.RoleAdmin)
				alice, name := e.person("alice-", idpcrypto.RoleAdmin)
				by := admBearer(e.cliBearer(alice))
				if maker == "their agent" {
					by = admBearer(e.adminAgentOf(alice).str("token"))
				}
				body := `{"userId":"` + alice.String() + `"}`
				for range domain.MaxOpenDeviceTokens {
					admExpect(t, "fill", e.do(http.MethodPost, deviceTokensDoor, body, by), http.StatusCreated)
				}
				if n := e.count(open, alice); n != domain.MaxOpenDeviceTokens {
					t.Fatalf("%d open tokens before", n)
				}
				mint := func() <-chan admResp { return e.asking(http.MethodPost, deviceTokensDoor, body, by) }
				deletion := func() <-chan admResp { return e.deleting(name, admAuth(e.sysBasic())) }

				// The mint wants the oldest token, the deletion wants them all.
				which := map[string]string{"deletion": "DESC", "mint": "ASC"}[first]
				held := e.holding(`SELECT 1 FROM idp_register_token WHERE user_id = $1 ORDER BY created_at `+which+`, id LIMIT 1 FOR UPDATE`, alice)
				var minted, deleted <-chan admResp
				if first == "mint" {
					minted = mint()
					e.waiting(1)
					deleted = deletion()
				} else {
					deleted = deletion()
					e.waiting(1)
					minted = mint()
				}
				e.waiting(2)
				e.letGo(held)

				admExpect(t, "the deletion", <-deleted, http.StatusNoContent)
				if m := <-minted; first == "mint" {
					admExpect(t, "the mint", m, http.StatusCreated)
				} else {
					admExpect(t, "the mint", m, http.StatusNotFound)
					if d := m.str("error_description"); d != "no such user" {
						t.Errorf("the mint is told %q", d)
					}
				}
				if n := e.count(open, alice); n != 0 {
					t.Errorf("%d open tokens are left", n)
				}
			})
		}
	}
}

// Criterion 5: the device.
func TestADeletionBesideTheRemovalOfADevice(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	e.person("keeper-", idpcrypto.RoleAdmin)
	alice, name := e.person("alice-")
	device := uuid.New()
	e.exec(`INSERT INTO idp_device (id, user_id, label, created_at, last_used_at, expires_at, absolute_expires_at)
		VALUES ($1, $2, 'phone', now(), now(), now() + interval '1 day', now() + interval '1 day')`, device, alice)
	for _, s := range []string{"older", "newer"} {
		e.exec(`INSERT INTO idp_session (id, token_hash, user_id, created_at, expires_at, device_id)
			VALUES ($1, $2, $3, now(), now() + interval '1 day', $4)`, uuid.New(), s, alice, device)
	}

	held := e.holding("SELECT 1 FROM idp_session WHERE user_id = $1 AND token_hash = 'newer' FOR UPDATE", alice)
	deleted := e.deleting(name, admAuth(e.sysBasic()))
	e.waiting(1)
	revoked := make(chan error, 1)
	go func() { _, err := e.Devices.Revoke(ctx, alice, device); revoked <- err }()
	e.waiting(2)
	e.letGo(held)

	admExpect(t, "the deletion", <-deleted, http.StatusNoContent)
	if err := <-revoked; err != nil {
		t.Errorf("the removal: %v", err)
	}
}

// Criterion 5: the passkey.
func TestADeletionBesideTheRemovalOfAPasskey(t *testing.T) {
	e := admStart(t)
	e.person("keeper-", idpcrypto.RoleAdmin)
	alice, name := e.person("alice-")
	for _, id := range []string{"older", "newer"} {
		e.exec(`INSERT INTO idp_webauthn_credential (credential_id, user_id, aaguid, public_key, public_key_algorithm, counter, created_at)
			VALUES ($1, $2, $3, '\x00', -7, 0, now())`, id, alice, uuid.New())
	}
	session := admSession(e.sessionOf(alice))

	held := e.holding("SELECT 1 FROM idp_webauthn_credential WHERE credential_id = 'newer' FOR UPDATE")
	deleted := e.deleting(name, admAuth(e.sysBasic()))
	e.waiting(1)
	removed := e.asking(http.MethodDelete, "/idp/api/passkeys/older", "", session)
	e.waiting(2)
	e.letGo(held)

	admExpect(t, "the deletion", <-deleted, http.StatusNoContent)
	admExpect(t, "the removal", <-removed, http.StatusNotFound, "not_found")
}

// Criterion 6: the exchange holds the code and then inserts a refresh token, whose foreign key asks for the
// user. It fails when the deletion locks the user FOR UPDATE.
func TestADeletionBesideACodeExchange(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	e.person("keeper-", idpcrypto.RoleAdmin)
	alice, name := e.person("alice-")
	e.exec(`INSERT INTO idp_authorization_code (id, code_hash, client_id, user_id, redirect_uri, code_challenge, created_at, expires_at)
		VALUES ($1, 'code', 'qits-cli', $2, 'http://127.0.0.1/', 'c', now(), now() + interval '1 minute')`, uuid.New(), alice)

	exchange := e.holding("SELECT 1 FROM idp_authorization_code WHERE user_id = $1 FOR UPDATE", alice)
	deleted := e.deleting(name, admAuth(e.sysBasic()))
	e.waitsAt("DeleteAuthorizationCodesByUser", deleted)
	if _, err := exchange.Exec(ctx, `INSERT INTO idp_workstation_refresh_token
		(id, family_id, client_id, token_hash, user_id, created_at, expires_at, absolute_expires_at)
		VALUES ($1, $1, 'qits-cli', 'refresh', $2, now(), now() + interval '1 day', now() + interval '1 day')`, uuid.New(), alice); err != nil {
		t.Fatalf("the exchange: %v", err)
	}
	if err := exchange.Commit(ctx); err != nil {
		t.Fatalf("the exchange: %v", err)
	}

	admExpect(t, "the deletion", <-deleted, http.StatusNoContent)
	if n := e.count("SELECT count(*) FROM idp_workstation_refresh_token WHERE user_id = $1", alice); n != 0 {
		t.Errorf("%d refresh tokens are left", n)
	}
}

// The second deletion finds nobody, and says nothing to the other services.
func TestTheSameUserDeletedTwiceAtOnce(t *testing.T) {
	for who, roles := range map[string][]string{"a plain user": nil, "an admin": {idpcrypto.RoleAdmin}} {
		t.Run(who, func(t *testing.T) {
			e := admStart(t)
			e.person("keeper-", idpcrypto.RoleAdmin)
			alice, name := e.person("alice-", roles...)
			e.Publisher.Take()

			held := e.holding("SELECT 1 FROM idp_user WHERE id = $1 FOR KEY SHARE", alice)
			first := e.deleting(name, admAuth(e.sysBasic()))
			e.waitsAt("DeleteUser", first)
			second := e.deleting(name, admAuth(e.sysBasic()))
			e.waiting(2)
			e.letGo(held)

			admExpect(t, "the first", <-first, http.StatusNoContent)
			admExpect(t, "the second", <-second, http.StatusNotFound)
			if events := e.Publisher.Take(); len(events) != 1 || events[0].Name != "UserDeleted" {
				t.Errorf("published %+v, want UserDeleted once", events)
			}
		})
	}
}

// phoneOf signs the user in on a new phone, and answers it with the app's bearer.
func (e *admEnv) phoneOf(user uuid.UUID, groups ...string) (uuid.UUID, admOpt) {
	e.t.Helper()
	phone := uuid.New()
	e.exec(`INSERT INTO idp_workstation_refresh_token
		(id, family_id, client_id, token_hash, user_id, created_at, expires_at, absolute_expires_at, peer_id)
		VALUES ($1, $1, 'qits-android', $2, $3, now(), now() + interval '1 day', now() + interval '1 day', $4)`, uuid.New(), "of "+phone.String(), user, phone)
	return phone, admBearer(e.signed(user.String(), groups, jwt.MapClaims{"credential_type": "cli", idpcrypto.PeerIDClaim: phone.String()}))
}

const signInOn = "SELECT 1 FROM idp_workstation_refresh_token WHERE peer_id = $1 FOR UPDATE"

// The user on the phone comes before the sign-in on it (qits-5348). With the sign-in first, the mint holds
// it and waits for the user, whose deletion wants it.
func TestADeletionBesideAMintOnTheirPhone(t *testing.T) {
	for _, first := range []string{"deletion", "mint"} {
		t.Run("the "+first+" first", func(t *testing.T) {
			e := admStart(t)
			e.person("keeper-", idpcrypto.RoleAdmin)
			alice, name := e.person("alice-")
			_, app := e.phoneOf(alice)
			for range domain.MaxOpenDeviceTokens {
				admExpect(t, "fill", e.do(http.MethodPost, deviceTokensDoor, "", app), http.StatusCreated)
			}
			// As in TestADeletionBesideAMintForTheUser.
			which := map[string]string{"deletion": "DESC", "mint": "ASC"}[first]
			held := e.holding(`SELECT 1 FROM idp_register_token WHERE user_id = $1 ORDER BY created_at `+which+`, id LIMIT 1 FOR UPDATE`, alice)
			var minted, deleted <-chan admResp
			if first == "mint" {
				minted = e.asking(http.MethodPost, deviceTokensDoor, "", app)
				e.waiting(1)
				deleted = e.deleting(name, admAuth(e.sysBasic()))
			} else {
				deleted = e.deleting(name, admAuth(e.sysBasic()))
				e.waiting(1)
				minted = e.asking(http.MethodPost, deviceTokensDoor, "", app)
			}
			e.waiting(2)
			e.letGo(held)

			admExpect(t, "the deletion", <-deleted, http.StatusNoContent)
			want := map[string]int{"deletion": http.StatusForbidden, "mint": http.StatusCreated}[first]
			admExpect(t, "the mint", <-minted, want)
			if n := e.count(`SELECT count(*) FROM idp_register_token WHERE user_id = $1 AND revoked_at IS NULL`, alice); n != 0 {
				t.Errorf("%d open tokens are left", n)
			}
		})
	}
}

// Two users are locked by their id. With their own first, each admin holds what the other one waits for.
func TestTwoAdminsMintForEachOtherOnTheirPhones(t *testing.T) {
	e := admStart(t)
	alice, _ := e.person("alice-", idpcrypto.RoleAdmin)
	bob, _ := e.person("bob-", idpcrypto.RoleAdmin)
	hers, onHers := e.phoneOf(alice, idpcrypto.RoleAdmin)
	his, onHis := e.phoneOf(bob, idpcrypto.RoleAdmin)

	first, second := e.holding(signInOn, hers), e.holding(signInOn, his)
	forBob := e.asking(http.MethodPost, deviceTokensDoor, `{"userId":"`+bob.String()+`"}`, onHers)
	e.waiting(1)
	forAlice := e.asking(http.MethodPost, deviceTokensDoor, `{"userId":"`+alice.String()+`"}`, onHis)
	e.waiting(2)
	e.letGo(first)
	e.letGo(second)

	admExpect(t, "for bob", <-forBob, http.StatusCreated)
	admExpect(t, "for alice", <-forAlice, http.StatusCreated)
}

// The removal of a phone ends the sign-in and then the links made on it, a deletion the links first.
func TestADeletionBesideTheRemovalOfAPhone(t *testing.T) {
	for _, signedIn := range []bool{true, false} {
		for how, remove := range map[string]func(e *admEnv, phone, user uuid.UUID) error{
			"in the old network": func(e *admEnv, phone, _ uuid.UUID) error {
				_, err := e.Workstations.RevokeByPeer(context.Background(), phone)
				return err
			},
			"at the nodes": func(e *admEnv, phone, user uuid.UUID) error {
				_, err := e.Workstations.RevokeByDevice(context.Background(), phone, user.String())
				return err
			},
		} {
			t.Run(map[bool]string{true: "signed in, ", false: "signed out, "}[signedIn]+how, func(t *testing.T) {
				e := admStart(t)
				e.person("keeper-", idpcrypto.RoleAdmin)
				alice, name := e.person("alice-")
				phone, app := e.phoneOf(alice)
				for range 2 {
					admExpect(t, "a link", e.do(http.MethodPost, deviceTokensDoor, "", app), http.StatusCreated)
				}
				held := `SELECT 1 FROM idp_register_token WHERE made_on = $1 ORDER BY created_at DESC, id LIMIT 1 FOR UPDATE`
				if signedIn {
					held = signInOn
				} else {
					e.exec("UPDATE idp_workstation_refresh_token SET revoked_at = now() WHERE peer_id = $1", phone)
				}
				tx := e.holding(held, phone)
				removed := make(chan error, 1)
				go func() { removed <- remove(e, phone, alice) }()
				e.waiting(1)
				deleted := e.deleting(name, admAuth(e.sysBasic()))
				// The one behind waits for the user, whom the removal has locked first.
				e.waitsAt("LockUser", deleted)
				e.letGo(tx)

				if err := <-removed; err != nil {
					t.Errorf("the removal: %v", err)
				}
				admExpect(t, "the deletion", <-deleted, http.StatusNoContent)
				if n := e.count("SELECT count(*) FROM idp_register_token WHERE made_on = $1 AND revoked_by = $2", phone, "device:"+phone.String()); n != 2 {
					t.Errorf("the removal ended %d links, want 2", n)
				}
			})
		}
	}
}
