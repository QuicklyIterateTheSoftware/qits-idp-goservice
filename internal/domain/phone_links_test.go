package domain_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

type moving struct {
	*testkit.Env
	t       *testing.T
	phone   uuid.UUID
	person  string
	removed eventstream.Listener
}

func newMoving(t *testing.T) *moving {
	t.Helper()
	env := testkit.Start(t, testkit.Options{})
	phone := uuid.New()
	signIn(t, env, env.Cfg.AndroidClient, "alice", config.AndroidRedirectURI, &phone)
	alice, _, err := env.Users.ByUsername(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	return &moving{
		Env:     env,
		t:       t,
		phone:   phone,
		person:  alice.UserID.String(),
		removed: domain.DeviceRemovedListener(env.Workstations.RevokeByDevice, domLog()),
	}
}

func (m *moving) removedAtNodes(owner string) {
	m.t.Helper()
	if err := m.removed.Handle(m.t.Context(), nil, deviceRemoved(m.phone.String(), owner, "REVOKED")); err != nil {
		m.t.Fatalf("handle DeviceRemoved: %v", err)
	}
}

// link is a register token, by what the tests need of it.
type link struct {
	id    uuid.UUID
	token string
}

// mintAll makes one of each kind of register token with tokens.
func (m *moving) mintAll(tokens *domain.RegisterTokens) (map[string]link, error) {
	person := uuid.MustParse(m.person)
	by := "user:" + m.person
	plain, err1 := tokens.Mint(m.t.Context(), by, time.Hour)
	invitation, err2 := tokens.MintConnecting(m.t.Context(), by, time.Hour)
	device, err3 := tokens.MintDevice(m.t.Context(), by, time.Hour, person)
	links := map[string]link{"plain": {plain.ID, plain.Token}, "invitation": {invitation.ID, invitation.Token}, "device": {device.ID, device.Token}}
	return links, errors.Join(err1, err2, err3)
}

func (m *moving) revokedBy(l link) string {
	m.t.Helper()
	var by *string
	if err := m.Pool.QueryRow(m.t.Context(), `select revoked_by from idp_register_token where id = $1`, l.id).Scan(&by); err != nil {
		m.t.Fatal(err)
	}
	if by == nil {
		return ""
	}
	return *by
}

// onPhone mints as the app on the phone does.
func (m *moving) onPhone() *domain.RegisterTokens {
	return m.RegisterTokens.On(&m.phone, uuid.MustParse(m.person))
}

// Whoever has a lost phone can have made links on it, to let another device in.
func TestTheLinksOfARemovedPhoneEndWithIt(t *testing.T) {
	for how, remove := range map[string]func(m *moving){
		"at the nodes": func(m *moving) { m.removedAtNodes(m.person) },
	} {
		t.Run(how, func(t *testing.T) {
			m := newMoving(t)
			made, err := m.mintAll(m.onPhone())
			if err != nil {
				t.Fatalf("a phone that is signed in: %v", err)
			}
			elsewhere, err := m.mintAll(m.RegisterTokens)
			if err != nil {
				t.Fatal(err)
			}
			tablet := uuid.New()
			signIn(t, m.Env, m.Cfg.AndroidClient, "bob", config.AndroidRedirectURI, &tablet)
			bob, _, err := m.Users.ByUsername(t.Context(), "bob")
			if err != nil {
				t.Fatal(err)
			}
			other, err := m.RegisterTokens.On(&tablet, bob.UserID).MintConnecting(t.Context(), "user:"+bob.UserID.String(), time.Hour)
			if err != nil {
				t.Fatal(err)
			}

			remove(m)

			for what, l := range made {
				if by := m.revokedBy(l); by != "device:"+m.phone.String() {
					t.Errorf("%s: revoked by %q", what, by)
				}
				if _, err := m.RegisterTokens.BindDevice(t.Context(), l.token, "AAAABgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc=", "thief"); !errors.Is(err, domain.ErrTokenRefused) {
					t.Errorf("%s: %v, want a refusal", what, err)
				}
			}
			elsewhere["of another phone"] = link{other.ID, other.Token}
			for what, l := range elsewhere {
				if by := m.revokedBy(l); by != "" {
					t.Errorf("%s, made elsewhere: revoked by %q", what, by)
				}
			}
			// Its access token lives on for some minutes.
			if _, err := m.mintAll(m.onPhone()); domCode(err) != "access_denied" {
				t.Errorf("the removed phone makes new links: %v", err)
			}
			if _, err := m.mintAll(m.RegisterTokens); err != nil {
				t.Errorf("its person, elsewhere: %v", err)
			}
		})
	}
}

// Whoever signs a lost phone out first and then removes it is safe as well.
func TestTheLinksOfASignedOutPhoneEndWithItsRemoval(t *testing.T) {
	for how, remove := range map[string]func(m *moving){
		"at the nodes": func(m *moving) { m.removedAtNodes(m.person) },
	} {
		t.Run(how, func(t *testing.T) {
			m := newMoving(t)
			made, err := m.mintAll(m.onPhone())
			if err != nil {
				t.Fatal(err)
			}
			families, err := m.Workstations.SignedInOn(t.Context(), m.phone)
			if err != nil || len(families) != 1 {
				t.Fatalf("%v, %v, want one sign-in", families, err)
			}
			if _, err := m.Workstations.Revoke(t.Context(), families[0].UserID, families[0].FamilyID); err != nil {
				t.Fatal(err)
			}
			remove(m)
			for what, l := range made {
				if by := m.revokedBy(l); by != "device:"+m.phone.String() {
					t.Errorf("%s: revoked by %q", what, by)
				}
			}
		})
	}
}

// A person signed in on a phone is not everybody who has its id.
func TestAPhoneMintsForWhoIsSignedInOnIt(t *testing.T) {
	m := newMoving(t)
	if _, err := m.mintAll(m.RegisterTokens.On(&m.phone, uuid.New())); domCode(err) != "access_denied" {
		t.Errorf("somebody else: %v", err)
	}
}

// waitsAt returns once query waits for another transaction; done tells that it did not.
func (m *moving) waitsAt(query string, done <-chan error) {
	m.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-done:
			m.t.Fatalf("%s does not wait: %v", query, err)
		default:
		}
		var waits int
		if err := m.Pool.QueryRow(m.t.Context(), `select count(*) from pg_stat_activity where wait_event_type = 'Lock' and datname = current_database()
			and query like '%name: ' || $1 || ' :%'`, query).Scan(&waits); err != nil {
			m.t.Fatal(err)
		}
		if waits > 0 {
			return
		}
	}
	m.t.Fatalf("%s is not reached", query)
}

// The other way round: a mint that comes while the removal runs waits for it, and is refused.
func TestNoLinkIsMadeWhileThePhoneIsRemoved(t *testing.T) {
	m := newMoving(t)
	tx, err := m.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(t.Context(), `update idp_workstation_refresh_token set revoked_at = clock_timestamp() where peer_id = $1`, m.phone); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := m.onPhone().MintConnecting(context.Background(), "user:"+m.person, time.Hour)
		done <- err
	}()
	m.waitsAt("LockSignInOnPhone", done)
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; domCode(err) != "access_denied" {
		t.Errorf("the removed phone made a link: %v", err)
	}
}

// A link that is being made while the phone is removed ends too: the removal waits for it.
func TestALinkMadeDuringTheRemovalEnds(t *testing.T) {
	m := newMoving(t)
	made, err := m.onPhone().MintConnecting(t.Context(), "user:"+m.person, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// A mint that has looked and not committed yet: it holds the sign-in, and the token is not there for others.
	tx, err := m.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(t.Context(), `select 1 from idp_workstation_refresh_token where peer_id = $1 for share`, m.phone); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), `insert into idp_register_token (id, token_hash, minted_by, created_at, expires_at, made_on)
		select $1, 'late', minted_by, created_at, expires_at, made_on from idp_register_token where id = $2`, uuid.New(), made.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := m.Workstations.RevokeByPeer(context.Background(), m.phone)
		done <- err
	}()
	m.waitsAt("RevokeRefreshTokenFamily", done)
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var open int
	if err := m.Pool.QueryRow(t.Context(), `select count(*) from idp_register_token where made_on is not null and revoked_at is null`).Scan(&open); err != nil || open != 0 {
		t.Errorf("%d links stay open, %v", open, err)
	}
}
