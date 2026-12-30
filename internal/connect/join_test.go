package connect_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
)

func TestMain(m *testing.M) { testkit.Main(m) }

const origin = "https://idp.qits.example.test"

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func wgKey() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	return base64.StdEncoding.EncodeToString(raw)
}

type bench struct {
	*testkit.Env
	t       *testing.T
	join    *connect.Service
	sweeper *connect.Sweeper
}

func newBench(t *testing.T) *bench {
	env := testkit.Start(t, testkit.Options{})
	return &bench{Env: env, t: t, join: connect.NewService(env.RegisterTokens, env.Network, origin, quiet()),
		sweeper: &connect.Sweeper{Tokens: env.RegisterTokens, Network: env.Network, Log: quiet()}}
}

func (b *bench) invitation() domain.ConnectingMint {
	b.t.Helper()
	m, err := b.RegisterTokens.MintConnecting(b.t.Context(), "dev-client", time.Hour)
	if err != nil {
		b.t.Fatal(err)
	}
	return m
}

func (b *bench) user(name string) uuid.UUID {
	b.t.Helper()
	m, err := b.RegisterTokens.Mint(b.t.Context(), "dev-client", time.Hour)
	if err != nil {
		b.t.Fatal(err)
	}
	return b.registers(m.Token, name)
}

// registers says nothing of a device, as the CLI does; keeps says that the device is the person's.
func (b *bench) registers(token, name string) uuid.UUID {
	b.t.Helper()
	return b.register(token, name, false)
}
func (b *bench) keeps(token, name string) uuid.UUID {
	b.t.Helper()
	return b.register(token, name, true)
}

func (b *bench) register(token, name string, keep bool) uuid.UUID {
	b.t.Helper()
	made, _, err := b.Registrations.WithToken(b.t.Context(), token, name, nil, keep)
	if err != nil {
		b.t.Fatal(err)
	}
	return made.Account.UserID
}

func (b *bench) device(user uuid.UUID) domain.ConnectingMint {
	b.t.Helper()
	m, err := b.RegisterTokens.MintDevice(b.t.Context(), "dev-client", time.Hour, user)
	if err != nil {
		b.t.Fatal(err)
	}
	return m
}

func (b *bench) exec(sql string, args ...any) {
	b.t.Helper()
	if tag, err := b.Pool.Exec(b.t.Context(), sql, args...); err != nil || tag.RowsAffected() == 0 {
		b.t.Fatalf("%s: %v, %v", sql, tag, err)
	}
}

// later moves every time of the tokens into the past, as if d went by.
func (b *bench) later(d time.Duration) {
	b.t.Helper()
	b.exec(`UPDATE idp_register_token SET created_at = created_at - $1::interval, expires_at = expires_at - $1::interval,
		revoked_at = revoked_at - $1::interval, consumed_at = consumed_at - $1::interval, key_until = key_until - $1::interval,
		bound_at = bound_at - $1::interval, joined_at = joined_at - $1::interval, sweep_at = sweep_at - $1::interval`, d)
}

func ask(token, key string) apigen.JoinRequest {
	return apigen.JoinRequest{Token: token, PublicKey: key, Name: "pixel-8"}
}

func code(err error) string {
	var r *connect.Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	if err != nil {
		return "no refusal: " + err.Error()
	}
	return ""
}

func (b *bench) joins(token, key, want string) apigen.JoinAnswer {
	b.t.Helper()
	got, err := b.join.Redeem(b.t.Context(), ask(token, key))
	if code(err) != want {
		b.t.Fatalf("the join says %q, want %q", code(err), want)
	}
	return got
}

// Criterion 1: the device belongs to whoever registers with the invitation afterwards.
func TestADeviceJoinsBeforeItsOwnerRegisters(t *testing.T) {
	b := newBench(t)
	m, key := b.invitation(), wgKey()
	got := b.joins(m.Token, key, "")
	if got.Next.Step != apigen.NextStepStepRegister || got.Next.URL != origin+"/idp/register" || got.Connection.ID == "" {
		t.Errorf("answer %+v", got)
	}
	owner := b.registers(m.Token, "alice")
	devices := b.Network.Devices()
	if len(devices) != 1 || devices[0].Owner != owner || devices[0].PublicKey != key || devices[0].Name != "pixel-8" || devices[0].Managed {
		t.Errorf("devices %+v, want one of %s", devices, owner)
	}
	b.joins(m.Token, key, "token-refused") // used
}

// Criterion 2.
func TestADeviceTokenConnectsADeviceOfItsUser(t *testing.T) {
	b := newBench(t)
	alice := b.user("alice")
	m, key := b.device(alice), wgKey()
	if _, _, err := b.Registrations.WithToken(t.Context(), m.Token, "mallory", nil, false); err == nil {
		t.Error("a device token registers somebody")
	}
	got, err := b.join.Redeem(t.Context(), apigen.JoinRequest{Token: m.Token, PublicKey: key, Name: "pixel-8", Client: "qits-app"})
	if err != nil || got.Next.Step != apigen.NextStepStepSignIn || got.Next.URL != origin+"/idp/" {
		t.Fatalf("%+v %v", got, err)
	}
	if d := b.Network.Devices(); len(d) != 1 || d[0].Owner != alice || !d[0].Managed {
		t.Errorf("devices %+v", d)
	}
	// It ends 15 minutes after the join, not after the hour, and a repeat does not prolong it.
	b.later(14 * time.Minute)
	b.joins(m.Token, key, "")
	b.later(2 * time.Minute)
	b.joins(m.Token, key, "token-refused")
	b.sweeper.Sweep(t.Context())
	if b.Network.Devices()[0].Gone {
		t.Error("the device of a user who exists was disconnected")
	}
}

// Criterion 4.
func TestATokenConnectsOneDevice(t *testing.T) {
	b := newBench(t)
	m := b.invitation()
	b.joins(m.Token, wgKey(), "")
	b.joins(m.Token, wgKey(), "used-by-another-device")

	raced := b.invitation()
	var won, lost atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			_, err := b.join.Redeem(context.Background(), ask(raced.Token, wgKey()))
			switch code(err) {
			case "":
				won.Add(1)
			case "used-by-another-device":
				lost.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := len(b.Network.Devices()); won.Load() != 1 || lost.Load() != 19 || n != 2 {
		t.Errorf("%d won, %d lost, %d devices, want 1, 19 and 2", won.Load(), lost.Load(), n)
	}
}

// Criterion 5: after a lost answer, after a failure, and at once.
func TestTheSameDeviceMayAskAgain(t *testing.T) {
	b := newBench(t)
	m, key := b.invitation(), wgKey()
	b.Network.Fail(func(connect.Device) error { return errors.New("no route") })
	b.joins(m.Token, key, "try-again")
	b.joins(m.Token, wgKey(), "used-by-another-device") // it stays the device's
	b.Network.Fail(nil)

	left, leave := context.WithCancel(t.Context())
	leave() // the caller is gone before it begins
	if _, err := b.join.Redeem(left, ask(m.Token, key)); err != nil {
		t.Errorf("the join ends with its caller: %v", err)
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := b.join.Redeem(context.Background(), ask(m.Token, key)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	first, second := b.joins(m.Token, key, ""), b.joins(m.Token, key, "")
	if first.Connection.ID != second.Connection.ID || len(b.Network.Devices()) != 1 {
		t.Errorf("%s and %s, %d devices", first.Connection.ID, second.Connection.ID, len(b.Network.Devices()))
	}
}

// base64 has four spellings of the same 32 bytes. The token is bound to a text, so only one counts.
func TestAKeyHasOneSpelling(t *testing.T) {
	b := newBench(t)
	m := b.invitation()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32)) // …AAA=
	for _, other := range []string{key[:42] + "B=", key[:42] + "C=", key[:42] + "D=", key[:43], key + "\n", "\n" + key, key[:40], "", strings.Repeat("A", 44)} {
		b.joins(m.Token, other, "bad-request")
	}
	if n := b.count("SELECT count(*) FROM idp_register_token WHERE device_key IS NOT NULL"); n != 0 || len(b.Network.Calls()) != 0 {
		t.Error("a wrong key was bound")
	}
	b.joins(m.Token, key, "")
}

func (b *bench) count(sql string, args ...any) (n int) {
	b.t.Helper()
	if err := b.Pool.QueryRow(b.t.Context(), sql, args...).Scan(&n); err != nil {
		b.t.Fatal(err)
	}
	return n
}

func TestTheNamesADeviceMayHave(t *testing.T) {
	b := newBench(t)
	m, key := b.invitation(), wgKey()
	for _, name := range []string{"", "Pixel", "-a", "a-", "a.b", "a b", strings.Repeat("a", 64), "a\n"} {
		if _, err := b.join.Redeem(t.Context(), apigen.JoinRequest{Token: m.Token, PublicKey: key, Name: name}); code(err) != "bad-request" {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := b.join.Redeem(t.Context(), apigen.JoinRequest{Token: m.Token, PublicKey: key, Name: "a", Client: "curl"}); code(err) != "bad-request" {
		t.Errorf("an unknown client: %v", err)
	}
}

func TestWhatTheNetworkRefuses(t *testing.T) {
	b := newBench(t)
	m, key := b.invitation(), wgKey()
	for want, err := range map[string]error{"name-taken": connect.ErrNameTaken, "revoked": connect.ErrRevoked, "too-many-devices": connect.ErrTooMany, "no-entrance": connect.ErrNoEntrance, "token-refused": connect.ErrRefused, "try-again": context.DeadlineExceeded} {
		b.Network.Fail(func(connect.Device) error { return err })
		b.joins(m.Token, key, want)
	}
	if n := b.count("SELECT count(*) FROM idp_register_token WHERE joined_at IS NOT NULL"); n != 0 {
		t.Error("a refused join counts as one")
	}
	// The link is still the device's, and works once the reason is gone.
	b.Network.Fail(nil)
	b.joins(m.Token, key, "")
}

// The qits app shows the message of a 400 only: of a 503 it says that the server is busy, for days.
func TestAClosedEntranceIsSaidInWords(t *testing.T) {
	b := newBench(t)
	b.Network.Fail(func(connect.Device) error { return fmt.Errorf("%w: box was removed", connect.ErrNoEntrance) })
	raw, _ := json.Marshal(ask(b.invitation().Token, wgKey()))
	w := request(connect.NewSite(b.join, nil, quiet()).Public(), "POST", "/connect/redeem", string(raw))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "entrance for devices is off or not ready. Ask an admin") || strings.Contains(w.Body.String(), "box") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// Nothing about users, devices or tokens can be told from a refusal: whatever is wrong with a token,
// and whoever a key belongs to, the answer is the same.
func TestRefusalsAreAllTheSame(t *testing.T) {
	b := newBench(t)
	alice := b.user("alice")
	spoil := map[string]func(m domain.ConnectingMint){
		"unknown": func(domain.ConnectingMint) { b.exec("DELETE FROM idp_register_token WHERE key_id IS NOT NULL") },
		"expired": func(domain.ConnectingMint) { b.later(2 * time.Hour) },
		"revoked": func(m domain.ConnectingMint) {
			if err := b.RegisterTokens.Revoke(t.Context(), m.ID, "a"); err != nil {
				t.Fatal(err)
			}
		},
		"of a user who is gone": func(domain.ConnectingMint) {
			b.exec("DELETE FROM idp_user_role")
			b.exec("DELETE FROM idp_session")
			b.exec("UPDATE idp_register_token SET created_user_id = NULL")
			b.exec("DELETE FROM idp_user")
		},
	}
	said := map[string]bool{}
	for name, f := range spoil {
		m := b.device(b.anybody(alice))
		f(m)
		_, err := b.join.Redeem(t.Context(), ask(m.Token, wgKey()))
		if code(err) != "token-refused" {
			t.Errorf("%s: %v", name, err)
		}
		said[err.Error()] = true
	}
	used := b.invitation()
	b.registers(used.Token, "bob")
	_, err := b.join.Redeem(t.Context(), ask(used.Token, wgKey()))
	said[err.Error()] = true
	// The key of somebody else's device.
	b.Network.Fail(func(connect.Device) error { return connect.ErrRefused })
	_, err = b.join.Redeem(t.Context(), ask(b.invitation().Token, wgKey()))
	said[err.Error()] = true
	if len(said) != 1 {
		t.Errorf("the refusals differ: %v", said)
	}
	// A device that the token is bound to already learns no more once it ended.
	bound := b.invitation()
	b.Network.Fail(nil)
	b.joins(bound.Token, wgKey(), "")
	b.later(2 * time.Hour)
	b.joins(bound.Token, wgKey(), "token-refused")
}

// anybody is user, or a new one when user is gone.
func (b *bench) anybody(user uuid.UUID) uuid.UUID {
	if b.count("SELECT count(*) FROM idp_user WHERE id = $1", user) == 1 {
		return user
	}
	return b.user("somebody-" + uuid.NewString()[:8])
}

// A token without a download key registers and does no more, whatever it is called.
func TestATokenThatConnectsNothing(t *testing.T) {
	b := newBench(t)
	m, err := b.RegisterTokens.Mint(t.Context(), "dev-client", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b.joins(m.Token, wgKey(), "bad-request")
	// The key alone, which stands in links and logs, connects nobody.
	b.joins(domain.ConnectingTokenPrefix+b.invitation().Key+"~guess", wgKey(), "token-refused")
}

// Device tokens end with the user who made them and with the one they are for.
func TestDeviceTokensEndWithTheirMakerAndTheirUser(t *testing.T) {
	b := newBench(t)
	alice, bob := b.user("alice"), b.user("bob")
	mint := func(by, of uuid.UUID) string {
		m, err := b.RegisterTokens.MintDevice(t.Context(), "user:"+by.String(), time.Hour, of)
		if err != nil {
			t.Fatal(err)
		}
		return m.Token
	}
	madeByAlice, forAlice, bobs := mint(alice, bob), mint(bob, alice), mint(bob, bob)
	if err := b.Users.Delete(t.Context(), "alice", nil, "test"); err != nil {
		t.Fatal(err)
	}
	b.joins(madeByAlice, wgKey(), "token-refused")
	b.joins(forAlice, wgKey(), "token-refused")
	b.joins(mint(alice, bob), wgKey(), "token-refused") // minted by a request that was under way
	if n := b.count("SELECT count(*) FROM idp_register_token WHERE purpose = 'DEVICE' AND revoked_at IS NULL"); n != 2 {
		t.Errorf("%d open device tokens, want bob's and the late one", n)
	}
	// One's own needs no admin; one for somebody else does.
	b.exec("DELETE FROM idp_user_role WHERE user_id = $1", bob)
	carol := b.user("carol")
	b.joins(mint(bob, carol), wgKey(), "token-refused")
	b.joins(bobs, wgKey(), "")
	if _, err := b.RegisterTokens.MintDevice(t.Context(), "dev-client", time.Hour, alice); err == nil {
		t.Error("a token for a user who is gone")
	}
}

// Criterion 6: whatever way an invitation ends, its device goes, once.
func TestADeviceWithoutARegistrationIsDisconnected(t *testing.T) {
	for name, end := range map[string]func(b *bench, m domain.ConnectingMint){
		"expired": func(b *bench, _ domain.ConnectingMint) { b.later(time.Hour) },
		"revoked": func(b *bench, m domain.ConnectingMint) {
			if err := b.RegisterTokens.Revoke(b.t.Context(), m.ID, "a"); err != nil {
				b.t.Fatal(err)
			}
		},
		"crashed before the join was recorded": func(b *bench, _ domain.ConnectingMint) {
			b.exec("UPDATE idp_register_token SET joined_at = NULL")
			b.later(time.Hour)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			m, key := b.invitation(), wgKey()
			b.joins(m.Token, key, "")
			b.sweeper.Sweep(t.Context())
			if b.Network.Devices()[0].Gone {
				t.Fatal("disconnected while the invitation is open")
			}
			end(b, m)
			b.later(2 * time.Minute)
			for range 3 {
				b.sweeper.Sweep(t.Context())
			}
			b.gone(key, 1)
		})
	}
}

// gone wants the device disconnected with that many calls.
func (b *bench) gone(key string, calls int) {
	b.t.Helper()
	n := 0
	for _, c := range b.Network.Calls() {
		if c == "disconnect "+key {
			n++
		}
	}
	if n != calls {
		b.t.Errorf("%d disconnects, want %d", n, calls)
	}
	for _, d := range b.Network.Devices() {
		if d.PublicKey == key && !d.Gone {
			b.t.Error("still connected")
		}
	}
}

func TestTheCleanUpRepeatsUntilItWorked(t *testing.T) {
	b := newBench(t)
	m, key := b.invitation(), wgKey()
	b.joins(m.Token, key, "")
	b.later(2 * time.Hour)
	b.Network.Fail(func(connect.Device) error { return errors.New("no route") })
	for range 3 {
		b.sweeper.Sweep(t.Context())
		b.sweeper.Sweep(t.Context()) // the lease keeps it from asking at once again, as it keeps other tasks
		b.later(3 * time.Minute)
	}
	b.Network.Fail(nil)
	b.sweeper.Sweep(t.Context())
	b.sweeper.Sweep(t.Context())
	b.gone(key, 4)
}

func TestTwoTasksDisconnectADeviceOnce(t *testing.T) {
	b := newBench(t)
	m, key := b.invitation(), wgKey()
	b.joins(m.Token, key, "")
	b.later(2 * time.Hour)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() { b.sweeper.Sweep(context.Background()) })
	}
	wg.Wait()
	b.gone(key, 1)
}

// The riskiest rule: a person who registered keeps their device, however late.
func TestARegisteredPersonKeepsTheDevice(t *testing.T) {
	b := newBench(t)
	m, key := b.invitation(), wgKey()
	b.joins(m.Token, key, "")
	b.exec("UPDATE idp_register_token SET expires_at = clock_timestamp() + interval '1 second' WHERE id = $1", m.ID)
	b.keeps(m.Token, "alice")
	b.later(time.Hour)
	b.sweeper.Sweep(t.Context())
	b.later(30 * 24 * time.Hour)
	b.sweeper.Sweep(t.Context())
	if b.Network.Devices()[0].Gone {
		t.Fatal("the device of a registered person was disconnected")
	}
}

// A stranger opened the link first. The person who registers with the token is told of the device, and
// without their yes it goes.
func TestAStrangersDeviceDoesNotBecomeThePersons(t *testing.T) {
	b := newBench(t)
	m, thief := b.invitation(), wgKey()
	seen := func(token string) *domain.JoinedDevice {
		d, err := b.RegisterTokens.JoinedDevice(t.Context(), token)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := seen(m.Token); d != nil {
		t.Errorf("nobody joined, and the person is shown %+v", d)
	}
	b.joins(m.Token, thief, "")
	b.joins(m.Token, wgKey(), "used-by-another-device")
	if d := seen(m.Token); d == nil || d.Name != "pixel-8" || time.Since(d.JoinedAt).Abs() > time.Minute {
		t.Errorf("the person is shown %+v", d)
	}
	alice := b.registers(m.Token, "alice")
	b.later(2 * time.Minute)
	b.sweeper.Sweep(t.Context())
	b.gone(thief, 1)
	if _, err := b.RegisterTokens.JoinedDevice(t.Context(), m.Token); err == nil {
		t.Error("a used token still tells of its device")
	}
	// Her own token lets a device in without a question.
	hers := wgKey()
	b.joins(b.device(alice).Token, hers, "")
	b.later(3 * time.Hour)
	b.sweeper.Sweep(t.Context())
	if d := b.Network.Devices(); len(d) != 2 || d[1].Gone {
		t.Errorf("devices %+v", d)
	}
}

// The register page shows the name of the first join: the device that has the token cannot change it.
func TestAJoinedDeviceKeepsItsFirstName(t *testing.T) {
	b := newBench(t)
	named := func(m domain.ConnectingMint, key, name, want string) {
		t.Helper()
		_, err := b.join.Redeem(t.Context(), apigen.JoinRequest{Token: m.Token, PublicKey: key, Name: name})
		if code(err) != want {
			t.Fatal(err)
		}
	}
	stored := func(m domain.ConnectingMint) (name string) {
		if err := b.Pool.QueryRow(t.Context(), "SELECT device_name FROM idp_register_token WHERE id = $1", m.ID).Scan(&name); err != nil {
			t.Fatal(err)
		}
		return name
	}
	m, key := b.invitation(), wgKey()
	b.Network.Fail(func(connect.Device) error { return errors.New("no route") })
	named(m, key, "first", "try-again")
	b.Network.Fail(nil)
	named(m, key, "yours", "")
	named(m, key, "alices-laptop", "")
	if d, err := b.RegisterTokens.JoinedDevice(t.Context(), m.Token); err != nil || d == nil || d.Name != "first" {
		t.Errorf("the person is shown %+v %v", d, err)
	}
	// With a DEVICE token the name can be taken. The one that worked counts, and stays.
	m, key = b.device(b.user("alice")), wgKey()
	b.Network.Fail(func(connect.Device) error { return connect.ErrNameTaken })
	named(m, key, "taken", "name-taken")
	b.Network.Fail(nil)
	named(m, key, "free", "")
	named(m, key, "other", "")
	if got := stored(m); got != "free" {
		t.Errorf("the list shows %q", got)
	}
}

// The clocks of the database and of the network are hours apart. An invitation's reserved id has no
// device from before, so its stranger's device goes all the same.
func TestAnInvitationsDeviceGoesWhateverTheClocksSay(t *testing.T) {
	b := newBench(t)
	m, key := b.invitation(), wgKey()
	b.Network.Fail(func(d connect.Device) error {
		b.Network.Has(connect.Device{Owner: d.Owner, Name: d.Name, PublicKey: d.PublicKey}, time.Now().Add(-5*time.Hour))
		return nil
	})
	b.joins(m.Token, key, "")
	b.Network.Fail(nil)
	b.registers(m.Token, "alice")
	b.later(2 * time.Minute)
	b.sweeper.Sweep(t.Context())
	b.gone(key, 1)
}

// A yes counts for a device that joined, not for one that comes after it.
func TestAYesWithoutADeviceKeepsNone(t *testing.T) {
	b := newBench(t)
	m, key := b.invitation(), wgKey()
	b.Network.Fail(func(connect.Device) error { b.keeps(m.Token, "alice"); return nil })
	b.joins(m.Token, key, "token-refused")
	b.Network.Fail(nil)
	b.later(2 * time.Minute)
	b.sweeper.Sweep(t.Context())
	b.gone(key, 1)
}

// The key was connected some other way before the token's join, which failed: the token takes nothing
// away that it did not bring.
func TestADeviceFromBeforeTheTokenStays(t *testing.T) {
	b := newBench(t)
	alice, key, late := b.user("alice"), wgKey(), wgKey()
	b.Network.Has(connect.Device{Owner: alice, Name: "laptop", PublicKey: key}, time.Now().Add(-24*time.Hour))
	b.Network.Fail(func(connect.Device) error { return errors.New("no route") })
	b.joins(b.device(alice).Token, key, "try-again")
	// This one's enrollment arrived, and its answer was lost.
	b.joins(b.device(alice).Token, late, "try-again")
	b.Network.Has(connect.Device{Owner: alice, Name: "phone", PublicKey: late}, time.Now())
	b.Network.Fail(nil)
	b.later(2 * time.Hour)
	b.sweeper.Sweep(t.Context())
	b.sweeper.Sweep(t.Context())
	if d := b.Network.Devices(); d[0].Gone || !d[1].Gone {
		t.Errorf("devices %+v, want the first connected and the second gone", d)
	}
	if n := b.count("SELECT count(*) FROM idp_register_token WHERE device_key IS NOT NULL AND swept_at IS NULL"); n != 0 {
		t.Errorf("%d tokens are not settled", n)
	}
}

func TestAUserHasFiveOpenDeviceTokens(t *testing.T) {
	b := newBench(t)
	alice, bob := b.user("alice"), b.user("bob")
	invitation, bobs := b.invitation(), b.device(bob)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if _, err := b.RegisterTokens.MintDevice(context.Background(), "dev-client", time.Hour, alice); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	const open = "SELECT count(*) FROM idp_register_token WHERE user_id = $1 AND purpose = 'DEVICE' AND LEAST(expires_at, revoked_at) > clock_timestamp()"
	if n := b.count(open, alice); n != 5 {
		t.Errorf("%d are open, want 5", n)
	}
	b.later(2 * time.Minute)

	// The oldest that no device has used goes, and not an older one that a device has.
	var mine []domain.ConnectingMint
	for range 5 {
		mine = append(mine, b.device(alice))
		b.later(time.Minute)
	}
	b.joins(mine[0].Token, wgKey(), "")
	sixth := b.device(alice)
	b.joins(mine[1].Token, wgKey(), "token-refused")
	for _, m := range []domain.ConnectingMint{mine[2], mine[3], mine[4], sixth} {
		b.joins(m.Token, wgKey(), "")
	}
	// Devices use all five.
	var said *idpcrypto.OAuthError
	if _, err := b.RegisterTokens.MintDevice(t.Context(), "dev-client", time.Hour, alice); !errors.As(err, &said) || said.Status != 409 || !strings.Contains(said.Description, "5 open device tokens") {
		t.Errorf("with five used ones: %v", err)
	}
	// Nobody else's token went, nor an invitation.
	b.joins(bobs.Token, wgKey(), "")
	b.joins(invitation.Token, wgKey(), "")
	b.later(2 * time.Hour)
	b.device(alice) // after the others ended
}

// Of a join and a registration that end together, the person keeps the device or the join is refused.
func TestARegistrationWhileTheDeviceIsBeingConnected(t *testing.T) {
	b := newBench(t)
	m, key := b.invitation(), wgKey()
	b.Network.Fail(func(connect.Device) error { b.registers(m.Token, "alice"); return nil })
	b.joins(m.Token, key, "token-refused") // the token ended meanwhile, so nothing records the join
	b.Network.Fail(nil)
	b.later(2 * time.Minute)
	b.sweeper.Sweep(t.Context())
	b.gone(key, 1)
}

// The same key may have joined with an earlier token of the user; the later, failed one takes nothing away.
func TestADeviceThatJoinedWithAnotherTokenStays(t *testing.T) {
	b := newBench(t)
	alice, key := b.user("alice"), wgKey()
	first, second := b.device(alice), b.device(alice)
	b.joins(first.Token, key, "")
	b.Network.Fail(func(connect.Device) error { return errors.New("no route") })
	b.joins(second.Token, key, "try-again")
	b.Network.Fail(nil)
	b.later(3 * time.Hour)
	b.sweeper.Sweep(t.Context())
	if b.Network.Devices()[0].Gone {
		t.Error("disconnected")
	}
}

type failingTokens struct{}

func (failingTokens) LeftDevices(context.Context) ([]domain.LeftDevice, error) {
	return []domain.LeftDevice{{PublicKey: "x"}}, errors.New("the database is away")
}
func (failingTokens) Swept(context.Context, uuid.UUID) error { return nil }

func TestAFailedReadDisconnectsNobody(t *testing.T) {
	network := &testkit.FakeNetwork{}
	(&connect.Sweeper{Tokens: failingTokens{}, Network: network, Log: quiet()}).Sweep(t.Context())
	if c := network.Calls(); len(c) != 0 {
		t.Errorf("calls %v", c)
	}
}

// Criterion 7: what the ingress and qits-artifacts check of a download.
func TestTheTokensKeyOpensTheDownloads(t *testing.T) {
	b := newBench(t)
	m, still := b.invitation(), b.invitation()
	signer, err := b.RegisterTokens.SigningKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	key, ok := downloadkey.FromToken(m.Token, domain.ConnectingTokenPrefix)
	if !ok || key != m.Key {
		t.Fatalf("the token carries %q", key)
	}
	parsed, err := downloadkey.Parse(key)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Verify(signer.Public()) || !parsed.Live(time.Now()) || !parsed.Expiry.Equal(m.ExpiresAt) {
		t.Errorf("the key does not verify, or ends %s and not %s", parsed.Expiry, m.ExpiresAt)
	}
	ended := func() map[string]bool {
		keys, err := b.RegisterTokens.EndedKeys(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, k := range keys {
			out[k.ID] = true
		}
		return out
	}
	if n := len(ended()); n != 0 {
		t.Errorf("%d keys ended", n)
	}
	// After the registration a download may go on for 10 minutes. The key is told as ended while the
	// door is still open: later nobody tells the ingress.
	b.registers(m.Token, "alice")
	b.later(9 * time.Minute)
	if n := len(ended()); n != 0 {
		t.Errorf("%d keys ended 9 minutes after the registration", n)
	}
	if err := b.RegisterTokens.Revoke(t.Context(), still.ID, "a"); err != nil {
		t.Fatal(err)
	}
	b.later(2 * time.Minute)
	if open, err := b.RegisterTokens.DoorOpen(t.Context()); err != nil || !open {
		t.Errorf("the door is open: %v, %v", open, err)
	}
	if n := len(ended()); n != 2 {
		t.Errorf("%d keys ended, want the used and the revoked one", n)
	}
}
