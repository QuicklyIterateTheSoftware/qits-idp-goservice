package domain_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

const domRedirect = "http://127.0.0.1:9999/cb"

// SessionLifetimeTest#aSessionStopsIntrospectingOnceItsDeadlinePasses and the session basics.
func TestSessions(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	reg := domRegister(t, env, "alice")

	opened, err := env.Sessions.Open(ctx, reg.Account, nil)
	if err != nil || opened.Token == "" || opened.DeviceID != nil || opened.ExpiresAt.Sub(time.Now()) > env.Cfg.SessionTTL {
		t.Fatalf("open = %+v %v", opened, err)
	}
	live, known, ok, err := env.Sessions.Introspect(ctx, opened.Token)
	if err != nil || !known || !ok || live.SessionID != opened.SessionID || live.Account.Username != "alice" || live.DeviceID != nil {
		t.Fatalf("introspect = %+v %v %v %v", live, known, ok, err)
	}
	for _, raw := range []string{"", "unknown"} {
		if _, known, ok, err := env.Sessions.Introspect(ctx, raw); known || ok || err != nil {
			t.Fatalf("introspect(%q) = %v %v %v", raw, known, ok, err)
		}
	}

	rem, err := env.Devices.Remember(ctx, reg.Account, "Firefox")
	if err != nil {
		t.Fatal(err)
	}
	withDev, err := env.Sessions.Open(ctx, reg.Account, &rem.DeviceID)
	if err != nil || withDev.DeviceID == nil {
		t.Fatalf("open with device = %+v %v", withDev, err)
	}
	live, _, _, _ = env.Sessions.Introspect(ctx, withDev.Token)
	if live.DeviceID == nil || *live.DeviceID != rem.DeviceID {
		t.Fatalf("device = %v", live.DeviceID)
	}

	// the deadline passes
	domExec(t, env.Pool, "UPDATE idp_session SET expires_at = now() - interval '1 second' WHERE id = $1", opened.SessionID)
	if _, known, ok, _ := env.Sessions.Introspect(ctx, opened.Token); !known || ok {
		t.Fatalf("expired session: known=%v live=%v", known, ok)
	}
	// revoked
	if err := env.Sessions.Revoke(ctx, withDev.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, known, ok, _ := env.Sessions.Introspect(ctx, withDev.Token); !known || ok {
		t.Fatalf("revoked session: known=%v live=%v", known, ok)
	}

	t.Run("roles that cannot be read are an error", func(t *testing.T) {
		s, _ := env.Sessions.Open(ctx, reg.Account, nil)
		domExec(t, env.Pool, "ALTER TABLE idp_user_role RENAME TO dom_hidden_roles")
		defer domExec(t, env.Pool, "ALTER TABLE dom_hidden_roles RENAME TO idp_user_role")
		if _, known, ok, err := env.Sessions.Introspect(ctx, s.Token); err == nil || !known || ok {
			t.Fatalf("introspect = %v %v %v", known, ok, err)
		}
	})
	t.Run("a session whose user is gone is not live", func(t *testing.T) {
		s, _ := env.Sessions.Open(ctx, reg.Account, nil)
		domExec(t, env.Pool, "ALTER TABLE idp_session DROP CONSTRAINT idp_session_user_id_fkey")
		domExec(t, env.Pool, "UPDATE idp_session SET user_id = $1 WHERE id = $2", uuid.New(), s.SessionID)
		if _, known, ok, err := env.Sessions.Introspect(ctx, s.Token); err != nil || !known || ok {
			t.Fatalf("introspect = %v %v %v", known, ok, err)
		}
	})
	t.Run("a closed pool", func(t *testing.T) {
		s := domain.NewSessions(domClosedPool(t), env.Users, time.Hour)
		if _, err := s.Open(ctx, reg.Account, nil); err == nil {
			t.Fatal("open succeeded")
		}
		if _, _, _, err := s.Introspect(ctx, "x"); err == nil {
			t.Fatal("introspect succeeded")
		}
		if err := s.Revoke(ctx, uuid.New()); err == nil {
			t.Fatal("revoke succeeded")
		}
	})
}

// RememberedDevicesTest.
func TestDevicesRememberAndResume(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	reg := domRegister(t, env, "alice")

	rem, err := env.Devices.Remember(ctx, reg.Account, "Firefox\x00 on Linux")
	if err != nil {
		t.Fatal(err)
	}
	if rem.Secret == "" || rem.Session.DeviceID == nil || *rem.Session.DeviceID != rem.DeviceID ||
		rem.AbsoluteExpiresAt.Sub(time.Now()) > env.Cfg.DeviceAbsoluteTTL {
		t.Fatalf("remember = %+v", rem)
	}
	if _, _, live, _ := env.Sessions.Introspect(ctx, rem.Session.Token); !live {
		t.Fatal("the remembering session is not live")
	}

	for _, raw := range []string{"", "unknown"} {
		if _, known, ok, err := env.Devices.Resume(ctx, raw); known || ok || err != nil {
			t.Fatalf("resume(%q) = %v %v %v", raw, known, ok, err)
		}
	}

	// resumingWithTheCurrentSecretOpensASessionAndRotatesTheSecret
	res, known, ok, err := env.Devices.Resume(ctx, rem.Secret)
	if err != nil || !known || !ok || res.NewSecret == nil || *res.NewSecret == rem.Secret || res.DeviceID != rem.DeviceID ||
		res.Session.Account.Username != "alice" {
		t.Fatalf("resume = %+v %v %v %v", res, known, ok, err)
	}
	// aJustSpentSecretWithinTheGraceOpensASessionWithoutRotating
	grace, _, ok, err := env.Devices.Resume(ctx, rem.Secret)
	if err != nil || !ok || grace.NewSecret != nil {
		t.Fatalf("grace resume = %+v %v %v", grace, ok, err)
	}
	if _, _, live, _ := env.Sessions.Introspect(ctx, grace.Session.Token); !live {
		t.Fatal("the grace session is not live")
	}

	// aSpentSecretPastTheGraceRevokesTheDeviceAndEverySessionItOpened
	domExec(t, env.Pool, "UPDATE idp_device_secret SET superseded_at = now() - interval '1 minute' WHERE superseded_at IS NOT NULL")
	if _, known, ok, err := env.Devices.Resume(ctx, rem.Secret); !known || ok || err != nil {
		t.Fatalf("replay = %v %v %v", known, ok, err)
	}
	for _, tok := range []string{rem.Session.Token, res.Session.Token, grace.Session.Token} {
		if _, _, live, _ := env.Sessions.Introspect(ctx, tok); live {
			t.Fatal("a session of the replayed device is still live")
		}
	}
	if _, known, ok, _ := env.Devices.Resume(ctx, *res.NewSecret); !known || ok {
		t.Fatal("the rotated secret of a revoked device resumed")
	}

	// aDevicePastEitherDeadlineIsRefused
	for _, col := range []string{"expires_at", "absolute_expires_at"} {
		r, _ := env.Devices.Remember(ctx, reg.Account, "x")
		domExec(t, env.Pool, "UPDATE idp_device SET "+col+" = now() - interval '1 second' WHERE id = $1", r.DeviceID)
		if _, known, ok, _ := env.Devices.Resume(ctx, r.Secret); !known || ok {
			t.Fatalf("a device past %s resumed", col)
		}
	}

	// the idle deadline never passes the absolute one
	r, _ := env.Devices.Remember(ctx, reg.Account, "x")
	domExec(t, env.Pool, "UPDATE idp_device SET absolute_expires_at = now() + interval '1 hour' WHERE id = $1", r.DeviceID)
	if _, _, ok, _ := env.Devices.Resume(ctx, r.Secret); !ok {
		t.Fatal("resume failed")
	}
	var idle, abs time.Time
	_ = env.Pool.QueryRow(ctx, "SELECT expires_at, absolute_expires_at FROM idp_device WHERE id = $1", r.DeviceID).Scan(&idle, &abs)
	if !idle.Equal(abs) {
		t.Fatalf("idle %v past absolute %v", idle, abs)
	}

	t.Run("a short absolute lifetime caps the first idle deadline", func(t *testing.T) {
		cfg := env.Cfg
		cfg.DeviceAbsoluteTTL = time.Hour
		d := domain.NewDevices(env.Pool, env.Users, cfg, nil)
		r, err := d.Remember(ctx, reg.Account, "x")
		if err != nil {
			t.Fatal(err)
		}
		var idle, abs time.Time
		_ = env.Pool.QueryRow(ctx, "SELECT expires_at, absolute_expires_at FROM idp_device WHERE id = $1", r.DeviceID).Scan(&idle, &abs)
		if !idle.Equal(abs) {
			t.Fatalf("idle %v, absolute %v", idle, abs)
		}
		// a replay with no logger
		_, _, _, _ = d.Resume(ctx, r.Secret)
		domExec(t, env.Pool, "UPDATE idp_device_secret SET superseded_at = now() - interval '1 minute' WHERE device_id = $1 AND superseded_at IS NOT NULL", r.DeviceID)
		if _, _, ok, _ := d.Resume(ctx, r.Secret); ok {
			t.Fatal("replay resumed")
		}
	})
}

// RememberedDevicesTest#twoResumesAtOnceBothSucceedAndExactlyOneRotates.
func TestDevicesConcurrentResume(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	reg := domRegister(t, env, "alice")
	rem, _ := env.Devices.Remember(ctx, reg.Account, "x")

	var wg sync.WaitGroup
	results := make([]domain.ResumedResult, 2)
	oks := make([]bool, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], _, oks[i], _ = env.Devices.Resume(ctx, rem.Secret)
		}()
	}
	wg.Wait()
	rotated := 0
	for i := range 2 {
		if !oks[i] {
			t.Fatalf("resume %d failed", i)
		}
		if results[i].NewSecret != nil {
			rotated++
		}
	}
	if rotated != 1 {
		t.Fatalf("rotated %d times, want 1", rotated)
	}
}

func TestDevicesResumeFailures(t *testing.T) {
	ctx := context.Background()
	steps := []struct {
		name, table, op string
		spent           bool
	}{
		{"supersede", "idp_device_secret", "UPDATE", false},
		{"new secret", "idp_device_secret", "INSERT", false},
		{"touch", "idp_device", "UPDATE", false},
		{"new session", "idp_session", "INSERT", false},
		{"replay revokes the device", "idp_device", "UPDATE", true},
		{"replay revokes the sessions", "idp_session", "UPDATE", true},
	}
	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			env := domEnv(t)
			reg := domRegister(t, env, "alice")
			rem, _ := env.Devices.Remember(ctx, reg.Account, "x")
			if s.spent {
				domExec(t, env.Pool, "UPDATE idp_device_secret SET superseded_at = now() - interval '1 minute'")
			}
			domRefuse(t, env.Pool, s.table, s.op)
			if _, _, ok, err := env.Devices.Resume(ctx, rem.Secret); ok || err == nil {
				t.Fatalf("resume = %v %v", ok, err)
			}
		})
	}
	t.Run("roles that cannot be read", func(t *testing.T) {
		env := domEnv(t)
		reg := domRegister(t, env, "alice")
		rem, _ := env.Devices.Remember(ctx, reg.Account, "x")
		domExec(t, env.Pool, "DROP TABLE idp_user_role CASCADE")
		if _, _, ok, err := env.Devices.Resume(ctx, rem.Secret); ok || err == nil {
			t.Fatalf("resume = %v %v", ok, err)
		}
	})
	t.Run("a device whose user is gone", func(t *testing.T) {
		env := domEnv(t)
		reg := domRegister(t, env, "alice")
		rem, _ := env.Devices.Remember(ctx, reg.Account, "x")
		domExec(t, env.Pool, "ALTER TABLE idp_device DROP CONSTRAINT idp_device_user_id_fkey")
		domExec(t, env.Pool, "UPDATE idp_device SET user_id = $1", uuid.New())
		if _, known, ok, err := env.Devices.Resume(ctx, rem.Secret); !known || ok || err != nil {
			t.Fatalf("resume = %v %v %v", known, ok, err)
		}
	})
	t.Run("a refused remember", func(t *testing.T) {
		for _, table := range []string{"idp_device", "idp_device_secret", "idp_session"} {
			env := domEnv(t)
			reg := domRegister(t, env, "alice")
			domRefuse(t, env.Pool, table, "INSERT")
			if _, err := env.Devices.Remember(ctx, reg.Account, "x"); err == nil {
				t.Fatalf("remember with %s refused succeeded", table)
			}
		}
	})
}

// RememberedDevicesTest: listing, current marking and revocation.
func TestDevicesListAndRevoke(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	alice := domRegister(t, env, "alice")
	bob := domRegister(t, env, "bob")

	a1, _ := env.Devices.Remember(ctx, alice.Account, "one")
	a2, _ := env.Devices.Remember(ctx, alice.Account, "two")
	b1, _ := env.Devices.Remember(ctx, bob.Account, "bob's")

	list, err := env.Devices.ListLive(ctx, alice.Account.UserID, &a2.DeviceID)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %+v %v", list, err)
	}
	for _, d := range list {
		if d.Current != (d.ID == a2.DeviceID) {
			t.Fatalf("current marking wrong: %+v", d)
		}
	}
	if l, _ := env.Devices.ListLive(ctx, alice.Account.UserID, nil); l[0].Current || l[1].Current {
		t.Fatal("a device is current without a cookie")
	}

	if id, err := env.Devices.DeviceIDForSecret(ctx, alice.Account.UserID, a1.Secret); err != nil || id == nil || *id != a1.DeviceID {
		t.Fatalf("DeviceIDForSecret = %v %v", id, err)
	}
	for _, c := range []struct {
		user   uuid.UUID
		secret string
	}{{alice.Account.UserID, ""}, {alice.Account.UserID, "unknown"}, {alice.Account.UserID, b1.Secret}} {
		if id, err := env.Devices.DeviceIDForSecret(ctx, c.user, c.secret); id != nil || err != nil {
			t.Fatalf("DeviceIDForSecret(%q) = %v %v", c.secret, id, err)
		}
	}

	// revokingADeviceEndsItsSessionsAndItsResume
	for _, c := range []struct {
		user, dev uuid.UUID
	}{{alice.Account.UserID, uuid.New()}, {alice.Account.UserID, b1.DeviceID}} {
		if ok, err := env.Devices.Revoke(ctx, c.user, c.dev); ok || err != nil {
			t.Fatalf("revoke(%v) = %v %v", c.dev, ok, err)
		}
	}
	if ok, err := env.Devices.Revoke(ctx, alice.Account.UserID, a1.DeviceID); !ok || err != nil {
		t.Fatalf("revoke = %v %v", ok, err)
	}
	if ok, _ := env.Devices.Revoke(ctx, alice.Account.UserID, a1.DeviceID); ok {
		t.Fatal("a revoked device was revoked twice")
	}
	if _, _, live, _ := env.Sessions.Introspect(ctx, a1.Session.Token); live {
		t.Fatal("the revoked device's session is live")
	}
	if _, _, ok, _ := env.Devices.Resume(ctx, a1.Secret); ok {
		t.Fatal("the revoked device resumed")
	}

	// logoutForgetsTheDevice
	if err := env.Devices.RevokeBySecret(ctx, alice.Account.UserID, ""); err != nil {
		t.Fatal(err)
	}
	if err := env.Devices.RevokeBySecret(ctx, alice.Account.UserID, "unknown"); err != nil {
		t.Fatal(err)
	}
	if err := env.Devices.RevokeBySecret(ctx, alice.Account.UserID, a2.Secret); err != nil {
		t.Fatal(err)
	}
	if l, _ := env.Devices.ListLive(ctx, alice.Account.UserID, nil); len(l) != 0 {
		t.Fatalf("live after logout = %+v", l)
	}

	t.Run("a refused revocation is an error", func(t *testing.T) {
		for _, table := range []string{"idp_device", "idp_session"} {
			e := domEnv(t)
			u := domRegister(t, e, "u")
			r, _ := e.Devices.Remember(ctx, u.Account, "x")
			domRefuse(t, e.Pool, table, "UPDATE")
			if ok, err := e.Devices.Revoke(ctx, u.Account.UserID, r.DeviceID); ok || err == nil {
				t.Fatalf("revoke with %s refused = %v %v", table, ok, err)
			}
		}
	})
	t.Run("a closed pool", func(t *testing.T) {
		d := domain.NewDevices(domClosedPool(t), env.Users, env.Cfg, nil)
		if _, err := d.Remember(ctx, alice.Account, "x"); err == nil {
			t.Fatal("remember succeeded")
		}
		if _, _, _, err := d.Resume(ctx, "x"); err == nil {
			t.Fatal("resume succeeded")
		}
		if _, err := d.ListLive(ctx, uuid.New(), nil); err == nil {
			t.Fatal("list succeeded")
		}
		if _, err := d.DeviceIDForSecret(ctx, uuid.New(), "x"); err == nil {
			t.Fatal("DeviceIDForSecret succeeded")
		}
		if _, err := d.Revoke(ctx, uuid.New(), uuid.New()); err == nil {
			t.Fatal("revoke succeeded")
		}
	})
	t.Run("a listing that fails after the secret lookup", func(t *testing.T) {
		domExec(t, env.Pool, "ALTER TABLE idp_device RENAME COLUMN label TO dom_label")
		defer domExec(t, env.Pool, "ALTER TABLE idp_device RENAME COLUMN dom_label TO label")
		if _, err := env.Devices.DeviceIDForSecret(ctx, bob.Account.UserID, b1.Secret); err == nil {
			t.Fatal("DeviceIDForSecret succeeded")
		}
	})
}

func TestCheckPeerBinding(t *testing.T) {
	android := config.PublicClient{ID: "qits-android", Kind: config.PublicClientAndroid}
	cli := config.PublicClient{ID: "qits-cli", Kind: config.PublicClientCLI}
	peer, nilPeer := uuid.New(), uuid.Nil
	cases := []struct {
		name string
		pc   config.PublicClient
		peer *uuid.UUID
		ok   bool
	}{
		{"android with a peer", android, &peer, true},
		{"android without a peer", android, nil, false},
		{"android with the nil peer", android, &nilPeer, false},
		{"cli without a peer", cli, nil, true},
		{"cli with a peer", cli, &peer, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := domain.CheckPeerBinding(c.pc, c.peer)
			if (err == nil) != c.ok {
				t.Fatalf("err = %v", err)
			}
			if err != nil {
				domWant(t, err, "invalid_request")
			}
		})
	}
}

// Authorization codes: refusals of the code grant.
func TestWorkstationAuthorizeAndExchange(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	reg := domRegister(t, env, "alice")
	cli := env.Cfg.CLIClient
	uid := reg.Account.UserID

	_, err := env.Workstations.Authorize(ctx, cli, uid, domRedirect, "short", nil)
	domWant(t, err, "invalid_request")
	peer := uuid.New()
	_, err = env.Workstations.Authorize(ctx, cli, uid, domRedirect, challenge(), &peer)
	domWant(t, err, "invalid_request")
	_, err = env.Workstations.Authorize(ctx, env.Cfg.AndroidClient, uid, config.AndroidRedirectURI, challenge(), nil)
	domWant(t, err, "invalid_request")

	code := func() string {
		c, err := env.Workstations.Authorize(ctx, cli, uid, domRedirect, challenge(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	_, known, err := env.Workstations.ExchangeCode(ctx, cli, "", domRedirect, verifier)
	if domCode(err) != "invalid_grant" || !known {
		t.Fatalf("blank code: %v %v", known, err)
	}
	_, _, err = env.Workstations.ExchangeCode(ctx, cli, "c", domRedirect, "short")
	domWant(t, err, "invalid_grant")
	_, known, err = env.Workstations.ExchangeCode(ctx, cli, "unknown", domRedirect, verifier)
	if domCode(err) != "invalid_grant" || known {
		t.Fatalf("unknown code: %v %v", known, err)
	}

	c := code()
	refusals := []struct {
		name, redirect, verifier string
		pc                       config.PublicClient
	}{
		{"another client", domRedirect, verifier, env.Cfg.SPAClient},
		{"another redirect", "http://127.0.0.1:1/cb", verifier, cli},
		{"another verifier", domRedirect, "another-verifier-0123456789-abcdefghijklmnopqrstuvwxyz", cli},
	}
	for _, r := range refusals {
		t.Run(r.name, func(t *testing.T) {
			_, known, err := env.Workstations.ExchangeCode(ctx, r.pc, c, r.redirect, r.verifier)
			if domCode(err) != "invalid_grant" || !known {
				t.Fatalf("%v %v", known, err)
			}
		})
	}
	g, known, err := env.Workstations.ExchangeCode(ctx, cli, c, domRedirect, verifier)
	if err != nil || !known || g.UserID != uid || g.RefreshToken == "" || g.RefreshExpiresIn != int64(env.Cfg.RefreshTokenTTL.Seconds()) {
		t.Fatalf("exchange = %+v %v %v", g, known, err)
	}
	// a code is single-use
	_, _, err = env.Workstations.ExchangeCode(ctx, cli, c, domRedirect, verifier)
	domWant(t, err, "invalid_grant")
	// an expired code
	c2 := code()
	domExec(t, env.Pool, "UPDATE idp_authorization_code SET expires_at = now() - interval '1 second' WHERE consumed_at IS NULL")
	_, _, err = env.Workstations.ExchangeCode(ctx, cli, c2, domRedirect, verifier)
	domWant(t, err, "invalid_grant")

	for _, s := range []struct{ table, op string }{{"idp_authorization_code", "UPDATE"}, {"idp_workstation_refresh_token", "INSERT"}} {
		t.Run("a refused "+s.op+" on "+s.table, func(t *testing.T) {
			e := domEnv(t)
			u := domRegister(t, e, "u")
			c, _ := e.Workstations.Authorize(ctx, cli, u.Account.UserID, domRedirect, challenge(), nil)
			domRefuse(t, e.Pool, s.table, s.op)
			if _, _, err := e.Workstations.ExchangeCode(ctx, cli, c, domRedirect, verifier); domCode(err) != "other" {
				t.Fatalf("exchange = %v", err)
			}
		})
	}
}

// Refresh rotation, replay revocation and the qits-android family lifetime.
func TestWorkstationRefresh(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	cli := env.Cfg.CLIClient

	_, known, err := env.Workstations.Refresh(ctx, cli, "")
	if domCode(err) != "invalid_grant" || known {
		t.Fatalf("blank: %v %v", known, err)
	}
	_, known, err = env.Workstations.Refresh(ctx, cli, "unknown")
	if domCode(err) != "invalid_grant" || known {
		t.Fatalf("unknown: %v %v", known, err)
	}

	first := signIn(t, env, cli, "alice", domRedirect, nil)
	// a mismatched client is refused without revoking the family
	_, known, err = env.Workstations.Refresh(ctx, env.Cfg.SPAClient, first)
	if domCode(err) != "invalid_grant" || !known {
		t.Fatalf("another client: %v %v", known, err)
	}
	g, known, err := env.Workstations.Refresh(ctx, cli, first)
	if err != nil || !known || g.RefreshToken == first {
		t.Fatalf("rotate = %+v %v %v", g, known, err)
	}
	// replaying the spent token revokes the whole family, including its newest member
	_, _, err = env.Workstations.Refresh(ctx, cli, first)
	domWant(t, err, "invalid_grant")
	_, _, err = env.Workstations.Refresh(ctx, cli, g.RefreshToken)
	domWant(t, err, "invalid_grant")

	// an expired refresh token
	second := signIn(t, env, cli, "bob", domRedirect, nil)
	domExec(t, env.Pool, "UPDATE idp_workstation_refresh_token SET expires_at = now() - interval '1 second' WHERE token_hash = $1", hashOf(second))
	_, _, err = env.Workstations.Refresh(ctx, cli, second)
	domWant(t, err, "invalid_grant")

	// qits-android: idle lifetime capped by the family's absolute expiry, and refused past it
	android := env.Cfg.AndroidClient
	peer := uuid.New()
	phone := signIn(t, env, android, "carol", config.AndroidRedirectURI, &peer)
	domExec(t, env.Pool, "UPDATE idp_workstation_refresh_token SET absolute_expires_at = now() + interval '1 hour' WHERE token_hash = $1", hashOf(phone))
	g, _, err = env.Workstations.Refresh(ctx, android, phone)
	if err != nil || g.RefreshExpiresIn > 3600 || g.RefreshExpiresIn < 3500 {
		t.Fatalf("android rotate = %+v %v", g, err)
	}
	domExec(t, env.Pool, "UPDATE idp_workstation_refresh_token SET absolute_expires_at = now() - interval '1 second' WHERE token_hash = $1", hashOf(g.RefreshToken))
	_, _, err = env.Workstations.Refresh(ctx, android, g.RefreshToken)
	domWant(t, err, "invalid_grant")

	for _, op := range []string{"UPDATE", "INSERT"} {
		t.Run("a refused "+op, func(t *testing.T) {
			e := domEnv(t)
			tok := signIn(t, e, cli, "u", domRedirect, nil)
			domRefuse(t, e.Pool, "idp_workstation_refresh_token", op)
			if _, _, err := e.Workstations.Refresh(ctx, cli, tok); domCode(err) != "other" {
				t.Fatalf("refresh = %v", err)
			}
		})
	}
}

func hashOf(raw string) string { return idpcrypto.HashSecret(raw) }

// GET /idp/api/devices and DELETE /idp/api/devices/{familyId} at the domain level.
func TestWorkstationListAndRevoke(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	reg := domRegister(t, env, "alice")
	uid := reg.Account.UserID
	cli := env.Cfg.CLIClient

	exchange := func(pc config.PublicClient, redirect string, peer *uuid.UUID) domain.RefreshGrant {
		c, err := env.Workstations.Authorize(ctx, pc, uid, redirect, challenge(), peer)
		if err != nil {
			t.Fatal(err)
		}
		g, _, err := env.Workstations.ExchangeCode(ctx, pc, c, redirect, verifier)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	g1 := exchange(cli, domRedirect, nil)
	if _, _, err := env.Workstations.Refresh(ctx, cli, g1.RefreshToken); err != nil {
		t.Fatal(err)
	}
	peer := uuid.New()
	exchange(env.Cfg.AndroidClient, config.AndroidRedirectURI, &peer)
	domExec(t, env.Pool, `INSERT INTO idp_workstation_refresh_token (id, family_id, client_id, token_hash, user_id, created_at, expires_at)
		VALUES ($1, $2, 'qits-retired-client', 'h', $3, now() - interval '1 day', now() + interval '1 day')`, uuid.New(), uuid.New(), uid)

	list, err := env.Workstations.List(ctx, uid)
	if err != nil || len(list) != 3 {
		t.Fatalf("list = %+v %v", list, err)
	}
	if list[0].Kind != string(config.PublicClientAndroid) || list[0].PeerID == nil || *list[0].PeerID != peer {
		t.Fatalf("newest = %+v", list[0])
	}
	if list[1].ClientID != cli.ID || list[1].PeerID != nil || list[1].RevokedAt != nil {
		t.Fatalf("cli family = %+v", list[1])
	}
	if list[2].Kind != "unknown" {
		t.Fatalf("retired-client family = %+v", list[2])
	}

	if ok, err := env.Workstations.Revoke(ctx, uid, uuid.New()); ok || err != nil {
		t.Fatalf("revoke unknown = %v %v", ok, err)
	}
	if ok, err := env.Workstations.Revoke(ctx, uuid.New(), list[1].ID); ok || err != nil {
		t.Fatalf("revoke another's = %v %v", ok, err)
	}
	if ok, err := env.Workstations.Revoke(ctx, uid, list[1].ID); !ok || err != nil {
		t.Fatalf("revoke = %v %v", ok, err)
	}
	list, _ = env.Workstations.List(ctx, uid)
	if list[1].RevokedAt == nil {
		t.Fatal("the revoked family is not marked")
	}

	t.Run("a refused revocation by peer is an error", func(t *testing.T) {
		domRefuse(t, env.Pool, "idp_workstation_refresh_token", "UPDATE")
		if _, err := env.Workstations.RevokeByPeer(ctx, peer); err == nil {
			t.Fatal("RevokeByPeer succeeded")
		}
	})
	t.Run("a closed pool", func(t *testing.T) {
		w := domain.NewWorkstationCredentials(domClosedPool(t), env.Cfg, env.Users, env.Tokens)
		if _, err := w.Authorize(ctx, cli, uid, domRedirect, challenge(), nil); err == nil {
			t.Fatal("authorize succeeded")
		}
		if _, _, err := w.ExchangeCode(ctx, cli, "c", domRedirect, verifier); domCode(err) != "other" {
			t.Fatalf("exchange: %v", err)
		}
		if _, _, err := w.Refresh(ctx, cli, "r"); domCode(err) != "other" {
			t.Fatalf("refresh: %v", err)
		}
		if _, err := w.List(ctx, uid); err == nil {
			t.Fatal("list succeeded")
		}
		if _, err := w.Revoke(ctx, uid, uuid.New()); err == nil {
			t.Fatal("revoke succeeded")
		}
		if _, err := w.RevokeByPeer(ctx, peer); err == nil {
			t.Fatal("RevokeByPeer succeeded")
		}
	})
}
