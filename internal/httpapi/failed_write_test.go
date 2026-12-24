package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func failedWriteExec(t *testing.T, env *testkit.Env, sql ...string) {
	t.Helper()
	for _, s := range sql {
		if _, err := env.Pool.Exec(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// failedWriteRefuse makes the UPDATEs of table's rows that match when fail, until restore.
func failedWriteRefuse(t *testing.T, env *testkit.Env, table, when string) (restore func()) {
	t.Helper()
	failedWriteExec(t, env,
		"CREATE OR REPLACE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by test'; END $$",
		"CREATE TRIGGER refuse BEFORE UPDATE ON "+table+" FOR EACH ROW WHEN ("+when+") EXECUTE FUNCTION refuse()")
	return func() { failedWriteExec(t, env, "DROP TRIGGER refuse ON "+table) }
}

// failedWriteAway makes every use of table fail, until restore.
func failedWriteAway(t *testing.T, env *testkit.Env, table string) (restore func()) {
	t.Helper()
	failedWriteExec(t, env, "ALTER TABLE "+table+" RENAME TO "+table+"_away")
	return func() { failedWriteExec(t, env, "ALTER TABLE "+table+"_away RENAME TO "+table) }
}

func (r authflowResp) adm() admResp { return admResp{status: r.Status, header: r.Header, raw: r.Raw} }

// A client that got a 500 repeats its request, and the person stays signed in (qits-5115).
func TestAFailedAccountReadDoesNotEndASignIn(t *testing.T) {
	e, log := failedReadStart(t)
	_, session := signedIn(t, e.Env, "alice")
	page := authflowCLIPage(e.Env)
	code := authflowCodeGrant("qits-cli", page, authflowCode(t, e.Env, session, "qits-cli", page, ""), authflowVerifier)

	restore := failedWriteAway(t, e.Env, "idp_user_role")
	failedReadExpect(t, log, "a code", e.token(code), code.Get("code"))
	restore()
	first := e.token(code)
	if first.status != http.StatusOK || first.str("access_token") == "" || first.str("refresh_token") == "" {
		t.Fatalf("the code after the failure: %d %s", first.status, first.raw)
	}

	refresh := authflowRefreshGrant("qits-cli", first.str("refresh_token"))
	restore = failedWriteAway(t, e.Env, "idp_user_role")
	failedReadExpect(t, log, "a refresh", e.token(refresh), first.str("refresh_token"))
	restore()
	second := e.token(refresh)
	if second.status != http.StatusOK || second.str("access_token") == "" || second.str("refresh_token") == "" {
		t.Fatalf("the refresh token after the failure: %d %s", second.status, second.raw)
	}

	// Reuse is what it was, and says so when the family could not be revoked.
	restore = failedWriteRefuse(t, e.Env, "idp_workstation_refresh_token", "true")
	failedReadExpect(t, log, "a reuse whose family could not be revoked", e.token(refresh), first.str("refresh_token"))
	restore()
	const reused = `{"error":"invalid_grant","error_description":"refresh token reused or expired"}`
	failedReadRefused(t, log, "a reuse", e.token(refresh), http.StatusBadRequest, reused)
	failedReadRefused(t, log, "the revoked family", e.token(authflowRefreshGrant("qits-cli", second.str("refresh_token"))), http.StatusBadRequest, reused)
}

// Each revocation of a logout is tried, a failed one is an error, and the cookies go in any case.
func TestAFailedRevocationAtLogoutIsAnError(t *testing.T) {
	e, log := failedReadStart(t)
	ctx := context.Background()
	username, pw, _ := authflowPasswordAccount(t, e.Env)

	for _, c := range []struct {
		name                       string
		remembered                 bool // the session is the device's own, and the device cookie is gone
		fail                       func(sessionID string) (restore func())
		sessionLives, deviceResume bool
	}{
		{"the session", false, func(id string) func() {
			return failedWriteRefuse(t, e.Env, "idp_session", "OLD.id = '"+id+"'")
		}, true, false},
		{"the device of the cookie", false, func(string) func() {
			return failedWriteRefuse(t, e.Env, "idp_device", "true")
		}, false, true},
		{"reading the device cookie", false, func(string) func() {
			return failedWriteAway(t, e.Env, "idp_device_secret")
		}, false, true},
		{"the device of the session", true, func(string) func() {
			return failedWriteRefuse(t, e.Env, "idp_device", "true")
		}, false, true},
	} {
		b := authflowNewBrowser(t, e.Env)
		authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw, "remember": true}), http.StatusOK, "")
		device := b.cookies["qits-device"]
		if c.remembered {
			delete(b.cookies, "qits-device")
		} else {
			authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw}), http.StatusOK, "")
		}
		session := b.cookies["qits-session"]
		live, _, _, err := e.Sessions.Introspect(ctx, session)
		if err != nil {
			t.Fatal(err)
		}
		log.take()

		restore := c.fail(live.SessionID.String())
		r := b.do(http.MethodPost, "/idp/api/auth/logout", nil)
		restore()
		if r.Status != http.StatusInternalServerError || r.str("error") != "server_error" {
			t.Errorf("%s: %d %s", c.name, r.Status, r.Raw)
		}
		for _, name := range []string{"qits-session", "qits-device"} {
			if !strings.Contains(r.setCookie(name), "Max-Age=0") {
				t.Errorf("%s: %s is not cleared: %v", c.name, name, r.Header.Values("Set-Cookie"))
			}
		}
		if lines := log.take(); strings.Count(lines, "level=ERROR") != 1 || strings.Contains(lines, session) || strings.Contains(lines, device) {
			t.Errorf("%s: logged %q", c.name, lines)
		}
		if _, _, lives, err := e.Sessions.Introspect(ctx, session); err != nil || lives != c.sessionLives {
			t.Errorf("%s: the session lives = %v %v", c.name, lives, err)
		}
		if _, _, ok, err := e.Devices.Resume(ctx, device); err != nil || ok != c.deviceResume {
			t.Errorf("%s: the device resumes = %v %v", c.name, ok, err)
		}
	}
}

// A login whose counter is not saved would let a cloned key in with the same counter.
func TestAPasskeyCounterThatCouldNotBeSavedIsNoLogin(t *testing.T) {
	e, log := failedReadStart(t)
	key := authflowNewAuthenticator(t, e.Env, "none")
	username := authflowUsername("counter")
	authflowRegisterPasskey(t, e.Env, key, username)
	log.take()

	restore := failedWriteRefuse(t, e.Env, "idp_webauthn_credential", "true")
	_, r := authflowPasskeyLogin(t, e.Env, key, username)
	restore()
	failedReadExpect(t, log, "a counter that was not saved", r.adm())
	_, r = authflowPasskeyLogin(t, e.Env, key, username)
	authflowExpect(t, r, http.StatusOK, "")
}

func TestACurrentDeviceThatCouldNotBeReadIsAnError(t *testing.T) {
	e, log := failedReadStart(t)
	username, pw, _ := authflowPasswordAccount(t, e.Env)
	b := authflowNewBrowser(t, e.Env)
	// The second session is not the device's own: only the cookie says which device this is.
	for _, remember := range []bool{true, false} {
		authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw, "remember": remember}), http.StatusOK, "")
	}
	log.take()
	restore := failedWriteAway(t, e.Env, "idp_device_secret")
	failedReadExpect(t, log, "the current device", b.do(http.MethodGet, "/idp/api/remembered-devices", nil).adm(), b.cookies["qits-device"])
	restore()
	r := b.do(http.MethodGet, "/idp/api/remembered-devices", nil)
	if r.Status != http.StatusOK || !strings.Contains(string(r.Raw), `"current":true`) {
		t.Errorf("with a database: %d %s", r.Status, r.Raw)
	}
}
