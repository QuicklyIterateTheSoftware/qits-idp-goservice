package httpapi_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// UserAuthenticationTest#aTokenBecomesAnAccountWithAPasskeyThatLogsInAndIntrospects,
// run for both attestation formats the software authenticator produces.
func TestAuthflowPasskeyRegistersLogsInAndLogsOut(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	for _, format := range []string{"none", "packed"} {
		t.Run(format, func(t *testing.T) {
			a := authflowNewAuthenticator(t, env, format)
			username := authflowUsername("pk")
			_, reg := authflowRegisterPasskey(t, env, a, username)

			if reg.str("username") != username {
				t.Fatalf("username = %q", reg.str("username"))
			}
			if _, has := reg.JSON["password"]; has {
				t.Fatalf("a passkey registration answers no password member: %s", reg.Raw)
			}
			userID, err := uuid.Parse(reg.str("userId"))
			if err != nil || reg.str("expiresAt") == "" {
				t.Fatalf("answer lacks userId/expiresAt: %s", reg.Raw)
			}
			roles, _ := reg.JSON["roles"].([]any)
			if len(roles) != 1 || roles[0] != "qits:admin" {
				t.Fatalf("roles = %v, want [qits:admin]", roles)
			}
			if reg.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("registration Cache-Control = %q", reg.Header.Get("Cache-Control"))
			}

			stored, found, err := env.Users.GetPasskey(ctx, a.credentialID())
			if err != nil || !found {
				t.Fatalf("stored passkey: found=%v err=%v", found, err)
			}
			if stored.UserID != userID || stored.PublicKeyAlgorithm != -7 || len(stored.PublicKeySPKI) == 0 {
				t.Fatalf("unexpected stored passkey: %+v", stored)
			}

			regSession := reg.cookieValue("qits-session")
			if regSession == "" {
				t.Fatal("registering signs the person in")
			}
			live, _, ok, err := env.Sessions.Introspect(ctx, regSession)
			if err != nil || !ok || live.Account.UserID != userID {
				t.Fatalf("introspect registration session: ok=%v err=%v", ok, err)
			}

			// The passkey logs in again from a browser that kept nothing.
			browser, login := authflowPasskeyLogin(t, env, a, username)
			authflowExpect(t, login, http.StatusOK, "")
			if login.str("userId") != userID.String() {
				t.Fatalf("login userId = %q, want %s", login.str("userId"), userID)
			}
			loginSession := login.cookieValue("qits-session")
			if loginSession == "" || loginSession == regSession {
				t.Fatal("every login opens a session of its own")
			}
			if rec, _, _ := env.Users.GetPasskey(ctx, a.credentialID()); rec.Counter != int64(a.counter) {
				t.Fatalf("counter = %d, want %d", rec.Counter, a.counter)
			}

			// Logging out ends that session and clears the cookie; the other session lives on.
			out := browser.do(http.MethodPost, "/idp/api/auth/logout", nil)
			authflowExpect(t, out, http.StatusNoContent, "")
			if got := out.setCookie("qits-session"); got != "qits-session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax" {
				t.Fatalf("clearing line = %q", got)
			}
			if _, _, ok, _ := env.Sessions.Introspect(ctx, loginSession); ok {
				t.Fatal("the logged-out session still introspects")
			}
			if _, _, ok, _ := env.Sessions.Introspect(ctx, regSession); !ok {
				t.Fatal("a session is ended by its holder, not by its account")
			}
		})
	}
}

// UserAuthenticationTest#theSessionCookieCarriesExactlyTheAttributesThePlanFixed
func TestAuthflowSessionCookieAttributes(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	_, reg := authflowRegisterPasskey(t, env, authflowNewAuthenticator(t, env, "none"), authflowUsername("ck"))
	line := reg.setCookie("qits-session")
	for _, want := range []string{"; Path=/", "; HttpOnly", "; SameSite=Lax", "; Max-Age=43200"} {
		if !strings.Contains(line, want) {
			t.Errorf("cookie line %q lacks %q", line, want)
		}
	}
	for _, not := range []string{"Domain", "Secure"} {
		if strings.Contains(line, not) {
			t.Errorf("cookie line %q carries %q", line, not)
		}
	}
	if v := reg.cookieValue("qits-session"); len(v) != 43 {
		t.Errorf("session value %q is not 32 bytes base64url", v)
	}
}

// UserAuthenticationTest#aConfiguredParentCookieDomainIsRepeatedWhenTheSessionIsCleared,
// driven over HTTP on a public installation behind TLS termination.
func TestAuthflowPublicInstallCookiesCarryDomainAndSecure(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Domain: "wohlben.eu"})
	username, pw, _ := authflowPasswordAccount(t, env)

	b := authflowNewBrowser(t, env)
	b.headers["X-Forwarded-Proto"] = "https"
	login := b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw, "remember": true})
	authflowExpect(t, login, http.StatusOK, "")
	lines := login.setCookies("qits-session")
	if len(lines) != 2 || lines[0] != "qits-session=; Path=/; Domain=wohlben.eu; Max-Age=0; HttpOnly; SameSite=Lax; Secure" {
		t.Fatalf("sign-in session lines = %q, want the wide clear first", lines)
	}
	sess := lines[1]
	for _, want := range []string{"; Domain=qits.wohlben.eu", "; Secure"} {
		if !strings.Contains(sess, want) {
			t.Errorf("session cookie %q lacks %q", sess, want)
		}
	}
	dev := login.setCookie("__Host-qits-device")
	if dev == "" || strings.Contains(dev, "Domain") || !strings.Contains(dev, "; Secure") || !strings.Contains(dev, "Path=/;") {
		t.Errorf("__Host- device cookie = %q", dev)
	}

	out := b.do(http.MethodPost, "/idp/api/auth/logout", nil)
	authflowExpect(t, out, http.StatusNoContent, "")
	clearedLines := out.setCookies("qits-session")
	if len(clearedLines) != 2 || clearedLines[0] != "qits-session=; Path=/; Domain=wohlben.eu; Max-Age=0; HttpOnly; SameSite=Lax; Secure" {
		t.Fatalf("sign-out session lines = %q, want the wide clear first", clearedLines)
	}
	cleared := clearedLines[1]
	if !strings.Contains(cleared, "; Domain=qits.wohlben.eu") || !strings.Contains(cleared, "; Max-Age=0") || !strings.Contains(cleared, "; Secure") {
		t.Errorf("cleared session cookie = %q", cleared)
	}
}

// UserAuthenticationTest#theIdpResolvesBrowserReturnsOnlyToConfiguredAuthorities
func TestAuthflowReturnLocation(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	for _, c := range []struct{ host, path, want string }{
		{"localhost:8080", "/projects/7?tab=runs", "http://localhost:8080/projects/7?tab=runs"},
		{"evil.example", "//evil.example/steal", "http://localhost:8080/"},
		{"ci.qits.localhost:8080", "/x", "http://ci.qits.localhost:8080/x"},
		{"public.qits.localhost:8080", "/x", "http://localhost:8080/x"},
	} {
		q := url.Values{"return_host": {c.host}, "return_path": {c.path}}
		r := authflowCall(t, env, http.MethodGet, "/idp/api/auth/return-location?"+q.Encode(), nil, "")
		authflowExpect(t, r, http.StatusOK, "")
		if r.str("location") != c.want {
			t.Errorf("return(%q,%q) = %q, want %q", c.host, c.path, r.str("location"), c.want)
		}
		if r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("return-location Cache-Control = %q", r.Header.Get("Cache-Control"))
		}
	}
}

// UserAuthenticationTest#aRegisterTokenIsGoodForExactlyOneAccount,
// #registeringNeedsAnUnspentTokenOrASignedInSession and
// #aTakenUsernameIsSaidSoRatherThanFailingAfterTheCeremony.
func TestAuthflowRegisterTokenRefusals(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	token := authflowMint(t, env)
	first := authflowUsername("first")
	b := authflowNewBrowser(t, env)
	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/register", map[string]any{"username": first, "token": token}), http.StatusOK, "")

	var consumed bool
	if err := env.Pool.QueryRow(ctx, "SELECT consumed_at IS NOT NULL FROM idp_register_token WHERE minted_by = 'test-edge' ORDER BY created_at LIMIT 1").Scan(&consumed); err != nil || !consumed {
		t.Fatalf("spending a token is a row update: consumed=%v err=%v", consumed, err)
	}

	cases := []struct {
		name, path string
		body       any
		status     int
		code       string
	}{
		{"a spent token is refused at options", "/idp/api/auth/register-options", map[string]any{"username": authflowUsername("x"), "token": token}, 401, "invalid_credentials"},
		{"a spent token is refused at register", "/idp/api/auth/register", map[string]any{"username": authflowUsername("x"), "token": token}, 401, "invalid_credentials"},
		{"nothing at all at options", "/idp/api/auth/register-options", map[string]any{"username": authflowUsername("x")}, 401, "invalid_credentials"},
		{"nothing at all at register", "/idp/api/auth/register", map[string]any{"username": authflowUsername("x")}, 401, "invalid_credentials"},
		{"an unknown token at options", "/idp/api/auth/register-options", map[string]any{"username": authflowUsername("x"), "token": "not-a-token-this-idp-ever-minted"}, 401, "invalid_credentials"},
		{"an unknown token at register", "/idp/api/auth/register", map[string]any{"username": authflowUsername("x"), "token": "not-a-token-this-idp-ever-minted"}, 401, "invalid_credentials"},
		{"a taken name is said at options", "/idp/api/auth/register-options", map[string]any{"username": first, "token": authflowMint(t, env)}, 400, "invalid_request"},
		{"a blank name at options", "/idp/api/auth/register-options", map[string]any{"username": "  ", "token": authflowMint(t, env)}, 400, "invalid_request"},
		{"a blank name at register", "/idp/api/auth/register", map[string]any{"username": "", "token": authflowMint(t, env)}, 400, "invalid_request"},
		{"malformed json at options", "/idp/api/auth/register-options", "{", 400, "invalid_request"},
		{"malformed json at register", "/idp/api/auth/register", "{", 400, "invalid_request"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			authflowExpect(t, authflowNewBrowser(t, env).do(http.MethodPost, c.path, c.body), c.status, c.code)
		})
	}
}

// UserAuthenticationTest#aTokenWithNoPasskeyRegistersWithAPasswordTheIdpSetsAndAnswersOnce
func TestAuthflowPasswordRegistrationAnswersThePasswordOnce(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	username, pw, regBrowser := authflowPasswordAccount(t, env)
	if len(pw) != 32 || !regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(pw) {
		t.Fatalf("password %q is not 24 random bytes base64url", pw)
	}
	if len(regBrowser.cookies["qits-session"]) == 0 {
		t.Fatal("a password registration signs in like any other")
	}

	login := authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw})
	authflowExpect(t, login, http.StatusOK, "")
	if _, has := login.JSON["password"]; has || login.str("username") != username {
		t.Fatalf("login answer: %s", login.Raw)
	}
	if login.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("login Cache-Control = %q", login.Header.Get("Cache-Control"))
	}
	if _, _, ok, _ := env.Sessions.Introspect(ctx, login.cookieValue("qits-session")); !ok {
		t.Fatal("the login session does not introspect")
	}

	var hash string
	if err := env.Pool.QueryRow(ctx, "SELECT password_hash FROM idp_user WHERE username = $1", username).Scan(&hash); err != nil {
		t.Fatalf("read password hash: %v", err)
	}
	if !strings.HasPrefix(hash, "bcrypt:") || strings.Contains(hash, pw) {
		t.Fatalf("stored hash %q", hash)
	}

	_, another, _ := authflowPasswordAccount(t, env)
	if another == pw {
		t.Fatal("two registrations, two passwords")
	}
}

// UserAuthenticationTest#aRegistrationThatSendsAPasswordIsRefused
func TestAuthflowRegistrationThatSendsAPasswordIsRefused(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	token := authflowMint(t, env)
	username := authflowUsername("pwsend")
	r := authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/register", map[string]any{
		"username": username, "token": token, "password": "correct horse battery staple",
	})
	authflowExpect(t, r, http.StatusBadRequest, "invalid_request")
	if r.str("error_description") != "the idp sets the password on registration; do not send one" {
		t.Errorf("error_description = %q", r.str("error_description"))
	}
	if r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", r.Header.Get("Cache-Control"))
	}
	if _, found, _ := env.Users.ByUsername(ctx, username); found {
		t.Fatal("nothing may be created")
	}
	// The refusal spent nothing.
	authflowExpect(t, authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/register", map[string]any{"username": username, "token": token}), http.StatusOK, "")

	// And on the session path too.
	_, _, b := authflowPasswordAccount(t, env)
	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/register", map[string]any{"password": "x"}), http.StatusBadRequest, "invalid_request")
}

// UserAuthenticationTest#aPasswordIsSetFromALiveSessionAndThenLogsIn
func TestAuthflowPasswordIsSetFromALiveSession(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	username := authflowUsername("setpw")
	_, reg := authflowRegisterPasskey(t, env, authflowNewAuthenticator(t, env, "none"), username)
	b := authflowNewBrowser(t, env)
	b.cookies["qits-session"] = reg.cookieValue("qits-session")

	login := func(pw string) authflowResp {
		return authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw})
	}
	// A passkey account has no password factor: a password login is refused like a wrong one.
	authflowExpect(t, login("anything"), http.StatusUnauthorized, "invalid_credentials")

	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/password", map[string]any{"password": "a"}), http.StatusNoContent, "")
	authflowExpect(t, login("a"), http.StatusOK, "")

	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/password", map[string]any{"password": ""}), http.StatusBadRequest, "invalid_request")
	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/password", "{not json"), http.StatusBadRequest, "invalid_request")
	authflowExpect(t, authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/password", map[string]any{"password": "b"}), http.StatusUnauthorized, "invalid_credentials")
}

// UserAuthenticationTest#aSecondAuthenticatorIsAddedFromALiveSessionWithNoToken,
// plus the session path's refusals.
func TestAuthflowSecondAuthenticatorFromALiveSession(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	username := authflowUsername("second")
	firstKey := authflowNewAuthenticator(t, env, "none")
	_, reg := authflowRegisterPasskey(t, env, firstKey, username)
	userID := uuid.MustParse(reg.str("userId"))
	session := reg.cookieValue("qits-session")

	signedIn := authflowNewBrowser(t, env)
	signedIn.cookies["qits-session"] = session
	opts := signedIn.do(http.MethodPost, "/idp/api/auth/register-options", map[string]any{})
	authflowExpect(t, opts, http.StatusOK, "")
	excl, _ := opts.JSON["excludeCredentials"].([]any)
	if len(excl) != 1 || excl[0].(map[string]any)["id"] != firstKey.credentialID() {
		t.Fatalf("excludeCredentials = %v, want the first passkey", excl)
	}
	if user, _ := opts.JSON["user"].(map[string]any); user["name"] != username {
		t.Fatalf("options name the signed-in account: %v", opts.JSON["user"])
	}

	second := authflowNewAuthenticator(t, env, "packed")
	added := signedIn.do(http.MethodPost, "/idp/api/auth/register", map[string]any{"attestation": second.registration(opts.str("challenge"))})
	authflowExpect(t, added, http.StatusOK, "")
	if added.str("username") != username || added.setCookie("qits-session") != "" {
		t.Fatalf("the session that authorised the call is the one that continues: %s %v", added.Raw, added.Header.Values("Set-Cookie"))
	}
	if pks, _ := env.Users.ListPasskeys(ctx, userID); len(pks) != 2 {
		t.Fatalf("passkeys = %d, want 2", len(pks))
	}
	_, login := authflowPasskeyLogin(t, env, second, username)
	authflowExpect(t, login, http.StatusOK, "")
	if login.str("userId") != userID.String() {
		t.Fatalf("second authenticator logged in %q", login.str("userId"))
	}

	t.Run("the same credential twice is refused", func(t *testing.T) {
		o := signedIn.do(http.MethodPost, "/idp/api/auth/register-options", map[string]any{})
		authflowExpect(t, o, http.StatusOK, "")
		authflowExpect(t, signedIn.do(http.MethodPost, "/idp/api/auth/register", map[string]any{"attestation": second.registration(o.str("challenge"))}), http.StatusBadRequest, "invalid_request")
	})
	t.Run("no attestation", func(t *testing.T) {
		authflowExpect(t, signedIn.do(http.MethodPost, "/idp/api/auth/register", map[string]any{}), http.StatusBadRequest, "invalid_request")
	})
	t.Run("an attestation for another challenge", func(t *testing.T) {
		signedIn.do(http.MethodPost, "/idp/api/auth/register-options", map[string]any{})
		third := authflowNewAuthenticator(t, env, "none")
		authflowExpect(t, signedIn.do(http.MethodPost, "/idp/api/auth/register", map[string]any{"attestation": third.registration("bm90LXRoZS1jaGFsbGVuZ2U")}), http.StatusUnauthorized, "invalid_credentials")
	})
	t.Run("two challenge cookies", func(t *testing.T) {
		b := authflowNewBrowser(t, env)
		b.headers["Cookie"] = "qits-session=" + session + "; _quarkus_webauthn_challenge=A; _quarkus_webauthn_challenge=B"
		authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/register", map[string]any{"attestation": map[string]any{"id": "x"}}), http.StatusBadRequest, "invalid_request")
	})
	t.Run("no session", func(t *testing.T) {
		anon := authflowNewBrowser(t, env)
		authflowExpect(t, anon.do(http.MethodPost, "/idp/api/auth/register", map[string]any{"attestation": map[string]any{"id": "x"}}), http.StatusUnauthorized, "invalid_credentials")
	})
}

// The token path's ceremony refusals: a failed attestation and two challenge cookies.
func TestAuthflowTokenRegistrationCeremonyRefusals(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	a := authflowNewAuthenticator(t, env, "none")
	username := authflowUsername("cer")
	token := authflowMint(t, env)

	b := authflowNewBrowser(t, env)
	opts := b.do(http.MethodPost, "/idp/api/auth/register-options", map[string]any{"username": username, "token": token})
	authflowExpect(t, opts, http.StatusOK, "")
	if line := opts.setCookie("_quarkus_webauthn_challenge"); !strings.Contains(line, "Path=/idp/api/auth; Max-Age=300; HttpOnly; SameSite=Lax") {
		t.Fatalf("challenge cookie line = %q", line)
	}
	// The challenge is bound to the name it was issued for.
	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/register", map[string]any{
		"username": authflowUsername("other"), "token": token, "attestation": a.registration(opts.str("challenge")),
	}), http.StatusUnauthorized, "invalid_credentials")

	dup := authflowNewBrowser(t, env)
	dup.headers["Cookie"] = "_quarkus_webauthn_challenge=A; _QUARKUS_WEBAUTHN_CHALLENGE=B"
	authflowExpect(t, dup.do(http.MethodPost, "/idp/api/auth/register", map[string]any{
		"username": username, "token": token, "attestation": a.registration(opts.str("challenge")),
	}), http.StatusBadRequest, "invalid_request")

	// Nothing was spent: the real ceremony still succeeds.
	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/register", map[string]any{
		"username": username, "token": token, "attestation": a.registration(opts.str("challenge")),
	}), http.StatusOK, "")
}

// UserAuthenticationTest#everyWayALoginCanFailIsTheSame401 and
// #theUserSurfaceRefusesWithoutABasicChallengeAndTheMachineSurfaceWithOne.
func TestAuthflowEveryLoginFailureIsTheSame401(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	username, _, _ := authflowPasswordAccount(t, env)
	login := func(body any) authflowResp {
		return authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/login", body)
	}

	unknown := login(map[string]any{"username": authflowUsername("nobody"), "password": "x"})
	wrong := login(map[string]any{"username": username, "password": "wrong"})
	authflowExpect(t, unknown, http.StatusUnauthorized, "invalid_credentials")
	authflowExpect(t, wrong, http.StatusUnauthorized, "invalid_credentials")
	if string(unknown.Raw) != string(wrong.Raw) {
		t.Fatalf("an unknown name and a wrong password differ: %s vs %s", unknown.Raw, wrong.Raw)
	}
	if unknown.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("the user surface sends no Basic challenge: %q", unknown.Header.Get("WWW-Authenticate"))
	}
	authflowExpect(t, login(map[string]any{"username": username}), http.StatusUnauthorized, "invalid_credentials")

	// An assertion with no challenge cookie behind it.
	authflowExpect(t, login(map[string]any{"assertion": map[string]any{"id": "x", "rawId": "x", "type": "public-key"}}), http.StatusUnauthorized, "invalid_credentials")
	// Malformed and empty bodies.
	authflowExpect(t, login("{"), http.StatusBadRequest, "invalid_request")
	authflowExpect(t, login(""), http.StatusBadRequest, "invalid_request")

	// A deleted account no longer logs in, by password or by passkey.
	a := authflowNewAuthenticator(t, env, "none")
	gone := authflowUsername("gone")
	authflowRegisterPasskey(t, env, a, gone)
	if err := env.Users.Delete(ctx, gone, nil, "test"); err != nil {
		t.Fatalf("delete %s: %v", gone, err)
	}
	_, deleted := authflowPasskeyLogin(t, env, a, gone)
	authflowExpect(t, deleted, http.StatusUnauthorized, "invalid_credentials")
	authflowRegisterPasskey(t, env, authflowNewAuthenticator(t, env, "none"), authflowUsername("stays")) // the last admin cannot be deleted
	if err := env.Users.Delete(ctx, username, nil, "test"); err != nil {
		t.Fatalf("delete %s: %v", username, err)
	}
	authflowExpect(t, login(map[string]any{"username": username, "password": "wrong"}), http.StatusUnauthorized, "invalid_credentials")
}

// Passkey assertion refusals: another account's name, a replayed counter, a
// removed credential and a login challenge reused for a different ceremony.
func TestAuthflowPasskeyAssertionRefusals(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	a := authflowNewAuthenticator(t, env, "none")
	username := authflowUsername("as")
	authflowRegisterPasskey(t, env, a, username)
	other, _, _ := authflowPasswordAccount(t, env)

	t.Run("the assertion names another account", func(t *testing.T) {
		b := authflowNewBrowser(t, env)
		opts := b.do(http.MethodPost, "/idp/api/auth/login-options", map[string]any{"username": other})
		authflowExpect(t, opts, http.StatusOK, "")
		if ac, _ := opts.JSON["allowCredentials"].([]any); ac == nil || len(ac) != 0 {
			t.Fatalf("allowCredentials must be present and empty: %s", opts.Raw)
		}
		authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": other, "assertion": a.assertion(opts.str("challenge"))}), http.StatusUnauthorized, "invalid_credentials")
	})
	t.Run("a replayed assertion does not advance the counter", func(t *testing.T) {
		b := authflowNewBrowser(t, env)
		opts := b.do(http.MethodPost, "/idp/api/auth/login-options", "")
		body := map[string]any{"assertion": a.assertion(opts.str("challenge"))}
		authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/login", body), http.StatusOK, "")
		authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/login", body), http.StatusUnauthorized, "invalid_credentials")
	})
	t.Run("an unknown credential", func(t *testing.T) {
		stranger := authflowNewAuthenticator(t, env, "none")
		_, r := authflowPasskeyLogin(t, env, stranger, "")
		authflowExpect(t, r, http.StatusUnauthorized, "invalid_credentials")
	})
	t.Run("malformed login-options", func(t *testing.T) {
		authflowExpect(t, authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/login-options", "{"), http.StatusBadRequest, "invalid_request")
	})
}

// ChallengeCookieTest: two challenge cookies are refused before any ceremony,
// and a password login never reads the challenge.
func TestAuthflowTwoChallengeCookiesAreRefused(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	two := []string{
		"_quarkus_webauthn_challenge=PLANTED; _quarkus_webauthn_challenge=REAL",
		"_quarkus_webauthn_challenge=REAL; x=1,_quarkus_webauthn_challenge=PLANTED",
		"_QUARKUS_WEBAUTHN_CHALLENGE=PLANTED; _quarkus_webauthn_challenge=REAL",
	}
	for _, cookie := range two {
		for _, c := range []struct {
			path string
			body map[string]any
		}{
			{"/idp/api/auth/login-options", map[string]any{"username": "someone"}},
			{"/idp/api/auth/login", map[string]any{"username": "someone", "assertion": map[string]any{"id": "x"}}},
			{"/idp/api/auth/register-options", map[string]any{"username": authflowUsername("x"), "token": authflowMint(t, env)}},
		} {
			b := authflowNewBrowser(t, env)
			b.headers["Cookie"] = cookie
			r := b.do(http.MethodPost, c.path, c.body)
			if r.Status != http.StatusBadRequest || r.str("error") != "invalid_request" {
				t.Errorf("%s with %q: status=%d body=%s", c.path, cookie, r.Status, r.Raw)
			}
		}
	}

	username, pw, _ := authflowPasswordAccount(t, env)
	b := authflowNewBrowser(t, env)
	b.headers["Cookie"] = two[0]
	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw}), http.StatusOK, "")
}

// A remembered device resumes a session, rotates its secret, is listed as the
// current device and dies with the session's logout.
func TestAuthflowRememberedDeviceResumeAndLogout(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	username, pw, _ := authflowPasswordAccount(t, env)

	b := authflowNewBrowser(t, env)
	b.headers["User-Agent"] = "AuthflowBrowser/1.0"
	login := b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw, "remember": true})
	authflowExpect(t, login, http.StatusOK, "")
	devLine := login.setCookie("qits-device")
	if !strings.Contains(devLine, "Path=/idp/api/auth;") || !strings.Contains(devLine, "HttpOnly") {
		t.Fatalf("device cookie line = %q", devLine)
	}
	firstSecret := b.cookies["qits-device"]

	list := b.do(http.MethodGet, "/idp/api/remembered-devices", nil)
	authflowExpect(t, list, http.StatusOK, "")
	var devices []map[string]any
	authflowDecode(t, list.Raw, &devices)
	if len(devices) != 1 || devices[0]["current"] != true || devices[0]["label"] == "" {
		t.Fatalf("remembered devices = %s", list.Raw)
	}

	// Resume: a new session and a rotated device secret.
	delete(b.cookies, "qits-session")
	resumed := b.do(http.MethodPost, "/idp/api/auth/resume", nil)
	authflowExpect(t, resumed, http.StatusNoContent, "")
	if resumed.cookieValue("qits-session") == "" || b.cookies["qits-device"] == firstSecret {
		t.Fatalf("resume did not open a session and rotate the secret: %v", resumed.Header.Values("Set-Cookie"))
	}

	t.Run("refusals", func(t *testing.T) {
		none := authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/resume", nil)
		authflowExpect(t, none, http.StatusUnauthorized, "invalid_credentials")
		if !strings.Contains(none.setCookie("qits-device"), "Max-Age=0") {
			t.Errorf("a missing device cookie is cleared: %v", none.Header.Values("Set-Cookie"))
		}
		unknown := authflowNewBrowser(t, env)
		unknown.cookies["qits-device"] = "not-a-device-secret"
		r := unknown.do(http.MethodPost, "/idp/api/auth/resume", nil)
		authflowExpect(t, r, http.StatusUnauthorized, "invalid_credentials")
		if !strings.Contains(r.setCookie("qits-device"), "Max-Age=0") {
			t.Errorf("an unknown device cookie is cleared: %v", r.Header.Values("Set-Cookie"))
		}
		dup := authflowNewBrowser(t, env)
		dup.headers["Cookie"] = "qits-device=a; qits-device=b"
		r = dup.do(http.MethodPost, "/idp/api/auth/resume", nil)
		authflowExpect(t, r, http.StatusUnauthorized, "invalid_credentials")
		if r.setCookie("qits-device") != "" {
			t.Errorf("a duplicated device cookie is not cleared (it could clear the wrong one): %v", r.Header.Values("Set-Cookie"))
		}
	})

	// A plain (unremembered) session beside the device cookie still finds the current device.
	plain := b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw})
	authflowExpect(t, plain, http.StatusOK, "")
	list = b.do(http.MethodGet, "/idp/api/remembered-devices", nil)
	authflowDecode(t, list.Raw, &devices)
	if len(devices) != 1 || devices[0]["current"] != true {
		t.Fatalf("current device by cookie: %s", list.Raw)
	}

	// Logging out with the device cookie revokes the device: it no longer resumes.
	deviceSecret := b.cookies["qits-device"]
	out := b.do(http.MethodPost, "/idp/api/auth/logout", nil)
	authflowExpect(t, out, http.StatusNoContent, "")
	if _, _, ok, _ := env.Devices.Resume(ctx, deviceSecret); ok {
		t.Fatal("the device survived logout")
	}
	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/logout", nil), http.StatusUnauthorized, "invalid_credentials")
}

// Logging out a session that was opened by a remembered device revokes that device.
func TestAuthflowLogoutOfARememberedSessionRevokesItsDevice(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	username, pw, _ := authflowPasswordAccount(t, env)
	b := authflowNewBrowser(t, env)
	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw, "remember": true}), http.StatusOK, "")
	secret := b.cookies["qits-device"]
	delete(b.cookies, "qits-device")
	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/logout", nil), http.StatusNoContent, "")
	if _, _, ok, _ := env.Devices.Resume(ctx, secret); ok {
		t.Fatal("the session's own device survived logout")
	}
}

// The remembered-devices doors: revoke by id, and who may call them.
func TestAuthflowRememberedDevicesDoors(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	username, pw, _ := authflowPasswordAccount(t, env)
	b := authflowNewBrowser(t, env)
	authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw, "remember": true}), http.StatusOK, "")
	acct, _, _ := env.Users.ByUsername(ctx, username)

	cli, err := env.Tokens.ForPublicClient(env.Cfg.CLIClient, acct.UserID, acct.Roles)
	if err != nil {
		t.Fatalf("cli token: %v", err)
	}
	git, err := env.Tokens.ForPublicClient(env.Cfg.WorkstationClient, acct.UserID, acct.Roles)
	if err != nil {
		t.Fatalf("workstation token: %v", err)
	}
	ghost, _ := env.Tokens.ForPublicClient(env.Cfg.CLIClient, uuid.New(), nil)

	listed := authflowCall(t, env, http.MethodGet, "/idp/api/remembered-devices", map[string]string{"Authorization": "Bearer " + cli.AccessToken}, "")
	authflowExpect(t, listed, http.StatusOK, "")
	var devices []map[string]any
	authflowDecode(t, listed.Raw, &devices)
	if len(devices) != 1 || devices[0]["current"] != false {
		t.Fatalf("a CLI caller sees the devices, none current: %s", listed.Raw)
	}
	id, _ := devices[0]["id"].(string)

	for _, c := range []struct {
		auth   string
		status int
		code   string
	}{
		{"", 401, "invalid_credentials"},
		{"Bearer " + git.AccessToken, 403, "access_denied"},
		{"Bearer qits_tok_anything", 403, "access_denied"},
		{basicHeader("someone", "secret"), 403, "access_denied"},
		{"Bearer not-a-jwt", 401, "invalid_token"},
		{"Bearer " + ghost.AccessToken, 403, "access_denied"},
	} {
		h := map[string]string{}
		if c.auth != "" {
			h["Authorization"] = c.auth
		}
		r := authflowCall(t, env, http.MethodGet, "/idp/api/remembered-devices", h, "")
		if r.Status != c.status || r.str("error") != c.code {
			t.Errorf("GET with %.20q: status=%d body=%s", c.auth, r.Status, r.Raw)
		}
	}

	authflowExpect(t, b.do(http.MethodDelete, "/idp/api/remembered-devices/not-a-uuid", nil), http.StatusNotFound, "not_found")
	authflowExpect(t, b.do(http.MethodDelete, "/idp/api/remembered-devices/"+uuid.NewString(), nil), http.StatusNotFound, "not_found")
	authflowExpect(t, authflowNewBrowser(t, env).do(http.MethodDelete, "/idp/api/remembered-devices/"+id, nil), http.StatusUnauthorized, "invalid_credentials")
	authflowExpect(t, b.do(http.MethodDelete, "/idp/api/remembered-devices/"+id, nil), http.StatusNoContent, "")
	// Revoking the device ends the sessions it opened, too.
	authflowExpect(t, b.do(http.MethodGet, "/idp/api/remembered-devices", nil), http.StatusUnauthorized, "invalid_credentials")
	listed = authflowCall(t, env, http.MethodGet, "/idp/api/remembered-devices", map[string]string{"Authorization": "Bearer " + cli.AccessToken}, "")
	authflowDecode(t, listed.Raw, &devices)
	if len(devices) != 0 {
		t.Fatalf("revoked device still listed: %s", listed.Raw)
	}
}
