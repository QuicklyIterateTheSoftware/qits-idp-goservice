package httpapi_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

const authflowVerifier = "authflow-verifier-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"

const authflowGitRedirect = "http://127.0.0.1:53682/callback"

func authflowCLIPage(env *testkit.Env) string { return env.Cfg.CanonicalOrigin() + "/idp/connect/cli" }

func authflowAuthorizeQuery(client, redirect, challenge, method, state string) url.Values {
	q := url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}}
	if challenge != "" {
		q.Set("code_challenge", challenge)
	}
	if method != "" {
		q.Set("code_challenge_method", method)
	}
	if state != "" {
		q.Set("state", state)
	}
	return q
}

func authflowAuthorizeWith(t *testing.T, env *testkit.Env, session string, q url.Values) authflowResp {
	t.Helper()
	h := map[string]string{}
	if session != "" {
		h["Cookie"] = "qits-session=" + session
	}
	return authflowCall(t, env, http.MethodGet, "/idp/authorize?"+q.Encode(), h, "")
}

// authflowCode authorizes with S256 and answers the code from the redirect.
func authflowCode(t *testing.T, env *testkit.Env, session, client, redirect, state string) string {
	t.Helper()
	r := authflowAuthorizeWith(t, env, session, authflowAuthorizeQuery(client, redirect, authflowChallenge(authflowVerifier), "S256", state))
	if r.Status != http.StatusSeeOther {
		t.Fatalf("authorize %s -> %s: status = %d body = %s", client, redirect, r.Status, r.Raw)
	}
	loc := r.Header.Get("Location")
	if !strings.HasPrefix(loc, redirect+"?") {
		t.Fatalf("Location %q does not go back to %q", loc, redirect)
	}
	if state != "" && authflowParam(loc, "state") != state {
		t.Fatalf("state lost: %q", loc)
	}
	code := authflowParam(loc, "code")
	if code == "" {
		t.Fatalf("no code in %q", loc)
	}
	return code
}

func authflowParam(raw, name string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Query().Get(name)
}

func authflowToken(t *testing.T, env *testkit.Env, form url.Values, headers map[string]string) authflowResp {
	t.Helper()
	h := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for k, v := range headers {
		h[k] = v
	}
	return authflowCall(t, env, http.MethodPost, "/idp/token", h, form.Encode())
}

func authflowCodeGrant(client, redirect, code, verifier string) url.Values {
	f := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}}
	if code != "" {
		f.Set("code", code)
	}
	if redirect != "" {
		f.Set("redirect_uri", redirect)
	}
	if verifier != "" {
		f.Set("code_verifier", verifier)
	}
	return f
}

func authflowRefreshGrant(client, refresh string) url.Values {
	f := url.Values{"grant_type": {"refresh_token"}, "client_id": {client}}
	if refresh != "" {
		f.Set("refresh_token", refresh)
	}
	return f
}

func authflowClaims(t *testing.T, env *testkit.Env, tok string) map[string]any {
	t.Helper()
	claims, _, err := env.Keys.VerifyJWT(context.Background(), tok)
	if err != nil {
		t.Fatalf("verify access token: %v", err)
	}
	return claims
}

func authflowStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, _ := item.(string)
		out = append(out, s)
	}
	return out
}

func authflowEq(a []string, b ...string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// CliOAuthTest#aSignedInPersonGetsACodeOnThePageAndTradesItForTheirOwnRoles
func TestAuthflowCLICodeTradesForTheirOwnRolesAndRefreshRotates(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	acct, session := signedIn(t, env, "cli-person")
	page := authflowCLIPage(env)
	code := authflowCode(t, env, session, "qits-cli", page, "state-that-must-return")

	ex := authflowToken(t, env, authflowCodeGrant("qits-cli", page, code, authflowVerifier), nil)
	authflowExpect(t, ex, http.StatusOK, "")
	if ex.str("token_type") != "Bearer" || ex.JSON["expires_in"] != float64(900) || ex.JSON["refresh_expires_in"] != float64(720*3600) {
		t.Fatalf("token answer: %s", ex.Raw)
	}
	if ex.Header.Get("Cache-Control") != "no-store" || ex.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("token answer is cacheable: %v", ex.Header)
	}
	claims := authflowClaims(t, env, ex.str("access_token"))
	if claims["sub"] != acct.UserID.String() || claims["credential_type"] != "cli" {
		t.Fatalf("claims: %v", claims)
	}
	if !authflowEq(authflowStrings(claims["groups"]), "qits:admin") || !authflowEq(authflowStrings(claims["aud"]), "qits-platform") {
		t.Fatalf("groups/aud: %v", claims)
	}
	if _, has := claims["git_ref_pattern"]; has {
		t.Fatalf("a cli token carries no git_ref_pattern: %v", claims)
	}
	if !authflowEq(authflowStrings(claims["git_refs"]), "refs/heads/external/*") {
		t.Fatalf("git_refs: %v", claims["git_refs"])
	}

	first := ex.str("refresh_token")
	ref := authflowToken(t, env, authflowRefreshGrant("qits-cli", first), nil)
	authflowExpect(t, ref, http.StatusOK, "")
	second := ref.str("refresh_token")
	if second == "" || second == first || ref.JSON["expires_in"] != float64(900) {
		t.Fatalf("a refresh credential rotates on every use: %s", ref.Raw)
	}
	// Replaying the spent one revokes the whole family.
	authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-cli", first), nil), http.StatusBadRequest, "invalid_grant")
	authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-cli", second), nil), http.StatusBadRequest, "invalid_grant")
}

// CliOAuthTest#anAnonymousAuthorizeBouncesToSignInAndComesBackHere and
// WorkstationOAuthTest#authorizeBouncesAnonymousToSignInAndRejectsNonLoopbackRedirects
func TestAuthflowAnonymousAuthorizeBouncesToSignIn(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	for _, c := range []struct{ client, redirect string }{
		{"qits-cli", authflowCLIPage(env)},
		{"qits-git-workstation", authflowGitRedirect},
	} {
		q := authflowAuthorizeQuery(c.client, c.redirect, authflowChallenge(authflowVerifier), "S256", "back-again")
		r := authflowAuthorizeWith(t, env, "", q)
		authflowExpect(t, r, http.StatusSeeOther, "")
		bounce := r.Header.Get("Location")
		if !strings.HasPrefix(bounce, "http://localhost:8080/idp/login?") || authflowParam(bounce, "return_host") != "localhost:8080" {
			t.Fatalf("bounce = %q", bounce)
		}
		rp := authflowParam(bounce, "return_path")
		if !strings.HasPrefix(rp, "/idp/authorize?") || !strings.Contains(rp, "client_id="+c.client) || !strings.Contains(rp, "state=back-again") {
			t.Fatalf("return_path = %q", rp)
		}
		loc := authflowCall(t, env, http.MethodGet, "/idp/api/auth/return-location?"+url.Values{"return_host": {"localhost:8080"}, "return_path": {rp}}.Encode(), nil, "")
		if loc.str("location") != "http://localhost:8080"+rp {
			t.Fatalf("return location = %q", loc.str("location"))
		}
		// A stale cookie is no session either.
		authflowExpect(t, authflowAuthorizeWith(t, env, "not-a-session", q), http.StatusSeeOther, "")
	}
}

// CliOAuthTest#theAddressSpellingOfThePageIsAcceptedToo: a code is bound to the redirect_uri it was issued for.
func TestAuthflowCodeIsBoundToItsRedirectURI(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	_, session := signedIn(t, env, "cli-address")
	address := env.Cfg.EndpointBase + "/connect/cli"
	code := authflowCode(t, env, session, "qits-cli", address, "")
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-cli", authflowCLIPage(env), code, authflowVerifier), nil), http.StatusBadRequest, "invalid_grant")
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-cli", address, code, authflowVerifier), nil), http.StatusOK, "")
}

// CliOAuthTest#theIssuerIsNotASpellingOfThePage and
// #aForeignRedirectIsRefusedAndAProtocolErrorReachesThePage, plus the pre-target refusals.
func TestAuthflowAuthorizeRefusals(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	acct, session := signedIn(t, env, "cli-refusals")
	page := authflowCLIPage(env)
	ch := authflowChallenge(authflowVerifier)

	// Before the target is validated, every refusal is a 400 and never a redirect.
	for name, q := range map[string]url.Values{
		"unknown client":       authflowAuthorizeQuery("qits-cli-but-not-really", page, ch, "S256", ""),
		"no client":            authflowAuthorizeQuery("", page, ch, "S256", ""),
		"the issuer page":      authflowAuthorizeQuery("qits-cli", env.Cfg.Issuer+"/connect/cli", ch, "S256", ""),
		"a foreign page":       authflowAuthorizeQuery("qits-cli", "https://evil.example/connect/cli", ch, "S256", ""),
		"a dot-dot escape":     authflowAuthorizeQuery("qits-cli", page+"/../../evil", ch, "S256", ""),
		"no redirect":          authflowAuthorizeQuery("qits-cli", "", ch, "S256", ""),
		"a redirect with user": authflowAuthorizeQuery("qits-cli", "http://u@127.0.0.1:5000/cb", ch, "S256", ""),
		"a git https target":   authflowAuthorizeQuery("qits-git-workstation", "https://example.invalid/callback", ch, "S256", ""),
		"a git portless":       authflowAuthorizeQuery("qits-git-workstation", "http://127.0.0.1/callback", ch, "S256", ""),
		"a git pathless":       authflowAuthorizeQuery("qits-git-workstation", "http://127.0.0.1:5000", ch, "S256", ""),
		"a git localhost":      authflowAuthorizeQuery("qits-git-workstation", "http://localhost:5000/cb", ch, "S256", ""),
		"a git with query":     authflowAuthorizeQuery("qits-git-workstation", "http://127.0.0.1:5000/cb?x=1", ch, "S256", ""),
		"a peer_id on the cli": func() url.Values {
			q := authflowAuthorizeQuery("qits-cli", page, ch, "S256", "")
			q.Set("peer_id", uuid.NewString())
			return q
		}(),
		"a peer_id given twice": func() url.Values {
			q := androidQuery(uuid.NewString())
			q.Add("peer_id", uuid.NewString())
			return q
		}(),
	} {
		for _, s := range []string{session, ""} {
			r := authflowAuthorizeWith(t, env, s, q)
			if r.Status != http.StatusBadRequest || r.str("error") != "invalid_request" || r.Header.Get("Location") != "" {
				t.Errorf("%s (session=%v): status=%d location=%q body=%s", name, s != "", r.Status, r.Header.Get("Location"), r.Raw)
			}
		}
	}

	// After it: a page target gets the error on the page with the state kept.
	for name, q := range map[string]url.Values{
		"plain":             authflowAuthorizeQuery("qits-cli", page, ch, "plain", "kept"),
		"no method":         authflowAuthorizeQuery("qits-cli", page, ch, "", "kept"),
		"no challenge":      authflowAuthorizeQuery("qits-cli", page, "", "S256", "kept"),
		"a short challenge": authflowAuthorizeQuery("qits-cli", page, "short", "S256", "kept"),
		"response_type=none": func() url.Values {
			q := authflowAuthorizeQuery("qits-cli", page, ch, "S256", "kept")
			q.Set("response_type", "token")
			return q
		}(),
	} {
		r := authflowAuthorizeWith(t, env, session, q)
		loc := r.Header.Get("Location")
		if r.Status != http.StatusSeeOther || !strings.HasPrefix(loc, page+"?") || authflowParam(loc, "error") != "invalid_request" || authflowParam(loc, "state") != "kept" || authflowParam(loc, "code") != "" {
			t.Errorf("%s: status=%d location=%q", name, r.Status, loc)
		}
	}
	// Without a state the error still reaches the page.
	r := authflowAuthorizeWith(t, env, session, authflowAuthorizeQuery("qits-cli", page, ch, "plain", ""))
	if loc := r.Header.Get("Location"); r.Status != http.StatusSeeOther || loc != page+"?error=invalid_request" {
		t.Errorf("stateless error redirect = %d %q", r.Status, loc)
	}

	// A loopback target is never redirected to with an error: it is answered 400.
	r = authflowAuthorizeWith(t, env, session, authflowAuthorizeQuery("qits-git-workstation", authflowGitRedirect, ch, "plain", "kept"))
	if r.Status != http.StatusBadRequest || r.str("error") != "invalid_request" || r.Header.Get("Location") != "" {
		t.Errorf("loopback error: status=%d location=%q", r.Status, r.Header.Get("Location"))
	}

	// An audience is ignored and the code still issues.
	q := authflowAuthorizeQuery("qits-cli", page, ch, "S256", "kept")
	q.Set("audience", "qits-platform")
	r = authflowAuthorizeWith(t, env, session, q)
	code := authflowParam(r.Header.Get("Location"), "code")
	if r.Status != http.StatusSeeOther || code == "" {
		t.Fatalf("audience: status=%d location=%q", r.Status, r.Header.Get("Location"))
	}
	ex := authflowToken(t, env, authflowCodeGrant("qits-cli", page, code, authflowVerifier), nil)
	authflowExpect(t, ex, http.StatusOK, "")
	if claims := authflowClaims(t, env, ex.str("access_token")); claims["sub"] != acct.UserID.String() {
		t.Fatalf("sub = %v", claims["sub"])
	}
}

// WorkstationOAuthTest#aSignedInUserGetsAConstrainedGitTokenAndRotatingRefreshCredential and
// #anAuthorizationCodeIsBoundToPkceAndUsedExactlyOnce, plus an expired code.
func TestAuthflowWorkstationCodeIsBoundToPKCEAndUsedOnce(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	acct, session := signedIn(t, env, "git-person")
	code := authflowCode(t, env, session, "qits-git-workstation", authflowGitRedirect, "s")

	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-git-workstation", authflowGitRedirect, code, authflowVerifier+"x"), nil), http.StatusBadRequest, "invalid_grant")
	ex := authflowToken(t, env, authflowCodeGrant("qits-git-workstation", authflowGitRedirect, code, authflowVerifier), nil)
	authflowExpect(t, ex, http.StatusOK, "")
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-git-workstation", authflowGitRedirect, code, authflowVerifier), nil), http.StatusBadRequest, "invalid_grant")

	claims := authflowClaims(t, env, ex.str("access_token"))
	if claims["sub"] != acct.UserID.String() || claims["credential_type"] != "workstation" || claims["git_ref_pattern"] != "refs/heads/external/*" {
		t.Fatalf("claims: %v", claims)
	}
	if !authflowEq(authflowStrings(claims["groups"]), "qits:git:external") || !authflowEq(authflowStrings(claims["aud"]), "qits-platform") {
		t.Fatalf("groups/aud: %v", claims)
	}
	ref := authflowToken(t, env, authflowRefreshGrant("qits-git-workstation", ex.str("refresh_token")), nil)
	authflowExpect(t, ref, http.StatusOK, "")
	if ref.str("refresh_token") == ex.str("refresh_token") {
		t.Fatal("the refresh credential did not rotate")
	}

	// An expired code is refused like a spent one.
	stale := authflowCode(t, env, session, "qits-git-workstation", authflowGitRedirect, "")
	if _, err := env.Pool.Exec(ctx, "UPDATE idp_authorization_code SET expires_at = now() - interval '1 minute' WHERE consumed_at IS NULL"); err != nil {
		t.Fatalf("expire code: %v", err)
	}
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-git-workstation", authflowGitRedirect, stale, authflowVerifier), nil), http.StatusBadRequest, "invalid_grant")
	// And one this idp never issued.
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-git-workstation", authflowGitRedirect, "never-issued", authflowVerifier), nil), http.StatusBadRequest, "invalid_grant")
}

// CliOAuthTest#neitherClientCanSpendTheOthersCredentials
func TestAuthflowNeitherPublicClientSpendsTheOthersCredentials(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	_, session := signedIn(t, env, "two-clients")
	page := authflowCLIPage(env)
	cliCode := authflowCode(t, env, session, "qits-cli", page, "")
	gitCode := authflowCode(t, env, session, "qits-git-workstation", authflowGitRedirect, "")

	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-git-workstation", page, cliCode, authflowVerifier), nil), http.StatusBadRequest, "invalid_grant")
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-cli", authflowGitRedirect, gitCode, authflowVerifier), nil), http.StatusBadRequest, "invalid_grant")

	cli := authflowToken(t, env, authflowCodeGrant("qits-cli", page, cliCode, authflowVerifier), nil)
	git := authflowToken(t, env, authflowCodeGrant("qits-git-workstation", authflowGitRedirect, gitCode, authflowVerifier), nil)
	authflowExpect(t, cli, http.StatusOK, "")
	authflowExpect(t, git, http.StatusOK, "")

	authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-git-workstation", cli.str("refresh_token")), nil), http.StatusBadRequest, "invalid_grant")
	authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-cli", git.str("refresh_token")), nil), http.StatusBadRequest, "invalid_grant")
	authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-cli", cli.str("refresh_token")), nil), http.StatusOK, "")
	authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-git-workstation", git.str("refresh_token")), nil), http.StatusOK, "")
}

// CliOAuthTest#aPublicClientMayNotPresentASecretAndIsUnknownByAnyOtherName, plus
// the public grants' missing-parameter refusals.
func TestAuthflowPublicClientTokenRefusals(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	withSecret := authflowRefreshGrant("qits-cli", "whatever")
	withSecret.Set("client_secret", "not-a-thing")
	cases := []struct {
		name    string
		form    url.Values
		headers map[string]string
		status  int
		code    string
	}{
		{"a client_secret", withSecret, nil, 401, "invalid_client"},
		{"an Authorization header", authflowRefreshGrant("qits-cli", "whatever"), map[string]string{"Authorization": "Basic cXVpdHM6c2VjcmV0"}, 400, "invalid_request"},
		{"an unknown client", authflowRefreshGrant("qits-cli-but-not-really", "whatever"), nil, 401, "invalid_client"},
		{"an unknown client on the code grant", authflowCodeGrant("nope", "http://127.0.0.1:1/cb", "c", authflowVerifier), nil, 401, "invalid_client"},
		{"no refresh_token", authflowRefreshGrant("qits-cli", ""), nil, 400, "invalid_request"},
		{"an unknown refresh_token", authflowRefreshGrant("qits-cli", "whatever"), nil, 400, "invalid_grant"},
		{"no code", authflowCodeGrant("qits-cli", "http://127.0.0.1:1/cb", "", authflowVerifier), nil, 400, "invalid_request"},
		{"no redirect_uri", authflowCodeGrant("qits-cli", "", "c", authflowVerifier), nil, 400, "invalid_request"},
		{"no code_verifier", authflowCodeGrant("qits-cli", "http://127.0.0.1:1/cb", "c", ""), nil, 400, "invalid_request"},
		{"a verifier too short to be one", authflowCodeGrant("qits-cli", "http://127.0.0.1:1/cb", "c", "short"), nil, 400, "invalid_grant"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := authflowToken(t, env, c.form, c.headers)
			authflowExpect(t, r, c.status, c.code)
			if c.status == 401 && r.Header.Get("WWW-Authenticate") != `Basic realm="qits-platform-idp"` {
				t.Errorf("WWW-Authenticate = %q", r.Header.Get("WWW-Authenticate"))
			}
		})
	}
}

// CliOAuthTest#theDevicesListNamesTheClientOfEveryFamilyAndRevokesOnePerDevice
func TestAuthflowDevicesListNamesEveryFamilyAndRevokesOne(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	_, session := signedIn(t, env, "devices")
	page := authflowCLIPage(env)
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-cli", page, authflowCode(t, env, session, "qits-cli", page, ""), authflowVerifier), nil), http.StatusOK, "")
	git := authflowToken(t, env, authflowCodeGrant("qits-git-workstation", authflowGitRedirect, authflowCode(t, env, session, "qits-git-workstation", authflowGitRedirect, ""), authflowVerifier), nil)
	authflowExpect(t, git, http.StatusOK, "")

	b := authflowNewBrowser(t, env)
	b.cookies["qits-session"] = session
	var families []map[string]any
	for _, path := range []string{"/idp/api/devices", "/idp/api/workstations"} {
		r := b.do(http.MethodGet, path, nil)
		authflowExpect(t, r, http.StatusOK, "")
		authflowDecode(t, r.Raw, &families)
		kinds := map[string]string{}
		for _, f := range families {
			kinds[f["clientId"].(string)] = f["kind"].(string)
		}
		if kinds["qits-cli"] != "cli" || kinds["qits-git-workstation"] != "workstation" {
			t.Fatalf("%s: %s", path, r.Raw)
		}
	}
	var gitFamily string
	for _, f := range families {
		if f["clientId"] == "qits-git-workstation" {
			gitFamily = f["id"].(string)
		}
	}

	authflowExpect(t, b.do(http.MethodDelete, "/idp/api/devices/not-a-uuid", nil), http.StatusNotFound, "not_found")
	authflowExpect(t, b.do(http.MethodDelete, "/idp/api/devices/"+uuid.NewString(), nil), http.StatusNotFound, "not_found")
	authflowExpect(t, authflowNewBrowser(t, env).do(http.MethodDelete, "/idp/api/devices/"+gitFamily, nil), http.StatusUnauthorized, "invalid_credentials")
	authflowExpect(t, authflowNewBrowser(t, env).do(http.MethodGet, "/idp/api/devices", nil), http.StatusUnauthorized, "invalid_credentials")
	authflowExpect(t, b.do(http.MethodDelete, "/idp/api/workstations/"+gitFamily, nil), http.StatusNoContent, "")

	authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-git-workstation", git.str("refresh_token")), nil), http.StatusBadRequest, "invalid_grant")
	r := b.do(http.MethodGet, "/idp/api/devices", nil)
	authflowDecode(t, r.Raw, &families)
	for _, f := range families {
		revoked := f["revokedAt"] != nil
		if revoked != (f["clientId"] == "qits-git-workstation") {
			t.Fatalf("only the git family is revoked: %s", r.Raw)
		}
	}
}

func TestAuthflowDevicesPersonBearer(t *testing.T) {
	env := testkit.Start(t, testkit.Options{
		Adopt: map[string]string{
			"dev-qits-egress": "egress-secret",
		},
	})
	acct, session := signedIn(t, env, "devices-bearer")
	_, otherSession := signedIn(t, env, "devices-other")
	page := authflowCLIPage(env)
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-cli", page, authflowCode(t, env, session, "qits-cli", page, ""), authflowVerifier), nil), http.StatusOK, "")
	git := authflowToken(t, env, authflowCodeGrant("qits-git-workstation", authflowGitRedirect, authflowCode(t, env, session, "qits-git-workstation", authflowGitRedirect, ""), authflowVerifier), nil)
	authflowExpect(t, git, http.StatusOK, "")
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-cli", page, authflowCode(t, env, otherSession, "qits-cli", page, ""), authflowVerifier), nil), http.StatusOK, "")

	cli, err := env.Tokens.ForPublicClient(env.Cfg.CLIClient, acct.UserID, acct.Roles)
	if err != nil {
		t.Fatalf("cli token: %v", err)
	}
	spa, err := env.Tokens.ForPublicClient(env.Cfg.SPAClient, acct.UserID, acct.Roles)
	if err != nil {
		t.Fatalf("spa token: %v", err)
	}
	workstation, err := env.Tokens.ForPublicClient(env.Cfg.WorkstationClient, acct.UserID, acct.Roles)
	if err != nil {
		t.Fatalf("workstation token: %v", err)
	}
	egress, _, ok, err := env.ServiceClients.Authenticate(context.Background(), "dev-qits-egress", "egress-secret")
	if err != nil || !ok {
		t.Fatalf("auth egress: ok=%v err=%v", ok, err)
	}
	svcTok, err := env.Tokens.ForClient(context.Background(), egress)
	if err != nil {
		t.Fatalf("service token: %v", err)
	}
	exchanged, _, err := env.Tokens.Exchanged(context.Background(), egress, cli.AccessToken, env.CommissionedTokens)
	if err != nil {
		t.Fatalf("exchanged token: %v", err)
	}
	commissioned, err := env.CommissionedTokens.Commission(context.Background(), "dev-qits-egress", "ci-run", "run-1", nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("commission token: %v", err)
	}

	// Person CLI and SPA bearers list own devices without a session cookie.
	var families []map[string]any
	for _, tok := range []string{cli.AccessToken, spa.AccessToken} {
		r := authflowCall(t, env, http.MethodGet, "/idp/api/devices", map[string]string{"Authorization": "Bearer " + tok}, "")
		authflowExpect(t, r, http.StatusOK, "")
		authflowDecode(t, r.Raw, &families)
		if len(families) != 2 {
			t.Fatalf("listed %s, want 2 families", r.Raw)
		}
	}
	var gitFamily string
	for _, f := range families {
		if f["clientId"] == "qits-git-workstation" {
			gitFamily = f["id"].(string)
		}
	}

	// Invalid bearer is 401.
	authflowExpect(t, authflowCall(t, env, http.MethodGet, "/idp/api/devices", map[string]string{"Authorization": "Bearer not-a-jwt"}, ""), http.StatusUnauthorized, "invalid_token")
	authflowExpect(t, authflowCall(t, env, http.MethodDelete, "/idp/api/devices/"+gitFamily, map[string]string{"Authorization": "Bearer not-a-jwt"}, ""), http.StatusUnauthorized, "invalid_token")

	// Exchanged, workstation, service, commissioned, and Basic credentials are refused (403).
	for _, tc := range []struct {
		name string
		auth string
	}{
		{"exchanged token", "Bearer " + exchanged.AccessToken},
		{"workstation token", "Bearer " + workstation.AccessToken},
		{"service client jwt", "Bearer " + svcTok.AccessToken},
		{"commissioned token", "Bearer " + commissioned.Token},
		{"basic auth", basicHeader("someone", "secret")},
	} {
		if r := authflowCall(t, env, http.MethodGet, "/idp/api/devices", map[string]string{"Authorization": tc.auth}, ""); r.Status != http.StatusForbidden || r.str("error") != "access_denied" {
			t.Fatalf("%s GET: status=%d body=%s", tc.name, r.Status, r.Raw)
		}
		if r := authflowCall(t, env, http.MethodDelete, "/idp/api/devices/"+gitFamily, map[string]string{"Authorization": tc.auth}, ""); r.Status != http.StatusForbidden || r.str("error") != "access_denied" {
			t.Fatalf("%s DELETE: status=%d body=%s", tc.name, r.Status, r.Raw)
		}
	}

	// Foreign family ID is 404 via bearer.
	otherBrowser := authflowNewBrowser(t, env)
	otherBrowser.cookies["qits-session"] = otherSession
	var otherFamilies []map[string]any
	authflowDecode(t, otherBrowser.do(http.MethodGet, "/idp/api/devices", nil).Raw, &otherFamilies)
	foreignFamily := otherFamilies[0]["id"].(string)
	authflowExpect(t, authflowCall(t, env, http.MethodDelete, "/idp/api/devices/"+foreignFamily, map[string]string{"Authorization": "Bearer " + spa.AccessToken}, ""), http.StatusNotFound, "not_found")

	// Person bearer revokes own family (204) and invalidates its refresh token.
	authflowExpect(t, authflowCall(t, env, http.MethodDelete, "/idp/api/devices/"+gitFamily, map[string]string{"Authorization": "Bearer " + spa.AccessToken}, ""), http.StatusNoContent, "")
	authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-git-workstation", git.str("refresh_token")), nil), http.StatusBadRequest, "invalid_grant")
}

// SpaOAuthTest: the platform SPA's https callbacks on a public installation.
func TestAuthflowSPAOAuth(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Domain: "wohlben.eu"})
	acct, session := signedIn(t, env, "spa-person")
	const domain = "wohlben.eu"
	callback := "https://qits." + domain + "/auth/callback"

	t.Run("a platform callback trades a code for the person's cli token", func(t *testing.T) {
		code := authflowCode(t, env, session, "qits-spa", callback, "s")
		ex := authflowToken(t, env, authflowCodeGrant("qits-spa", callback, code, authflowVerifier), nil)
		authflowExpect(t, ex, http.StatusOK, "")
		claims := authflowClaims(t, env, ex.str("access_token"))
		if claims["sub"] != acct.UserID.String() || claims["credential_type"] != "cli" {
			t.Fatalf("claims: %v", claims)
		}
		authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-spa", callback, code, authflowVerifier), nil), http.StatusBadRequest, "invalid_grant")
		ref := authflowToken(t, env, authflowRefreshGrant("qits-spa", ex.str("refresh_token")), nil)
		authflowExpect(t, ref, http.StatusOK, "")
		authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-spa", ex.str("refresh_token")), nil), http.StatusBadRequest, "invalid_grant")
		authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-spa", ref.str("refresh_token")), nil), http.StatusBadRequest, "invalid_grant")
	})

	t.Run("every host the login anchor admits", func(t *testing.T) {
		for _, cb := range []string{callback, "https://projects.qits." + domain + "/auth/callback", "https://idp.qits." + domain + "/auth/callback"} {
			authflowCode(t, env, session, "qits-spa", cb, "")
		}
	})

	t.Run("every other target is refused without a redirect", func(t *testing.T) {
		for _, foreign := range []string{
			"https://evil.example/auth/callback",
			"https://" + domain + ".example/auth/callback",
			"https://qits." + domain + ".example/auth/callback",
			"https://evil" + domain + "/auth/callback",
			"https://a.projects.dev.qits." + domain + "/auth/callback",
			"https://" + domain + "/auth/callback",
			"https://node." + domain + "/auth/callback",
			"https://x.node." + domain + "/auth/callback",
			"https://projects.dev.qits." + domain + "/auth/callback",
			"https://ci.acme." + domain + "/auth/callback",
			"https://qits." + domain + ".evil.tld/auth/callback",
			"https://projects.qits." + domain + ":8443/auth/callback",
			"https://public.qits." + domain + "/auth/callback",
			"https://PUBLIC.qits." + domain + "/auth/callback",
			"https://x.public.qits." + domain + "/auth/callback",
			"http://qits." + domain + "/auth/callback",
			"https://qits." + domain + ":443/auth/callback",
			"https://qits." + domain + ":8443/auth/callback",
			"https://qits." + domain + "/auth/callback/",
			"https://qits." + domain + "/other",
			"https://qits." + domain + "/",
			"https://qits." + domain + "/auth/callback?x=1",
			"https://qits." + domain + "/auth/callback#x",
			"https://user@qits." + domain + "/auth/callback",
			"https://qits." + domain + "/auth/%63allback",
			"http://localhost:4200/auth/callback",
			"not a uri",
		} {
			r := authflowAuthorizeWith(t, env, session, authflowAuthorizeQuery("qits-spa", foreign, authflowChallenge(authflowVerifier), "S256", "s"))
			if r.Status != http.StatusBadRequest || r.str("error") != "invalid_request" {
				t.Errorf("%q: status=%d location=%q", foreign, r.Status, r.Header.Get("Location"))
			}
		}
	})

	t.Run("PKCE S256 is required", func(t *testing.T) {
		for _, p := range [][2]string{{"", ""}, {authflowChallenge(authflowVerifier), "plain"}, {"", "S256"}} {
			r := authflowAuthorizeWith(t, env, session, authflowAuthorizeQuery("qits-spa", callback, p[0], p[1], "s"))
			loc := r.Header.Get("Location")
			if r.Status != http.StatusSeeOther || !strings.HasPrefix(loc, callback+"?") || authflowParam(loc, "error") != "invalid_request" || authflowParam(loc, "code") != "" {
				t.Errorf("pkce %v: status=%d location=%q", p, r.Status, loc)
			}
		}
		code := authflowCode(t, env, session, "qits-spa", callback, "")
		authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-spa", callback, code, strings.ReplaceAll(authflowVerifier, "A", "B")), nil), http.StatusBadRequest, "invalid_grant")
	})

	t.Run("its code is no other client's code", func(t *testing.T) {
		code := authflowCode(t, env, session, "qits-spa", callback, "")
		for _, other := range []string{"qits-cli", "qits-landing-dev"} {
			authflowExpect(t, authflowToken(t, env, authflowCodeGrant(other, callback, code, authflowVerifier), nil), http.StatusBadRequest, "invalid_grant")
		}
	})

	t.Run("a platform callback is refused for the other public clients", func(t *testing.T) {
		for _, other := range []string{"qits-cli", "qits-landing-dev", "qits-git-workstation"} {
			authflowExpect(t, authflowAuthorizeWith(t, env, session, authflowAuthorizeQuery(other, callback, authflowChallenge(authflowVerifier), "S256", "")), http.StatusBadRequest, "invalid_request")
		}
	})
}

// DevSpaOAuthTest: the landing developer SPA's loopback callbacks.
func TestAuthflowDevSPAOAuth(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	acct, session := signedIn(t, env, "devspa-person")
	const callback = "http://localhost:4200/auth/callback"

	code := authflowCode(t, env, session, "qits-landing-dev", callback, "s")
	ex := authflowToken(t, env, authflowCodeGrant("qits-landing-dev", callback, code, authflowVerifier), nil)
	authflowExpect(t, ex, http.StatusOK, "")
	if claims := authflowClaims(t, env, ex.str("access_token")); claims["sub"] != acct.UserID.String() || claims["credential_type"] != "cli" {
		t.Fatalf("claims: %v", claims)
	}
	authflowExpect(t, authflowToken(t, env, authflowRefreshGrant("qits-landing-dev", ex.str("refresh_token")), nil), http.StatusOK, "")

	for _, cb := range []string{
		"http://localhost:4201/auth/callback",
		"http://127.0.0.1:4200/auth/callback",
		"http://127.0.0.1:51234/auth/callback",
		"http://[::1]:4200/auth/callback",
	} {
		authflowCode(t, env, session, "qits-landing-dev", cb, "")
	}

	for _, foreign := range []string{
		"https://localhost:4200/auth/callback",
		"http://localhost/auth/callback",
		"http://localhost:4200/auth/callback/",
		"http://localhost:4200/other",
		"http://localhost:4200/auth/callback?x=1",
		"http://localhost:4200/auth/callback#x",
		"http://user@localhost:4200/auth/callback",
		"http://localhost.evil.example:4200/auth/callback",
		"http://evil.example:4200/auth/callback",
		"http://localhost:8080/idp/connect/cli",
		"https://qits.localhost:8080/auth/callback",
		"http://qits.localhost:8080/auth/callback",
		"https://ci.qits.wohlben.eu/auth/callback",
		"https://public.qits.wohlben.eu/auth/callback",
		"https://wohlben.eu/auth/callback",
		"http://127.0.0.2:4200/auth/callback",
		"http://0.0.0.0:4200/auth/callback",
		"http://[::ffff:127.0.0.1]:4200/auth/callback",
		"http://2130706433:4200/auth/callback",
		"http://localhost:0/auth/callback",
		"http://localhost:65536/auth/callback",
		"http://localhost:4200/AUTH/callback",
		"http://localhost:4200/auth/%63allback",
		"http://localhost:4200/auth/./callback",
		"/auth/callback",
	} {
		r := authflowAuthorizeWith(t, env, session, authflowAuthorizeQuery("qits-landing-dev", foreign, authflowChallenge(authflowVerifier), "S256", "s"))
		if r.Status != http.StatusBadRequest || r.str("error") != "invalid_request" {
			t.Errorf("%q: status=%d location=%q", foreign, r.Status, r.Header.Get("Location"))
		}
	}

	// localhost is still refused for the CLI.
	authflowExpect(t, authflowAuthorizeWith(t, env, session, authflowAuthorizeQuery("qits-cli", callback, authflowChallenge(authflowVerifier), "S256", "")), http.StatusBadRequest, "invalid_request")

	// PKCE S256 is required; a missing verifier is a malformed request, a wrong one a bad grant.
	for _, p := range [][2]string{{"", ""}, {authflowChallenge(authflowVerifier), "plain"}, {"", "S256"}} {
		r := authflowAuthorizeWith(t, env, session, authflowAuthorizeQuery("qits-landing-dev", callback, p[0], p[1], "s"))
		if r.Status != http.StatusSeeOther || authflowParam(r.Header.Get("Location"), "error") != "invalid_request" {
			t.Errorf("pkce %v: status=%d location=%q", p, r.Status, r.Header.Get("Location"))
		}
	}
	code = authflowCode(t, env, session, "qits-landing-dev", callback, "")
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-landing-dev", callback, code, ""), nil), http.StatusBadRequest, "invalid_request")
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-cli", callback, code, authflowVerifier), nil), http.StatusBadRequest, "invalid_grant")
	authflowExpect(t, authflowToken(t, env, authflowCodeGrant("qits-landing-dev", callback, code, strings.ReplaceAll(authflowVerifier, "A", "B")), nil), http.StatusBadRequest, "invalid_grant")
}

// FrontDoorRefusalsIT#everyRefusalIsOneOfFourCodesAndNoneOfThemIsABearer and
// TokenIssuanceBootstrapIT: the client_credentials front door.
func TestAuthflowClientCredentialsFrontDoor(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	created, err := env.ServiceClients.Create(ctx, "dev-qits-ci", "test")
	if err != nil {
		t.Fatalf("create service client: %v", err)
	}
	cc := func(id, secret string) url.Values {
		f := url.Values{"grant_type": {"client_credentials"}, "audience": {"qits-platform"}}
		if id != "" {
			f.Set("client_id", id)
		}
		if secret != "" {
			f.Set("client_secret", secret)
		}
		return f
	}
	basic := map[string]string{"Authorization": basicHeader("dev-qits-ci", created.Secret)}
	cases := []struct {
		name      string
		form      url.Values
		headers   map[string]string
		status    int
		code      string
		challenge bool
	}{
		{"an unknown client", cc("prod-qits-not-a-service", "any-secret-at-all"), nil, 401, "invalid_client", true},
		{"a wrong secret", cc("dev-qits-ci", "any-secret-at-all"), nil, 401, "invalid_client", true},
		{"a wrong Basic secret", url.Values{"grant_type": {"client_credentials"}}, map[string]string{"Authorization": basicHeader("dev-qits-ci", "nope")}, 401, "invalid_client", true},
		{"nothing at all", cc("", ""), nil, 401, "invalid_client", true},
		{"an id without a secret", cc("dev-qits-ci", ""), nil, 401, "invalid_client", true},
		{"a bearer instead of Basic", cc("", ""), map[string]string{"Authorization": "Bearer x"}, 401, "invalid_client", true},
		{"a malformed Basic", cc("", ""), map[string]string{"Authorization": "Basic !!!"}, 401, "invalid_client", true},
		{"the pair presented twice", cc("dev-qits-ci", created.Secret), basic, 400, "invalid_request", false},
		{"the password grant", url.Values{"grant_type": {"password"}, "client_id": {"dev-qits-ci"}, "client_secret": {created.Secret}}, nil, 400, "unsupported_grant_type", false},
		{"no grant at all", url.Values{"client_id": {"dev-qits-ci"}, "client_secret": {created.Secret}}, nil, 400, "invalid_request", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := authflowToken(t, env, c.form, c.headers)
			authflowExpect(t, r, c.status, c.code)
			if _, has := r.JSON["access_token"]; has {
				t.Fatalf("a refusal carried a bearer: %s", r.Raw)
			}
			if got := r.Header.Get("WWW-Authenticate"); c.challenge != (got == `Basic realm="qits-platform-idp"`) {
				t.Fatalf("WWW-Authenticate = %q", got)
			}
		})
	}
	t.Run("a malformed form body", func(t *testing.T) {
		r := authflowCall(t, env, http.MethodPost, "/idp/token", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "grant_type=%zz")
		authflowExpect(t, r, http.StatusBadRequest, "invalid_request")
	})

	for name, req := range map[string]struct {
		form    url.Values
		headers map[string]string
	}{
		"Basic": {url.Values{"grant_type": {"client_credentials"}}, basic},
		"form":  {cc("dev-qits-ci", created.Secret), nil},
	} {
		t.Run("minted with "+name, func(t *testing.T) {
			r := authflowToken(t, env, req.form, req.headers)
			authflowExpect(t, r, http.StatusOK, "")
			if r.str("token_type") != "Bearer" || r.JSON["expires_in"] != float64(3600) || r.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("answer: %s %v", r.Raw, r.Header)
			}
			claims := authflowClaims(t, env, r.str("access_token"))
			if claims["iss"] != env.Cfg.Issuer || claims["sub"] != "dev-qits-ci" || claims["project"] != "*" {
				t.Fatalf("claims: %v", claims)
			}
		})
	}
}

// Token exchange (RFC 8693) for the configured actor.
func TestAuthflowTokenExchange(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	actor, err := env.ServiceClients.Create(ctx, "dev-qits-egress-goservice", "test")
	if err != nil {
		t.Fatalf("create actor: %v", err)
	}
	other, err := env.ServiceClients.Create(ctx, "dev-qits-ci", "test")
	if err != nil {
		t.Fatalf("create other: %v", err)
	}
	acct, _ := signedIn(t, env, "exchanged")
	subject, err := env.Tokens.ForPublicClient(env.Cfg.CLIClient, acct.UserID, acct.Roles)
	if err != nil {
		t.Fatalf("subject token: %v", err)
	}
	ex := func(id, secret, tok, typ string) url.Values {
		f := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {id}, "client_secret": {secret}}
		if tok != "" {
			f.Set("subject_token", tok)
		}
		if typ != "" {
			f.Set("subject_token_type", typ)
		}
		return f
	}
	const at = "urn:ietf:params:oauth:token-type:access_token"

	r := authflowToken(t, env, ex(actor.ClientID, actor.Secret, subject.AccessToken, at), nil)
	authflowExpect(t, r, http.StatusOK, "")
	if r.str("issued_token_type") != at || r.str("token_type") != "Bearer" || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("exchange answer: %s", r.Raw)
	}
	if claims := authflowClaims(t, env, r.str("access_token")); claims["sub"] != acct.UserID.String() {
		t.Fatalf("exchanged sub = %v", claims["sub"])
	}

	for _, c := range []struct {
		name   string
		form   url.Values
		status int
		code   string
	}{
		{"no client credentials", ex("", "", subject.AccessToken, at), 401, "invalid_client"},
		{"a wrong secret", ex(actor.ClientID, "nope", subject.AccessToken, at), 401, "invalid_client"},
		{"no subject_token", ex(actor.ClientID, actor.Secret, "", at), 400, "invalid_request"},
		{"no subject_token_type", ex(actor.ClientID, actor.Secret, subject.AccessToken, ""), 400, "invalid_request"},
		{"another subject_token_type", ex(actor.ClientID, actor.Secret, subject.AccessToken, "urn:ietf:params:oauth:token-type:id_token"), 400, "invalid_request"},
		{"a client that is no actor", ex(other.ClientID, other.Secret, subject.AccessToken, at), 400, "unauthorized_client"},
	} {
		t.Run(c.name, func(t *testing.T) {
			authflowExpect(t, authflowToken(t, env, c.form, nil), c.status, c.code)
		})
	}
}
