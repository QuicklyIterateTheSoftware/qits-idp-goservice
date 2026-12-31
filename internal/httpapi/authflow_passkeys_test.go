package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

type authflowAccount struct {
	username string
	userID   uuid.UUID
	browser  *authflowBrowser
	key      *authflowAuthenticator
}

func authflowPasskeyAccount(t *testing.T, env *testkit.Env) authflowAccount {
	t.Helper()
	key := authflowNewAuthenticator(t, env, "none")
	username := authflowUsername("passkeys")
	b, reg := authflowRegisterPasskey(t, env, key, username)
	return authflowAccount{username: username, userID: uuid.MustParse(reg.str("userId")), browser: b, key: key}
}

func (a authflowAccount) addPasskey(t *testing.T, key *authflowAuthenticator) {
	t.Helper()
	opts := a.browser.do(http.MethodPost, "/idp/api/auth/register-options", map[string]any{})
	authflowExpect(t, opts, http.StatusOK, "")
	authflowExpect(t, a.browser.do(http.MethodPost, "/idp/api/auth/register", map[string]any{"attestation": key.registration(opts.str("challenge"))}), http.StatusOK, "")
}

func authflowCredentialIDs(t *testing.T, env *testkit.Env, userID uuid.UUID) []string {
	t.Helper()
	pks, err := env.Users.ListPasskeys(context.Background(), userID)
	if err != nil {
		t.Fatalf("list passkeys: %v", err)
	}
	out := make([]string, 0, len(pks))
	for _, pk := range pks {
		out = append(out, pk.CredentialID)
	}
	return out
}

// PasskeysTest#theListingShowsOnlyTheCallersOwnPasskeysAndNoKeyMaterial
func TestAuthflowPasskeyListingShowsOnlyOwnAndNoKeyMaterial(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	mine := authflowPasskeyAccount(t, env)
	mine.addPasskey(t, authflowNewAuthenticator(t, env, "packed"))
	theirs := authflowPasskeyAccount(t, env)

	r := mine.browser.do(http.MethodGet, "/idp/api/passkeys", nil)
	authflowExpect(t, r, http.StatusOK, "")
	if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("listing is cacheable: %v", r.Header)
	}
	var listed []map[string]any
	authflowDecode(t, r.Raw, &listed)
	want := authflowCredentialIDs(t, env, mine.userID)
	if len(listed) != len(want) || len(want) != 2 {
		t.Fatalf("listed %s, want %v", r.Raw, want)
	}
	foreign := authflowCredentialIDs(t, env, theirs.userID)[0]
	for i, pk := range listed {
		if pk["credentialId"] != want[i] || pk["credentialId"] == foreign {
			t.Fatalf("listing[%d] = %v, want %s", i, pk, want[i])
		}
		if len(pk) != 3 || pk["aaguid"] == nil || pk["createdAt"] == nil {
			t.Fatalf("no key material, only credentialId/aaguid/createdAt: %v", pk)
		}
		if _, err := uuid.Parse(pk["aaguid"].(string)); err != nil {
			t.Fatalf("aaguid %v", pk["aaguid"])
		}
	}
}

// PasskeysTest#removingOneOfTwoPasskeysStopsItLoggingInAndKeepsTheOther,
// #aForeignOrUnknownCredentialIdIs404AndRemovesNothing,
// #theLastPasskeyOfAnAccountWithNoPasswordIsKept and
// #theLastPasskeyMayGoOnceThereIsAPassword.
func TestAuthflowPasskeyRemoval(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	acct := authflowPasskeyAccount(t, env)
	second := authflowNewAuthenticator(t, env, "none")
	acct.addPasskey(t, second)
	ids := authflowCredentialIDs(t, env, acct.userID)

	theirs := authflowPasskeyAccount(t, env)
	foreign := authflowCredentialIDs(t, env, theirs.userID)
	authflowExpect(t, acct.browser.do(http.MethodDelete, "/idp/api/passkeys/"+foreign[0], nil), http.StatusNotFound, "not_found")
	missing := acct.browser.do(http.MethodDelete, "/idp/api/passkeys/no-such-credential-"+uuid.NewString(), nil)
	authflowExpect(t, missing, http.StatusNotFound, "not_found")
	if d := missing.str("error_description"); d != "passkey not found" {
		t.Errorf("unknown passkey description = %q, want Java's %q", d, "passkey not found")
	}
	if got := authflowCredentialIDs(t, env, theirs.userID); len(got) != 1 || got[0] != foreign[0] {
		t.Fatalf("a foreign delete removed something: %v", got)
	}

	authflowExpect(t, acct.browser.do(http.MethodDelete, "/idp/api/passkeys/"+second.credentialID(), nil), http.StatusNoContent, "")
	if got := authflowCredentialIDs(t, env, acct.userID); len(got) != 1 || got[0] != ids[0] {
		t.Fatalf("remaining = %v, want [%s]", got, ids[0])
	}
	_, r := authflowPasskeyLogin(t, env, second, acct.username)
	authflowExpect(t, r, http.StatusUnauthorized, "invalid_credentials")
	_, r = authflowPasskeyLogin(t, env, acct.key, acct.username)
	authflowExpect(t, r, http.StatusOK, "")

	// The last one is kept while there is no password.
	last := acct.browser.do(http.MethodDelete, "/idp/api/passkeys/"+ids[0], nil)
	authflowExpect(t, last, http.StatusConflict, "conflict")
	// The landing devices page shows this description verbatim, so it keeps Java's guidance.
	if d, want := last.str("error_description"), "this is the account's only way to sign in: set a password or add another passkey first"; d != want {
		t.Errorf("last passkey description = %q, want %q", d, want)
	}
	if got := authflowCredentialIDs(t, env, acct.userID); len(got) != 1 {
		t.Fatalf("the last passkey went: %v", got)
	}

	// Once there is a password it may go, and the password logs in.
	authflowExpect(t, acct.browser.do(http.MethodPost, "/idp/api/auth/password", map[string]any{"password": "a password"}), http.StatusNoContent, "")
	authflowExpect(t, acct.browser.do(http.MethodDelete, "/idp/api/passkeys/"+ids[0], nil), http.StatusNoContent, "")
	if got := authflowCredentialIDs(t, env, acct.userID); len(got) != 0 {
		t.Fatalf("passkeys remain: %v", got)
	}
	authflowExpect(t, authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": acct.username, "password": "a password"}), http.StatusOK, "")
}

// PasskeysTest: unauthenticated callers get 401, a person's CLI/SPA bearer works on both doors
// (still refusing foreign IDs with 404 and the last passkey with 409), and exchanged, workstation,
// service, commissioned, and Basic credentials are refused.
func TestAuthflowPasskeyDoorsNeedAPerson(t *testing.T) {
	env := testkit.Start(t, testkit.Options{
		Adopt: map[string]string{
			"dev-qits-egress": "egress-secret",
		},
	})
	acct := authflowPasskeyAccount(t, env)
	second := authflowNewAuthenticator(t, env, "none")
	acct.addPasskey(t, second)
	firstID := acct.key.credentialID()
	secondID := second.credentialID()
	theirs := authflowPasskeyAccount(t, env)
	foreignID := theirs.key.credentialID()

	cli, err := env.Tokens.ForPublicClient(env.Cfg.CLIClient, acct.userID, []string{idpcrypto.RoleAdmin})
	if err != nil {
		t.Fatalf("cli token: %v", err)
	}
	spa, err := env.Tokens.ForPublicClient(env.Cfg.SPAClient, acct.userID, []string{idpcrypto.RoleAdmin})
	if err != nil {
		t.Fatalf("spa token: %v", err)
	}
	workstation, err := env.Tokens.ForPublicClient(env.Cfg.WorkstationClient, acct.userID, []string{idpcrypto.RoleAdmin})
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

	for _, session := range []string{"", "not-a-session"} {
		b := authflowNewBrowser(t, env)
		if session != "" {
			b.cookies["qits-session"] = session
		}
		r := b.do(http.MethodGet, "/idp/api/passkeys", nil)
		authflowExpect(t, r, http.StatusUnauthorized, "invalid_credentials")
		if r.Header.Get("WWW-Authenticate") != "" {
			t.Fatalf("no Basic challenge on the user surface: %q", r.Header.Get("WWW-Authenticate"))
		}
		authflowExpect(t, b.do(http.MethodDelete, "/idp/api/passkeys/"+firstID, nil), http.StatusUnauthorized, "invalid_credentials")
	}

	// Invalid bearer is 401.
	bad := authflowCall(t, env, http.MethodGet, "/idp/api/passkeys", map[string]string{"Authorization": "Bearer anything"}, "")
	authflowExpect(t, bad, http.StatusUnauthorized, "invalid_token")
	badDel := authflowCall(t, env, http.MethodDelete, "/idp/api/passkeys/"+firstID, map[string]string{"Authorization": "Bearer anything"}, "")
	authflowExpect(t, badDel, http.StatusUnauthorized, "invalid_token")

	// Non-person and exchanged credentials are 403 even beside a live session cookie.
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
		b := authflowNewBrowser(t, env)
		b.cookies["qits-session"] = acct.browser.cookies["qits-session"]
		b.headers["Authorization"] = tc.auth
		if r := b.do(http.MethodGet, "/idp/api/passkeys", nil); r.Status != http.StatusForbidden || r.str("error") != "access_denied" {
			t.Fatalf("%s GET: status=%d body=%s", tc.name, r.Status, r.Raw)
		}
		if r := b.do(http.MethodDelete, "/idp/api/passkeys/"+firstID, nil); r.Status != http.StatusForbidden || r.str("error") != "access_denied" {
			t.Fatalf("%s DELETE: status=%d body=%s", tc.name, r.Status, r.Raw)
		}
	}

	// Person CLI and SPA bearers succeed without cookies.
	for _, tok := range []string{cli.AccessToken, spa.AccessToken} {
		r := authflowCall(t, env, http.MethodGet, "/idp/api/passkeys", map[string]string{"Authorization": "Bearer " + tok}, "")
		authflowExpect(t, r, http.StatusOK, "")
		var listed []map[string]any
		authflowDecode(t, r.Raw, &listed)
		if len(listed) != 2 {
			t.Fatalf("listed %s, want 2 passkeys", r.Raw)
		}
	}

	// Foreign credential ID is 404 via bearer.
	authflowExpect(t, authflowCall(t, env, http.MethodDelete, "/idp/api/passkeys/"+foreignID, map[string]string{"Authorization": "Bearer " + spa.AccessToken}, ""), http.StatusNotFound, "not_found")
	if got := authflowCredentialIDs(t, env, theirs.userID); len(got) != 1 || got[0] != foreignID {
		t.Fatalf("foreign passkey removed: %v", got)
	}

	// Removing one of two passkeys via person bearer succeeds (204).
	authflowExpect(t, authflowCall(t, env, http.MethodDelete, "/idp/api/passkeys/"+secondID, map[string]string{"Authorization": "Bearer " + spa.AccessToken}, ""), http.StatusNoContent, "")
	if got := authflowCredentialIDs(t, env, acct.userID); len(got) != 1 || got[0] != firstID {
		t.Fatalf("remaining = %v, want [%s]", got, firstID)
	}

	// Deleting the last passkey without a password still returns 409 via person bearer.
	last := authflowCall(t, env, http.MethodDelete, "/idp/api/passkeys/"+firstID, map[string]string{"Authorization": "Bearer " + cli.AccessToken}, "")
	authflowExpect(t, last, http.StatusConflict, "conflict")
	if got := authflowCredentialIDs(t, env, acct.userID); len(got) != 1 || got[0] != firstID {
		t.Fatalf("last passkey removed: %v", got)
	}
}
