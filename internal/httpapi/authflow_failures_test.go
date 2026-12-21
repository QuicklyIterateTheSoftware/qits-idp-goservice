package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

type authflowBrokenBody struct{}

func (authflowBrokenBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// A body that cannot be read is a malformed request on every door that reads one.
func TestAuthflowUnreadableBodiesAreMalformedRequests(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	h := env.Handler.Build()
	_, _, signedIn := authflowPasswordAccount(t, env)
	for _, path := range []string{
		"/idp/api/auth/register-options",
		"/idp/api/auth/register",
		"/idp/api/auth/login-options",
		"/idp/api/auth/login",
		"/idp/api/auth/password",
		"/idp/token",
	} {
		req := httptest.NewRequest(http.MethodPost, path, authflowBrokenBody{})
		req.Header.Set("Origin", env.Cfg.CanonicalOrigin())
		req.Header.Set("Cookie", "qits-session="+signedIn.cookies["qits-session"])
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid_request"`) {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

func authflowDrop(t *testing.T, env *testkit.Env, table string) {
	t.Helper()
	if _, err := env.Pool.Exec(context.Background(), "DROP TABLE "+table+" CASCADE"); err != nil {
		t.Fatalf("drop %s: %v", table, err)
	}
}

func authflowServerError(t *testing.T, what string, r authflowResp) {
	t.Helper()
	if r.Status != http.StatusInternalServerError || r.str("error") != "server_error" || r.str("error_description") != "internal server error" {
		t.Errorf("%s: status=%d body=%s", what, r.Status, r.Raw)
	}
	if r.setCookie("qits-session") != "" {
		t.Errorf("%s: a failure set a session cookie", what)
	}
}

// A store that fails mid-request answers 500 server_error and never a credential.
func TestAuthflowStoreFailuresAreServerErrors(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	username, pw, b := authflowPasswordAccount(t, env)
	token := authflowMint(t, env)
	devBrowser := authflowNewBrowser(t, env)
	authflowExpect(t, devBrowser.do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw, "remember": true}), http.StatusOK, "")
	devSecret := devBrowser.cookies["qits-device"]

	authflowDrop(t, env, "idp_webauthn_credential")
	authflowServerError(t, "list passkeys", b.do(http.MethodGet, "/idp/api/passkeys", nil))
	authflowServerError(t, "register-options for a session", b.do(http.MethodPost, "/idp/api/auth/register-options", map[string]any{}))
	// A credential lookup that fails is the uniform login refusal, not a 500.
	stranger := authflowNewAuthenticator(t, env, "none")
	_, r := authflowPasskeyLogin(t, env, stranger, "")
	authflowExpect(t, r, http.StatusUnauthorized, "invalid_credentials")

	authflowDrop(t, env, "idp_workstation_refresh_token")
	authflowServerError(t, "list devices", b.do(http.MethodGet, "/idp/api/devices", nil))
	authflowServerError(t, "revoke device", b.do(http.MethodDelete, "/idp/api/devices/"+uuid.NewString(), nil))

	authflowDrop(t, env, "idp_register_token")
	authflowServerError(t, "register-options with a token", authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/register-options", map[string]any{"username": "new-one", "token": token}))

	authflowDrop(t, env, "idp_device_secret")
	resume := authflowNewBrowser(t, env)
	resume.cookies["qits-device"] = devSecret
	authflowServerError(t, "resume", resume.do(http.MethodPost, "/idp/api/auth/resume", nil))
	authflowServerError(t, "login remembering", authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw, "remember": true}))

	authflowDrop(t, env, "idp_device")
	authflowServerError(t, "list remembered devices", b.do(http.MethodGet, "/idp/api/remembered-devices", nil))
	authflowServerError(t, "revoke remembered device", b.do(http.MethodDelete, "/idp/api/remembered-devices/"+uuid.NewString(), nil))

	authflowDrop(t, env, "idp_authorization_code")
	authflowServerError(t, "authorize issuing a code", b.do(http.MethodGet, "/idp/authorize?"+authflowAuthorizeQuery("qits-cli", authflowCLIPage(env), authflowChallenge(authflowVerifier), "S256", "").Encode(), nil))

	authflowDrop(t, env, "idp_session")
	authflowServerError(t, "login", authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": pw}))
	authflowServerError(t, "authorize with a session cookie", authflowAuthorizeWith(t, env, "some-session", authflowAuthorizeQuery("qits-cli", authflowCLIPage(env), authflowChallenge(authflowVerifier), "S256", "")))
}

// A store failure reading the account's roles, on the doors that read them.
func TestAuthflowRoleReadFailuresAreServerErrors(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	key := authflowNewAuthenticator(t, env, "none")
	username := authflowUsername("roles")
	authflowRegisterPasskey(t, env, key, username)
	pwUser, pw, _ := authflowPasswordAccount(t, env)
	token := authflowMint(t, env)
	_, session := signedIn(t, env, "roles-cli")
	page := authflowCLIPage(env)
	code := authflowCode(t, env, session, "qits-cli", page, "")

	authflowDrop(t, env, "idp_user_role")
	authflowServerError(t, "password login", authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": pwUser, "password": pw}))
	_, r := authflowPasskeyLogin(t, env, key, username)
	authflowExpect(t, r, http.StatusUnauthorized, "invalid_credentials")
	authflowServerError(t, "code exchange", authflowToken(t, env, authflowCodeGrant("qits-cli", page, code, authflowVerifier), nil))

	authflowDrop(t, env, "idp_user")
	authflowServerError(t, "register-options checking the name", authflowNewBrowser(t, env).do(http.MethodPost, "/idp/api/auth/register-options", map[string]any{"username": authflowUsername("x"), "token": token}))
}
