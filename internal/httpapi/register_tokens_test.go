package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// serviceBearer creates the static service client clientID and answers a
// client_credentials bearer for it, as POST /idp/token would issue it.
func serviceBearer(t *testing.T, env *testkit.Env, clientID string) string {
	t.Helper()
	ctx := context.Background()
	if exists, err := env.ServiceClients.Exists(ctx, clientID); err != nil {
		t.Fatalf("read service client %s: %v", clientID, err)
	} else if !exists {
		if _, err := env.ServiceClients.Create(ctx, clientID, "test"); err != nil {
			t.Fatalf("create service client %s: %v", clientID, err)
		}
	}
	tok, err := env.Tokens.ForClient(context.Background(), domain.Client{
		ClientID: clientID,
		Roles:    []string{idpcrypto.RoleSystem},
		Claims:   map[string]string{"project": "*"},
	})
	if err != nil {
		t.Fatalf("mint bearer for %s: %v", clientID, err)
	}
	return "Bearer " + tok.AccessToken
}

func call(t *testing.T, env *testkit.Env, method, path, authorization string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, env.URL+path, nil)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	return resp.StatusCode, body
}

func TestOnboardingClientMintsAndReadsRegisterTokens(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	onboarding := env.Cfg.OnboardingClientID()
	if onboarding != "dev-qits-onboarding" {
		t.Fatalf("OnboardingClientID = %q, want dev-qits-onboarding", onboarding)
	}
	bearer := serviceBearer(t, env, onboarding)

	status, minted := call(t, env, http.MethodPost, "/idp/api/register-tokens", bearer)
	if status != http.StatusCreated {
		t.Fatalf("mint as qits-onboarding: status = %d, body = %v", status, minted)
	}
	id, _ := minted["id"].(string)
	token, _ := minted["token"].(string)
	if _, err := uuid.Parse(id); err != nil || token == "" {
		t.Fatalf("mint answer lacks id or token: %v", minted)
	}
	var mintedBy string
	if err := env.Pool.QueryRow(ctx, "SELECT minted_by FROM idp_register_token WHERE id = $1", id).Scan(&mintedBy); err != nil {
		t.Fatalf("read minted_by: %v", err)
	}
	if mintedBy != onboarding {
		t.Fatalf("minted_by = %q, want %q", mintedBy, onboarding)
	}

	status, read := call(t, env, http.MethodGet, "/idp/api/register-tokens/"+id, bearer)
	if status != http.StatusOK {
		t.Fatalf("read as qits-onboarding: status = %d, body = %v", status, read)
	}
	if read["id"] != id || read["consumedAt"] != nil || read["createdUserId"] != nil {
		t.Fatalf("unspent token read = %v", read)
	}
	if _, ok := read["createdAt"].(string); !ok {
		t.Fatalf("createdAt missing: %v", read)
	}
	for _, leaked := range []string{"token", "tokenHash", "token_hash"} {
		if _, ok := read[leaked]; ok {
			t.Fatalf("read answers %q: %v", leaked, read)
		}
	}

	reg, _, err := env.Registrations.WithToken(ctx, token, "erin", nil, false)
	if err != nil {
		t.Fatalf("register with the minted token: %v", err)
	}
	status, read = call(t, env, http.MethodGet, "/idp/api/register-tokens/"+id, bearer)
	if status != http.StatusOK {
		t.Fatalf("read spent: status = %d, body = %v", status, read)
	}
	if read["createdUserId"] != reg.Account.UserID.String() {
		t.Fatalf("createdUserId = %v, want %s", read["createdUserId"], reg.Account.UserID)
	}
	if _, ok := read["consumedAt"].(string); !ok {
		t.Fatalf("consumedAt not set on a spent token: %v", read)
	}

	// The person who registered is the first and holds qits:admin: a
	// person's admin bearer reads too.
	if !reg.Account.HasRole(idpcrypto.RoleAdmin) {
		t.Skip("first registered person is no admin; admin read covered elsewhere")
	}
	adminTok, err := env.Tokens.ForPublicClient(env.Cfg.CLIClient, reg.Account.UserID, reg.Account.Roles)
	if err != nil {
		t.Fatalf("admin bearer: %v", err)
	}
	if status, body := call(t, env, http.MethodGet, "/idp/api/register-tokens/"+id, "Bearer "+adminTok.AccessToken); status != http.StatusOK {
		t.Fatalf("read as admin: status = %d, body = %v", status, body)
	}
}

func TestRegisterTokenReadAnswers404ForAnUnknownID(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	bearer := serviceBearer(t, env, env.Cfg.OnboardingClientID())
	for _, id := range []string{uuid.NewString(), "not-a-uuid"} {
		if status, body := call(t, env, http.MethodGet, "/idp/api/register-tokens/"+id, bearer); status != http.StatusNotFound {
			t.Errorf("GET %s: status = %d, want 404; body = %v", id, status, body)
		}
	}
}

func TestRegisterTokensRefuseEveryOtherClient(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	mint, err := env.RegisterTokens.Mint(ctx, "test", domain.RegisterTokenTTL)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	readPath := "/idp/api/register-tokens/" + mint.ID.String()

	expect := func(name, authorization string, want int) {
		t.Helper()
		if status, body := call(t, env, http.MethodPost, "/idp/api/register-tokens", authorization); status != want {
			t.Errorf("%s mint: status = %d, want %d; body = %v", name, status, want, body)
		}
		if status, body := call(t, env, http.MethodGet, readPath, authorization); status != want {
			t.Errorf("%s read: status = %d, want %d; body = %v", name, status, want, body)
		}
	}

	expect("another service client", serviceBearer(t, env, "dev-qits-ci"), http.StatusForbidden)
	// qits-onboarding of another environment is not this one's.
	expect("qits-onboarding of another environment", serviceBearer(t, env, "prod-qits-onboarding"), http.StatusForbidden)

	// The right name, but the client is gone.
	gone := serviceBearer(t, env, env.Cfg.OnboardingClientID())
	if err := env.ServiceClients.Delete(ctx, env.Cfg.OnboardingClientID(), ""); err != nil {
		t.Fatalf("delete onboarding client: %v", err)
	}
	expect("a deleted qits-onboarding client", gone, http.StatusForbidden)
	_ = serviceBearer(t, env, env.Cfg.OnboardingClientID())

	// The right sub, but an exchanged token (act) or a commissioned one
	// (context_kind): never qits-onboarding itself.
	active := env.Keys.Active()
	sign := func(extra jwt.MapClaims) string {
		now := time.Now().Unix()
		claims := jwt.MapClaims{
			"iss":    env.Cfg.Issuer,
			"sub":    env.Cfg.OnboardingClientID(),
			"aud":    []string{idpcrypto.PlatformAudience},
			"groups": []string{idpcrypto.RoleSystem, idpcrypto.SelfRolePrefix + env.Cfg.OnboardingClientID()},
			"iat":    now,
			"exp":    now + 300,
			"jti":    uuid.NewString(),
		}
		for k, v := range extra {
			claims[k] = v
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = active.Kid
		signed, err := tok.SignedString(active.Private)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		return "Bearer " + signed
	}
	if status, _ := call(t, env, http.MethodGet, readPath, sign(nil)); status != http.StatusOK {
		t.Fatalf("control: a well-formed onboarding bearer reads, got %d", status)
	}
	expect("an exchanged token", sign(jwt.MapClaims{"act": map[string]string{"sub": "dev-qits-egress"}}), http.StatusForbidden)
	expect("a commissioned token", sign(jwt.MapClaims{"context_kind": "contract", "context_id": "run-1"}), http.StatusForbidden)

	expect("nobody", "", http.StatusUnauthorized)
}

func TestAnAdminListsAndRevokesInvitations(t *testing.T) {
	e := admStart(t)
	admin, name := e.person("admin-", idpcrypto.RoleAdmin)
	by := "user:" + admin.String()
	bearer := admBearer(e.cliBearer(admin))

	before := time.Now()
	minted := e.do(http.MethodPost, "/idp/api/register-tokens", `{"ttl":"90m"}`, bearer)
	admExpect(t, "mint for 90 minutes", minted, http.StatusCreated)
	if end, err := time.Parse(time.RFC3339Nano, minted.str("expiresAt")); err != nil || end.Sub(before) < 89*time.Minute || end.Sub(before) > 91*time.Minute {
		t.Errorf("expiresAt = %s", minted.raw)
	}
	for _, body := range []string{"", "{}"} {
		r := e.do(http.MethodPost, "/idp/api/register-tokens", body, bearer)
		admExpect(t, "mint without a ttl", r, http.StatusCreated)
		if end, err := time.Parse(time.RFC3339Nano, r.str("expiresAt")); err != nil || end.Sub(before) < 24*time.Hour || end.Sub(before) > 24*time.Hour+time.Minute {
			t.Errorf("by default it ends %s, want in 24 hours", r.raw)
		}
	}
	for _, body := range []string{`{"ttl":"169h"}`, `{"ttl":"0s"}`, `{"ttl":"-1h"}`, `{"ttl":"soon"}`, `{"ttl":7}`, `{`} {
		admExpect(t, "mint with "+body, e.do(http.MethodPost, "/idp/api/register-tokens", body, bearer), http.StatusBadRequest, "invalid_request")
	}

	path, token := "/idp/api/register-tokens/"+minted.str("id"), minted.str("token")
	admExpect(t, "revoke", e.do(http.MethodDelete, path, "", admSession(e.sessionOf(admin))), http.StatusNoContent)
	admExpect(t, "revoke again", e.do(http.MethodDelete, path, "", bearer), http.StatusConflict, "conflict")
	admExpect(t, "revoke what is not there", e.do(http.MethodDelete, "/idp/api/register-tokens/"+uuid.NewString(), "", bearer), http.StatusNotFound, "not_found")
	admExpect(t, "revoke no id", e.do(http.MethodDelete, "/idp/api/register-tokens/x", "", bearer), http.StatusNotFound, "not_found")
	for _, door := range []string{"register", "register-options"} {
		r := e.do(http.MethodPost, "/idp/api/auth/"+door, `{"username":"late","token":"`+token+`"}`)
		admExpect(t, door+" with a revoked token", r, http.StatusUnauthorized, "invalid_credentials")
		unknown := e.do(http.MethodPost, "/idp/api/auth/"+door, `{"username":"late","token":"unknown"}`)
		if string(r.raw) != string(unknown.raw) {
			t.Errorf("%s tells a revoked token from an unknown one: %s, %s", door, r.raw, unknown.raw)
		}
	}

	list := e.do(http.MethodGet, "/idp/api/register-tokens", "", bearer)
	admExpect(t, "list", list, http.StatusOK)
	if list.header.Get("Cache-Control") != "no-store" {
		t.Error("the list may be stored")
	}
	if raw := string(list.raw); strings.Contains(raw, token) || strings.Contains(raw, "sha-256:") || strings.Contains(raw, strings.TrimPrefix(idpcrypto.HashSecret(token), "sha-256:")) {
		t.Errorf("the list shows the token or its hash: %s", raw)
	}
	rows := list.list()
	if len(rows) != 3 {
		t.Fatalf("%d rows, want 3: %s", len(rows), list.raw)
	}
	row := rows[2]
	if row["id"] != minted.str("id") || row["state"] != "REVOKED" || row["mintedBy"] != by || row["mintedByName"] != name || row["revokedBy"] != by || row["revokedByName"] != name {
		t.Errorf("row = %v", row)
	}
}

// qits-onboarding mints and reads as before, and may do no more.
func TestOnboardingNeitherListsNorRevokes(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	bearer := serviceBearer(t, env, env.Cfg.OnboardingClientID())
	_, minted := call(t, env, http.MethodPost, "/idp/api/register-tokens", bearer)
	id, _ := minted["id"].(string)
	for method, path := range map[string]string{http.MethodGet: "/idp/api/register-tokens", http.MethodDelete: "/idp/api/register-tokens/" + id} {
		if status, body := call(t, env, method, path, bearer); status != http.StatusForbidden {
			t.Errorf("%s: %d %v, want 403", method, status, body)
		}
	}
}

// A service that somebody controls must not make itself an admin.
func TestOnlyTheBootstrapAndOnboardingUseRegisterTokens(t *testing.T) {
	e, log := failedReadStart(t)
	const door = "/idp/api/register-tokens"
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)
	auth := map[string]string{}
	for _, id := range []string{"dev-qits-bootstrap", "dev-qits-landing", "dev-qits-deployments-goservice"} {
		auth[id] = admBasic(id, e.createServiceClient(id))
	}

	bootstrap := admAuth(auth["dev-qits-bootstrap"])
	minted := e.do(http.MethodPost, door, `{"ttl":"168h"}`, bootstrap)
	admExpect(t, "the bootstrap mints", minted, http.StatusCreated)
	path := door + "/" + minted.str("id")
	admExpect(t, "the bootstrap reads by id", e.do(http.MethodGet, path, "", bootstrap), http.StatusOK)

	refused := func(caller, method, path string) {
		t.Helper()
		log.take()
		admExpect(t, caller+" "+method+" "+path, e.do(method, path, "", admAuth(auth[caller])), http.StatusForbidden, "access_denied")
		if line := log.take(); !strings.Contains(line, "level=WARN") || !strings.Contains(line, "caller="+caller+" ") {
			t.Errorf("%s %s logs %q", method, path, line)
		}
	}
	for _, caller := range []string{"dev-qits-landing", "dev-qits-deployments-goservice"} {
		refused(caller, http.MethodPost, door)
		refused(caller, http.MethodGet, path)
	}
	for caller := range auth {
		refused(caller, http.MethodGet, door)
		refused(caller, http.MethodDelete, path)
	}
	if n := len(e.do(http.MethodGet, door, "", admBearer(e.cliBearer(admin))).list()); n != 1 {
		t.Errorf("%d tokens, want the bootstrap's alone", n)
	}
}
