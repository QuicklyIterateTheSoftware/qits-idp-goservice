package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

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

func TestTheBootstrapMintsAndReadsRegisterTokens(t *testing.T) {
	e := admStart(t)
	by := admAuth(e.sysBasic())
	const door = "/idp/api/register-tokens"

	minted := e.do(http.MethodPost, door, "", by)
	admExpect(t, "mint", minted, http.StatusCreated)
	path, token := door+"/"+minted.str("id"), minted.str("token")
	if token == "" {
		t.Fatalf("the mint's answer lacks the token: %s", minted.raw)
	}
	if n := e.count("SELECT count(*) FROM idp_register_token WHERE id = $1 AND minted_by = $2", minted.str("id"), e.sysID); n != 1 {
		t.Error("minted_by is not the client's id")
	}

	open := e.do(http.MethodGet, path, "", by)
	admExpect(t, "read an open one", open, http.StatusOK)
	if o := open.obj(); o["id"] != minted.str("id") || o["consumedAt"] != nil || o["createdUserId"] != nil || open.str("createdAt") == "" || len(o) != 4 {
		t.Errorf("an open token reads %s", open.raw)
	}

	reg, _, err := e.Registrations.WithToken(t.Context(), token, "erin", nil, false)
	if err != nil {
		t.Fatalf("register with the minted token: %v", err)
	}
	spent := e.do(http.MethodGet, path, "", by)
	admExpect(t, "read a spent one", spent, http.StatusOK)
	if spent.str("createdUserId") != reg.Account.UserID.String() || spent.str("consumedAt") == "" {
		t.Errorf("a spent token reads %s", spent.raw)
	}
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)
	admExpect(t, "read as an admin", e.do(http.MethodGet, path, "", admBearer(e.cliBearer(admin))), http.StatusOK)
	for _, id := range []string{uuid.NewString(), "not-a-uuid"} {
		admExpect(t, "read "+id, e.do(http.MethodGet, door+"/"+id, "", by), http.StatusNotFound, "not_found")
	}
}

func TestRegisterTokensRefuseTheBearerOfEveryService(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	mint, err := env.RegisterTokens.Mint(t.Context(), "test", domain.RegisterTokenTTL)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	expect := func(name, authorization string, want int) {
		t.Helper()
		for method, path := range map[string]string{http.MethodPost: "/idp/api/register-tokens", http.MethodGet: "/idp/api/register-tokens/" + mint.ID.String()} {
			if status, body := call(t, env, method, path, authorization); status != want {
				t.Errorf("%s, %s: status = %d, want %d; body = %v", name, method, status, want, body)
			}
		}
	}
	expect("a service client", serviceBearer(t, env, "dev-qits-ci"), http.StatusForbidden)
	// It could until it was retired (qits-5483). A client of that name must get nothing from it.
	expect("qits-onboarding", serviceBearer(t, env, "dev-qits-onboarding"), http.StatusForbidden)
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

// A service that somebody controls must not make itself an admin.
func TestOnlyTheBootstrapUsesRegisterTokens(t *testing.T) {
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
