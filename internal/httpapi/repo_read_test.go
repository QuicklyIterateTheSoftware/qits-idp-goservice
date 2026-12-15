package httpapi_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// A repo-read token (qits-3509): one repository, read only, always ending.

const (
	repoReadCaller   = "qits-release"
	repoReadSecret   = "qits-release-secret"
	repoReadProject  = "00000000-0000-4000-8000-0000000000aa"
	repoReadRepo     = "00000000-0000-4000-8000-0000000000bb"
	repoReadKind     = "repo-read"
	repoReadRole     = "qits:git:read"
	repoReadMaxLife  = 7200
	repoReadCtxID    = "rel-qits-idp-service-rr-268-checkout-1"
	repoReadTokenAPI = "/idp/api/tokens"
)

func repoReadEnv(t *testing.T) *testkit.Env {
	t.Helper()
	return testkit.Start(t, testkit.Options{Adopt: map[string]string{repoReadCaller: repoReadSecret}})
}

func callAs(t *testing.T, env *testkit.Env, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, env.URL+path, reader)
	req.Header.Set("Authorization", basicHeader(repoReadCaller, repoReadSecret))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func repoReadRequest(mutate func(map[string]any)) map[string]any {
	body := map[string]any{
		"contextKind": repoReadKind,
		"contextId":   repoReadCtxID,
		"claims":      map[string]string{"project": repoReadProject, "repository": repoReadRepo},
		"expiresIn":   3600,
	}
	if mutate != nil {
		mutate(body)
	}
	return body
}

func jwtPayload(t *testing.T, raw string) map[string]any {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", raw)
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT payload: %v", err)
	}
	out := map[string]any{}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("parse JWT payload: %v", err)
	}
	return out
}

func stringList(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, e := range list {
		s, _ := e.(string)
		out = append(out, s)
	}
	return out
}

func TestRepoReadTokenIsMintedBoundReadOnlyAndEnding(t *testing.T) {
	env := repoReadEnv(t)
	before := time.Now().UTC()
	status, minted := callAs(t, env, http.MethodPost, repoReadTokenAPI, repoReadRequest(nil))
	if status != http.StatusCreated {
		t.Fatalf("commission repo-read: status %d, body %v", status, minted)
	}
	if minted["contextKind"] != repoReadKind {
		t.Errorf("contextKind = %v", minted["contextKind"])
	}
	claims, _ := minted["claims"].(map[string]any)
	if claims["project"] != repoReadProject || claims["repository"] != repoReadRepo || len(claims) != 2 {
		t.Errorf("claims = %v, want exactly project and repository", claims)
	}
	if refs, ok := minted["gitRefs"].([]any); !ok || len(refs) != 0 {
		t.Errorf("gitRefs = %#v, want [] (pushes nothing)", minted["gitRefs"])
	}
	expStr, _ := minted["expiresAt"].(string)
	expiresAt, err := time.Parse(time.RFC3339Nano, expStr)
	if err != nil {
		t.Fatalf("expiresAt = %q: %v", expStr, err)
	}
	if expiresAt.Before(before.Add(3590*time.Second)) || expiresAt.After(time.Now().Add(3601*time.Second)) {
		t.Errorf("expiresAt = %v, want about an hour from now", expiresAt)
	}

	status, intro := callAs(t, env, http.MethodPost, repoReadTokenAPI+"/introspect", map[string]string{"token": minted["token"].(string)})
	if status != http.StatusOK {
		t.Fatalf("introspect: status %d, body %v", status, intro)
	}
	roles := stringList(intro["roles"])
	if !slices.Contains(roles, repoReadRole) || slices.Contains(roles, "qits:ci-run") || len(roles) != 2 {
		t.Errorf("roles = %v, want only %s and its self-role", roles, repoReadRole)
	}
	jwt := jwtPayload(t, intro["accessToken"].(string))
	groups := stringList(jwt["groups"])
	if !slices.Contains(groups, repoReadRole) || slices.Contains(groups, "qits:ci-run") || slices.Contains(groups, "qits:system") {
		t.Errorf("JWT groups = %v, want %s and no wider role", groups, repoReadRole)
	}
	if jwt["project"] != repoReadProject || jwt["repository"] != repoReadRepo || jwt["context_kind"] != repoReadKind {
		t.Errorf("JWT claims = %v", jwt)
	}
	if exp, _ := jwt["exp"].(float64); int64(exp) > expiresAt.Unix() {
		t.Errorf("JWT exp %v is after the token's expiresAt %v", int64(exp), expiresAt.Unix())
	}
}

func TestRepoReadTokenJWTEndsWithTheToken(t *testing.T) {
	env := repoReadEnv(t)
	status, minted := callAs(t, env, http.MethodPost, repoReadTokenAPI, repoReadRequest(func(b map[string]any) { b["expiresIn"] = 60 }))
	if status != http.StatusCreated {
		t.Fatalf("commission: status %d, body %v", status, minted)
	}
	expiresAt, _ := time.Parse(time.RFC3339Nano, minted["expiresAt"].(string))
	_, intro := callAs(t, env, http.MethodPost, repoReadTokenAPI+"/introspect", map[string]string{"token": minted["token"].(string)})
	jwt := jwtPayload(t, intro["accessToken"].(string))
	if exp, _ := jwt["exp"].(float64); int64(exp) > expiresAt.Unix() {
		t.Errorf("JWT exp %v outlives the token's expiresAt %v (introspection JWT TTL is 300 s)", int64(exp), expiresAt.Unix())
	}
	if in, _ := intro["expiresIn"].(float64); in > 60 {
		t.Errorf("introspection expiresIn = %v, want at most the token's 60 s", in)
	}
}

func TestRepoReadTokenExpiryIsCapped(t *testing.T) {
	env := repoReadEnv(t)
	cases := map[string]func(map[string]any){
		"over two hours":      func(b map[string]any) { b["expiresIn"] = repoReadMaxLife + 1 },
		"no expiresIn":        func(b map[string]any) { delete(b, "expiresIn") },
		"zero expiresIn":      func(b map[string]any) { b["expiresIn"] = 0 },
		"no repository claim": func(b map[string]any) { b["claims"] = map[string]string{"project": repoReadProject} },
		"no project claim":    func(b map[string]any) { b["claims"] = map[string]string{"repository": repoReadRepo} },
		"a further claim": func(b map[string]any) {
			b["claims"] = map[string]string{"project": repoReadProject, "repository": repoReadRepo, "branch": "main"}
		},
		"a repository that is no id": func(b map[string]any) {
			b["claims"] = map[string]string{"project": repoReadProject, "repository": "qits-idp-goservice"}
		},
		"a git ref to push": func(b map[string]any) { b["gitRefs"] = []string{"refs/heads/ticket/x"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			status, body := callAs(t, env, http.MethodPost, repoReadTokenAPI, repoReadRequest(mutate))
			if status != http.StatusBadRequest {
				t.Fatalf("status %d, body %v, want 400", status, body)
			}
		})
	}
	t.Run("exactly two hours", func(t *testing.T) {
		status, body := callAs(t, env, http.MethodPost, repoReadTokenAPI, repoReadRequest(func(b map[string]any) { b["expiresIn"] = repoReadMaxLife }))
		if status != http.StatusCreated {
			t.Fatalf("status %d, body %v, want 201", status, body)
		}
	})
	t.Run("never as a client", func(t *testing.T) {
		status, body := callAs(t, env, http.MethodPost, "/idp/api/clients", map[string]any{
			"contextKind": repoReadKind, "contextId": repoReadCtxID,
			"claims": map[string]string{"project": repoReadProject, "repository": repoReadRepo},
		})
		if status != http.StatusBadRequest {
			t.Fatalf("status %d, body %v, want 400", status, body)
		}
	})
	t.Run("never widened to push", func(t *testing.T) {
		status, minted := callAs(t, env, http.MethodPost, repoReadTokenAPI, repoReadRequest(nil))
		if status != http.StatusCreated {
			t.Fatalf("commission: status %d", status)
		}
		status, body := callAs(t, env, http.MethodPut, repoReadTokenAPI+"/"+minted["tokenId"].(string)+"/git-refs",
			map[string]any{"gitRefs": []string{"refs/heads/ticket/x"}})
		if status != http.StatusBadRequest {
			t.Fatalf("status %d, body %v, want 400", status, body)
		}
	})
}

func TestRepoReadTokenIsRefusedAfterExpiry(t *testing.T) {
	env := repoReadEnv(t)
	status, minted := callAs(t, env, http.MethodPost, repoReadTokenAPI, repoReadRequest(nil))
	if status != http.StatusCreated {
		t.Fatalf("commission: status %d, body %v", status, minted)
	}
	token := minted["token"].(string)
	if status, _ := callAs(t, env, http.MethodPost, repoReadTokenAPI+"/introspect", map[string]string{"token": token}); status != http.StatusOK {
		t.Fatalf("introspect a live token: status %d", status)
	}
	if _, err := env.Pool.Exec(context.Background(), "update idp_token set expires_at = now() - interval '1 second' where id = $1", minted["tokenId"]); err != nil {
		t.Fatalf("age the token: %v", err)
	}
	if status, body := callAs(t, env, http.MethodPost, repoReadTokenAPI+"/introspect", map[string]string{"token": token}); status != http.StatusNotFound {
		t.Fatalf("introspect an expired token: status %d, body %v, want 404", status, body)
	}
	// Nor does it sign itself in anywhere else: as a bearer at the idp.
	req, _ := http.NewRequest(http.MethodDelete, env.URL+repoReadTokenAPI+"/"+minted["tokenId"].(string), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an expired token as a bearer: status %d, want 401", resp.StatusCode)
	}
}
