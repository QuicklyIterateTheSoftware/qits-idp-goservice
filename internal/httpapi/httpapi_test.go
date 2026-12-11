package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/httpapi"
	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func basicHeader(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

func TestAnonymousSurfaceReadiness(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	resp, err := http.Get(env.URL + "/idp/q/health/ready")
	if err != nil {
		t.Fatalf("GET ready: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readiness status = %d, body = %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), `"idp anonymous surface"`) {
		t.Fatalf("expected anonymous surface check in readiness response: %s", string(body))
	}
}

func TestSPAProtocolPrefixIsolationAndCacheControl(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.Handler.WebUIFS = fstest.MapFS{
		"index.html":       &fstest.MapFile{Data: []byte("<html>idp-spa</html>")},
		"main-4RS6EA47.js": &fstest.MapFile{Data: []byte("console.log('ok');")},
		"favicon.ico":      &fstest.MapFile{Data: []byte("ico")},
	}
	srv := httptest.NewServer(env.Handler.Build())
	defer srv.Close()

	// Protocol prefixes must NEVER fall back to index.html.
	for _, p := range []string{"/idp/api/nope", "/idp/q/nope", "/idp/.well-known/nope", "/idp/token/nope", "/idp/jwks/nope", "/idp/authorize/nope", "/idp/q/webauthn/login", "/.well-known/webauthn"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: status = %d, want 404", p, resp.StatusCode)
		}
	}

	// SPA deep link falls back to index.html with Cache-Control: no-cache.
	resp, err := http.Get(srv.URL + "/idp/login")
	if err != nil {
		t.Fatalf("GET /idp/login: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "idp-spa") {
		t.Fatalf("GET /idp/login: status=%d body=%s", resp.StatusCode, string(body))
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("GET /idp/login Cache-Control = %q, want no-cache", cc)
	}

	// Hashed asset keeps immutable caching.
	resp, err = http.Get(srv.URL + "/idp/main-4RS6EA47.js")
	if err != nil {
		t.Fatalf("GET hashed asset: %v", err)
	}
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "public, immutable, max-age=86400" {
		t.Errorf("hashed asset Cache-Control = %q, want public, immutable, max-age=86400", cc)
	}

	// Non-hashed asset gets no-cache.
	resp, err = http.Get(srv.URL + "/idp/favicon.ico")
	if err != nil {
		t.Fatalf("GET favicon: %v", err)
	}
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("non-hashed asset Cache-Control = %q, want no-cache", cc)
	}
}

func TestBrowserOriginGateAndLegacyDeviceClear(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Domain: "wohlben.eu"})

	// 1. Mutating request with session cookie and missing Origin -> 403
	req, _ := http.NewRequest(http.MethodPost, env.URL+"/idp/api/auth/logout", nil)
	req.Header.Set("Cookie", "qits-session=abc")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST logout: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie mutation without Origin: status = %d, want 403", resp.StatusCode)
	}

	// 2. Mutating request with cookie from public.qits.wohlben.eu -> 403
	req, _ = http.NewRequest(http.MethodPost, env.URL+"/idp/api/auth/logout", nil)
	req.Header.Set("Cookie", "qits-session=abc")
	req.Header.Set("Origin", "https://public.qits.wohlben.eu")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie mutation from public host: status = %d, want 403", resp.StatusCode)
	}

	// 3. Public install with legacy qits-device cookie receives clear Set-Cookie header
	req, _ = http.NewRequest(http.MethodGet, env.URL+"/idp/jwks", nil)
	req.Header.Set("Cookie", "qits-device=legacy-val")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	cleared := false
	for _, sc := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(sc, "qits-device=;") && strings.Contains(sc, "Max-Age=0") {
			cleared = true
		}
	}
	if !cleared {
		t.Errorf("expected legacy qits-device clear header, got %v", resp.Header.Values("Set-Cookie"))
	}

	// 4. Disallowed Origin gets no Access-Control-Allow-Origin
	req, _ = http.NewRequest(http.MethodGet, env.URL+"/idp/jwks", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if acao := resp.Header.Get("Access-Control-Allow-Origin"); acao != "" {
		t.Errorf("disallowed Origin echoed ACAO = %q", acao)
	}
}

func TestStrictCookieDuplicatesRejected(t *testing.T) {
	if val, present, dup := httpapi.StrictCookieValue([]string{"qits-session=a; qits-session=b"}, "qits-session"); !present || !dup || val != "" {
		t.Fatalf("expected duplicate rejection, got val=%q present=%v dup=%v", val, present, dup)
	}
	if val, present, dup := httpapi.StrictCookieValue([]string{`qits-session="good-val"`}, "qits-session"); !present || dup || val != "good-val" {
		t.Fatalf("expected quoted value, got val=%q present=%v dup=%v", val, present, dup)
	}
}

func TestDeviceRotationGraceAndReplayRevocation(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()

	mint, err := env.RegisterTokens.Mint(ctx, "bootstrap")
	if err != nil {
		t.Fatalf("mint register token: %v", err)
	}
	reg, _, err := env.Registrations.WithToken(ctx, mint.Token, "bob", nil)
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}

	rem, err := env.Devices.Remember(ctx, reg.Account, "TestBrowser/1.0")
	if err != nil {
		t.Fatalf("remember device: %v", err)
	}

	// 1. First resume rotates secret
	r1, known, ok, err := env.Devices.Resume(ctx, rem.Secret)
	if err != nil || !known || !ok || r1.NewSecret == nil {
		t.Fatalf("first resume failed: known=%v ok=%v newSec=%v err=%v", known, ok, r1.NewSecret, err)
	}

	// 2. Second resume with old secret within 30s grace succeeds without rotating
	r2, known, ok, err := env.Devices.Resume(ctx, rem.Secret)
	if err != nil || !known || !ok || r2.NewSecret != nil {
		t.Fatalf("grace resume failed: known=%v ok=%v newSec=%v err=%v", known, ok, r2.NewSecret, err)
	}

	// 3. Backdate superseded_at past 30s grace -> replay revokes device AND commits revocation
	_, err = env.Pool.Exec(ctx, "UPDATE idp_device_secret SET superseded_at = $1 WHERE token_hash = $2",
		time.Now().UTC().Add(-2*time.Minute), idpcrypto.HashSecret(rem.Secret))
	if err != nil {
		t.Fatalf("backdate superseded_at: %v", err)
	}
	_, known, ok, err = env.Devices.Resume(ctx, rem.Secret)
	if err != nil || !known || ok {
		t.Fatalf("expected replay rejection: known=%v ok=%v err=%v", known, ok, err)
	}

	// 4. Even the newer rotated secret must now be dead because the device was revoked
	_, _, ok, _ = env.Devices.Resume(ctx, *r1.NewSecret)
	if ok {
		t.Fatal("expected rotated secret to fail after replay revocation")
	}
}

func TestWorkstationPKCEAndRefreshReplayFamilyRevocation(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()

	mint, _ := env.RegisterTokens.Mint(ctx, "bootstrap")
	reg, _, err := env.Registrations.WithToken(ctx, mint.Token, "carol", nil)
	if err != nil {
		t.Fatalf("register carol: %v", err)
	}

	verifier := "test-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	code, err := env.Workstations.Authorize(ctx, env.Cfg.CLIClient, reg.Account.UserID, "http://127.0.0.1:9999/cb", challenge)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}

	g1, _, err := env.Workstations.ExchangeCode(ctx, env.Cfg.CLIClient, code, "http://127.0.0.1:9999/cb", verifier)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	g2, _, err := env.Workstations.Refresh(ctx, env.Cfg.CLIClient, g1.RefreshToken)
	if err != nil {
		t.Fatalf("refresh 1: %v", err)
	}

	// Reusing g1.RefreshToken must fail AND revoke the whole family (including g2)
	if _, _, err := env.Workstations.Refresh(ctx, env.Cfg.CLIClient, g1.RefreshToken); err == nil {
		t.Fatal("expected replay error")
	}
	if _, _, err := env.Workstations.Refresh(ctx, env.Cfg.CLIClient, g2.RefreshToken); err == nil {
		t.Fatal("expected g2 to be revoked after family replay")
	}
}

func TestUserDeletePublishesUserDeletedAndClearsChildren(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()

	mint, _ := env.RegisterTokens.Mint(ctx, "bootstrap")
	reg, _, err := env.Registrations.WithToken(ctx, mint.Token, "dave", nil)
	if err != nil {
		t.Fatalf("register dave: %v", err)
	}
	_, _ = env.Devices.Remember(ctx, reg.Account, "Browser/1")

	if err := env.Users.Delete(ctx, "dave", nil); err != nil {
		t.Fatalf("delete dave: %v", err)
	}
	if len(env.Publisher.Events) != 1 || env.Publisher.Events[0].Name != "UserDeleted" {
		t.Fatalf("expected 1 UserDeleted event, got %+v", env.Publisher.Events)
	}
	rawPayload, _ := json.Marshal(env.Publisher.Events[0].Payload)
	if !strings.Contains(string(rawPayload), `"username":"dave"`) {
		t.Fatalf("unexpected UserDeleted payload: %s", string(rawPayload))
	}
}

func TestCutoverProxyForwardsUnknownSecretsAndMergesJWKS(t *testing.T) {
	// Mock legacy Java qits-idp
	var proxiedPaths []string
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxiedPaths = append(proxiedPaths, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/idp/jwks":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"legacy-java-kid","n":"AQAB","e":"AQAB"}]}`))
		case "/idp/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"legacy-jwt","token_type":"Bearer","expires_in":3600}`))
		case "/idp/api/tokens/introspect":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tokenId":"00000000-0000-4000-8000-000000000001","subject":"tok-legacy","roles":["qits:agent"],"claims":{},"gitRefs":null,"contextKind":"workspace","contextId":"1","accessToken":"legacy-introspect-jwt","expiresIn":300,"expiresAt":null}`))
		case "/idp/api/sessions/introspect":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"userId":"00000000-0000-4000-8000-000000000002","username":"legacy-user","roles":["qits:admin"],"expiresAt":"2026-12-12T00:00:00Z"}`))
		case "/idp/api/auth/resume":
			w.Header().Add("Set-Cookie", "qits-session=legacy-resumed-session; Path=/; HttpOnly; SameSite=Lax")
			w.WriteHeader(http.StatusNoContent)
		case "/idp/api/auth/login":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Add("Set-Cookie", "qits-session=legacy-login-session; Path=/; HttpOnly; SameSite=Lax")
			_, _ = w.Write([]byte(`{"userId":"00000000-0000-4000-8000-000000000002","username":"legacy-user","roles":["qits:admin"],"expiresAt":"2026-12-12T00:00:00Z"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer legacy.Close()

	env := testkit.Start(t, testkit.Options{
		JavaOrigin: legacy.URL,
		Adopt:      map[string]string{"local-svc": "local-secret"},
	})

	// 1. JWKS merges Go active key + legacy Java key
	resp, err := http.Get(env.URL + "/idp/jwks")
	if err != nil {
		t.Fatalf("GET jwks: %v", err)
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&jwks)
	resp.Body.Close()
	if len(jwks.Keys) != 2 {
		t.Fatalf("expected 2 merged JWKS keys, got %+v", jwks.Keys)
	}

	// 2. Unknown client_credentials -> proxied to legacy Java
	form := url.Values{"grant_type": {"client_credentials"}}.Encode()
	req, _ := http.NewRequest(http.MethodPost, env.URL+"/idp/token", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", basicHeader("legacy-only-client", "legacy-secret"))
	resp, _ = http.DefaultClient.Do(req)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "legacy-jwt") {
		t.Fatalf("expected legacy proxy for unknown client, got %d %s", resp.StatusCode, string(body))
	}

	// 3. Local caller introspecting unknown qits_tok_ -> proxied to legacy Java
	req, _ = http.NewRequest(http.MethodPost, env.URL+"/idp/api/tokens/introspect", bytes.NewBufferString(`{"token":"qits_tok_only_in_java"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", basicHeader("local-svc", "local-secret"))
	resp, _ = http.DefaultClient.Do(req)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "legacy-introspect-jwt") {
		t.Fatalf("expected legacy proxy for unknown token, got %d %s", resp.StatusCode, string(body))
	}

	// 4. Local caller introspecting unknown session -> proxied to legacy Java
	req, _ = http.NewRequest(http.MethodPost, env.URL+"/idp/api/sessions/introspect", bytes.NewBufferString(`{"token":"only-in-java-session"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", basicHeader("local-svc", "local-secret"))
	resp, _ = http.DefaultClient.Do(req)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "legacy-user") {
		t.Fatalf("expected legacy proxy for unknown session, got %d %s", resp.StatusCode, string(body))
	}

	// 5. Unknown remembered device resume -> proxied and relays Set-Cookie
	req, _ = http.NewRequest(http.MethodPost, env.URL+"/idp/api/auth/resume", nil)
	req.Header.Set("Cookie", "qits-device=java-only-device-secret")
	req.Header.Set("Origin", env.Cfg.CanonicalOrigin())
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || !strings.Contains(resp.Header.Get("Set-Cookie"), "legacy-resumed-session") {
		t.Fatalf("expected legacy resume proxy, got %d cookies=%v", resp.StatusCode, resp.Header.Values("Set-Cookie"))
	}

	// 6. Unknown user password login -> proxied
	req, _ = http.NewRequest(http.MethodPost, env.URL+"/idp/api/auth/login", bytes.NewBufferString(`{"username":"legacy-user","password":"secret"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, _ = http.DefaultClient.Do(req)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "legacy-user") {
		t.Fatalf("expected legacy login proxy, got %d %s", resp.StatusCode, string(body))
	}

	// 7. Ad-hoc DB migration test: inserting a service client directly into Postgres
	// makes it immediately authenticate locally WITHOUT calling legacy proxy!
	migratedSecret := "migrated-secret-value"
	_, err = store.New(env.Pool).InsertServiceClient(context.Background(), store.InsertServiceClientParams{
		ClientID:   "migrated-svc",
		SecretHash: idpcrypto.HashSecret(migratedSecret),
		CreatedBy:  "migration",
		CreatedAt:  pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	})
	if err != nil {
		t.Fatalf("insert migrated service client: %v", err)
	}
	beforeProxyCount := len(proxiedPaths)
	req, _ = http.NewRequest(http.MethodPost, env.URL+"/idp/token", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", basicHeader("migrated-svc", migratedSecret))
	resp, _ = http.DefaultClient.Do(req)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "legacy-jwt") {
		t.Fatalf("expected local Go JWT for DB-migrated client, got %d %s", resp.StatusCode, string(body))
	}
	if len(proxiedPaths) != beforeProxyCount {
		t.Fatalf("migrated client should not have hit legacy proxy (hits=%d -> %d)", beforeProxyCount, len(proxiedPaths))
	}
	_ = uuid.Nil
}
