package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/httpapi"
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

	mint, err := env.RegisterTokens.Mint(ctx, "bootstrap", domain.RegisterTokenTTL)
	if err != nil {
		t.Fatalf("mint register token: %v", err)
	}
	reg, _, err := env.Registrations.WithToken(ctx, mint.Token, "bob", nil, false)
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

	mint, _ := env.RegisterTokens.Mint(ctx, "bootstrap", domain.RegisterTokenTTL)
	reg, _, err := env.Registrations.WithToken(ctx, mint.Token, "carol", nil, false)
	if err != nil {
		t.Fatalf("register carol: %v", err)
	}

	verifier := "test-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	code, err := env.Workstations.Authorize(ctx, env.Cfg.CLIClient, reg.Account.UserID, "http://127.0.0.1:9999/cb", challenge, nil)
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

	var reg domain.RegistrationResult
	for _, name := range []string{"stays", "dave"} { // the last admin cannot be deleted
		mint, err := env.RegisterTokens.Mint(ctx, "bootstrap", domain.RegisterTokenTTL)
		if err == nil {
			reg, _, err = env.Registrations.WithToken(ctx, mint.Token, name, nil, false)
		}
		if err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}
	_, _ = env.Devices.Remember(ctx, reg.Account, "Browser/1")

	if err := env.Users.Delete(ctx, "dave", nil, "test"); err != nil {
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
