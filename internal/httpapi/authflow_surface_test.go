package httpapi_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/httpapi"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func authflowDiscovery(t *testing.T, env *testkit.Env, host, forwarded string) authflowResp {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, env.URL+"/idp/.well-known/openid-configuration", nil)
	if host != "" {
		req.Host = host
	}
	if forwarded != "" {
		req.Header.Set("X-Forwarded-Host", forwarded)
	}
	r := authflowSend(t, req)
	authflowExpect(t, r, http.StatusOK, "")
	return r
}

// IdpMetadataTest#theDiscoveryDocumentAdvertisesEndpointsDerivedFromTheAddressAndNotTheIssuer,
// #aCallerOnThePublicNameIsToldThePublicEndpoints, #anyOtherNameIsToldTheAddress and
// BootstrapDocumentsIT (discovery half).
func TestAuthflowDiscoveryDocument(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	base := env.Cfg.EndpointBase
	d := authflowDiscovery(t, env, "", "")
	if d.str("issuer") != env.Cfg.Issuer || d.str("issuer") == base {
		t.Fatalf("issuer = %q", d.str("issuer"))
	}
	for k, want := range map[string]string{"token_endpoint": base + "/token", "jwks_uri": base + "/jwks", "authorization_endpoint": base + "/authorize"} {
		if d.str(k) != want {
			t.Errorf("%s = %q, want %q", k, d.str(k), want)
		}
	}
	if !authflowEq(authflowStrings(d.JSON["grant_types_supported"]), "client_credentials", "authorization_code", "refresh_token") {
		t.Errorf("grant_types_supported = %v", d.JSON["grant_types_supported"])
	}
	if !authflowEq(authflowStrings(d.JSON["token_endpoint_auth_methods_supported"]), "client_secret_basic", "client_secret_post", "none") {
		t.Errorf("auth methods = %v", d.JSON["token_endpoint_auth_methods_supported"])
	}
	if !authflowEq(authflowStrings(d.JSON["id_token_signing_alg_values_supported"]), "RS256") || !authflowEq(authflowStrings(d.JSON["code_challenge_methods_supported"]), "S256") {
		t.Errorf("algs/pkce = %s", d.Raw)
	}
	claims := strings.Join(authflowStrings(d.JSON["claims_supported"]), ",")
	for _, c := range []string{"iss", "sub", "aud", "groups", "exp", "project", "workspace", "branch", "agent", "agent_id", "entity", "credential_type", "git_ref_pattern"} {
		if !strings.Contains(","+claims+",", ","+c+",") {
			t.Errorf("claims_supported lacks %s: %s", c, claims)
		}
	}
	if _, has := d.JSON["userinfo_endpoint"]; has {
		t.Error("no userinfo_endpoint is advertised")
	}

	for _, c := range []struct{ host, forwarded string }{
		{"localhost:8080", ""},
		{"", "localhost:8080"},
		{"", "LOCALHOST:8080, inner-hop:8080"},
	} {
		d := authflowDiscovery(t, env, c.host, c.forwarded)
		if d.str("token_endpoint") != "http://localhost:8080/idp/token" || d.str("authorization_endpoint") != "http://localhost:8080/idp/authorize" || d.str("jwks_uri") != "http://localhost:8080/idp/jwks" || d.str("issuer") != env.Cfg.Issuer {
			t.Errorf("public name %+v told %s", c, d.Raw)
		}
	}
	for _, host := range []string{"dev-qits-idp:8080", "evil.example", "localhost:9999", "localhost:8080:443"} {
		if d := authflowDiscovery(t, env, "", host); d.str("token_endpoint") != base+"/token" {
			t.Errorf("%s told %q", host, d.str("token_endpoint"))
		}
	}
}

// A public installation also recognises its canonical name with the scheme's default port.
func TestAuthflowDiscoveryOnAPublicInstallation(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Domain: "wohlben.eu"})
	for _, host := range []string{"idp.qits.wohlben.eu", "IDP.qits.wohlben.eu:443", "idp.qits.wohlben.eu:80"} {
		if d := authflowDiscovery(t, env, "", host); d.str("token_endpoint") != "https://idp.qits.wohlben.eu/idp/token" {
			t.Errorf("%s told %q", host, d.str("token_endpoint"))
		}
	}
	if d := authflowDiscovery(t, env, "", "idp.qits.wohlben.eu:8443"); d.str("token_endpoint") != env.Cfg.EndpointBase+"/token" {
		t.Errorf("another port told %q", d.str("token_endpoint"))
	}
}

// IdpMetadataTest#theJwksPublishesOnlyPublicKeyMaterial and BootstrapDocumentsIT (JWKS half):
// public material only, byte-identical across reads, cacheable, and naming the key that signs.
func TestAuthflowJWKSPublishesOnlyPublicKeyMaterial(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	first := authflowCall(t, env, http.MethodGet, "/idp/jwks", nil, "")
	authflowExpect(t, first, http.StatusOK, "")
	keys, _ := first.JSON["keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("keys = %s", first.Raw)
	}
	k := keys[0].(map[string]any)
	if k["kty"] != "RSA" || k["use"] != "sig" || k["alg"] != "RS256" || k["e"] != "AQAB" || k["kid"] == nil || k["n"] == nil {
		t.Fatalf("key = %v", k)
	}
	for _, private := range []string{"d", "p", "q", "dp", "dq", "qi"} {
		if _, has := k[private]; has {
			t.Fatalf("the JWKS carries private member %s", private)
		}
	}
	second := authflowCall(t, env, http.MethodGet, "/idp/jwks", nil, "")
	if string(first.Raw) != string(second.Raw) {
		t.Fatal("two reads of the JWKS differ")
	}
	if strings.Contains(first.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("the JWKS is meant to be cached: %q", first.Header.Get("Cache-Control"))
	}

	tok, err := env.Tokens.ForPublicClient(env.Cfg.CLIClient, uuid.New(), nil)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	header, _, _ := strings.Cut(tok.AccessToken, ".")
	if !strings.Contains(authflowB64(header), `"kid":"`+k["kid"].(string)+`"`) {
		t.Fatalf("the signing kid is not the published one: %s", authflowB64(header))
	}
}

// BrowserOriginGateTest, on a public installation.
func TestAuthflowBrowserOriginGate(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Domain: "wohlben.eu"})
	const door = "https://qits.wohlben.eu"
	foreign := []string{
		"https://public.qits.wohlben.eu",
		"https://wohlben.eu",
		"https://node.wohlben.eu",
		"https://evil.example",
		"https://ci.dev.qits.wohlben.eu",
		"https://ci.qits.wohlben.eu:8443",
		"https://ci.qits.wohlben.eu:",
		"http://ci.qits.wohlben.eu",
		"null",
	}
	_, _, signedIn := authflowPasswordAccount(t, env)
	session := signedIn.cookies["qits-session"]
	password := func(headers map[string]string, cookie string) authflowResp {
		h := map[string]string{"Content-Type": "application/json", "Cookie": cookie}
		for k, v := range headers {
			h[k] = v
		}
		return authflowCall(t, env, http.MethodPost, "/idp/api/auth/password", h, `{"password":"q-`+authflowRandHex(4)+`"}`)
	}
	withSession := "qits-session=" + session

	t.Run("a cookie write from another page is refused", func(t *testing.T) {
		for _, o := range foreign {
			if r := password(map[string]string{"Origin": o}, withSession); r.Status != http.StatusForbidden || r.str("error") != "access_denied" {
				t.Errorf("Origin %q: %d %s", o, r.Status, r.Raw)
			}
		}
		authflowExpect(t, password(nil, withSession), http.StatusForbidden, "access_denied")
		authflowExpect(t, password(map[string]string{"Referer": "https://public.qits.wohlben.eu/x"}, withSession), http.StatusForbidden, "access_denied")
		authflowExpect(t, password(map[string]string{"Origin": "http://localhost:4200"}, withSession), http.StatusForbidden, "access_denied")
	})
	t.Run("a cookie write from a private application host passes", func(t *testing.T) {
		authflowExpect(t, password(map[string]string{"Origin": door}, withSession), http.StatusNoContent, "")
		authflowExpect(t, password(map[string]string{"Origin": "https://projects.qits.wohlben.eu"}, withSession), http.StatusNoContent, "")
		authflowExpect(t, password(map[string]string{"Referer": "https://idp.qits.wohlben.eu/idp/account"}, withSession), http.StatusNoContent, "")
	})
	t.Run("the login endpoints take the same rule", func(t *testing.T) {
		for _, path := range []string{"/idp/api/auth/login", "/idp/api/auth/login-options", "/idp/api/auth/register-options", "/idp/api/auth/register"} {
			for _, o := range foreign {
				if r := authflowCall(t, env, http.MethodPost, path, map[string]string{"Origin": o, "Content-Type": "application/json"}, "{}"); r.Status != http.StatusForbidden {
					t.Errorf("%s from %q: %d", path, o, r.Status)
				}
			}
		}
		authflowExpect(t, authflowCall(t, env, http.MethodPost, "/idp/api/auth/resume", map[string]string{"Origin": "https://public.qits.wohlben.eu"}, ""), http.StatusForbidden, "access_denied")
		authflowExpect(t, authflowCall(t, env, http.MethodPost, "/idp/api/auth/login", map[string]string{"Origin": "https://idp.qits.wohlben.eu"}, `{"username":"nobody","password":"wrong"}`), http.StatusUnauthorized, "invalid_credentials")
	})
	t.Run("a caller without browser cookies and without an Origin passes", func(t *testing.T) {
		authflowExpect(t, authflowCall(t, env, http.MethodPost, "/idp/api/auth/login", nil, `{"username":"nobody","password":"wrong"}`), http.StatusUnauthorized, "invalid_credentials")
	})
	t.Run("no spelling of the path slips past the gate", func(t *testing.T) {
		for _, path := range []string{
			"/idp/api/auth/password", "/idp/api/auth/password;x=1", "/idp/api/auth;x=1/password",
			"/idp//api/auth/password", "//idp/api/auth/password", "/IDP/api/auth/password",
			"/idp/API/auth/password", "/idp/api/auth/password/", "/idp/./api/auth/password",
			"/idp/api/auth/%70assword", "/elsewhere",
		} {
			for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, "PROPFIND", "TRACE", "NOT-A-METHOD"} {
				req, _ := http.NewRequest(method, env.URL+"/", strings.NewReader(`{"password":"x"}`))
				req.URL.Opaque = path
				req.Header.Set("Origin", "https://public.qits.wohlben.eu")
				req.Header.Set("Cookie", withSession)
				if r := authflowSend(t, req); r.Status != http.StatusForbidden {
					t.Errorf("%s %s: %d", method, path, r.Status)
				}
			}
		}
	})
	t.Run("the token endpoint takes the rule by credential", func(t *testing.T) {
		form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
		with := func(k, v string) map[string]string {
			h := map[string]string{"Content-Type": form["Content-Type"], k: v}
			return h
		}
		authflowExpect(t, authflowCall(t, env, http.MethodPost, "/idp/token", with("Origin", "https://public.qits.wohlben.eu"), "grant_type=authorization_code"), http.StatusForbidden, "access_denied")
		for _, h := range []map[string]string{form, with("Origin", "http://localhost:4200"), with("Origin", door)} {
			if r := authflowCall(t, env, http.MethodPost, "/idp/token", h, "grant_type=authorization_code"); r.Status != 400 && r.Status != 401 {
				t.Errorf("token with %v: %d", h, r.Status)
			}
		}
		authflowExpect(t, authflowCall(t, env, http.MethodPost, "/idp/token", with("Origin", "null"), "grant_type=x"), http.StatusForbidden, "access_denied")
		authflowExpect(t, authflowCall(t, env, http.MethodPost, "/idp/token", with("Referer", "::not a uri"), "grant_type=x"), http.StatusForbidden, "access_denied")
	})
	t.Run("a bearer or basic caller is not gated", func(t *testing.T) {
		h := map[string]string{"Origin": "https://public.qits.wohlben.eu", "Authorization": basicHeader("nobody", "nothing"), "Content-Type": "application/x-www-form-urlencoded"}
		authflowExpect(t, authflowCall(t, env, http.MethodPost, "/idp/token", h, "grant_type=client_credentials"), http.StatusUnauthorized, "invalid_client")
	})
	t.Run("reads are not checked", func(t *testing.T) {
		for _, p := range []string{"/idp/q/health/ready", "/idp/.well-known/openid-configuration", "/idp/jwks"} {
			authflowExpect(t, authflowCall(t, env, http.MethodGet, p, map[string]string{"Origin": "https://public.qits.wohlben.eu"}, ""), http.StatusOK, "")
		}
	})
	t.Run("two session cookies are no session", func(t *testing.T) {
		_, _, otherBrowser := authflowPasswordAccount(t, env)
		other := otherBrowser.cookies["qits-session"]
		for _, cookie := range []string{
			"qits-session=" + session + "; ,qits-session=" + other,
			"qits-session=" + session + "; x=1,qits-session=" + other,
			"qits-session=" + session + ", qits-session=" + other,
			"qits-session=" + other + "; qits-session=" + session,
			"qits-session=" + session + "; QITS-SESSION=" + other,
		} {
			if r := password(map[string]string{"Origin": door}, cookie); r.Status != http.StatusUnauthorized {
				t.Errorf("%q: %d", cookie, r.Status)
			}
		}
		authflowExpect(t, password(map[string]string{"Origin": door}, "x=1; qits-session="+session), http.StatusNoContent, "")
	})
	t.Run("CORS answers only private application hosts", func(t *testing.T) {
		for _, o := range foreign {
			r := authflowCall(t, env, http.MethodGet, "/idp/api/auth/return-location", map[string]string{"Origin": o}, "")
			if r.Header.Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("%q echoed: %q", o, r.Header.Get("Access-Control-Allow-Origin"))
			}
		}
		for _, page := range []string{door, "https://projects.qits.wohlben.eu"} {
			r := password(map[string]string{"Origin": page}, withSession)
			authflowExpect(t, r, http.StatusNoContent, "")
			if r.Header.Get("Access-Control-Allow-Origin") != page || r.Header.Get("Access-Control-Allow-Credentials") != "true" {
				t.Errorf("%s: ACAO=%q ACAC=%q", page, r.Header.Get("Access-Control-Allow-Origin"), r.Header.Get("Access-Control-Allow-Credentials"))
			}
		}
	})
}

// AnonymousSurfaceReadinessTest: up when both documents answer 200
// anonymously, down when either does not or nothing listens.
func TestAuthflowAnonymousSurfaceReadiness(t *testing.T) {
	serve := func(status map[string]int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s, ok := status[r.URL.Path]; ok {
				w.WriteHeader(s)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()

	for _, c := range []struct {
		name string
		url  string
		up   bool
	}{
		{"both answer 200", serve(nil), true},
		{"the gate refuses both", serve(map[string]int{"/idp/.well-known/openid-configuration": 401, "/idp/jwks": 401}), false},
		{"only the key set fails", serve(map[string]int{"/idp/jwks": 500}), false},
		{"a redirect is no answer", serve(map[string]int{"/idp/jwks": 302}), false},
		{"nothing listens", closedURL, false},
		{"no address yet", "", false},
		{"an address that is no URL", "http://[::1", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := c.url
			err := httpapi.AnonymousSurfaceCheck(func() string { return u })(context.Background())
			if (err == nil) != c.up {
				t.Fatalf("up=%v err=%v", c.up, err)
			}
		})
	}
}

// StaticCacheControlTest and IdpPackagedSurfaceIT: the page revalidates, only
// content-hashed files are immutable, and protocol paths are never the page.
func TestAuthflowStaticSurface(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.Handler.WebUIFS = fstest.MapFS{
		"index.html":          &fstest.MapFile{Data: []byte(`<html><base href="/idp/">idp-spa</html>`)},
		"main-4RS6EA47.js":    &fstest.MapFile{Data: []byte("1")},
		"chunk-ABCDEFGH.js":   &fstest.MapFile{Data: []byte("2")},
		"chunk-abcdef12.js":   &fstest.MapFile{Data: []byte("3")},
		"styles-12345678.css": &fstest.MapFile{Data: []byte("4")},
		"media/logo.svg":      &fstest.MapFile{Data: []byte("<svg/>")},
		"app-settings.json":   &fstest.MapFile{Data: []byte("{}")},
	}
	srv := httptest.NewServer(env.Handler.Build())
	t.Cleanup(srv.Close)
	get := func(method, p string) authflowResp {
		req, _ := http.NewRequest(method, srv.URL+p, nil)
		return authflowSend(t, req)
	}
	for _, c := range []struct {
		path, cc string
	}{
		{"/idp/main-4RS6EA47.js", "public, immutable, max-age=86400"},
		{"/idp/styles-12345678.css", "public, immutable, max-age=86400"},
		{"/idp/chunk-ABCDEFGH.js", "public, immutable, max-age=86400"},
		{"/idp/chunk-abcdef12.js", "public, immutable, max-age=86400"},
		{"/idp/app-settings.json", "no-cache"},
		{"/idp/media/logo.svg", "no-cache"},
		{"/idp/", "no-cache"},
		{"/idp/account/passkeys", "no-cache"},
		{"/idp/tokens", "no-cache"},
		{"/idp/apis", "no-cache"},
	} {
		r := get(http.MethodGet, c.path)
		if r.Status != http.StatusOK || r.Header.Get("Cache-Control") != c.cc {
			t.Errorf("%s: %d %q", c.path, r.Status, r.Header.Get("Cache-Control"))
		}
	}
	if r := get(http.MethodGet, "/idp/deep/link"); !strings.Contains(string(r.Raw), `<base href="/idp/">`) {
		t.Errorf("a deep link is the client: %s", r.Raw)
	}
	for _, p := range []string{"/idp/api", "/idp/q", "/idp/jwks/x", "/idp/.well-known/x"} {
		if r := get(http.MethodGet, p); r.Status != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", p, r.Status)
		}
	}
	if r := get(http.MethodHead, "/idp/somewhere"); r.Status != http.StatusOK || len(r.Raw) != 0 {
		t.Errorf("HEAD deep link: %d %q", r.Status, r.Raw)
	}
	if r := get(http.MethodGet, "/idp"); r.Status != http.StatusMovedPermanently || r.Header.Get("Location") != "/idp/" {
		t.Errorf("/idp: %d %q", r.Status, r.Header.Get("Location"))
	}
	// The protocol answers are untouched by the static cache policy.
	if r := get(http.MethodGet, "/idp/jwks"); r.Header.Get("Cache-Control") == "no-cache" || r.Status != http.StatusOK {
		t.Errorf("/idp/jwks: %d %q", r.Status, r.Header.Get("Cache-Control"))
	}
}

func authflowB64(seg string) string {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return ""
	}
	return string(raw)
}
