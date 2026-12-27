package httpapi

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-integrations-golib/apicall"
	"qits.wohlben.eu/qits-integrations-golib/health"
)

var (
	admLocalCfg  = config.Config{Domain: "localhost", SessionTTL: 12 * time.Hour}
	admPublicCfg = config.Config{Domain: "wohlben.eu", SessionTTL: 12 * time.Hour}
)

func TestAdmStrictCookieCount(t *testing.T) {
	for _, c := range []struct {
		headers []string
		name    string
		want    int
	}{
		{[]string{"qits-session=a"}, "", 0},
		{[]string{"qits-session=a"}, "qits-session", 1},
		{[]string{"QITS-SESSION=a"}, "qits-session", 1},
		{[]string{"x=1; qits-session =a"}, "qits-session", 1},
		{[]string{"x=1;\tqits-session\t=a"}, "qits-session", 1},
		{[]string{"x=1,qits-session=a"}, "qits-session", 1},
		{[]string{`"qits-session=a`}, "qits-session", 1},
		{[]string{"xqits-session=a"}, "qits-session", 0},
		{[]string{"qits-session"}, "qits-session", 0},
		{[]string{"qits-sessionx=a"}, "qits-session", 0},
		{[]string{"qits-session=a", "qits-session=b"}, "qits-session", 2},
		{[]string{"a=qits-session=b"}, "qits-session", 0},
	} {
		if got := StrictCookieCount(c.headers, c.name); got != c.want {
			t.Errorf("StrictCookieCount(%q, %q) = %d, want %d", c.headers, c.name, got, c.want)
		}
	}
}

func TestAdmStrictCookieValue(t *testing.T) {
	for _, c := range []struct {
		name         string
		headers      []string
		val          string
		present, dup bool
	}{
		{"missing", []string{"other=1"}, "", false, false},
		{"no header", nil, "", false, false},
		{"plain", []string{"a=1; qits-session=tok"}, "tok", true, false},
		{"no space", []string{"a=1;qits-session=tok"}, "tok", true, false},
		{"quoted", []string{`qits-session="tok"`}, "tok", true, false},
		{"duplicate", []string{"qits-session=a; qits-session=b"}, "", true, true},
		{"duplicate after comma", []string{"qits-session=a; x=1,qits-session=b"}, "", true, true},
		{"duplicate other case", []string{"qits-session=a; QITS-SESSION=b"}, "", true, true},
		{"only other case", []string{"QITS-SESSION=a"}, "", true, false},
		{"empty value", []string{"qits-session="}, "", true, false},
		{"backslash", []string{`qits-session=a\b`}, "", true, false},
		{"inner quote", []string{`qits-session=a"b`}, "", true, false},
		{"comma", []string{"qits-session=a,b"}, "", true, false},
		{"control", []string{"qits-session=a\x01b"}, "", true, false},
		{"delete char", []string{"qits-session=a\x7fb"}, "", true, false},
		{"space inside", []string{"qits-session=a b"}, "", true, false},
	} {
		val, present, dup := StrictCookieValue(c.headers, SessionCookieName)
		if val != c.val || present != c.present || dup != c.dup {
			t.Errorf("%s: got (%q, %v, %v), want (%q, %v, %v)", c.name, val, present, dup, c.val, c.present, c.dup)
		}
	}
}

func TestAdmIsSecureRequest(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if IsSecureRequest(r) {
		t.Error("plain request is not secure")
	}
	r.TLS = &tls.ConnectionState{}
	if !IsSecureRequest(r) {
		t.Error("TLS request is secure")
	}
	for xfp, want := range map[string]bool{"https": true, "HTTPS, http": true, " https ,x": true, "http": false, "http, https": false} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("X-Forwarded-Proto", xfp)
		if got := IsSecureRequest(r); got != want {
			t.Errorf("X-Forwarded-Proto %q: secure = %v, want %v", xfp, got, want)
		}
	}
}

func TestAdmCookieFormats(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{formatSessionCookie(admLocalCfg, "v", 60, false), "qits-session=v; Path=/; Max-Age=60; HttpOnly; SameSite=Lax"},
		{formatSessionCookie(admLocalCfg, "v", 60, true), "qits-session=v; Path=/; Max-Age=60; HttpOnly; SameSite=Lax; Secure"},
		{formatWideSessionClear(admPublicCfg, false), "qits-session=; Path=/; Domain=wohlben.eu; Max-Age=0; HttpOnly; SameSite=Lax"},
		{formatWideSessionClear(admPublicCfg, true), "qits-session=; Path=/; Domain=wohlben.eu; Max-Age=0; HttpOnly; SameSite=Lax; Secure"},
		{formatSessionCookie(admPublicCfg, "", 0, true), "qits-session=; Path=/; Domain=qits.wohlben.eu; Max-Age=0; HttpOnly; SameSite=Lax; Secure"},
		// __Host- requires Path=/, Secure and no Domain, whatever the request said.
		{formatDeviceCookie(admPublicCfg, "s", 10, false), "__Host-qits-device=s; Path=/; Max-Age=10; HttpOnly; SameSite=Lax; Secure"},
		{formatDeviceCookie(admPublicCfg, "s", -5, true), "__Host-qits-device=s; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure"},
		{formatDeviceCookie(admLocalCfg, "s", 10, false), "qits-device=s; Path=/idp/api/auth; Max-Age=10; HttpOnly; SameSite=Lax"},
		{formatDeviceCookie(admLocalCfg, "s", 10, true), "qits-device=s; Path=/idp/api/auth; Max-Age=10; HttpOnly; SameSite=Lax; Secure"},
		{formatLegacyDeviceClear(false), "qits-device=; Path=/idp/api/auth; Max-Age=0; HttpOnly; SameSite=Lax"},
		{formatLegacyDeviceClear(true), "qits-device=; Path=/idp/api/auth; Max-Age=0; HttpOnly; SameSite=Lax; Secure"},
		{formatChallengeCookie("ch", "x", 300, false), "ch=x; Path=/idp/api/auth; Max-Age=300; HttpOnly; SameSite=Lax"},
		{formatChallengeCookie("ch", "x", 300, true), "ch=x; Path=/idp/api/auth; Max-Age=300; HttpOnly; SameSite=Lax; Secure"},
		{deviceCookieName(admLocalCfg), LocalDeviceCookieName},
		{deviceCookieName(admPublicCfg), HostDeviceCookieName},
	} {
		if c.got != c.want {
			t.Errorf("got  %q\nwant %q", c.got, c.want)
		}
	}
}

func TestAdmCookieSetters(t *testing.T) {
	secure := httptest.NewRequest(http.MethodPost, "/", nil)
	secure.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	setSessionCookie(w, secure, admPublicCfg, "tok")
	clearSessionCookie(w, secure, admPublicCfg)
	setDeviceCookie(w, secure, admPublicCfg, "sec", time.Now().Add(time.Hour))
	setDeviceCookie(w, secure, admPublicCfg, "expired", time.Now().Add(-time.Hour))
	clearDeviceCookie(w, secure, admPublicCfg)
	got := w.Header().Values("Set-Cookie")
	want := []string{
		"qits-session=; Path=/; Domain=wohlben.eu; Max-Age=0; HttpOnly; SameSite=Lax; Secure", // wide clear, once
		"qits-session=tok; Path=/; Domain=qits.wohlben.eu; Max-Age=43200; HttpOnly; SameSite=Lax; Secure",
		"qits-session=; Path=/; Domain=qits.wohlben.eu; Max-Age=0; HttpOnly; SameSite=Lax; Secure",
		"", // device with ~3600s left, checked by prefix below
		"__Host-qits-device=expired; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure",
		"__Host-qits-device=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure",
	}
	if len(got) != len(want) {
		t.Fatalf("Set-Cookie = %v", got)
	}
	for i := range want {
		if want[i] == "" {
			if !strings.HasPrefix(got[i], "__Host-qits-device=sec; Path=/; Max-Age=35") {
				t.Errorf("device cookie = %q", got[i])
			}
			continue
		}
		if got[i] != want[i] {
			t.Errorf("Set-Cookie[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestAdmBrowserSsoHostsPagesAndReturnLocations(t *testing.T) {
	for _, c := range []struct {
		cfg  config.Config
		host string
		want bool
	}{
		{admLocalCfg, "", false},
		{admLocalCfg, "localhost:8080", true},
		{admLocalCfg, "QITS.localhost:8080", true},
		{admLocalCfg, "ci.qits.localhost:8080", true},
		{admLocalCfg, "public.qits.localhost:8080", false},
		{admLocalCfg, "-bad.qits.localhost:8080", false},
		{admLocalCfg, "evil.com", false},
		{admLocalCfg, "localhost:8080/x", false},
		{admLocalCfg, "user@localhost:8080", false},
		{admPublicCfg, "qits.wohlben.eu", true},
		{admPublicCfg, "CI.qits.wohlben.eu", true},
		{admPublicCfg, "public.qits.wohlben.eu", false},
		{admPublicCfg, "a.b.qits.wohlben.eu", false},
		{admPublicCfg, "qits.wohlben.eu.evil.com", false},
		{admPublicCfg, "wohlben.eu", false},
		{admPublicCfg, "ci.qits.wohlben.eu%2f", false},
	} {
		if got := BrowserSsoAllowedHost(c.cfg, c.host); got != c.want {
			t.Errorf("BrowserSsoAllowedHost(%s, %q) = %v, want %v", c.cfg.Domain, c.host, got, c.want)
		}
	}
	for _, c := range []struct {
		cfg    config.Config
		origin string
		want   bool
	}{
		{admLocalCfg, "http://localhost:8080", true},
		{admLocalCfg, "https://localhost:8080", false},
		{admPublicCfg, "https://ci.qits.wohlben.eu", true},
		{admPublicCfg, "HTTPS://ci.qits.wohlben.eu", true},
		{admPublicCfg, "http://ci.qits.wohlben.eu", false},
		{admPublicCfg, "", false},
	} {
		if got := BrowserSsoAllowedPage(c.cfg, c.origin); got != c.want {
			t.Errorf("BrowserSsoAllowedPage(%s, %q) = %v, want %v", c.cfg.Domain, c.origin, got, c.want)
		}
	}
	for _, c := range []struct {
		cfg              config.Config
		host, path, want string
	}{
		{admPublicCfg, "CI.qits.wohlben.eu", "/runs?x=1", "https://ci.qits.wohlben.eu/runs?x=1"},
		{admPublicCfg, "evil.com", "/x", "https://qits.wohlben.eu/x"},
		{admPublicCfg, "", "", "https://qits.wohlben.eu/"},
		{admPublicCfg, "ci.qits.wohlben.eu", "relative", "https://ci.qits.wohlben.eu/"},
		{admPublicCfg, "ci.qits.wohlben.eu", "//evil.com", "https://ci.qits.wohlben.eu/"},
		{admPublicCfg, "ci.qits.wohlben.eu", `/\evil.com`, "https://ci.qits.wohlben.eu/"},
		{admPublicCfg, "ci.qits.wohlben.eu", "/a\nb", "https://ci.qits.wohlben.eu/"},
		{admPublicCfg, "ci.qits.wohlben.eu", "/a\x7f", "https://ci.qits.wohlben.eu/"},
		{admPublicCfg, "ci.qits.wohlben.eu", `/a\b`, "https://ci.qits.wohlben.eu/"},
		{admLocalCfg, " ci.qits.localhost:8080 ", "/p", "http://ci.qits.localhost:8080/p"},
		{admLocalCfg, "nope", "/p", "http://localhost:8080/p"},
	} {
		if got := BrowserSsoReturnLocation(c.cfg, c.host, c.path); got != c.want {
			t.Errorf("BrowserSsoReturnLocation(%q, %q) = %q, want %q", c.host, c.path, got, c.want)
		}
	}
}

func TestAdmExtractRequestPageOrigin(t *testing.T) {
	for _, c := range []struct{ origin, referer, want string }{
		{"", "", ""},
		{" https://a.example ", "https://b.example/x", "https://a.example"},
		{"", "HTTPS://ci.qits.wohlben.eu/page?q=1", "https://ci.qits.wohlben.eu"},
		{"", "/relative/only", "invalid:"},
		{"", "://bad", "invalid:"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.referer != "" {
			r.Header.Set("Referer", c.referer)
		}
		if got := extractRequestPageOrigin(r); got != c.want {
			t.Errorf("origin %q referer %q: got %q, want %q", c.origin, c.referer, got, c.want)
		}
	}
}

func TestAdmBrowserOriginGate(t *testing.T) {
	var seenOrigin string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenOrigin = r.Header.Get("Origin")
		w.WriteHeader(http.StatusTeapot)
	})
	gate := BrowserOriginGate(admPublicCfg, next)
	for _, c := range []struct {
		name, method, cookie, auth, origin, referer string
		want                                        int
		passedOrigin                                string
	}{
		{"cookie from platform page", http.MethodPost, "qits-session=x", "", "https://ci.qits.wohlben.eu", "", http.StatusTeapot, "https://ci.qits.wohlben.eu"},
		{"cookie with no page", http.MethodDelete, "qits-session=x", "", "", "", http.StatusForbidden, ""},
		{"cookie from loopback", http.MethodPut, "__Host-qits-device=x", "", "http://localhost:3000", "", http.StatusForbidden, ""},
		{"cookie with a bad referer", http.MethodPatch, "qits-session=x", "", "", "not a url", http.StatusForbidden, ""},
		{"bearer from anywhere", http.MethodPost, "", "Bearer x", "https://evil.example", "", http.StatusTeapot, ""},
		{"no credentials, no page", http.MethodPost, "", "", "", "", http.StatusTeapot, ""},
		{"no credentials, loopback", http.MethodPost, "", "", "http://127.0.0.1:9999", "", http.StatusTeapot, "http://127.0.0.1:9999"},
		{"no credentials, evil page", http.MethodPost, "", "", "https://evil.example", "", http.StatusForbidden, ""},
		{"read with cookie from evil page", http.MethodGet, "qits-session=x", "", "https://evil.example", "", http.StatusTeapot, ""},
	} {
		seenOrigin = "unset"
		r := httptest.NewRequest(c.method, "/idp/api/x", nil)
		if c.cookie != "" {
			r.Header.Set("Cookie", c.cookie)
		}
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.referer != "" {
			r.Header.Set("Referer", c.referer)
		}
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: status %d, want %d", c.name, w.Code, c.want)
			continue
		}
		if c.want == http.StatusForbidden {
			if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"access_denied"`) {
				t.Errorf("%s: refusal = %q %q", c.name, w.Header().Get("Cache-Control"), w.Body.String())
			}
			continue
		}
		if seenOrigin != c.passedOrigin {
			t.Errorf("%s: next saw Origin %q, want %q", c.name, seenOrigin, c.passedOrigin)
		}
	}
}

func TestAdmCookieAndRouteGuardsOnALocalInstall(t *testing.T) {
	h := CookieAndRouteGuards(admLocalCfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest(http.MethodGet, "/idp/jwks", nil)
	r.Header.Set("Cookie", "qits-device=x")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("a local install reads qits-device and never clears it: %d %v", w.Code, w.Header().Values("Set-Cookie"))
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/idp/q/webauthn", nil))
	if w.Code != http.StatusNotFound || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("webauthn route: %d %q", w.Code, w.Header().Get("Cache-Control"))
	}
}

func TestAdmParseAuthorizationHeaders(t *testing.T) {
	b64 := func(s string) string { return "Basic " + encodeStd(s) }
	for _, c := range []struct {
		auth        string
		id, sec     string
		present, ok bool
	}{
		{"", "", "", false, false},
		{"Bearer x", "", "", false, false},
		{"Basi", "", "", false, false},
		{b64("id:sec"), "id", "sec", true, true},
		{"basic " + encodeStd("id:"), "id", "", true, true},
		{b64("id:sec:with:colons"), "id", "sec:with:colons", true, true},
		{b64("nocolon"), "", "", true, false},
		{b64(":sec"), "", "", true, false},
		{"Basic !!!", "", "", true, false},
	} {
		id, sec, present, ok := parseBasicHeader(c.auth)
		if id != c.id || sec != c.sec || present != c.present || ok != c.ok {
			t.Errorf("parseBasicHeader(%q) = (%q, %q, %v, %v)", c.auth, id, sec, present, ok)
		}
	}
	for auth, want := range map[string]string{"Bearer abc": "abc", "bearer  abc ": "abc", "Bearer ": "", "Bearer": "", "Basic abc": ""} {
		tok, ok := parseBearerHeader(auth)
		if tok != want || ok != (want != "") {
			t.Errorf("parseBearerHeader(%q) = (%q, %v)", auth, tok, ok)
		}
	}
}

func encodeStd(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestAdmClaimStringSlice(t *testing.T) {
	if got := claimStringSlice([]string{"a"}); len(got) != 1 || got[0] != "a" {
		t.Errorf("[]string: %v", got)
	}
	if got := claimStringSlice([]any{"a", 1, "b"}); len(got) != 2 || got[1] != "b" {
		t.Errorf("[]any: %v", got)
	}
	if got := claimStringSlice("a"); got != nil {
		t.Errorf("string: %v", got)
	}
	if containsStr(nil, "a") || !containsStr([]string{"x", "a"}, "a") {
		t.Error("containsStr")
	}
}

func TestAdmWriteErrorShapes(t *testing.T) {
	for _, c := range []struct {
		err       error
		status    int
		code      string
		challenge bool
	}{
		{idpcrypto.InvalidClient("x"), http.StatusUnauthorized, "invalid_client", true},
		{idpcrypto.InvalidToken("x"), http.StatusUnauthorized, "invalid_token", true},
		{idpcrypto.AccessDenied("x"), http.StatusForbidden, "access_denied", false},
		{idpcrypto.AuthInvalidCredentials("x"), http.StatusUnauthorized, "invalid_credentials", false},
		{errors.Join(errors.New("wrapped"), idpcrypto.Conflict("x")), http.StatusConflict, "conflict", false},
		{errors.New("boom"), http.StatusInternalServerError, "server_error", false},
	} {
		w := httptest.NewRecorder()
		(&Handler{}).writeError(w, httptest.NewRequest(http.MethodGet, "/", nil), c.err)
		if w.Code != c.status || !strings.Contains(w.Body.String(), `"error":"`+c.code+`"`) {
			t.Errorf("%v: %d %s", c.err, w.Code, w.Body.String())
		}
		if (w.Header().Get("WWW-Authenticate") == BasicRealm) != c.challenge {
			t.Errorf("%v: WWW-Authenticate = %q", c.err, w.Header().Get("WWW-Authenticate"))
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
			t.Errorf("%v: caching headers %v", c.err, w.Header())
		}
		if strings.Contains(w.Body.String(), "boom") {
			t.Error("a server error leaks its cause")
		}
	}
}

func TestAdmReadBody(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Body = nil
	if b, err := readBody(r); b != nil || err != nil {
		t.Errorf("nil body: %q %v", b, err)
	}
	big := strings.Repeat("a", MaxBodyBytes+10)
	b, err := readBody(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(big)))
	if err != nil || len(b) != MaxBodyBytes {
		t.Errorf("body is capped at MaxBodyBytes: %d %v", len(b), err)
	}
	r = httptest.NewRequest(http.MethodPost, "/", nil)
	r.Body = io.NopCloser(admErrReader{})
	if _, err := readBody(r); err == nil {
		t.Error("a failing body read is an error")
	}
	// Every operation that reads a body answers 400 on a broken one.
	h := &Handler{}
	mux := http.NewServeMux()
	apigen.RegisterIdpSessionsController(mux, h, apicall.Open, h.failed, wire)
	apigen.RegisterIdpClientsController(mux, h, apicall.Open, h.failed, wire)
	apigen.RegisterIdpTokensController(mux, h, apicall.Open, h.failed, wire)
	apigen.RegisterIdpServiceClientsController(mux, h, apicall.Open, h.failed, wire)
	apigen.RegisterIdpGcController(mux, h, apicall.Open, h.failed, wire)
	for _, op := range []struct{ method, path string }{
		{"POST", "/idp/api/sessions/introspect"}, {"POST", "/idp/api/clients"}, {"PUT", "/idp/api/clients/x/git-refs"},
		{"POST", "/idp/api/tokens"}, {"POST", "/idp/api/tokens/introspect"}, {"PUT", "/idp/api/tokens/00000000-0000-4000-8000-000000000001/git-refs"},
		{"POST", "/idp/api/service-clients"}, {"POST", "/idp/api/gc/service-clients"},
	} {
		r := httptest.NewRequest(op.method, op.path, nil)
		r.Body = io.NopCloser(admErrReader{})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid request body") || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %s", op.path, w.Code, w.Body.String())
		}
	}
}

// An error the operation has no answer for is the 500, and says nothing of its cause.
func TestARefusalTheDocumentLacksIsA500(t *testing.T) {
	a, err := refuse(&Handler{}, context.Background(), idpcrypto.Conflict("secret"), refusals[apigen.ListUsersAnswer]{500: apigen.ListUsers500})
	want := noStore(apigen.ListUsers500(apigen.OAuthError{Error: "server_error", ErrorDescription: "internal server error"}))
	if err != nil || !reflect.DeepEqual(a, want) {
		t.Errorf("%+v, %v", a, err)
	}
}

// Every operation has a caller or is open.
func TestEveryOperationHasItsCaller(t *testing.T) {
	for op := range callers {
		if open[op] {
			t.Errorf("%s has a caller and is open", op.ID)
		}
	}
	h := &Handler{}
	h.RegisterDocumented(http.NewServeMux()) // panics for one with neither
}

type admErrReader struct{}

func (admErrReader) Read([]byte) (int, error) { return 0, errors.New("broken body") }

func TestAdmToViewsAndNonNilMap(t *testing.T) {
	if m := nonNilMap(nil); m == nil || len(m) != 0 {
		t.Error("nonNilMap(nil) must be an empty map")
	}
	if m := nonNilMap(map[string]string{"a": "b"}); m["a"] != "b" {
		t.Error("nonNilMap keeps a map")
	}
}

func TestAdmIsAngularHashedAsset(t *testing.T) {
	for p, want := range map[string]bool{
		"main-4RS6EA47.js":          true,
		"chunk-BGGFNCSK.js":         true, // no digit
		"chunk-rATb-ogR.js":         true,
		"chunk-Csg_U0p3.js":         true,
		"main.js":                   false,
		"chunk-12345678.css":        true,
		"chunk-short.js":            false,
		"assets/chunk-BGGFNCSK.js":  false,
		"media/font-4RS6EA47.woff2": true,
		"media/font-ABCDEFGH.woff2": false, // no digit
		"app-settings.json":         false,
		"app-settings.js":           false,
	} {
		if got := isAngularHashedAsset(p); got != want {
			t.Errorf("isAngularHashedAsset(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestAdmSPAHandlerEdges(t *testing.T) {
	spa := newSPAHandler(fstest.MapFS{
		"index.html":     &fstest.MapFile{Data: []byte("<html>spa</html>")},
		"assets/app.css": &fstest.MapFile{Data: []byte("body{}")},
	})
	serve := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		spa.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	if w := serve(http.MethodPost, "/idp/login"); w.Code != http.StatusNotFound {
		t.Errorf("POST to the SPA: %d", w.Code)
	}
	if w := serve(http.MethodHead, "/idp/login"); w.Code != http.StatusOK || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("HEAD deep link: %d %q %q", w.Code, w.Body.String(), w.Header().Get("Cache-Control"))
	}
	// A directory is no file: the deep-link fallback answers.
	if w := serve(http.MethodGet, "/idp/assets"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "spa") {
		t.Errorf("directory: %d %q", w.Code, w.Body.String())
	}
	if w := serve(http.MethodGet, "/idp/assets/app.css"); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("nested asset: %d %q", w.Code, w.Header().Get("Cache-Control"))
	}
	// Segment match, not prefix match: /idp/apix is no protocol prefix.
	if w := serve(http.MethodGet, "/idp/apix"); w.Code != http.StatusOK {
		t.Errorf("/idp/apix: %d", w.Code)
	}
	if w := serve(http.MethodGet, "/idp/./api/x"); w.Code != http.StatusNotFound {
		t.Errorf("cleaned protocol path: %d", w.Code)
	}
	noIndex := newSPAHandler(fstest.MapFS{})
	w := httptest.NewRecorder()
	noIndex.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/idp/login", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("no index.html: %d", w.Code)
	}
}

func TestAdmBuildServesWebUIFromDiskHealthAndOpenAPI(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>disk</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	var well health.Registry
	well.AddReadiness("well", func(context.Context) error { return nil })
	h := &Handler{Cfg: config.Config{Domain: "localhost", WebUIDir: dir}, WellProbes: &well}
	srv := httptest.NewServer(h.Build())
	defer srv.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) (*http.Response, string) {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	if resp, body := get("/idp/login"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "disk") {
		t.Errorf("web UI from disk: %d %q", resp.StatusCode, body)
	}
	if resp, _ := get("/idp"); resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "/idp/" {
		t.Errorf("/idp: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, body := get("/idp/q/health/well"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "well") {
		t.Errorf("well probe: %d %q", resp.StatusCode, body)
	}
	if resp, _ := get("/idp/q/openapi"); resp.StatusCode != http.StatusOK {
		t.Errorf("openapi: %d", resp.StatusCode)
	}

	// A WebUIDir that is not a directory serves no SPA.
	file := filepath.Join(dir, "index.html")
	h2 := &Handler{Cfg: config.Config{Domain: "localhost", WebUIDir: file}}
	srv2 := httptest.NewServer(h2.Build())
	defer srv2.Close()
	resp, err := http.Get(srv2.URL + "/idp/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("no SPA: %d", resp.StatusCode)
	}
}

func TestAdmAnonymousSurfaceCheck(t *testing.T) {
	ctx := context.Background()
	if err := AnonymousSurfaceCheck(func() string { return "" })(ctx); err == nil {
		t.Error("an unready listener is not ready")
	}
	statuses := map[string]int{"/idp/.well-known/openid-configuration": http.StatusOK, "/idp/jwks": http.StatusOK}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statuses[r.URL.Path])
	}))
	defer srv.Close()
	check := AnonymousSurfaceCheck(func() string { return srv.URL + "/" })
	if err := check(ctx); err != nil {
		t.Errorf("both 200: %v", err)
	}
	statuses["/idp/jwks"] = http.StatusFound
	if err := check(ctx); err == nil || !strings.Contains(err.Error(), "/idp/jwks answered HTTP 302") {
		t.Errorf("a redirect is not ready: %v", err)
	}
	if err := AnonymousSurfaceCheck(func() string { return "http://[::1" })(ctx); err == nil {
		t.Error("a malformed base is not ready")
	}
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	if err := AnonymousSurfaceCheck(func() string { return deadURL })(ctx); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Errorf("a closed listener is unreachable: %v", err)
	}
}

func TestGuardClearsWideSessionCookieOnDuplicate(t *testing.T) {
	h := CookieAndRouteGuards(admPublicCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	wide := "qits-session=; Path=/; Domain=wohlben.eu; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
	for _, c := range []struct {
		cookie string
		want   int
	}{
		{"qits-session=a; qits-session=b", 1},
		{"qits-session=a", 0},
		{"", 0},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		if c.cookie != "" {
			req.Header.Set("Cookie", c.cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		n := 0
		for _, l := range w.Header().Values("Set-Cookie") {
			if l == wide {
				n++
			}
		}
		if n != c.want {
			t.Errorf("Cookie %q: wide clears = %d, want %d", c.cookie, n, c.want)
		}
	}
}

func TestLocalSessionCookieHasNoDomainAndNoWideClear(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	w := httptest.NewRecorder()
	setSessionCookie(w, req, admLocalCfg, "tok")
	clearSessionCookie(w, req, admLocalCfg)
	got := w.Header().Values("Set-Cookie")
	if len(got) != 2 {
		t.Fatalf("lines = %v", got)
	}
	for _, l := range got {
		if strings.Contains(l, "Domain") {
			t.Errorf("local line carries a Domain: %q", l)
		}
	}
	h := CookieAndRouteGuards(admLocalCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cookie", "qits-session=a; qits-session=b")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if l := w.Header().Values("Set-Cookie"); len(l) != 0 {
		t.Errorf("local guard emitted %v", l)
	}
}
