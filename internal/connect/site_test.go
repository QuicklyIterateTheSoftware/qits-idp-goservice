package connect_test

import (
	"context"
	"encoding/json"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"qits.wohlben.eu/qits-idp-goservice/docs"
	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
)

// redeems is a Redeemer.
type redeems func(apigen.JoinRequest) (apigen.JoinAnswer, error)

func (f redeems) Redeem(_ context.Context, req apigen.JoinRequest) (apigen.JoinAnswer, error) {
	return f(req)
}

func joined(apigen.JoinRequest) (apigen.JoinAnswer, error) {
	return apigen.JoinAnswer{Next: apigen.NextStep{Step: apigen.NextStepStepSignIn}}, nil
}

func request(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/", strings.NewReader(body))
	// As the ingress sends it: the path as it stands in the request line.
	target, query, _ := strings.Cut(path, "?")
	r.URL.Path, r.URL.RawQuery, r.RequestURI = target, query, path
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Criterion 8: the page and the redeem are all that the public handler answers.
func TestThePublicSideAnswersThePageAndTheRedeemOnly(t *testing.T) {
	var redeemed int
	h := connect.NewSite(redeems(func(r apigen.JoinRequest) (apigen.JoinAnswer, error) { redeemed++; return joined(r) }), "https://p.example.test", quiet()).Public()

	paths := []string{"/", "", "/idp", "/idp/", "/idp/login", "/idp/register", "/idp/join/", "/idp/join/redeem", "/idp/jwks", "/idp/token",
		"/idp/authorize", "/idp/connect/cli", "/.well-known/openid-configuration", "/idp/.well-known/openid-configuration", "/idp/q/health/ready",
		"/q/health/live", "/idp/api/users", "/connect/../idp/", "/connect/../idp/api/users", "/connect/..", "/connect//", "//connect/", "/connect//redeem",
		"/connect/redeem/", "/connect/./redeem", "/connect/%72edeem", "/connect%2Fredeem", "/connect/..%2fidp", "/connect/idp/api/users", "/connect/index.html",
		"/connect/cli", "/Connect/", "/CONNECT/redeem", "/connect;a/", "/connect/ ", "/connect/redeem\x00", "/connectx", "/connect.", "/artifacts/public/cli"}
	var doc struct {
		Paths map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(docs.OpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Paths) < 30 {
		t.Fatalf("only %d paths in the document", len(doc.Paths))
	}
	for p := range doc.Paths {
		p = regexp.MustCompile(`\{[^}]*\}`).ReplaceAllString(p, "x")
		paths = append(paths, p, "/connect"+p)
	}
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE", "PROPFIND"} {
		for _, p := range paths {
			if w := request(h, method, p, "{}"); w.Code != http.StatusNotFound || w.Body.Len() != 0 {
				t.Errorf("%s %q: %d %q, want an empty 404", method, p, w.Code, w.Body)
			}
		}
		want := map[string]int{"/connect": 405, "/connect/": 405, "/connect/redeem": 405}
		switch method {
		case "GET", "HEAD":
			want["/connect"], want["/connect/"] = 308, 200
		case "POST":
			want["/connect/redeem"] = 201
		case "OPTIONS":
			want["/connect/redeem"] = 204
		}
		for p, status := range want {
			if w := request(h, method, p, "{}"); w.Code != status {
				t.Errorf("%s %s: %d, want %d", method, p, w.Code, status)
			}
		}
	}
	if redeemed != 1 {
		t.Errorf("%d redeems, want the one", redeemed)
	}
	if to := request(h, "GET", "/connect?k=1", "").Header().Get("Location"); to != "/connect/?k=1" {
		t.Errorf("Location %q", to)
	}
}

func TestTheHeadersOfThePublicSide(t *testing.T) {
	site := connect.NewSite(redeems(joined), "", quiet())
	for path, method := range map[string]string{"/connect/": "GET", "/connect/redeem": "POST", "/nope": "GET"} {
		w := request(site.Public(), method, path, "{}")
		for k, v := range map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"} {
			if w.Header().Get(k) != v {
				t.Errorf("%s: %s is %q", path, k, w.Header().Get(k))
			}
		}
		if len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: %v", path, w.Header())
		}
	}
	// The private side answers its own origin alone.
	w := httptest.NewRecorder()
	site.Redeem(w, httptest.NewRequest("POST", "/idp/join/redeem", strings.NewReader("{}")))
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("the private redeem allows other origins")
	}
}

func TestWhatARedeemMayCarry(t *testing.T) {
	h := connect.NewSite(redeems(joined), "", quiet()).Public()
	for body, want := range map[string]int{`{`: 400, ``: 400, `[]`: 400, `{"token":7}`: 400, `{"token":"` + strings.Repeat("a", 5000) + `"}`: 413, `{}`: 201} {
		if w := request(h, "POST", "/connect/redeem", body); w.Code != want {
			t.Errorf("%.20s: %d, want %d", body, w.Code, want)
		}
	}
	r := httptest.NewRequest("POST", "/connect/redeem", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "text/plain") // what a page elsewhere may send without asking
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Errorf("text/plain: %d", w.Code)
	}
}

// A flood of wrong tokens gets 429; a right token never does.
func TestWrongTokensAreLimitedAndRightOnesAreNot(t *testing.T) {
	b := newBench(t)
	h := connect.NewSite(b.join, "", quiet()).Public()
	body := func(token string) string {
		raw, _ := json.Marshal(ask(token, wgKey()))
		return string(raw)
	}
	m := b.invitation()
	seen := map[int]int{}
	for range 60 {
		seen[request(h, "POST", "/connect/redeem", body(m.Token+"x")).Code]++
	}
	if seen[403] < 20 || seen[429] == 0 || len(seen) != 2 {
		t.Errorf("answers %v", seen)
	}
	if w := request(h, "POST", "/connect/redeem", body(m.Token)); w.Code != 201 {
		t.Errorf("the right token: %d %s", w.Code, w.Body)
	}
}

func TestFourJoinsAtATime(t *testing.T) {
	inside, leave := make(chan struct{}), make(chan struct{})
	h := connect.NewSite(redeems(func(r apigen.JoinRequest) (apigen.JoinAnswer, error) { inside <- struct{}{}; <-leave; return joined(r) }), "", quiet()).Public()
	done := make(chan int)
	for range 4 {
		go func() { done <- request(h, "POST", "/connect/redeem", "{}").Code }()
		<-inside
	}
	if w := request(h, "POST", "/connect/redeem", "{}"); w.Code != 503 || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "try-again") {
		t.Errorf("the fifth: %d %s", w.Code, w.Body)
	}
	if w := request(h, "GET", "/connect/", ""); w.Code != 200 {
		t.Errorf("the page meanwhile: %d", w.Code)
	}
	close(leave)
	for range 4 {
		if c := <-done; c != 201 {
			t.Errorf("one of the four: %d", c)
		}
	}
}

func TestAPanicIsAnAnswer(t *testing.T) {
	h := connect.NewSite(redeems(func(apigen.JoinRequest) (apigen.JoinAnswer, error) { panic("the secret") }), "", quiet()).Public()
	if w := request(h, "POST", "/connect/redeem", "{}"); w.Code != 503 || strings.Contains(w.Body.String(), "secret") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// The public handler cannot reach the sign-in service, and only door.go talks to the ingress.
func TestThePublicSideKnowsNothingOfTheIdp(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 6 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range parsed.Imports {
			path, _ := strconv.Unquote(i.Path.Value)
			if strings.HasSuffix(path, "/internal/httpapi") || strings.HasSuffix(path, "/internal/webauthn") {
				t.Errorf("%s imports %s", f, path)
			}
			if strings.HasSuffix(path, "/publicclaim") && f != "door.go" {
				t.Errorf("%s imports publicclaim", f)
			}
		}
	}
	// No other package opens a way in from the internet.
	err = filepath.WalkDir("../..", func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err == nil && strings.Contains(string(raw), "golib/publicclaim\"") && filepath.Base(path) != "door.go" {
			t.Errorf("%s uses publicclaim", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// What the deployer is told to open is the one path that this package answers, with a key, and only on
// demand. The file comes last (part B of qits-5479): without it nothing is public.
func TestTheDeclaredPathIsTheOneServed(t *testing.T) {
	raw, err := os.ReadFile("../../.config/qits/endpoints.yml")
	if os.IsNotExist(err) {
		t.Skip("nothing is declared public")
	}
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]any
	if err := yaml.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(file)
	const want = `{"endpoints":[{"access":"key","https":"` + connect.PublicPrefix + `","on_demand":true}],"issuer":true,"version":1}`
	if string(got) != want {
		t.Errorf("endpoints.yml is %s, want %s", got, want)
	}
}

// ---- the page

func page(t *testing.T, downloads string) (html, script string) {
	t.Helper()
	html = request(connect.NewSite(redeems(joined), downloads, quiet()).Public(), "GET", "/connect/", "").Body.String()
	i, j := strings.LastIndex(html, "<script>"), strings.LastIndex(html, "</script>")
	if i < 0 || j < i {
		t.Fatal("the page has no script")
	}
	return html, html[i:j]
}

func TestThePageNeverSendsThePrivateKey(t *testing.T) {
	html, script := page(t, "https://p.example.test")
	if n := strings.Count(html, "fetch("); n != 1 {
		t.Errorf("the page calls fetch %d times, want once", n)
	}
	for _, banned := range []string{"XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource", "localStorage", "sessionStorage", "indexedDB",
		"document.cookie", "postMessage", "window.open", "importScripts", "new Image", ".submit(", "action=", "<img", "<iframe", "<link", "src=\"http",
		"Worker(", "innerHTML", "<script src", "@import", "url(http"} {
		if strings.Contains(html, banned) {
			t.Errorf("the page uses %q", banned)
		}
	}
	call := regexp.MustCompile(`(?s)var body = (JSON\.stringify\(\{[^}]*\}\));\s*return fetch\(withKey\("redeem", key\), \{(.*?)\}\)`).FindStringSubmatch(script)
	if call == nil {
		t.Fatal("the redeem's fetch is not where the test expects it")
	}
	if call[1] != "JSON.stringify({ token: token, publicKey: keys.publicKey, name: name })" || !strings.Contains(call[2], `credentials: "omit"`) {
		t.Errorf("the request is %s", call[0])
	}
	allowed := []string{"privateKey", "keys.privateKey", "shown.privateKey", "pair.privateKey"}
	for _, use := range regexp.MustCompile(`[A-Za-z_.]*privateKey[A-Za-z_]*`).FindAllString(script, -1) {
		if !slices.Contains(allowed, use) {
			t.Errorf("the private key is used as %q", use)
		}
	}
}

// A lost answer is asked for again with the same key pair: the token is bound to it.
func TestThePageKeepsItsKeyPair(t *testing.T) {
	_, script := page(t, "")
	if strings.Count(script, "makeKeys()") != 2 || !strings.Contains(script, `if (pair && pair.token === token) { return Promise.resolve(pair.keys); }`) {
		t.Error("makeKeys is used outside keysFor")
	}
}

func TestThePageTakesTheTokenOutOfTheAddress(t *testing.T) {
	_, script := page(t, "")
	if !strings.Contains(script, `history.replaceState(null, "", location.pathname);`) {
		t.Error("the token stays in the address bar")
	}
}

func TestTheDownloadsAreOnThePublicHost(t *testing.T) {
	html, script := page(t, "https://p.example.test:8443")
	if !strings.Contains(html, `<script id="cfg" type="application/json">{"downloads":"https://p.example.test:8443"}</script>`) {
		t.Error("the page does not name the public host")
	}
	for _, want := range []string{`withKey(cfg.downloads + "/artifacts/public/cli/qits/latest", key)`, `withKey(cfg.downloads + "/artifacts/public/companion/latest", key)`,
		`if (!cfg.downloads) { return; }`} {
		if !strings.Contains(script, want) {
			t.Errorf("the script lacks %s", want)
		}
	}
	if html, _ := page(t, ""); !strings.Contains(html, `{"downloads":""}`) || strings.Contains(html, "{{") {
		t.Error("the page without a public host")
	}
}
