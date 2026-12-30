package connect_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
)

type staticToken string

func (s staticToken) Token(context.Context) (string, error) { return string(s), nil }

func fakeArtifactsServer(t *testing.T, apkBytes, cliBytes []byte, cliVersion, cliSHA string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer sys-token" {
			t.Errorf("missing/wrong bearer on %s %s: %q", r.Method, r.URL.Path, got)
		}
		switch r.URL.Path {
		case "/artifacts/apk/qits-landing-kotlinapp/latest":
			w.Header().Set("Content-Type", "application/vnd.android.package-archive")
			w.Header().Set("Content-Length", strconv.Itoa(len(apkBytes)))
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(apkBytes)
			}
		case "/artifacts/api/repositories/daemons/daemons/qits-platform-access-cli/versions":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"versions": []map[string]any{
					{"version": cliVersion, "digest": "sha256:" + cliSHA},
					{"version": "2026.1.0", "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
				},
			})
		case "/artifacts/daemons/qits-platform-access-cli/" + cliVersion:
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(cliBytes)))
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(cliBytes)
			}
		default:
			t.Errorf("unexpected qits-artifacts request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func checkDownloadHeaders(t *testing.T, w *httptest.ResponseRecorder, wantDisposition, wantType string, wantLen int) {
	t.Helper()
	for k, want := range map[string]string{
		"Content-Disposition":    wantDisposition,
		"Cache-Control":          "no-store",
		"Referrer-Policy":        "no-referrer",
		"X-Content-Type-Options": "nosniff",
		"Content-Type":           wantType,
		"Content-Length":         strconv.Itoa(wantLen),
	} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
}

func TestPublicAndPrivateDownloadsStreamWithHeaders(t *testing.T) {
	apkBytes := bytes.Repeat([]byte("APK!"), 4096)
	cliBytes := bytes.Repeat([]byte("ELF!"), 2048)
	const sha = "a5d7dd70867a55a0ff5a50214d5688e5598b07268b2597a651dc7b1de1ba371e"
	srv, hits := fakeArtifactsServer(t, apkBytes, cliBytes, "2026.1230.1", sha)
	art := connect.NewArtifacts(srv.URL, staticToken("sys-token"), quiet())
	site := connect.NewSite(redeems(joined), art, quiet())
	pub := site.Public()

	// Public GET & HEAD APK
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := request(pub, method, "/connect/apk", "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s /connect/apk: status %d: %s", method, w.Code, w.Body.String())
		}
		checkDownloadHeaders(t, w, `attachment; filename="qits-landing-kotlinapp.apk"`, "application/vnd.android.package-archive", len(apkBytes))
		if method == http.MethodGet && !bytes.Equal(w.Body.Bytes(), apkBytes) {
			t.Errorf("GET /connect/apk body mismatch (%d bytes)", w.Body.Len())
		}
		if method == http.MethodHead && w.Body.Len() != 0 {
			t.Errorf("HEAD /connect/apk returned body of %d bytes", w.Body.Len())
		}
	}

	// Public GET & HEAD CLI (both default /connect/cli and explicit /connect/cli/linux-amd64)
	for _, path := range []string{"/connect/cli", "/connect/cli/linux-amd64"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			w := request(pub, method, path, "")
			if w.Code != http.StatusOK {
				t.Fatalf("%s %s: status %d: %s", method, path, w.Code, w.Body.String())
			}
			checkDownloadHeaders(t, w, `attachment; filename="qits"`, "application/octet-stream", len(cliBytes))
			if method == http.MethodGet && !bytes.Equal(w.Body.Bytes(), cliBytes) {
				t.Errorf("GET %s body mismatch (%d bytes)", path, w.Body.Len())
			}
			if method == http.MethodHead && w.Body.Len() != 0 {
				t.Errorf("HEAD %s returned body of %d bytes", path, w.Body.Len())
			}
		}
	}

	// Private handlers directly
	mux := http.NewServeMux()
	mux.HandleFunc("GET /idp/join/apk", site.APK)
	mux.HandleFunc("GET /idp/join/cli", site.CLI)
	mux.HandleFunc("GET /idp/join/cli/{platform}", site.CLIVariant)

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/idp/join/apk", nil))
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), apkBytes) {
		t.Fatalf("GET /idp/join/apk: %d (%d bytes)", w.Code, w.Body.Len())
	}
	checkDownloadHeaders(t, w, `attachment; filename="qits-landing-kotlinapp.apk"`, "application/vnd.android.package-archive", len(apkBytes))

	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/idp/join/cli/linux-amd64", nil))
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), cliBytes) {
		t.Fatalf("GET /idp/join/cli/linux-amd64: %d (%d bytes)", w.Code, w.Body.Len())
	}
	checkDownloadHeaders(t, w, `attachment; filename="qits"`, "application/octet-stream", len(cliBytes))

	// Allowlist rejection never touches qits-artifacts
	before := hits.Load()
	for _, bad := range []string{"/connect/cli/darwin-arm64", "/connect/cli/..", "/connect/cli/linux-amd64/extra", "/connect/apk/2026.1.0"} {
		if w := request(pub, http.MethodGet, bad, ""); w.Code != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", bad, w.Code)
		}
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/idp/join/cli/darwin-arm64", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("GET /idp/join/cli/darwin-arm64: status %d, want 404", w.Code)
	}
	if hits.Load() != before {
		t.Errorf("rejected paths made %d requests to qits-artifacts, want 0", hits.Load()-before)
	}
}

func TestDownloadConcurrencyLimitIsSeparateFromRedeem(t *testing.T) {
	inside, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inside <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/vnd.android.package-archive")
		_, _ = io.WriteString(w, "apk-bytes")
	}))
	t.Cleanup(srv.Close)

	art := connect.NewArtifacts(srv.URL, staticToken("sys-token"), quiet())
	pub := connect.NewSite(redeems(joined), art, quiet()).Public()

	done := make(chan int, 4)
	for range 4 {
		go func() {
			done <- request(pub, http.MethodGet, "/connect/apk", "").Code
		}()
		<-inside
	}

	// Fifth download is rejected with 503 + Retry-After: 5
	fifth := request(pub, http.MethodGet, "/connect/apk", "")
	if fifth.Code != http.StatusServiceUnavailable || fifth.Header().Get("Retry-After") != "5" {
		t.Errorf("fifth download: %d Retry-After=%q", fifth.Code, fifth.Header().Get("Retry-After"))
	}

	// Redeem and page are completely unaffected while all download slots are full
	if w := request(pub, http.MethodPost, "/connect/redeem", "{}"); w.Code != http.StatusCreated {
		t.Errorf("redeem while downloads saturated: %d %s", w.Code, w.Body.String())
	}
	if w := request(pub, http.MethodGet, "/connect/", ""); w.Code != http.StatusOK {
		t.Errorf("page while downloads saturated: %d", w.Code)
	}

	close(release)
	for range 4 {
		if code := <-done; code != http.StatusOK {
			t.Errorf("concurrent download finished with %d, want 200", code)
		}
	}
}

func TestDownloadsWhenArtifactsUnavailableOrMissing(t *testing.T) {
	// Upstream returning 500 -> 503 with Retry-After, redeem still works
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(down.Close)
	art := connect.NewArtifacts(down.URL, staticToken("sys-token"), quiet())
	pub := connect.NewSite(redeems(joined), art, quiet()).Public()

	for _, path := range []string{"/connect/apk", "/connect/cli"} {
		w := request(pub, http.MethodGet, path, "")
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "5" || !strings.Contains(w.Body.String(), "connect your device") {
			t.Errorf("GET %s when upstream 500: %d Retry-After=%q body=%q", path, w.Code, w.Header().Get("Retry-After"), w.Body.String())
		}
	}
	if w := request(pub, http.MethodPost, "/connect/redeem", "{}"); w.Code != http.StatusCreated {
		t.Errorf("redeem when artifacts down: %d", w.Code)
	}

	// Upstream returning 404 -> 404
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	t.Cleanup(empty.Close)
	pubEmpty := connect.NewSite(redeems(joined), connect.NewArtifacts(empty.URL, staticToken("sys-token"), quiet()), quiet()).Public()
	if w := request(pubEmpty, http.MethodGet, "/connect/apk", ""); w.Code != http.StatusNotFound {
		t.Errorf("GET /connect/apk when not published: %d, want 404", w.Code)
	}
}

func TestCLIInfoLookupAndResilience(t *testing.T) {
	const sha = "a5d7dd70867a55a0ff5a50214d5688e5598b07268b2597a651dc7b1de1ba371e"
	srv, _ := fakeArtifactsServer(t, []byte("apk"), []byte("cli"), "2026.1230.2", sha)
	art := connect.NewArtifacts(srv.URL, staticToken("sys-token"), quiet())

	info := art.CLIInfo(t.Context())
	if len(info) != 1 || info[0].Platform != "linux-amd64" || info[0].Version != "2026.1230.2" || info[0].SHA256 != sha {
		t.Fatalf("CLIInfo = %+v", info)
	}

	// Unreachable server -> nil, never errors
	srv.Close()
	if got := art.CLIInfo(t.Context()); len(got) != 0 {
		t.Errorf("CLIInfo after close = %+v, want empty", got)
	}

	// Disabled client -> nil
	if got := connect.NewArtifacts("", nil, quiet()).CLIInfo(t.Context()); len(got) != 0 {
		t.Errorf("CLIInfo disabled = %+v, want empty", got)
	}
}
