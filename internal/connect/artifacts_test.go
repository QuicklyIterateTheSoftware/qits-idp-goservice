package connect_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

func sha256Of(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func fakeArtifactsServer(t *testing.T, apkBytes, cliBytes []byte, cliVersion, cliSHA string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	apkSHA := sha256Of(apkBytes)
	apkETag := `"` + apkSHA + `"`
	const segSize = 4096
	var segments []connect.APKSegment
	for off := 0; off < len(apkBytes); off += segSize {
		end := min(off+segSize, len(apkBytes))
		segments = append(segments, connect.APKSegment{
			Index:  len(segments),
			Offset: int64(off),
			Length: int64(end - off),
			SHA256: sha256Of(apkBytes[off:end]),
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer sys-token" {
			t.Errorf("missing/wrong bearer on %s %s: %q", r.Method, r.URL.Path, got)
		}
		switch r.URL.Path {
		case "/artifacts/apk/qits-landing-kotlinapp/latest.json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":        "qits-landing-kotlinapp",
				"version":     "2027.101.175136",
				"sha256":      apkSHA,
				"sizeBytes":   len(apkBytes),
				"segmentSize": segSize,
				"segments":    segments,
			})
		case "/artifacts/apk/qits-landing-kotlinapp/latest":
			w.Header().Set("Content-Type", "application/vnd.android.package-archive")
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("ETag", apkETag)
			rangeHdr := r.Header.Get("Range")
			ifRange := r.Header.Get("If-Range")
			if rangeHdr != "" && (ifRange == "" || ifRange == apkETag) {
				spec, ok := strings.CutPrefix(rangeHdr, "bytes=")
				if ok {
					startStr, endStr, hasDash := strings.Cut(spec, "-")
					if hasDash {
						start, err1 := strconv.Atoi(startStr)
						end := len(apkBytes) - 1
						var err2 error
						if endStr != "" {
							end, err2 = strconv.Atoi(endStr)
						}
						if err1 == nil && err2 == nil {
							if start >= len(apkBytes) {
								w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(apkBytes)))
								w.Header().Set("Content-Length", "0")
								w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
								return
							}
							if end >= len(apkBytes) {
								end = len(apkBytes) - 1
							}
							chunk := apkBytes[start : end+1]
							w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(apkBytes)))
							w.Header().Set("Content-Length", strconv.Itoa(len(chunk)))
							w.WriteHeader(http.StatusPartialContent)
							if r.Method != http.MethodHead {
								_, _ = w.Write(chunk)
							}
							return
						}
					}
				}
			}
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

func requestWithHeaders(h http.Handler, method, path string, hdrs map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/", nil)
	target, query, _ := strings.Cut(path, "?")
	r.URL.Path, r.URL.RawQuery, r.RequestURI = target, query, path
	for k, v := range hdrs {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPublicAndPrivateAPKManifestRangeAndCORS(t *testing.T) {
	apkBytes := bytes.Repeat([]byte("APK!"), 2500) // 10,000 bytes -> 3 segments (4096, 4096, 1808)
	apkSHA := sha256Of(apkBytes)
	apkETag := `"` + apkSHA + `"`
	srv, _ := fakeArtifactsServer(t, apkBytes, []byte("cli"), "2027.1.1", apkSHA)
	art := connect.NewArtifacts(srv.URL, staticToken("sys-token"), quiet())
	site := connect.NewSite(redeems(joined), art, quiet())
	pub := site.Public()

	// OPTIONS preflight on /connect/apk and /connect/apk/manifest
	for _, path := range []string{"/connect/apk", "/connect/apk/manifest"} {
		w := requestWithHeaders(pub, http.MethodOptions, path, map[string]string{
			"Origin":                         "null",
			"Access-Control-Request-Method":  "GET",
			"Access-Control-Request-Headers": "Range, If-Range",
		})
		if w.Code != http.StatusNoContent {
			t.Fatalf("OPTIONS %s: status %d, want 204", path, w.Code)
		}
		for k, want := range map[string]string{
			"Access-Control-Allow-Origin":  "*",
			"Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
			"Access-Control-Allow-Headers": "Range, If-Range",
			"Access-Control-Max-Age":       "600",
		} {
			if got := w.Header().Get(k); got != want {
				t.Errorf("OPTIONS %s header %s = %q, want %q", path, k, got, want)
			}
		}
		if w.Header().Get("X-Checksum-Sha256") != "" {
			t.Errorf("OPTIONS %s must not emit X-Checksum-Sha256", path)
		}
	}

	// GET & HEAD /connect/apk/manifest
	w := request(pub, http.MethodGet, "/connect/apk/manifest", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /connect/apk/manifest: %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "*" ||
		w.Header().Get("Content-Type") != "application/json" ||
		w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
		t.Errorf("manifest headers: %v", w.Header())
	}
	var manifest connect.APKManifest
	if err := json.Unmarshal(w.Body.Bytes(), &manifest); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if manifest.Version != "2027.101.175136" || manifest.Size != int64(len(apkBytes)) ||
		manifest.SHA256 != apkSHA || manifest.ETag != apkETag ||
		manifest.SegmentSize != 4096 || len(manifest.Segments) != 3 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	headM := request(pub, http.MethodHead, "/connect/apk/manifest", "")
	if headM.Code != http.StatusOK || headM.Body.Len() != 0 || headM.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
		t.Errorf("HEAD /connect/apk/manifest: %d len=%d cl=%q", headM.Code, headM.Body.Len(), headM.Header().Get("Content-Length"))
	}

	// Public ranged GET /connect/apk with matching If-Range -> 206, CORS expose headers, NO X-Checksum-Sha256
	w206 := requestWithHeaders(pub, http.MethodGet, "/connect/apk", map[string]string{
		"Range":    "bytes=0-4095",
		"If-Range": apkETag,
	})
	if w206.Code != http.StatusPartialContent {
		t.Fatalf("ranged GET /connect/apk: %d %s", w206.Code, w206.Body.String())
	}
	if !bytes.Equal(w206.Body.Bytes(), apkBytes[:4096]) {
		t.Errorf("ranged body mismatch (%d bytes)", w206.Body.Len())
	}
	for k, want := range map[string]string{
		"Accept-Ranges":                 "bytes",
		"Content-Range":                 "bytes 0-4095/10000",
		"Content-Length":                "4096",
		"ETag":                          apkETag,
		"Access-Control-Allow-Origin":   "*",
		"Access-Control-Expose-Headers": "Accept-Ranges, Content-Length, Content-Range, ETag",
	} {
		if got := w206.Header().Get(k); got != want {
			t.Errorf("206 header %s = %q, want %q", k, got, want)
		}
	}
	if got := w206.Header().Get("X-Checksum-Sha256"); got != "" {
		t.Errorf("public /connect/apk must not emit X-Checksum-Sha256, got %q", got)
	}

	// Public ranged GET /connect/apk with mismatched If-Range -> 200 full file
	w200 := requestWithHeaders(pub, http.MethodGet, "/connect/apk", map[string]string{
		"Range":    "bytes=0-4095",
		"If-Range": `"0000000000000000000000000000000000000000000000000000000000000000"`,
	})
	if w200.Code != http.StatusOK || !bytes.Equal(w200.Body.Bytes(), apkBytes) {
		t.Errorf("mismatched If-Range: status %d len=%d, want 200 len=%d", w200.Code, w200.Body.Len(), len(apkBytes))
	}
	if w200.Header().Get("X-Checksum-Sha256") != "" {
		t.Errorf("public /connect/apk 200 must not emit X-Checksum-Sha256")
	}

	// Public unsatisfiable Range -> 416 with Content-Range: bytes */<size>, Content-Length: 0, no Content-Disposition
	w416 := requestWithHeaders(pub, http.MethodGet, "/connect/apk", map[string]string{
		"Range": "bytes=999999-",
	})
	if w416.Code != http.StatusRequestedRangeNotSatisfiable || w416.Body.Len() != 0 {
		t.Fatalf("unsatisfiable range: status %d body=%q, want 416 empty", w416.Code, w416.Body.String())
	}
	if w416.Header().Get("Content-Range") != "bytes */10000" ||
		w416.Header().Get("Accept-Ranges") != "bytes" ||
		w416.Header().Get("Content-Length") != "0" ||
		w416.Header().Get("Content-Disposition") != "" {
		t.Errorf("416 headers: %v", w416.Header())
	}

	// Private /idp/join/apk/manifest and ranged /idp/join/apk (emits X-Checksum-Sha256, no CORS wildcard)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /idp/join/apk", site.APK)
	mux.HandleFunc("GET /idp/join/apk/manifest", site.APKManifest)

	pm := httptest.NewRecorder()
	mux.ServeHTTP(pm, httptest.NewRequest(http.MethodGet, "/idp/join/apk/manifest", nil))
	if pm.Code != http.StatusOK || pm.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("private manifest: %d headers=%v", pm.Code, pm.Header())
	}

	pr := httptest.NewRequest(http.MethodGet, "/idp/join/apk", nil)
	pr.Header.Set("Range", "bytes=8192-9999")
	pr.Header.Set("If-Range", apkETag)
	pw := httptest.NewRecorder()
	mux.ServeHTTP(pw, pr)
	if pw.Code != http.StatusPartialContent || !bytes.Equal(pw.Body.Bytes(), apkBytes[8192:]) {
		t.Fatalf("private ranged APK: %d len=%d", pw.Code, pw.Body.Len())
	}
	if pw.Header().Get("X-Checksum-Sha256") != apkSHA || pw.Header().Get("ETag") != apkETag ||
		pw.Header().Get("Content-Range") != "bytes 8192-9999/10000" || pw.Header().Get("Accept-Ranges") != "bytes" ||
		pw.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("private ranged APK headers: %v", pw.Header())
	}
}

func TestAPKManifestRollbackFallbackWhenSegmentsAbsent(t *testing.T) {
	apkBytes := []byte("legacy-apk-bytes")
	apkSHA := sha256Of(apkBytes)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifacts/apk/qits-landing-kotlinapp/latest.json":
			// Older qits-artifacts without segments field
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "qits-landing-kotlinapp",
				"version":   "2026.1230.1",
				"sha256":    apkSHA,
				"sizeBytes": len(apkBytes),
			})
		case "/artifacts/apk/qits-landing-kotlinapp/latest":
			w.Header().Set("Content-Type", "application/vnd.android.package-archive")
			w.Header().Set("Content-Length", strconv.Itoa(len(apkBytes)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(apkBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	art := connect.NewArtifacts(srv.URL, staticToken("sys-token"), quiet())
	pub := connect.NewSite(redeems(joined), art, quiet()).Public()

	// Manifest degrades cleanly to 503 + Retry-After
	wm := request(pub, http.MethodGet, "/connect/apk/manifest", "")
	if wm.Code != http.StatusServiceUnavailable || wm.Header().Get("Retry-After") != "5" {
		t.Errorf("manifest without segments: %d Retry-After=%q", wm.Code, wm.Header().Get("Retry-After"))
	}
	// Direct APK download still works
	wd := request(pub, http.MethodGet, "/connect/apk", "")
	if wd.Code != http.StatusOK || !bytes.Equal(wd.Body.Bytes(), apkBytes) {
		t.Errorf("direct APK download on rollback: %d body=%q", wd.Code, wd.Body.String())
	}
}

func TestAPKManifestDoesNotConsumeDownloadSlots(t *testing.T) {
	apkBytes := []byte("0123456789abcdef")
	apkSHA := sha256Of(apkBytes)
	inside, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifacts/apk/qits-landing-kotlinapp/latest.json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":     "2027.1.1",
				"sha256":      apkSHA,
				"sizeBytes":   len(apkBytes),
				"segmentSize": 16,
				"segments":    []connect.APKSegment{{Index: 0, Offset: 0, Length: 16, SHA256: apkSHA}},
			})
		case "/artifacts/apk/qits-landing-kotlinapp/latest":
			inside <- struct{}{}
			<-release
			w.Header().Set("Content-Type", "application/vnd.android.package-archive")
			_, _ = w.Write(apkBytes)
		}
	}))
	t.Cleanup(srv.Close)

	pub := connect.NewSite(redeems(joined), connect.NewArtifacts(srv.URL, staticToken("sys-token"), quiet()), quiet()).Public()
	done := make(chan int, 4)
	for range 4 {
		go func() { done <- request(pub, http.MethodGet, "/connect/apk", "").Code }()
		<-inside
	}
	// Manifest still succeeds while all 4 downloadSlots are busy
	if wm := request(pub, http.MethodGet, "/connect/apk/manifest", ""); wm.Code != http.StatusOK {
		t.Errorf("manifest while download slots full: %d %s", wm.Code, wm.Body.String())
	}
	close(release)
	for range 4 {
		<-done
	}
}
