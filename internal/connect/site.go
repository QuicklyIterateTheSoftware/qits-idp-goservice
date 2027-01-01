package connect

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
)

// PublicPrefix is the one path of the public host that the idp answers, as
// .config/qits/endpoints.yml declares it. Another one needs a change there too.
const PublicPrefix = "/connect"

// PrivatePage is the page's path on the idp's own host.
const PrivatePage = "/idp/join/"

const (
	maxRedeemBytes = 4 << 10
	redeemSlots    = 4
	downloadSlots  = 4
	refusalsPerSec = 5
	refusalBurst   = 20
)

var (
	//go:embed static/index.html
	pageTemplate string
	//go:embed static/qrcode.js
	qrcodeJS string
)

// Redeemer is the join (Service).
type Redeemer interface {
	Redeem(ctx context.Context, req apigen.JoinRequest) (apigen.JoinAnswer, error)
}

// Site is the page, its redeem, and its onboarding downloads. The public and the private side each have one (Sites).
type Site struct {
	join          Redeemer
	downloads     Downloader
	page          []byte
	log           *slog.Logger
	slots         chan struct{}
	downloadSlots chan struct{}
	refused       bucket
}

// Sites makes both sides. Each has a Service of its own, and with it its own turns at the database, so
// that the internet cannot use up the private side's. Each side also has its own download concurrency
// semaphore, separate from redeemSlots so downloads never slow down joining or signing in.
func Sites(tokens Tokens, network Placer, privateOrigin string, downloads Downloader, log *slog.Logger) (public, private *Site) {
	side := func() *Site {
		return NewSite(NewService(tokens, network, privateOrigin, log), downloads, log)
	}
	return side(), side()
}

// NewSite makes a side. When downloads is non-nil, the page offers relative APK and CLI downloads below itself.
func NewSite(join Redeemer, downloads Downloader, log *slog.Logger) *Site {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	pageCfg := struct {
		Downloads bool         `json:"downloads"`
		CLI       []CLIVariant `json:"cli"`
	}{
		Downloads: downloads != nil,
		CLI:       CLIVariants,
	}
	cfg, _ := json.Marshal(pageCfg)
	page := strings.NewReplacer("{{CONFIG}}", string(cfg), "{{QRCODE}}", qrcodeJS).Replace(pageTemplate)
	return &Site{
		join:          join,
		downloads:     downloads,
		page:          []byte(page),
		log:           log,
		slots:         make(chan struct{}, redeemSlots),
		downloadSlots: make(chan struct{}, downloadSlots),
		refused:       bucket{rate: refusalsPerSec, burst: refusalBurst},
	}
}

// Public is everything that the internet reaches of the idp: the page, its redeem, and the allowlisted
// onboarding downloads. It is a switch and not a mux, so that nothing can be registered here and no pattern
// matches more than it says.
func (s *Site) Public() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer s.recovered(w, r)
		headers(w)
		read := r.Method == http.MethodGet || r.Method == http.MethodHead
		switch r.URL.Path {
		// Without the slash too, and no redirect: the ingress takes the download key out of the request,
		// so the Location could not have it, and the ingress would refuse the next request.
		case PublicPrefix, PublicPrefix + "/":
			if !read {
				notAllowed(w, "GET, HEAD")
				return
			}
			s.servePage(w, r)
		case PublicPrefix + "/redeem":
			// The ingress sandboxes the page, so its own request comes from the origin "null". No
			// cookie and no header of a session is read here.
			w.Header().Set("Access-Control-Allow-Origin", "*")
			switch r.Method {
			case http.MethodOptions:
				w.Header().Set("Access-Control-Allow-Methods", "POST")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
			case http.MethodPost:
				s.redeem(w, r)
			default:
				notAllowed(w, "POST, OPTIONS")
			}
		case PublicPrefix + "/apk":
			// The ingress sandboxes the page, so its own fetch comes from the origin "null".
			w.Header().Set("Access-Control-Allow-Origin", "*")
			switch r.Method {
			case http.MethodOptions:
				w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Range, If-Range")
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
			case http.MethodGet, http.MethodHead:
				w.Header().Set("Access-Control-Expose-Headers", "Accept-Ranges, Content-Length, Content-Range, ETag")
				opts := rangeOptionsFromRequest(r)
				s.serveDownload(w, r, false, func(ctx context.Context, method string) (Download, error) {
					return s.openAPK(ctx, method, opts)
				})
			default:
				notAllowed(w, "GET, HEAD, OPTIONS")
			}
		case PublicPrefix + "/apk/manifest":
			w.Header().Set("Access-Control-Allow-Origin", "*")
			switch r.Method {
			case http.MethodOptions:
				w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Range, If-Range")
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
			case http.MethodGet, http.MethodHead:
				w.Header().Set("Access-Control-Expose-Headers", "Accept-Ranges, Content-Length, Content-Range, ETag")
				s.serveAPKManifest(w, r)
			default:
				notAllowed(w, "GET, HEAD, OPTIONS")
			}
		case PublicPrefix + "/cli":
			if !read {
				notAllowed(w, "GET, HEAD")
				return
			}
			s.serveDownload(w, r, false, func(ctx context.Context, method string) (Download, error) {
				return s.openCLI(ctx, method, CLIVariants[0])
			})
		default:
			if platform, ok := strings.CutPrefix(r.URL.Path, PublicPrefix+"/cli/"); ok {
				if v, allowed := CLIVariantByPlatform(platform); allowed {
					if !read {
						notAllowed(w, "GET, HEAD")
						return
					}
					s.serveDownload(w, r, false, func(ctx context.Context, method string) (Download, error) {
						return s.openCLI(ctx, method, v)
					})
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

// Page is the page on the private side.
func (s *Site) Page(w http.ResponseWriter, r *http.Request) {
	headers(w)
	// With no-referrer the page's own POST may say "Origin: null", which the idp refuses.
	w.Header().Set("Referrer-Policy", "same-origin")
	// It shares its origin with the sign-in. The ingress sets a policy of its own on the public side.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "+
		"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	s.servePage(w, r)
}

// Redeem is the join on the private side.
func (s *Site) Redeem(w http.ResponseWriter, r *http.Request) {
	defer s.recovered(w, r)
	headers(w)
	s.redeem(w, r)
}

// APK serves the newest Android APK on the private side (/idp/join/apk).
func (s *Site) APK(w http.ResponseWriter, r *http.Request) {
	defer s.recovered(w, r)
	headers(w)
	opts := rangeOptionsFromRequest(r)
	s.serveDownload(w, r, true, func(ctx context.Context, method string) (Download, error) {
		return s.openAPK(ctx, method, opts)
	})
}

// APKManifest serves the segmented APK download manifest on the private side (/idp/join/apk/manifest).
func (s *Site) APKManifest(w http.ResponseWriter, r *http.Request) {
	defer s.recovered(w, r)
	headers(w)
	s.serveAPKManifest(w, r)
}

// CLI serves the default allowlisted CLI binary on the private side (/idp/join/cli).
func (s *Site) CLI(w http.ResponseWriter, r *http.Request) {
	defer s.recovered(w, r)
	headers(w)
	s.serveDownload(w, r, false, func(ctx context.Context, method string) (Download, error) {
		return s.openCLI(ctx, method, CLIVariants[0])
	})
}

// CLIVariant serves an allowlisted platform CLI binary on the private side (/idp/join/cli/{platform}).
func (s *Site) CLIVariant(w http.ResponseWriter, r *http.Request) {
	defer s.recovered(w, r)
	headers(w)
	v, ok := CLIVariantByPlatform(r.PathValue("platform"))
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s.serveDownload(w, r, false, func(ctx context.Context, method string) (Download, error) {
		return s.openCLI(ctx, method, v)
	})
}

func rangeOptionsFromRequest(r *http.Request) RangeOptions {
	return RangeOptions{
		Range:   strings.TrimSpace(r.Header.Get("Range")),
		IfRange: strings.TrimSpace(r.Header.Get("If-Range")),
	}
}

func (s *Site) openAPK(ctx context.Context, method string, opts RangeOptions) (Download, error) {
	if s.downloads == nil {
		return Download{}, ErrArtifactsUnavailable
	}
	return s.downloads.OpenAPK(ctx, method, opts)
}

func (s *Site) openCLI(ctx context.Context, method string, v CLIVariant) (Download, error) {
	if s.downloads == nil {
		return Download{}, ErrArtifactsUnavailable
	}
	return s.downloads.OpenCLI(ctx, method, v)
}

func (s *Site) serveAPKManifest(w http.ResponseWriter, r *http.Request) {
	if s.downloads == nil {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Downloads are currently unavailable. You can still connect your device and try the download again later.", http.StatusServiceUnavailable)
		return
	}
	manifest, err := s.downloads.APKManifest(r.Context())
	if err != nil {
		if errors.Is(err, ErrArtifactNotFound) {
			http.Error(w, "The requested download is not published yet.", http.StatusNotFound)
			return
		}
		w.Header().Set("Retry-After", "5")
		http.Error(w, "The download service is temporarily unavailable. You can still connect your device and try the download again later.", http.StatusServiceUnavailable)
		return
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(raw)
	}
}

// serveDownload streams an allowlisted file directly from qits-artifacts without buffering in memory.
func (s *Site) serveDownload(w http.ResponseWriter, r *http.Request, emitChecksum bool, open func(context.Context, string) (Download, error)) {
	if s.downloads == nil {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Downloads are currently unavailable. You can still connect your device and try the download again later.", http.StatusServiceUnavailable)
		return
	}
	select {
	case s.downloadSlots <- struct{}{}:
		defer func() { <-s.downloadSlots }()
	default:
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Too many downloads are in progress. Try again in a few seconds.", http.StatusServiceUnavailable)
		return
	}
	dl, err := open(r.Context(), r.Method)
	if err != nil {
		if errors.Is(err, ErrArtifactNotFound) {
			http.Error(w, "The requested download is not published yet.", http.StatusNotFound)
			return
		}
		w.Header().Set("Retry-After", "5")
		http.Error(w, "The download service is temporarily unavailable. You can still connect your device and try the download again later.", http.StatusServiceUnavailable)
		return
	}
	if dl.Body != nil {
		defer dl.Body.Close()
	}
	status := dl.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	if status == http.StatusRequestedRangeNotSatisfiable {
		acceptRanges := dl.AcceptRanges
		if acceptRanges == "" {
			acceptRanges = "bytes"
		}
		w.Header().Set("Accept-Ranges", acceptRanges)
		if dl.ContentRange != "" {
			w.Header().Set("Content-Range", dl.ContentRange)
		}
		if dl.ETag != "" {
			w.Header().Set("ETag", dl.ETag)
		}
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}
	// Clear the server write deadline so streaming a 30–60 MB APK over mobile data is not cut short.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Disposition", `attachment; filename="`+dl.Filename+`"`)
	if dl.ContentType != "" {
		w.Header().Set("Content-Type", dl.ContentType)
	}
	if dl.AcceptRanges != "" {
		w.Header().Set("Accept-Ranges", dl.AcceptRanges)
	}
	if dl.ContentRange != "" {
		w.Header().Set("Content-Range", dl.ContentRange)
	}
	if dl.ETag != "" {
		w.Header().Set("ETag", dl.ETag)
	}
	if emitChecksum && dl.SHA256 != "" {
		w.Header().Set("X-Checksum-Sha256", dl.SHA256)
	}
	if dl.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(dl.ContentLength, 10))
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead && dl.Body != nil {
		_, _ = io.Copy(w, dl.Body)
	}
}

func (s *Site) servePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(s.page)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(s.page)
	}
}

func (s *Site) redeem(w http.ResponseWriter, r *http.Request) {
	// The body first: a slow one holds no slot.
	var req apigen.JoinRequest
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRedeemBytes)).Decode(&req)
	if errors.As(err, new(*http.MaxBytesError)) {
		answer(w, &Refusal{http.StatusRequestEntityTooLarge, "too-large", "The request is larger than 4 KiB."})
		return
	}
	if kind, _, perr := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || perr != nil || kind != "application/json" {
		answer(w, badRequest("The body has to be JSON with token, publicKey and name."))
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		answer(w, tryAgain)
		return
	}
	out, err := s.join.Redeem(r.Context(), req)
	if err != nil {
		if errors.Is(err, refusedToken) && !s.refused.take(time.Now()) {
			err = &Refusal{http.StatusTooManyRequests, "try-again", "Too many tokens were refused. Try again in a few seconds."}
		}
		answer(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func headers(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func notAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	w.WriteHeader(http.StatusMethodNotAllowed)
}

// answer writes a refusal. An error that is none says nothing of itself.
func answer(w http.ResponseWriter, err error) {
	refusal := tryAgain
	errors.As(err, &refusal)
	if refusal.Status == http.StatusServiceUnavailable || refusal.Status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "5")
	}
	writeJSON(w, refusal.Status, apigen.JoinRefusal{Code: refusal.Code, Message: refusal.Message})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	raw, err := json.Marshal(body)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// recovered keeps a fault here from ending the process, which signs people in.
func (s *Site) recovered(w http.ResponseWriter, r *http.Request) {
	switch p := recover(); p {
	case nil:
	case http.ErrAbortHandler:
		panic(p)
	default:
		s.log.Error("a request to connect a device panicked", "path", r.URL.Path, "panic", p, "stack", string(debug.Stack()))
		answer(w, tryAgain)
	}
}

// bucket limits the refused tokens. A right token never asks it, so nobody is locked out by the wrong
// ones of others.
type bucket struct {
	rate, burst float64

	mu    sync.Mutex
	spent float64
	at    time.Time
}

func (b *bucket) take(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.at.IsZero() {
		b.spent = max(0, b.spent-b.rate*now.Sub(b.at).Seconds())
	}
	b.at = now
	if b.spent+1 > b.burst {
		return false
	}
	b.spent++
	return true
}
