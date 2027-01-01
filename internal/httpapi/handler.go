package httpapi

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"qits.wohlben.eu/qits-idp-goservice/docs"
	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/webauthn"
	"qits.wohlben.eu/qits-integrations-golib/apicall"
	"qits.wohlben.eu/qits-integrations-golib/apidocs"
	"qits.wohlben.eu/qits-integrations-golib/cors"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

// RouteRegistrar is satisfied by both *http.ServeMux and contracts.Mux.
type RouteRegistrar interface {
	Handle(pattern string, handler http.Handler)
}

// Handler wires all qits-idp HTTP routes, guards, CORS, health, OpenAPI, and SPA serving.
type Handler struct {
	Cfg                config.Config
	Keys               *domain.SigningKeys
	ServiceClients     *domain.ServiceClients
	DynamicClients     *domain.DynamicClients
	Clients            *domain.ClientRegistry
	CommissionedTokens *domain.CommissionedTokens
	Tokens             *domain.TokenService
	Users              *domain.Users
	RegisterTokens     *domain.RegisterTokens
	Registrations      *domain.Registrations
	Sessions           *domain.Sessions
	Devices            *domain.Devices
	Workstations       *domain.WorkstationCredentials
	WebAuthn           *webauthn.Service
	Join               *connect.Site // the private side of the join
	Artifacts          connect.Downloader
	Door               *connect.Door
	Probes             *health.Registry
	WellProbes         *health.Registry
	WebUIFS            fs.FS // optional; if nil and Cfg.WebUIDir exists, loaded from disk
	Log                *slog.Logger
}

// RegisterDocumented mounts the operations of docs/openapi.yml onto m. Called both at runtime and by
// contracts.CheckOpenAPI.
func (h *Handler) RegisterDocumented(m RouteRegistrar) {
	apigen.RegisterIdpMetadataController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpTokenController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpAuthController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpPasskeysController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpRememberedDevicesController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpWorkstationController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpRegisterTokensController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpDeviceTokensController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpJoinController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpUsersController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpUserSubjectsController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpSessionsController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpClientsController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpTokensController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpServiceClientsController(m, h, h.gate, h.failed, wire)
	apigen.RegisterIdpGcController(m, h, h.gate, h.failed, wire)
	// Health and the document.
	apigen.RegisterDefault(m, h, h.gate, h.failed, wire)
}

// wire is how callers know this service: answers with <, > and & as they are.
var wire = apicall.Options{PlainHTML: true}

func (h *Handler) Health(w http.ResponseWriter, r *http.Request)      { probe(h.Probes, w, r) }
func (h *Handler) HealthLive(w http.ResponseWriter, r *http.Request)  { probe(h.Probes, w, r) }
func (h *Handler) HealthReady(w http.ResponseWriter, r *http.Request) { probe(h.Probes, w, r) }

// HealthWell is the readiness of WellProbes.
func (h *Handler) HealthWell(w http.ResponseWriter, r *http.Request) {
	r2 := r.Clone(r.Context())
	r2.URL.Path = "/idp" + health.ReadyPath
	probe(h.WellProbes, w, r2)
}

func probe(probes *health.Registry, w http.ResponseWriter, r *http.Request) {
	if probes == nil {
		http.NotFound(w, r)
		return
	}
	mux := http.NewServeMux()
	probes.Register(mux)
	http.StripPrefix("/idp", mux).ServeHTTP(w, r)
}

func (h *Handler) Openapi(w http.ResponseWriter, r *http.Request) {
	apidocs.Handler(docs.OpenAPI).ServeHTTP(w, r)
}

// Build constructs the full runtime http.Handler with guards, CORS, httpx, health, OpenAPI, and SPA serving.
func (h *Handler) Build() http.Handler {
	mux := http.NewServeMux()
	h.RegisterDocumented(mux)
	mux.HandleFunc("GET "+connect.PrivatePage+"{$}", h.Join.Page)
	mux.HandleFunc("GET "+connect.PrivatePage+"apk", h.Join.APK)
	mux.HandleFunc("GET "+connect.PrivatePage+"apk/manifest", h.Join.APKManifest)
	mux.HandleFunc("GET "+connect.PrivatePage+"cli", h.Join.CLI)
	mux.HandleFunc("GET "+connect.PrivatePage+"cli/{platform}", h.Join.CLIVariant)

	// SPA frontend at /idp/ with strict protocol-prefix isolation
	webFS := h.WebUIFS
	if webFS == nil && h.Cfg.WebUIDir != "" {
		if info, err := os.Stat(h.Cfg.WebUIDir); err == nil && info.IsDir() {
			webFS = os.DirFS(h.Cfg.WebUIDir)
		}
	}
	if webFS != nil {
		spa := newSPAHandler(webFS)
		mux.Handle("/idp/", spa)
		mux.HandleFunc("GET /idp", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/idp/", http.StatusMovedPermanently)
		})
	}

	var chain http.Handler = mux
	chain = httpx.Middleware(chain)
	chain = cors.Middleware(h.Cfg.Domain)(chain)
	chain = BrowserOriginGate(h.Cfg, chain)
	chain = CookieAndRouteGuards(h.Cfg, chain)
	return chain
}

// SPA serving with protocol-prefix isolation and StaticCacheControl headers.

var (
	// Protocol first-segments under /idp that must NEVER fall back to index.html.
	ignoredProtocolSegments = map[string]bool{
		"api":         true,
		"q":           true,
		".well-known": true,
		"token":       true,
		"jwks":        true,
		"authorize":   true,
		"join":        true,
	}
	// The names of Angular's hashed output: -<8 characters>.<ext>. A script or
	// style of the build has a known first part, and its hash may be any mix of
	// letters (chunk-BGGFNCSK.js, chunk-rATb-ogR.js). Any other file, such as a
	// font, needs upper case and a digit, so app-settings.json is no match.
	reAngularBuildFile   = regexp.MustCompile(`^(chunk|main|polyfills|scripts|styles)-[A-Za-z0-9_-]{8}\.(js|css)$`)
	reAngularHashedAsset = regexp.MustCompile(`-([A-Z0-9]{8})\.[A-Za-z0-9]+$`)
)

func isAngularHashedAsset(p string) bool {
	if reAngularBuildFile.MatchString(p) {
		return true
	}
	m := reAngularHashedAsset.FindStringSubmatch(p)
	return m != nil && strings.ContainsAny(m[1], "0123456789")
}

func newSPAHandler(webFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(webFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		rel := strings.TrimPrefix(r.URL.Path, "/idp")
		clean := path.Clean("/" + rel)
		trimmed := strings.TrimPrefix(clean, "/")

		// Strict protocol-prefix isolation: segment match, never string-prefix match.
		firstSeg, _, _ := strings.Cut(trimmed, "/")
		if ignoredProtocolSegments[firstSeg] {
			http.NotFound(w, r)
			return
		}

		// Try serving an existing static file directly.
		if trimmed != "" {
			if info, err := fs.Stat(webFS, trimmed); err == nil && !info.IsDir() {
				if isAngularHashedAsset(trimmed) {
					w.Header().Set("Cache-Control", "public, immutable, max-age=86400")
				} else {
					w.Header().Set("Cache-Control", "no-cache")
				}
				r2 := r.Clone(r.Context())
				r2.URL.Path = "/" + trimmed
				fileServer.ServeHTTP(w, r2)
				return
			}
		}

		// SPA deep-link fallback to index.html with Cache-Control: no-cache.
		data, err := fs.ReadFile(webFS, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	})
}

// AnonymousSurfaceCheck returns a readiness probe verifying that both
// /idp/.well-known/openid-configuration and /idp/jwks return HTTP 200 without credentials
// over the process's own loopback plain HTTP listener (AnonymousSurfaceReadiness, qits-3399).
func AnonymousSurfaceCheck(plainURL func() string) func(context.Context) error {
	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return func(ctx context.Context) error {
		base := strings.TrimRight(plainURL(), "/")
		if base == "" {
			return fmt.Errorf("plain listener address not ready")
		}
		for _, suffix := range []string{"/idp/.well-known/openid-configuration", "/idp/jwks"} {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+suffix, nil)
			if err != nil {
				return fmt.Errorf("%s: %w", suffix, err)
			}
			resp, err := client.Do(req)
			if err != nil {
				return fmt.Errorf("%s unreachable: %w", suffix, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("%s answered HTTP %d (want 200)", suffix, resp.StatusCode)
			}
		}
		return nil
	}
}
