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
	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/upstream"
	"qits.wohlben.eu/qits-idp-goservice/internal/webauthn"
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
	Upstream           *upstream.Client
	Probes             *health.Registry
	WellProbes         *health.Registry
	WebUIFS            fs.FS // optional; if nil and Cfg.WebUIDir exists, loaded from disk
	Log                *slog.Logger
}

// RegisterDocumented mounts every route declared in docs/openapi.yml onto m.
// Called both at runtime and by contracts.CheckOpenAPI.
func (h *Handler) RegisterDocumented(m RouteRegistrar) {
	handle := func(pattern string, fn http.HandlerFunc) {
		m.Handle(pattern, fn)
	}

	// OIDC / protocol surface
	handle("GET /idp/.well-known/openid-configuration", h.handleOpenIDConfiguration)
	handle("GET /idp/jwks", h.handleJWKS)
	handle("POST /idp/token", h.handleToken)
	handle("GET /idp/authorize", h.handleAuthorize)

	// Browser auth
	handle("GET /idp/api/auth/return-location", h.handleReturnLocation)
	handle("POST /idp/api/auth/register-options", h.handleRegisterOptions)
	handle("POST /idp/api/auth/register", h.handleRegister)
	handle("POST /idp/api/auth/login-options", h.handleLoginOptions)
	handle("POST /idp/api/auth/login", h.handleLogin)
	handle("POST /idp/api/auth/resume", h.handleResume)
	handle("POST /idp/api/auth/logout", h.handleLogout)
	handle("POST /idp/api/auth/password", h.handleSetPassword)

	// Self-service account endpoints
	handle("GET /idp/api/passkeys", h.handleListPasskeys)
	handle("DELETE /idp/api/passkeys/{credentialId}", h.handleDeletePasskey)
	handle("GET /idp/api/remembered-devices", h.handleListRememberedDevices)
	handle("DELETE /idp/api/remembered-devices/{id}", h.handleRevokeRememberedDevice)
	handle("GET /idp/api/devices", h.handleListDevices)
	handle("DELETE /idp/api/devices/{familyId}", h.handleRevokeDevice)
	handle("GET /idp/api/workstations", h.handleListDevices)
	handle("DELETE /idp/api/workstations/{familyId}", h.handleRevokeDevice)

	// Admin & users
	handle("POST /idp/api/register-tokens", h.handleMintRegisterToken)
	handle("GET /idp/api/users", h.handleListUsers)
	handle("DELETE /idp/api/users/{username}", h.handleDeleteUser)
	handle("GET /idp/api/user-subjects", h.handleListUserSubjects)

	// Introspection & commissions
	handle("POST /idp/api/sessions/introspect", h.handleIntrospectSession)
	handle("POST /idp/api/clients", h.handleCommissionClient)
	handle("GET /idp/api/clients", h.handleListClients)
	handle("PUT /idp/api/clients/{clientId}/git-refs", h.handleReplaceClientGitRefs)
	handle("DELETE /idp/api/clients/{clientId}", h.handleDecommissionClient)
	handle("POST /idp/api/tokens", h.handleCommissionToken)
	handle("POST /idp/api/tokens/introspect", h.handleIntrospectToken)
	handle("GET /idp/api/tokens", h.handleListTokens)
	handle("PUT /idp/api/tokens/{tokenId}/git-refs", h.handleReplaceTokenGitRefs)
	handle("DELETE /idp/api/tokens/{tokenId}", h.handleDeleteToken)

	// Service clients & GC
	handle("POST /idp/api/service-clients", h.handleCreateServiceClient)
	handle("GET /idp/api/service-clients", h.handleListServiceClients)
	handle("GET /idp/api/service-clients/{clientId}", h.handleGetServiceClient)
	handle("POST /idp/api/service-clients/{clientId}/secret", h.handleRotateServiceClientSecret)
	handle("DELETE /idp/api/service-clients/{clientId}", h.handleDeleteServiceClient)
	handle("POST /idp/api/gc/service-clients", h.handleCollectServiceClients)
}

// Build constructs the full runtime http.Handler with guards, CORS, httpx, health, OpenAPI, and SPA serving.
func (h *Handler) Build() http.Handler {
	mux := http.NewServeMux()
	h.RegisterDocumented(mux)

	// Non-application routes: health & OpenAPI
	if h.Probes != nil {
		hmux := http.NewServeMux()
		h.Probes.Register(hmux)
		strip := http.StripPrefix("/idp", hmux)
		mux.Handle("GET /idp/q/health/ready", strip)
		mux.Handle("GET /idp/q/health/live", strip)
		mux.Handle("GET /idp/q/health", strip)
	}
	if h.WellProbes != nil {
		wmux := http.NewServeMux()
		h.WellProbes.Register(wmux)
		mux.HandleFunc("GET /idp/q/health/well", func(w http.ResponseWriter, r *http.Request) {
			r2 := r.Clone(r.Context())
			r2.URL.Path = health.ReadyPath
			wmux.ServeHTTP(w, r2)
		})
	}
	mux.Handle("GET /idp/q/openapi", apidocs.Handler(docs.OpenAPI))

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
	}
	// Angular production outputHashing pattern: -<8 uppercase alnum with >=1 digit>.<ext>
	reAngularHashedAsset = regexp.MustCompile(`-[A-Z0-9]{8}\.[A-Za-z0-9]+$`)
)

func isAngularHashedAsset(p string) bool {
	m := reAngularHashedAsset.FindString(p)
	if m == "" {
		return false
	}
	hashPart := m[1:9]
	for i := 0; i < len(hashPart); i++ {
		if hashPart[i] >= '0' && hashPart[i] <= '9' {
			return true
		}
	}
	return false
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
