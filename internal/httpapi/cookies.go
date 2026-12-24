package httpapi

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
)

const (
	SessionCookieName     = "qits-session"
	HostDeviceCookieName  = "__Host-qits-device"
	LocalDeviceCookieName = "qits-device"
)

var (
	reDNSLabel       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reLoopbackOrigin = regexp.MustCompile(`^http://(localhost|127\.0\.0\.1)(:[0-9]{1,5})?$`)
)

// StrictCookieCount counts case-insensitive occurrences of name=... in raw Cookie headers,
// matching Java StrictCookie.count.
func StrictCookieCount(cookieHeaders []string, name string) int {
	if name == "" {
		return 0
	}
	target := strings.ToLower(name)
	tlen := len(target)
	count := 0
	for _, line := range cookieHeaders {
		lower := strings.ToLower(line)
		for i := 0; i <= len(lower)-tlen; i++ {
			if lower[i:i+tlen] != target {
				continue
			}
			if i > 0 {
				prev := lower[i-1]
				if prev != ' ' && prev != '\t' && prev != ';' && prev != ',' && prev != '"' {
					continue
				}
			}
			j := i + tlen
			for j < len(lower) && (lower[j] == ' ' || lower[j] == '\t') {
				j++
			}
			if j < len(lower) && lower[j] == '=' {
				count++
			}
		}
	}
	return count
}

// StrictCookieValue returns (value, present, duplicated) for exact case-sensitive name.
// Returns empty value if duplicated (count > 1) or malformed.
func StrictCookieValue(cookieHeaders []string, name string) (string, bool, bool) {
	c := StrictCookieCount(cookieHeaders, name)
	if c == 0 {
		return "", false, false
	}
	if c > 1 {
		return "", true, true
	}
	prefix := name + "="
	for _, line := range cookieHeaders {
		for _, part := range strings.Split(line, ";") {
			if len(part) > 0 && part[0] == ' ' {
				part = part[1:]
			}
			if !strings.HasPrefix(part, prefix) {
				continue
			}
			val := part[len(prefix):]
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
			if !validCookieOctets(val) {
				return "", true, false
			}
			return val, true, false
		}
	}
	return "", true, false
}

func validCookieOctets(val string) bool {
	if val == "" {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c <= 0x20 || c >= 0x7f || c == '"' || c == ',' || c == ';' || c == '\\' {
			return false
		}
	}
	return true
}

// IsSecureRequest reports whether the request arrived over TLS or X-Forwarded-Proto: https.
func IsSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	xfp := r.Header.Get("X-Forwarded-Proto")
	if xfp != "" {
		first, _, _ := strings.Cut(xfp, ",")
		if strings.EqualFold(strings.TrimSpace(first), "https") {
			return true
		}
	}
	return false
}

func formatSessionCookie(cfg config.Config, value string, maxAge int64, secure bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s=%s; Path=/", SessionCookieName, value)
	if !cfg.Local() {
		fmt.Fprintf(&b, "; Domain=qits.%s", cfg.Domain)
	}
	fmt.Fprintf(&b, "; Max-Age=%d; HttpOnly; SameSite=Lax", maxAge)
	if secure {
		b.WriteString("; Secure")
	}
	return b.String()
}

// formatWideSessionClear expires, by name, the session cookie older releases scoped to the bare
// <domain>; the browser keys a cookie by name, domain and path, so the narrow cookie does not replace it.
func formatWideSessionClear(cfg config.Config, secure bool) string {
	s := fmt.Sprintf("%s=; Path=/; Domain=%s; Max-Age=0; HttpOnly; SameSite=Lax", SessionCookieName, cfg.Domain)
	if secure {
		s += "; Secure"
	}
	return s
}

// addWideSessionClear adds the wide clear unless this response already carries it.
func addWideSessionClear(w http.ResponseWriter, cfg config.Config, secure bool) {
	line := formatWideSessionClear(cfg, secure)
	for _, existing := range w.Header().Values("Set-Cookie") {
		if existing == line {
			return
		}
	}
	w.Header().Add("Set-Cookie", line)
}

func deviceCookieName(cfg config.Config) string {
	if cfg.Local() {
		return LocalDeviceCookieName
	}
	return HostDeviceCookieName
}

func formatDeviceCookie(cfg config.Config, value string, maxAge int64, secure bool) string {
	if maxAge < 0 {
		maxAge = 0
	}
	if !cfg.Local() {
		// __Host- prefix requires Path=/, Secure, and NO Domain attribute.
		return fmt.Sprintf("%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax; Secure",
			HostDeviceCookieName, value, maxAge)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s=%s; Path=/idp/api/auth; Max-Age=%d; HttpOnly; SameSite=Lax",
		LocalDeviceCookieName, value, maxAge)
	if secure {
		b.WriteString("; Secure")
	}
	return b.String()
}

func formatLegacyDeviceClear(secure bool) string {
	s := LocalDeviceCookieName + "=; Path=/idp/api/auth; Max-Age=0; HttpOnly; SameSite=Lax"
	if secure {
		s += "; Secure"
	}
	return s
}

func formatChallengeCookie(name, value string, maxAge int64, secure bool) string {
	s := fmt.Sprintf("%s=%s; Path=/idp/api/auth; Max-Age=%d; HttpOnly; SameSite=Lax", name, value, maxAge)
	if secure {
		s += "; Secure"
	}
	return s
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, cfg config.Config, token string) {
	if !cfg.Local() {
		addWideSessionClear(w, cfg, IsSecureRequest(r))
	}
	w.Header().Add("Set-Cookie", formatSessionCookie(cfg, token, int64(cfg.SessionTTL.Seconds()), IsSecureRequest(r)))
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request, cfg config.Config) {
	if !cfg.Local() {
		addWideSessionClear(w, cfg, IsSecureRequest(r))
	}
	w.Header().Add("Set-Cookie", formatSessionCookie(cfg, "", 0, IsSecureRequest(r)))
}

func setDeviceCookie(w http.ResponseWriter, r *http.Request, cfg config.Config, secret string, absExpiresAt time.Time) {
	rem := int64(time.Until(absExpiresAt).Seconds())
	if rem < 0 {
		rem = 0
	}
	w.Header().Add("Set-Cookie", formatDeviceCookie(cfg, secret, rem, IsSecureRequest(r)))
}

func clearDeviceCookie(w http.ResponseWriter, r *http.Request, cfg config.Config) {
	w.Header().Add("Set-Cookie", formatDeviceCookie(cfg, "", 0, IsSecureRequest(r)))
}

// BrowserSsoAllowedHost checks whether authority is an allowed private platform application host.
func BrowserSsoAllowedHost(cfg config.Config, authority string) bool {
	if authority == "" {
		return false
	}
	if strings.ContainsAny(authority, "/?#@\\%[] \t\r\n") {
		return false
	}
	lower := strings.ToLower(authority)
	if cfg.Local() {
		if lower == "localhost:8080" || lower == "qits.localhost:8080" {
			return true
		}
		suffix := ".qits.localhost:8080"
		if strings.HasSuffix(lower, suffix) {
			app := strings.TrimSuffix(lower, suffix)
			return app != "public" && reDNSLabel.MatchString(app)
		}
		return false
	}
	if lower == "qits."+cfg.Domain {
		return true
	}
	suffix := ".qits." + cfg.Domain
	if strings.HasSuffix(lower, suffix) {
		app := strings.TrimSuffix(lower, suffix)
		return app != "public" && reDNSLabel.MatchString(app)
	}
	return false
}

// BrowserSsoAllowedPage checks whether origin is a valid canonical-scheme private platform page origin.
func BrowserSsoAllowedPage(cfg config.Config, origin string) bool {
	scheme := "https://"
	if cfg.Local() {
		scheme = "http://"
	}
	if !strings.HasPrefix(strings.ToLower(origin), scheme) {
		return false
	}
	authority := origin[len(scheme):]
	return BrowserSsoAllowedHost(cfg, authority)
}

// BrowserSsoReturnLocation computes the safe post-login redirect URL.
func BrowserSsoReturnLocation(cfg config.Config, returnHost, returnPath string) string {
	scheme := "https"
	fallbackHost := "qits." + cfg.Domain
	if cfg.Local() {
		scheme = "http"
		fallbackHost = "localhost:8080"
	}
	host := strings.TrimSpace(returnHost)
	if !BrowserSsoAllowedHost(cfg, host) {
		host = fallbackHost
	} else {
		host = strings.ToLower(host)
	}
	path := sanitizeReturnPath(returnPath)
	return scheme + "://" + host + path
}

func sanitizeReturnPath(raw string) string {
	if raw == "" || raw[0] != '/' {
		return "/"
	}
	if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
		return "/"
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "/"
		}
	}
	return raw
}

func extractRequestPageOrigin(r *http.Request) string {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		return origin
	}
	ref := strings.TrimSpace(r.Header.Get("Referer"))
	if ref == "" {
		return ""
	}
	u, err := url.Parse(ref)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "invalid:"
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host
}

// isMutatingMethod fails closed, as Java's BrowserOriginGate does: only GET, HEAD and OPTIONS
// pass ungated; every other method, PROPFIND or one nobody has heard of included, is gated.
func isMutatingMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func hasAnyBrowserCookie(cookieHeaders []string) bool {
	return StrictCookieCount(cookieHeaders, SessionCookieName) > 0 ||
		StrictCookieCount(cookieHeaders, HostDeviceCookieName) > 0 ||
		StrictCookieCount(cookieHeaders, LocalDeviceCookieName) > 0
}

// CookieAndRouteGuards enforces Quarkus-parity route blocks and legacy qits-device clearing.
func CookieAndRouteGuards(cfg config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/idp/q/webauthn" || strings.HasPrefix(p, "/idp/q/webauthn/") || p == "/.well-known/webauthn" {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !cfg.Local() && StrictCookieCount(r.Header.Values("Cookie"), LocalDeviceCookieName) > 0 {
			w.Header().Add("Set-Cookie", formatLegacyDeviceClear(IsSecureRequest(r)))
		}
		if !cfg.Local() && StrictCookieCount(r.Header.Values("Cookie"), SessionCookieName) > 1 {
			addWideSessionClear(w, cfg, IsSecureRequest(r))
		}
		next.ServeHTTP(w, r)
	})
}

// BrowserOriginGate implements Java BrowserOriginGate (CSRF protection + CORS Origin sanitization).
func BrowserOriginGate(cfg config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isMutatingMethod(r.Method) {
			cookieHeaders := r.Header.Values("Cookie")
			browserCookie := hasAnyBrowserCookie(cookieHeaders)
			authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
			page := extractRequestPageOrigin(r)

			allowed := false
			switch {
			case browserCookie:
				allowed = page != "" && BrowserSsoAllowedPage(cfg, page)
			case authHeader != "":
				allowed = true
			default:
				allowed = page == "" || BrowserSsoAllowedPage(cfg, page) || reLoopbackOrigin.MatchString(page)
			}
			if !allowed {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"access_denied","error_description":"this request must come from a page of the platform"}`))
				return
			}
		}

		// Strip disallowed Origin headers before CORS middleware runs.
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if !BrowserSsoAllowedPage(cfg, origin) && !reLoopbackOrigin.MatchString(origin) {
				r.Header.Del("Origin")
			}
		}
		next.ServeHTTP(w, r)
	})
}
