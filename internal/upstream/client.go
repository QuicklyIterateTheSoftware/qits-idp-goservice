// Package upstream implements the temporary cutover proxy to legacy Java qits-idp
// (qits-3710). Whenever a secret, signing key, client, opaque token, session,
// remembered device, user, register token, auth code, or refresh token is not yet
// present in qits-idp-goservice's own Postgres database, the handler forwards the
// request transparently to the legacy Java service (QITS_IDP_JAVA_ORIGIN).
//
// Once the ad-hoc database migration is complete and live verification confirms
// zero proxy traffic, QITS_IDP_JAVA_ORIGIN=off disables this package and a
// follow-up cleanup release removes it.
package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
)

// Client proxies unknown-secret requests and merges JWKS from legacy Java qits-idp.
type Client struct {
	origin string
	http   *http.Client
	log    *slog.Logger
}

// New returns nil when origin is empty (cutover proxy disabled).
func New(origin string, log *slog.Logger) *Client {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" {
		return nil
	}
	return &Client{
		origin: origin,
		http: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		log: log,
	}
}

// Origin returns the configured upstream base URL.
func (c *Client) Origin() string {
	if c == nil {
		return ""
	}
	return c.origin
}

// FetchJWKS fetches the legacy Java service's published JWKS keys for merging.
func (c *Client) FetchJWKS(ctx context.Context) ([]idpcrypto.RSAJWK, error) {
	if c == nil {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+"/idp/jwks", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream /idp/jwks returned %d", resp.StatusCode)
	}
	var doc struct {
		Keys []idpcrypto.RSAJWK `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, err
	}
	return doc.Keys, nil
}

// Forward replays an incoming HTTP request (with pre-read body bytes) to legacy Java qits-idp
// and writes Java's status, headers (including Set-Cookie and Location), and body directly to w.
// Returns true if the upstream answered (any HTTP status), or false if dialing upstream failed.
func (c *Client) Forward(w http.ResponseWriter, r *http.Request, body []byte, reason string) bool {
	if c == nil {
		return false
	}
	target := c.origin + r.URL.RequestURI()
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, bodyReader)
	if err != nil {
		if c.log != nil {
			c.log.Warn("upstream request build failed", "reason", reason, "path", r.URL.Path, "error", err)
		}
		return false
	}
	copyRequestHeaders(req.Header, r.Header)
	if r.Host != "" {
		req.Header.Set("X-Forwarded-Host", r.Host)
	}
	if r.TLS != nil && req.Header.Get("X-Forwarded-Proto") == "" {
		req.Header.Set("X-Forwarded-Proto", "https")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		if c.log != nil {
			c.log.Warn("upstream forward failed", "reason", reason, "method", r.Method, "path", r.URL.Path, "error", err)
		}
		return false
	}
	defer resp.Body.Close()

	if c.log != nil {
		c.log.Info("proxied unknown secret to legacy java idp",
			"reason", reason,
			"method", r.Method,
			"path", r.URL.Path,
			"status", resp.StatusCode,
		)
	}

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	return true
}

func copyRequestHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isHopByHop(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailers", "transfer-encoding", "upgrade", "content-length":
		return true
	default:
		return false
	}
}
