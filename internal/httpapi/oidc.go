package httpapi

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

const (
	GrantTypeClientCredentials = "client_credentials"
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeRefreshToken      = "refresh_token"
	GrantTypeTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeAccessToken       = "urn:ietf:params:oauth:token-type:access_token"
)

type openIDConfigResponse struct {
	Issuer                             string   `json:"issuer"`
	AuthorizationEndpoint              string   `json:"authorization_endpoint"`
	TokenEndpoint                      string   `json:"token_endpoint"`
	JwksURI                            string   `json:"jwks_uri"`
	GrantTypesSupported                []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported  []string `json:"token_endpoint_auth_methods_supported"`
	ResponseTypesSupported             []string `json:"response_types_supported"`
	CodeChallengeMethodsSupported      []string `json:"code_challenge_methods_supported"`
	SubjectTypesSupported              []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported   []string `json:"id_token_signing_alg_values_supported"`
	ClaimsSupported                    []string `json:"claims_supported"`
}

func (h *Handler) handleOpenIDConfiguration(w http.ResponseWriter, r *http.Request) {
	base := h.endpointBaseForRequest(r)
	writeJSON(w, http.StatusOK, openIDConfigResponse{
		Issuer:                h.Cfg.Issuer,
		AuthorizationEndpoint: base + "/authorize",
		TokenEndpoint:         base + "/token",
		JwksURI:               base + "/jwks",
		GrantTypesSupported: []string{
			GrantTypeClientCredentials,
			GrantTypeAuthorizationCode,
			GrantTypeRefreshToken,
		},
		TokenEndpointAuthMethodsSupported: []string{
			"client_secret_basic",
			"client_secret_post",
			"none",
		},
		ResponseTypesSupported:           []string{"code"},
		CodeChallengeMethodsSupported:    []string{"S256"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{"RS256"},
		ClaimsSupported: []string{
			"iss", "sub", "aud", "groups", "exp", "iat", "jti",
			"credential_type", "git_ref_pattern",
			"project", "workspace", "branch", "agent", "entity", "repository",
		},
	})
}

func (h *Handler) endpointBaseForRequest(r *http.Request) string {
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host != "" {
		host, _, _ = strings.Cut(host, ",")
		host = strings.TrimSpace(host)
	}
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if h.matchesCanonicalAuthority(host) {
		return h.Cfg.CanonicalOrigin() + "/idp"
	}
	return h.Cfg.EndpointBase
}

func (h *Handler) matchesCanonicalAuthority(host string) bool {
	if host == "" {
		return false
	}
	lower := strings.ToLower(host)
	canon := strings.ToLower(h.Cfg.CanonicalAuthority())
	if lower == canon {
		return true
	}
	if !h.Cfg.Local() && (lower == canon+":443" || lower == canon+":80") {
		return true
	}
	return false
}

func (h *Handler) handleJWKS(w http.ResponseWriter, r *http.Request) {
	keys := h.Keys.JWKS()
	if h.Upstream != nil {
		if extra, err := h.Upstream.FetchJWKS(r.Context()); err == nil && len(extra) > 0 {
			seen := make(map[string]bool, len(keys))
			for _, k := range keys {
				seen[k.Kid] = true
			}
			for _, k := range extra {
				if !seen[k.Kid] {
					seen[k.Kid] = true
					keys = append(keys, k)
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Keys []idpcrypto.RSAJWK `json:"keys"`
	}{Keys: keys})
}

func (h *Handler) handleToken(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("could not read request body"))
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("malformed form body"))
		return
	}
	grantType := strings.TrimSpace(form.Get("grant_type"))
	if grantType == "" {
		writeOAuthError(w, idpcrypto.InvalidRequest("grant_type is required"))
		return
	}

	switch grantType {
	case GrantTypeClientCredentials:
		h.handleClientCredentials(w, r, form, body)
	case GrantTypeTokenExchange:
		h.handleTokenExchange(w, r, form, body)
	case GrantTypeAuthorizationCode:
		h.handleAuthorizationCodeGrant(w, r, form, body)
	case GrantTypeRefreshToken:
		h.handleRefreshTokenGrant(w, r, form, body)
	default:
		writeOAuthError(w, idpcrypto.UnsupportedGrantType("unsupported grant_type"))
	}
}

func (h *Handler) extractConfidentialClient(r *http.Request, form url.Values) (clientID, secret string, err *idpcrypto.OAuthError) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	basicID, basicSec, hasBasic, basicOK := parseBasicHeader(authHeader)
	if authHeader != "" && !hasBasic {
		return "", "", idpcrypto.InvalidClient("unsupported authorization scheme")
	}
	formID := strings.TrimSpace(form.Get("client_id"))
	formSec := form.Get("client_secret")
	hasForm := formID != "" || formSec != ""

	if hasBasic && hasForm {
		return "", "", idpcrypto.InvalidRequest("cannot supply both Basic auth and form client credentials")
	}
	if hasBasic {
		if !basicOK {
			return "", "", idpcrypto.InvalidClient("malformed Basic credentials")
		}
		return basicID, basicSec, nil
	}
	if formID == "" || formSec == "" {
		return "", "", idpcrypto.InvalidClient("client credentials required")
	}
	return formID, formSec, nil
}

func (h *Handler) handleClientCredentials(w http.ResponseWriter, r *http.Request, form url.Values, rawBody []byte) {
	clientID, secret, oauthErr := h.extractConfidentialClient(r, form)
	if oauthErr != nil {
		writeOAuthError(w, oauthErr)
		return
	}
	client, known, matched := h.Clients.Authenticate(r.Context(), clientID, secret)
	if !matched {
		if h.Upstream != nil && (!known || h.Upstream != nil) {
			if h.Upstream.Forward(w, r, rawBody, "token:client_credentials:"+idpcrypto.LoggableClientID(clientID)) {
				return
			}
		}
		writeOAuthError(w, idpcrypto.InvalidClient("invalid client credentials"))
		return
	}
	issued, err := h.Tokens.ForClient(client)
	if err != nil {
		writeError(w, err)
		return
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}{
		AccessToken: issued.AccessToken,
		TokenType:   "Bearer",
		ExpiresIn:   issued.ExpiresIn,
	})
}

func (h *Handler) handleTokenExchange(w http.ResponseWriter, r *http.Request, form url.Values, rawBody []byte) {
	clientID, secret, oauthErr := h.extractConfidentialClient(r, form)
	if oauthErr != nil {
		writeOAuthError(w, oauthErr)
		return
	}
	actor, known, matched := h.Clients.Authenticate(r.Context(), clientID, secret)
	if !matched {
		if h.Upstream != nil && (!known || h.Upstream != nil) {
			if h.Upstream.Forward(w, r, rawBody, "token:exchange:actor:"+idpcrypto.LoggableClientID(clientID)) {
				return
			}
		}
		writeOAuthError(w, idpcrypto.InvalidClient("invalid client credentials"))
		return
	}
	subjectToken := strings.TrimSpace(form.Get("subject_token"))
	subjectTokenType := strings.TrimSpace(form.Get("subject_token_type"))
	if subjectToken == "" || subjectTokenType == "" {
		writeOAuthError(w, idpcrypto.InvalidRequest("subject_token and subject_token_type are required"))
		return
	}
	if subjectTokenType != TokenTypeAccessToken {
		writeOAuthError(w, idpcrypto.InvalidRequest("unsupported subject_token_type"))
		return
	}
	issued, subjectKnown, err := h.Tokens.Exchanged(r.Context(), actor, subjectToken, h.CommissionedTokens)
	if err != nil {
		if !subjectKnown && h.Upstream != nil {
			if h.Upstream.Forward(w, r, rawBody, "token:exchange:unknown_subject") {
				return
			}
		}
		writeError(w, err)
		return
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, struct {
		AccessToken     string `json:"access_token"`
		IssuedTokenType string `json:"issued_token_type"`
		TokenType       string `json:"token_type"`
		ExpiresIn       int64  `json:"expires_in"`
	}{
		AccessToken:     issued.AccessToken,
		IssuedTokenType: TokenTypeAccessToken,
		TokenType:       "Bearer",
		ExpiresIn:       issued.ExpiresIn,
	})
}

func (h *Handler) extractPublicClient(r *http.Request, form url.Values) (config.PublicClient, *idpcrypto.OAuthError) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return config.PublicClient{}, idpcrypto.InvalidRequest("public clients must not send Authorization header")
	}
	if form.Get("client_secret") != "" {
		return config.PublicClient{}, idpcrypto.InvalidClient("public clients must not send client_secret")
	}
	clientID := strings.TrimSpace(form.Get("client_id"))
	pc, ok := h.Cfg.PublicClientByID(clientID)
	if !ok {
		return config.PublicClient{}, idpcrypto.InvalidClient("unknown public client")
	}
	return pc, nil
}

func (h *Handler) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request, form url.Values, rawBody []byte) {
	pc, oauthErr := h.extractPublicClient(r, form)
	if oauthErr != nil {
		writeOAuthError(w, oauthErr)
		return
	}
	code := strings.TrimSpace(form.Get("code"))
	redirectURI := strings.TrimSpace(form.Get("redirect_uri"))
	verifier := strings.TrimSpace(form.Get("code_verifier"))
	if code == "" || redirectURI == "" || verifier == "" {
		writeOAuthError(w, idpcrypto.InvalidRequest("code, redirect_uri, and code_verifier are required"))
		return
	}
	grant, known, err := h.Workstations.ExchangeCode(r.Context(), pc, code, redirectURI, verifier)
	if err != nil {
		if !known && h.Upstream != nil {
			if h.Upstream.Forward(w, r, rawBody, "token:authorization_code") {
				return
			}
		}
		writeError(w, err)
		return
	}
	h.mintPublicTokenResponse(w, r, pc, grant)
}

func (h *Handler) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request, form url.Values, rawBody []byte) {
	pc, oauthErr := h.extractPublicClient(r, form)
	if oauthErr != nil {
		writeOAuthError(w, oauthErr)
		return
	}
	refresh := strings.TrimSpace(form.Get("refresh_token"))
	if refresh == "" {
		writeOAuthError(w, idpcrypto.InvalidRequest("refresh_token is required"))
		return
	}
	grant, known, err := h.Workstations.Refresh(r.Context(), pc, refresh)
	if err != nil {
		if !known && h.Upstream != nil {
			if h.Upstream.Forward(w, r, rawBody, "token:refresh_token") {
				return
			}
		}
		writeError(w, err)
		return
	}
	h.mintPublicTokenResponse(w, r, pc, grant)
}

func (h *Handler) mintPublicTokenResponse(w http.ResponseWriter, r *http.Request, pc config.PublicClient, grant domain.RefreshGrant) {
	acct, found, err := h.Users.ByID(r.Context(), grant.UserID)
	if err != nil {
		writeError(w, err)
		return
	}
	if !found {
		writeOAuthError(w, idpcrypto.InvalidGrant("user no longer exists"))
		return
	}
	issued, err := h.Tokens.ForPublicClient(pc, acct.UserID, acct.Roles)
	if err != nil {
		writeError(w, err)
		return
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, struct {
		AccessToken      string `json:"access_token"`
		TokenType        string `json:"token_type"`
		ExpiresIn        int64  `json:"expires_in"`
		RefreshToken     string `json:"refresh_token"`
		RefreshExpiresIn int64  `json:"refresh_expires_in"`
	}{
		AccessToken:      issued.AccessToken,
		TokenType:        "Bearer",
		ExpiresIn:        issued.ExpiresIn,
		RefreshToken:     grant.RefreshToken,
		RefreshExpiresIn: grant.RefreshExpiresIn,
	})
}

func (h *Handler) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	state := q.Get("state")

	// Pre-target validation: never redirect to an unvalidated redirect_uri.
	pc, ok := h.Cfg.PublicClientByID(clientID)
	if !ok {
		writeOAuthError(w, idpcrypto.InvalidRequest("unknown client_id"))
		return
	}
	isLoopback, validRedirect := h.validateRedirectURI(pc, redirectURI)
	if !validRedirect {
		writeOAuthError(w, idpcrypto.InvalidRequest("invalid redirect_uri"))
		return
	}

	// Browser session check
	sess, known, live, err := h.readSession(r.Context(), r)
	if err != nil {
		writeError(w, err)
		return
	}
	if !live {
		val, present, dup := StrictCookieValue(r.Header.Values("Cookie"), SessionCookieName)
		if present && !dup && val != "" && !known && h.Upstream != nil {
			if h.Upstream.Forward(w, r, nil, "authorize:unknown_session") {
				return
			}
		}
		// Bounce to login page with return_host and return_path
		loginURL := fmt.Sprintf("%s/idp/login?return_host=%s&return_path=%s",
			h.Cfg.CanonicalOrigin(),
			url.QueryEscape(h.Cfg.CanonicalAuthority()),
			url.QueryEscape(r.URL.RequestURI()),
		)
		w.Header().Set("Location", loginURL)
		w.WriteHeader(http.StatusSeeOther)
		return
	}

	// Post-target parameter checks
	authorizeErr := func(oerr *idpcrypto.OAuthError) {
		if isLoopback {
			writeOAuthError(w, oerr)
			return
		}
		target := appendQueryParam(redirectURI, "error", oerr.Code)
		if state != "" {
			target = appendQueryParam(target, "state", state)
		}
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusSeeOther)
	}

	if responseType != "code" {
		authorizeErr(idpcrypto.InvalidRequest("response_type must be code"))
		return
	}
	if codeChallengeMethod != "S256" {
		authorizeErr(idpcrypto.InvalidRequest("code_challenge_method must be S256"))
		return
	}
	if !idpcrypto.ValidCodeChallenge(codeChallenge) {
		authorizeErr(idpcrypto.InvalidRequest("invalid code_challenge"))
		return
	}

	code, err := h.Workstations.Authorize(r.Context(), pc, sess.Account.UserID, redirectURI, codeChallenge)
	if err != nil {
		var oerr *idpcrypto.OAuthError
		if errAs(err, &oerr) {
			authorizeErr(oerr)
			return
		}
		writeError(w, err)
		return
	}
	target := appendQueryParam(redirectURI, "code", code)
	if state != "" {
		target = appendQueryParam(target, "state", state)
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

func (h *Handler) validateRedirectURI(pc config.PublicClient, raw string) (isLoopback bool, valid bool) {
	if raw == "" {
		return false, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false, false
	}
	switch pc.Kind {
	case config.PublicClientWorkstation:
		return true, isLoopbackCallback(u, false)
	case config.PublicClientCLI:
		canonCLI := h.Cfg.CanonicalOrigin() + "/idp/connect/cli"
		endpointCLI := h.Cfg.EndpointBase + "/connect/cli"
		if raw == canonCLI || raw == endpointCLI {
			return false, true
		}
		return true, isLoopbackCallback(u, false)
	case config.PublicClientDevSPA:
		return false, isLoopbackCallback(u, true) && u.Path == "/auth/callback"
	case config.PublicClientSPA:
		if strings.ToLower(u.Scheme) != "https" || u.Port() != "" || u.Path != "/auth/callback" {
			return false, false
		}
		return false, BrowserSsoAllowedHost(h.Cfg, u.Hostname())
	default:
		return false, false
	}
}

func isLoopbackCallback(u *url.URL, allowLocalhost bool) bool {
	if strings.ToLower(u.Scheme) != "http" {
		return false
	}
	port := u.Port()
	if port == "" {
		return false
	}
	host := u.Hostname()
	switch host {
	case "127.0.0.1", "::1":
	case "localhost":
		if !allowLocalhost {
			return false
		}
	default:
		return false
	}
	return strings.TrimSpace(u.Path) != "" && strings.HasPrefix(u.Path, "/")
}

func appendQueryParam(base, key, val string) string {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + url.QueryEscape(key) + "=" + url.QueryEscape(val)
}

func errAs[T error](err error, target *T) bool {
	if err == nil {
		return false
	}
	if v, ok := err.(T); ok {
		*target = v
		return true
	}
	return false
}
