package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

const (
	MaxBodyBytes = 1 << 20 // 1 MiB
	BasicRealm   = `Basic realm="qits-platform-idp"`
)

type errorBody struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeOAuthError(w http.ResponseWriter, err *idpcrypto.OAuthError) {
	setNoStore(w)
	if err.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", BasicRealm)
	}
	writeJSON(w, err.Status, errorBody{
		Error:            err.Code,
		ErrorDescription: err.Description,
	})
}

func writeAuthError(w http.ResponseWriter, err *idpcrypto.AuthError) {
	setNoStore(w)
	writeJSON(w, err.Status, errorBody{
		Error:            err.Code,
		ErrorDescription: err.Description,
	})
}

// writeError answers err: a refusal as it is, anything else as the 500, whose cause goes to the log.
func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	h.logFailure(r.Context(), err)
	status, body := errorOf(err)
	setNoStore(w)
	if status == http.StatusUnauthorized && errors.As(err, new(*idpcrypto.OAuthError)) {
		w.Header().Set("WWW-Authenticate", BasicRealm)
	}
	writeJSON(w, status, body)
}

// errorOf is the status and the body of err. One that is no refusal says nothing of its cause.
func errorOf(err error) (int, errorBody) {
	var oerr *idpcrypto.OAuthError
	if errors.As(err, &oerr) {
		return oerr.Status, errorBody{Error: oerr.Code, ErrorDescription: oerr.Description}
	}
	var aerr *idpcrypto.AuthError
	if errors.As(err, &aerr) {
		return aerr.Status, errorBody{Error: aerr.Code, ErrorDescription: aerr.Description}
	}
	return http.StatusInternalServerError, errorBody{Error: "server_error", ErrorDescription: "internal server error"}
}

// logFailure logs the cause of a 500. A refusal is no failure, and neither is a caller who left.
func (h *Handler) logFailure(ctx context.Context, err error) {
	if h.Log == nil || errors.As(err, new(*idpcrypto.OAuthError)) || errors.As(err, new(*idpcrypto.AuthError)) {
		return
	}
	if httpx.CallerGone(new(http.Request).WithContext(ctx), err) {
		h.Log.DebugContext(ctx, "the caller of a request left", "error", err)
		return
	}
	h.Log.ErrorContext(ctx, "a request failed", "error", err)
}

// bearerRefusal is the answer to a JWT that did not verify. One that could not be judged is no refusal.
func bearerRefusal(err error) error {
	if errors.Is(err, domain.ErrKeysUnread) {
		return err
	}
	return idpcrypto.InvalidToken("invalid bearer token")
}

func readBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes))
}

// parseBasicHeader extracts (clientID, secret, present, ok) from Authorization: Basic ...
func parseBasicHeader(auth string) (clientID, secret string, present, ok bool) {
	if auth == "" {
		return "", "", false, false
	}
	if len(auth) < 6 || !strings.EqualFold(auth[:6], "Basic ") {
		return "", "", false, false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[6:]))
	if err != nil {
		return "", "", true, false
	}
	id, sec, found := strings.Cut(string(decoded), ":")
	if !found || id == "" {
		return "", "", true, false
	}
	return id, sec, true, true
}

func parseBearerHeader(auth string) (token string, present bool) {
	if len(auth) >= 7 && strings.EqualFold(auth[:7], "Bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if tok != "" {
			return tok, true
		}
	}
	return "", false
}

type callerResult struct {
	client      *domain.Client
	account     *domain.Account
	session     *domain.LiveSession
	opaqueToken *domain.CommissionedTokenRecord
	jwtClaims   jwt.MapClaims
	// onboardingClientID is qits-onboarding's service client, when that is
	// the caller (requireRegisterTokenCaller only).
	onboardingClientID string
	// collectorID is the service client that collects (collector only).
	collectorID string
	// adminAgent is the admin agent (qits:admin-agent), as the register tokens record it.
	adminAgent string
	// agentsPerson is the person the admin agent works for, if its credential names one.
	agentsPerson *uuid.UUID
	// cookies are the request's Cookie headers.
	cookies []string
	err     error
}

// authenticateBasicClient validates Basic credentials against ClientRegistry.
func (h *Handler) authenticateBasicClient(ctx context.Context, r *http.Request) callerResult {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	id, sec, present, ok := parseBasicHeader(auth)
	if !present || !ok {
		return callerResult{err: idpcrypto.InvalidClient("client authentication required")}
	}
	client, _, matched, err := h.Clients.Authenticate(ctx, id, sec)
	if err != nil {
		return callerResult{err: err}
	}
	if !matched {
		return callerResult{err: idpcrypto.InvalidClient("invalid client credentials")}
	}
	return callerResult{client: &client}
}

func (h *Handler) requireStaticSystem(ctx context.Context, r *http.Request) callerResult {
	res := h.authenticateBasicClient(ctx, r)
	if res.err != nil {
		return res
	}
	if res.client.Commissioned || !res.client.HasRole(idpcrypto.RoleSystem) {
		return callerResult{err: idpcrypto.AccessDenied("service client with qits:system required")}
	}
	return res
}

func (h *Handler) requireBasicRoles(ctx context.Context, r *http.Request, roles ...string) callerResult {
	res := h.authenticateBasicClient(ctx, r)
	if res.err != nil {
		return res
	}
	for _, role := range roles {
		if res.client.HasRole(role) {
			return res
		}
	}
	return callerResult{err: idpcrypto.AccessDenied("insufficient role")}
}

// readSession resolves the qits-session cookie strictly.
func (h *Handler) readSession(ctx context.Context, r *http.Request) (domain.LiveSession, bool, bool, error) {
	val, present, dup := StrictCookieValue(r.Header.Values("Cookie"), SessionCookieName)
	if !present || dup || val == "" {
		return domain.LiveSession{}, false, false, nil
	}
	return h.Sessions.Introspect(ctx, val)
}

func (h *Handler) requireBrowserSession(ctx context.Context, r *http.Request) callerResult {
	sess, _, live, err := h.readSession(ctx, r)
	if err != nil {
		return callerResult{err: err}
	}
	if !live {
		return callerResult{err: idpcrypto.AuthInvalidCredentials("session required")}
	}
	return callerResult{session: &sess, account: &sess.Account}
}

// requireAdmin admits a person with qits:admin, an admin agent alike (qits-5558), and by Basic a static
// service client with qits:system. With allowConfiguring also the desk and a service's bearer.
func (h *Handler) requireAdmin(ctx context.Context, r *http.Request, allowConfiguring bool) callerResult {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		sess, _, live, err := h.readSession(ctx, r)
		if err != nil {
			return callerResult{err: err}
		}
		if !live {
			return callerResult{err: idpcrypto.AuthInvalidCredentials("session required")}
		}
		if !sess.Account.HasRole(idpcrypto.RoleAdmin) {
			return callerResult{err: idpcrypto.AccessDenied("qits:admin required")}
		}
		return callerResult{session: &sess, account: &sess.Account}
	}

	if _, _, present, _ := parseBasicHeader(auth); present {
		return h.requireStaticSystem(ctx, r)
	}

	if tok, ok := parseBearerHeader(auth); ok {
		if strings.HasPrefix(tok, idpcrypto.TokenValuePrefix) {
			rec, found, err := h.CommissionedTokens.Introspect(ctx, tok)
			if err != nil {
				return callerResult{err: err}
			}
			if !found {
				return callerResult{err: idpcrypto.InvalidToken("invalid bearer token")}
			}
			roles := idpcrypto.CommissionRoles(rec.ContextKind)
			if containsStr(roles, idpcrypto.RoleAdminAgent) {
				return h.liveAdminAgent(ctx, r, rec.Owner, rec.Subject, rec.Claims, rec.UserID)
			}
			if !allowConfiguring {
				return callerResult{err: idpcrypto.AccessDenied("qits:admin or qits:admin-agent required")}
			}
			if containsStr(roles, idpcrypto.RoleDeskAdmin) || containsStr(roles, idpcrypto.RoleSystem) {
				return callerResult{opaqueToken: &rec}
			}
			return callerResult{err: idpcrypto.AccessDenied("qits:admin, qits:admin-agent, qits:desk-admin, or qits:system required")}
		}
		claims, _, err := h.Keys.VerifyJWT(ctx, tok)
		if err != nil {
			return callerResult{err: bearerRefusal(err)}
		}
		groups := claimStringSlice(claims["groups"])
		if allowConfiguring {
			if containsStr(groups, idpcrypto.RoleDeskAdmin) || containsStr(groups, idpcrypto.RoleSystem) {
				return callerResult{jwtClaims: claims}
			}
		}
		if containsStr(groups, idpcrypto.RoleAdminAgent) {
			return h.requireAdminAgent(ctx, r, claims)
		}
		if !containsStr(groups, idpcrypto.RoleAdmin) {
			return callerResult{err: idpcrypto.AccessDenied("qits:admin required")}
		}
		sub, _ := claims["sub"].(string)
		uid, err := uuid.Parse(sub)
		if err != nil {
			return callerResult{err: idpcrypto.AccessDenied("person qits:admin bearer required")}
		}
		acct, found, err := h.Users.ByID(ctx, uid)
		if err != nil {
			return callerResult{err: err}
		}
		if !found {
			return callerResult{err: idpcrypto.AccessDenied("user not found")}
		}
		if !acct.HasRole(idpcrypto.RoleAdmin) {
			return callerResult{err: idpcrypto.AccessDenied("qits:admin required")}
		}
		return callerResult{account: &acct, jwtClaims: claims}
	}

	return callerResult{err: idpcrypto.InvalidClient("unsupported authorization scheme")}
}

// requireAdminAgent admits the admin agent that a JWT names. Like the role of a person, its role counts
// only while the idp has it: the token or client that the JWT was made for still lives, and is an admin
// agent's.
func (h *Handler) requireAdminAgent(ctx context.Context, r *http.Request, claims jwt.MapClaims) callerResult {
	sub, _ := claims["sub"].(string)
	switch {
	case strings.HasPrefix(sub, idpcrypto.TokenSubjectPrefix):
		rec, found, err := h.CommissionedTokens.BySubject(ctx, sub)
		if err != nil {
			return callerResult{err: err}
		}
		if found && containsStr(idpcrypto.CommissionRoles(rec.ContextKind), idpcrypto.RoleAdminAgent) {
			return h.liveAdminAgent(ctx, r, rec.Owner, rec.Subject, rec.Claims, rec.UserID)
		}
	case strings.HasPrefix(sub, idpcrypto.DynamicClientPrefix):
		rec, found, err := h.DynamicClients.ByID(ctx, sub)
		if err != nil {
			return callerResult{err: err}
		}
		if found && containsStr(idpcrypto.CommissionRoles(rec.ContextKind), idpcrypto.RoleAdminAgent) {
			return h.liveAdminAgent(ctx, r, rec.Owner, rec.ClientID, rec.Claims, nil)
		}
	}
	return callerResult{err: idpcrypto.AccessDenied("live qits:admin-agent required")}
}

// liveAdminAgent admits an admin agent whose credential was found. qits-workspaces has to have commissioned
// it, and still exist: before qits-5597 every other service client could commission itself an admin agent, and
// would be here what requireRegisterTokenCaller refuses it.
func (h *Handler) liveAdminAgent(ctx context.Context, r *http.Request, owner, subject string, claims map[string]string, person *uuid.UUID) callerResult {
	refused := callerResult{err: idpcrypto.AccessDenied("live qits:admin-agent required")}
	if owner != h.Cfg.AgentCommissionerClientID() {
		h.warnRefused(ctx, r, owner, subject)
		return refused
	}
	exists, err := h.ServiceClients.Exists(ctx, owner)
	if err != nil {
		return callerResult{err: err}
	}
	if !exists {
		return refused
	}
	return callerResult{adminAgent: agentActor(subject, claims), agentsPerson: person}
}

// agentActor names an agent in a record: agent:<its id>, or its subject when its token states no id.
func agentActor(subject string, claims map[string]string) string {
	if id := claims["agent_id"]; id != "" && len(id) <= 64 {
		return "agent:" + id
	}
	return "agent:" + subject
}

// requireRegisterTokenCaller admits who may mint a register token and read one
// by id: a person with qits:admin, an admin agent, a service client of RegisterTokenMinters,
// and qits-onboarding's own (qits-4230), which its callerResult carries in
// onboardingClientID. No other service client: with a token of its own it could
// make itself an admin.
func (h *Handler) requireRegisterTokenCaller(ctx context.Context, r *http.Request) callerResult {
	clientID, ok, err := h.onboardingClient(ctx, r)
	if err != nil {
		return callerResult{err: err}
	}
	if ok {
		return callerResult{onboardingClientID: clientID}
	}
	res := h.requireAdmin(ctx, r, false)
	if res.err == nil && res.client != nil && !h.Cfg.RegisterTokenMinters[res.client.ClientID] {
		h.warnRefused(ctx, r, res.client.ClientID, "")
		return callerResult{err: idpcrypto.AccessDenied("this service client may not use register tokens")}
	}
	return res
}

// requireAdminNoService admits a person with qits:admin and an admin agent, and no service client.
func (h *Handler) requireAdminNoService(ctx context.Context, r *http.Request) callerResult {
	res := h.requireAdmin(ctx, r, false)
	if res.err == nil && res.client != nil {
		h.warnRefused(ctx, r, res.client.ClientID, "")
		return callerResult{err: idpcrypto.AccessDenied("only a person with qits:admin or an admin agent may do this")}
	}
	return res
}

// requirePerson admits a person, by the browser session or the bearer of `qits login`. A token that a
// service exchanged one for is not the person.
func (h *Handler) requirePerson(ctx context.Context, r *http.Request) callerResult {
	res := h.requireSessionOrCLIBearer(ctx, r)
	if _, exchanged := res.jwtClaims["act"]; res.err == nil && exchanged {
		return callerResult{err: idpcrypto.AccessDenied("only a person may do this")}
	}
	return res
}

// requireDeviceTokenMinter admits a person, an admin agent, and by Basic a service client of
// RegisterTokenMinters. For whom each may mint, the operation says.
func (h *Handler) requireDeviceTokenMinter(ctx context.Context, r *http.Request) callerResult {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if _, _, present, _ := parseBasicHeader(auth); !present {
		if tok, ok := parseBearerHeader(auth); ok {
			agent, err := h.isAdminAgent(ctx, tok)
			if err != nil {
				return callerResult{err: err}
			}
			if agent {
				return h.requireAdmin(ctx, r, false)
			}
		}
		return h.requirePerson(ctx, r)
	}
	res := h.requireStaticSystem(ctx, r)
	if res.err == nil && !h.Cfg.RegisterTokenMinters[res.client.ClientID] {
		h.warnRefused(ctx, r, res.client.ClientID, "")
		return callerResult{err: idpcrypto.AccessDenied("this service client may not use register tokens")}
	}
	return res
}

// isAdminAgent tells whether tok says that it is an admin agent's; requireAdmin then checks it. A token
// that a service exchanged one for is not, as in requirePerson.
func (h *Handler) isAdminAgent(ctx context.Context, tok string) (bool, error) {
	if strings.HasPrefix(tok, idpcrypto.TokenValuePrefix) {
		rec, found, err := h.CommissionedTokens.Introspect(ctx, tok)
		if err != nil {
			return false, err
		}
		if !found {
			return false, idpcrypto.InvalidToken("invalid bearer token")
		}
		return containsStr(idpcrypto.CommissionRoles(rec.ContextKind), idpcrypto.RoleAdminAgent), nil
	}
	claims, _, err := h.Keys.VerifyJWT(ctx, tok)
	if err != nil {
		return false, bearerRefusal(err)
	}
	_, exchanged := claims["act"]
	return !exchanged && containsStr(claimStringSlice(claims["groups"]), idpcrypto.RoleAdminAgent), nil
}

// onboardingClient reports whether r carries a client_credentials JWT this idp
// issued to qits-onboarding's own service client, and answers its client id.
// It recognises the client the way every service client is named and issued
// (domain.TokenService.ForClient): sub is the client id
// <environment>-<application>, groups carries clients/<client id>, and the
// client is a live static service client. A token with an act claim (an
// exchanged one) or a context_kind (a commissioned client or token) is never
// it, nor is any other client's. With an error it is not known.
func (h *Handler) onboardingClient(ctx context.Context, r *http.Request) (string, bool, error) {
	if h.Cfg.OnboardingApplication == "" {
		return "", false, nil
	}
	tok, ok := parseBearerHeader(strings.TrimSpace(r.Header.Get("Authorization")))
	if !ok || strings.HasPrefix(tok, idpcrypto.TokenValuePrefix) {
		return "", false, nil
	}
	claims, _, err := h.Keys.VerifyJWT(ctx, tok)
	if errors.Is(err, domain.ErrKeysUnread) {
		return "", false, err
	}
	if err != nil {
		return "", false, nil
	}
	if _, has := claims["act"]; has {
		return "", false, nil
	}
	if _, has := claims["context_kind"]; has {
		return "", false, nil
	}
	want := h.Cfg.OnboardingClientID()
	if sub, _ := claims["sub"].(string); sub != want {
		return "", false, nil
	}
	if !containsStr(claimStringSlice(claims["groups"]), idpcrypto.SelfRolePrefix+want) {
		return "", false, nil
	}
	if h.ServiceClients == nil {
		return "", false, nil
	}
	exists, err := h.ServiceClients.Exists(ctx, want)
	if err != nil || !exists {
		return "", false, err
	}
	return want, true, nil
}

// requireServiceClientReader implements IdpServiceClientsController.requireReader.
func (h *Handler) requireServiceClientReader(ctx context.Context, r *http.Request) callerResult {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return h.requireAdmin(ctx, r, false)
	}
	if _, _, present, _ := parseBasicHeader(auth); present {
		return h.requireStaticSystem(ctx, r)
	}
	if tok, ok := parseBearerHeader(auth); ok {
		allowed := []string{
			idpcrypto.RoleAgent,
			idpcrypto.RoleSystem,
			idpcrypto.RoleAdmin,
			idpcrypto.RoleAdminAgent,
			idpcrypto.RoleDeskAdmin,
		}
		if strings.HasPrefix(tok, idpcrypto.TokenValuePrefix) {
			rec, found, err := h.CommissionedTokens.Introspect(ctx, tok)
			if err != nil {
				return callerResult{err: err}
			}
			if !found {
				return callerResult{err: idpcrypto.InvalidToken("invalid bearer token")}
			}
			roles := idpcrypto.CommissionRoles(rec.ContextKind)
			for _, role := range allowed {
				if containsStr(roles, role) {
					return callerResult{opaqueToken: &rec}
				}
			}
			return callerResult{err: idpcrypto.AccessDenied("insufficient role")}
		}
		claims, _, err := h.Keys.VerifyJWT(ctx, tok)
		if err != nil {
			return callerResult{err: bearerRefusal(err)}
		}
		groups := claimStringSlice(claims["groups"])
		for _, role := range allowed {
			if containsStr(groups, role) {
				return callerResult{jwtClaims: claims}
			}
		}
		return callerResult{err: idpcrypto.AccessDenied("insufficient role")}
	}
	return callerResult{err: idpcrypto.InvalidClient("unsupported authorization scheme")}
}

// requireSessionOrCLIBearer implements IdpRememberedDevicesController auth.
func (h *Handler) requireSessionOrCLIBearer(ctx context.Context, r *http.Request) callerResult {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return h.requireBrowserSession(ctx, r)
	}
	tok, ok := parseBearerHeader(auth)
	if !ok {
		return callerResult{err: idpcrypto.AccessDenied("bearer or browser session required")}
	}
	if strings.HasPrefix(tok, idpcrypto.TokenValuePrefix) {
		return callerResult{err: idpcrypto.AccessDenied("commissioned token cannot access remembered devices")}
	}
	claims, _, err := h.Keys.VerifyJWT(ctx, tok)
	if err != nil {
		return callerResult{err: bearerRefusal(err)}
	}
	credType, _ := claims["credential_type"].(string)
	if credType != "cli" {
		return callerResult{err: idpcrypto.AccessDenied("cli credential required")}
	}
	sub, _ := claims["sub"].(string)
	uid, err := uuid.Parse(sub)
	if err != nil {
		return callerResult{err: idpcrypto.AccessDenied("invalid user subject")}
	}
	acct, found, err := h.Users.ByID(ctx, uid)
	if err != nil {
		return callerResult{err: err}
	}
	if !found {
		return callerResult{err: idpcrypto.AccessDenied("user not found")}
	}
	return callerResult{account: &acct, jwtClaims: claims}
}

func claimStringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

func containsStr(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
