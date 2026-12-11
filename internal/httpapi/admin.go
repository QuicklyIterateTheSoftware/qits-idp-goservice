package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

// Register tokens

func (h *Handler) handleMintRegisterToken(w http.ResponseWriter, r *http.Request) {
	caller := h.requireAdmin(r.Context(), r, false)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "register-tokens:mint") {
			return
		}
		writeError(w, caller.err)
		return
	}
	mintedBy := ""
	if caller.client != nil {
		mintedBy = caller.client.ClientID
	} else if caller.account != nil {
		mintedBy = "user:" + caller.account.UserID.String()
	}
	mint, err := h.RegisterTokens.Mint(r.Context(), mintedBy)
	if err != nil {
		writeError(w, err)
		return
	}
	setNoStore(w)
	writeJSON(w, http.StatusCreated, struct {
		ID        string `json:"id"`
		Token     string `json:"token"`
		CreatedAt string `json:"createdAt"`
	}{
		ID:        mint.ID.String(),
		Token:     mint.Token,
		CreatedAt: formatInstant(mint.CreatedAt),
	})
}

// Users & user-subjects

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request) {
	caller := h.requireAdmin(r.Context(), r, false)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "users:list") {
			return
		}
		writeError(w, caller.err)
		return
	}
	users, err := h.Users.List(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	type userView struct {
		Username  string   `json:"username"`
		CreatedAt string   `json:"createdAt"`
		Roles     []string `json:"roles"`
	}
	out := make([]userView, 0, len(users))
	for _, u := range users {
		out = append(out, userView{
			Username:  u.Username,
			CreatedAt: formatInstant(u.CreatedAt),
			Roles:     u.Roles,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	caller := h.requireAdmin(r.Context(), r, false)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "users:delete") {
			return
		}
		writeError(w, caller.err)
		return
	}
	var selfID *uuid.UUID
	if caller.account != nil {
		id := caller.account.UserID
		selfID = &id
	}
	username := r.PathValue("username")
	if err := h.Users.Delete(r.Context(), username, selfID); err != nil {
		var oerr *idpcrypto.OAuthError
		if errors.As(err, &oerr) && oerr.Code == "not_found" && h.Upstream != nil {
			if h.Upstream.Forward(w, r, nil, "users:delete:not_found") {
				return
			}
		}
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleListUserSubjects(w http.ResponseWriter, r *http.Request) {
	caller := h.requireAdmin(r.Context(), r, true)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "user-subjects:list") {
			return
		}
		writeError(w, caller.err)
		return
	}
	users, err := h.Users.List(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	type subjView struct {
		Subject  string `json:"subject"`
		Username string `json:"username"`
	}
	out := make([]subjView, 0, len(users))
	for _, u := range users {
		out = append(out, subjView{
			Subject:  u.UserID.String(),
			Username: u.Username,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// Session introspection

func (h *Handler) handleIntrospectSession(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("invalid request body"))
		return
	}
	caller := h.requireStaticSystem(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "sessions:introspect:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.Token) == "" {
		writeOAuthError(w, idpcrypto.InvalidRequest("token is required"))
		return
	}
	sess, known, live, err := h.Sessions.Introspect(r.Context(), req.Token)
	if err != nil {
		writeError(w, err)
		return
	}
	if !live {
		if !known && h.Upstream != nil && h.Upstream.Forward(w, r, body, "sessions:introspect:unknown") {
			return
		}
		writeOAuthError(w, idpcrypto.NotFound("no live session"))
		return
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, sessionView{
		UserID:    sess.Account.UserID.String(),
		Username:  sess.Account.Username,
		Roles:     sess.Account.Roles,
		ExpiresAt: formatInstant(sess.ExpiresAt),
	})
}

// Commissioned clients (/idp/api/clients)

type commissionClientView struct {
	ClientID    string            `json:"clientId"`
	Owner       string            `json:"owner"`
	ContextKind string            `json:"contextKind"`
	ContextID   string            `json:"contextId"`
	Claims      map[string]string `json:"claims"`
	GitRefs     []string          `json:"gitRefs"`
	CreatedAt   string            `json:"createdAt"`
}

type commissionClientResponse struct {
	ClientID    string            `json:"clientId"`
	Secret      string            `json:"secret"`
	Owner       string            `json:"owner"`
	ContextKind string            `json:"contextKind"`
	ContextID   string            `json:"contextId"`
	Claims      map[string]string `json:"claims"`
	GitRefs     []string          `json:"gitRefs"`
	CreatedAt   string            `json:"createdAt"`
}

func (h *Handler) handleCommissionClient(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("invalid request body"))
		return
	}
	caller := h.requireStaticSystem(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "clients:commission:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	var req struct {
		ContextKind string            `json:"contextKind"`
		ContextID   string            `json:"contextId"`
		Claims      map[string]string `json:"claims"`
		GitRefs     []string          `json:"gitRefs"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("malformed json"))
		return
	}
	rec, err := h.DynamicClients.Commission(r.Context(), caller.client.ClientID, req.ContextKind, req.ContextID, req.Claims, req.GitRefs)
	if err != nil {
		writeError(w, err)
		return
	}
	setNoStore(w)
	writeJSON(w, http.StatusCreated, commissionClientResponse{
		ClientID:    rec.ClientID,
		Secret:      rec.Secret,
		Owner:       rec.Owner,
		ContextKind: rec.ContextKind,
		ContextID:   rec.ContextID,
		Claims:      nonNilMap(rec.Claims),
		GitRefs:     rec.GitRefs,
		CreatedAt:   formatInstant(rec.CreatedAt),
	})
}

func (h *Handler) handleListClients(w http.ResponseWriter, r *http.Request) {
	caller := h.requireBasicRoles(r.Context(), r, idpcrypto.RoleSystem, idpcrypto.RoleAgent)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "clients:list:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	list, err := h.DynamicClients.ListByOwner(r.Context(), caller.client.ClientID)
	if err != nil {
		writeError(w, err)
		return
	}
	out := make([]commissionClientView, 0, len(list))
	for _, rec := range list {
		out = append(out, commissionClientView{
			ClientID:    rec.ClientID,
			Owner:       rec.Owner,
			ContextKind: rec.ContextKind,
			ContextID:   rec.ContextID,
			Claims:      nonNilMap(rec.Claims),
			GitRefs:     rec.GitRefs,
			CreatedAt:   formatInstant(rec.CreatedAt),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleReplaceClientGitRefs(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("invalid request body"))
		return
	}
	caller := h.requireStaticSystem(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "clients:git-refs:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	var req struct {
		GitRefs []string `json:"gitRefs"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("malformed json"))
		return
	}
	clientID := r.PathValue("clientId")
	rec, err := h.DynamicClients.ReplaceGitRefs(r.Context(), caller.client.ClientID, clientID, req.GitRefs)
	if err != nil {
		var oerr *idpcrypto.OAuthError
		if errors.As(err, &oerr) && oerr.Code == "not_found" && h.Upstream != nil {
			if h.Upstream.Forward(w, r, body, "clients:git-refs:not_found") {
				return
			}
		}
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, commissionClientView{
		ClientID:    rec.ClientID,
		Owner:       rec.Owner,
		ContextKind: rec.ContextKind,
		ContextID:   rec.ContextID,
		Claims:      nonNilMap(rec.Claims),
		GitRefs:     rec.GitRefs,
		CreatedAt:   formatInstant(rec.CreatedAt),
	})
}

func (h *Handler) handleDecommissionClient(w http.ResponseWriter, r *http.Request) {
	caller := h.authenticateBasicClient(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "clients:delete:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	clientID := r.PathValue("clientId")
	if caller.client.ClientID != clientID && (caller.client.Commissioned || !caller.client.HasRole(idpcrypto.RoleSystem)) {
		writeOAuthError(w, idpcrypto.AccessDenied("insufficient role"))
		return
	}
	if err := h.DynamicClients.Decommission(r.Context(), caller.client.ClientID, clientID); err != nil {
		var oerr *idpcrypto.OAuthError
		if errors.As(err, &oerr) && oerr.Code == "not_found" && h.Upstream != nil {
			if h.Upstream.Forward(w, r, nil, "clients:delete:not_found") {
				return
			}
		}
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Commissioned opaque tokens (/idp/api/tokens)

type tokenView struct {
	TokenID     string            `json:"tokenId"`
	Subject     string            `json:"subject"`
	Owner       string            `json:"owner"`
	ContextKind string            `json:"contextKind"`
	ContextID   string            `json:"contextId"`
	Claims      map[string]string `json:"claims"`
	GitRefs     []string          `json:"gitRefs"`
	CreatedAt   string            `json:"createdAt"`
	ExpiresAt   *string           `json:"expiresAt"`
}

type commissionTokenResponse struct {
	TokenID     string            `json:"tokenId"`
	Token       string            `json:"token"`
	Subject     string            `json:"subject"`
	Owner       string            `json:"owner"`
	ContextKind string            `json:"contextKind"`
	ContextID   string            `json:"contextId"`
	Claims      map[string]string `json:"claims"`
	GitRefs     []string          `json:"gitRefs"`
	CreatedAt   string            `json:"createdAt"`
	ExpiresAt   *string           `json:"expiresAt"`
}

func (h *Handler) handleCommissionToken(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("invalid request body"))
		return
	}
	caller := h.requireStaticSystem(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "tokens:commission:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	var req struct {
		ContextKind string            `json:"contextKind"`
		ContextID   string            `json:"contextId"`
		Claims      map[string]string `json:"claims"`
		GitRefs     []string          `json:"gitRefs"`
		ExpiresIn   *int64            `json:"expiresIn"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("malformed json"))
		return
	}
	rec, err := h.CommissionedTokens.Commission(r.Context(), caller.client.ClientID, req.ContextKind, req.ContextID, req.Claims, req.GitRefs, req.ExpiresIn)
	if err != nil {
		writeError(w, err)
		return
	}
	var exp *string
	if rec.ExpiresAt != nil {
		s := formatInstant(*rec.ExpiresAt)
		exp = &s
	}
	setNoStore(w)
	writeJSON(w, http.StatusCreated, commissionTokenResponse{
		TokenID:     rec.TokenID.String(),
		Token:       rec.Token,
		Subject:     rec.Subject,
		Owner:       rec.Owner,
		ContextKind: rec.ContextKind,
		ContextID:   rec.ContextID,
		Claims:      nonNilMap(rec.Claims),
		GitRefs:     rec.GitRefs,
		CreatedAt:   formatInstant(rec.CreatedAt),
		ExpiresAt:   exp,
	})
}

func (h *Handler) handleIntrospectToken(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("invalid request body"))
		return
	}
	caller := h.requireStaticSystem(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "tokens:introspect:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.Token) == "" {
		writeOAuthError(w, idpcrypto.InvalidRequest("token is required"))
		return
	}
	rec, found, err := h.CommissionedTokens.Introspect(r.Context(), req.Token)
	if err != nil {
		writeError(w, err)
		return
	}
	if !found {
		if h.Upstream != nil && h.Upstream.Forward(w, r, body, "tokens:introspect:unknown") {
			return
		}
		writeOAuthError(w, idpcrypto.NotFound("no live token"))
		return
	}
	issued, ok, err := h.Tokens.ForCommissionedToken(r.Context(), rec)
	if err != nil {
		writeError(w, err)
		return
	}
	if !ok {
		if h.Upstream != nil && h.Upstream.Forward(w, r, body, "tokens:introspect:owner_missing") {
			return
		}
		writeOAuthError(w, idpcrypto.NotFound("no live token"))
		return
	}
	baseRoles := idpcrypto.CommissionRoles(rec.ContextKind)
	roles := make([]string, 0, len(baseRoles)+1)
	roles = append(roles, baseRoles...)
	roles = append(roles, idpcrypto.SelfRolePrefix+rec.Subject)
	var exp *string
	if rec.ExpiresAt != nil {
		s := formatInstant(*rec.ExpiresAt)
		exp = &s
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, struct {
		TokenID     string            `json:"tokenId"`
		Subject     string            `json:"subject"`
		Roles       []string          `json:"roles"`
		Claims      map[string]string `json:"claims"`
		GitRefs     []string          `json:"gitRefs"`
		ContextKind string            `json:"contextKind"`
		ContextID   string            `json:"contextId"`
		AccessToken string            `json:"accessToken"`
		ExpiresIn   int64             `json:"expiresIn"`
		ExpiresAt   *string           `json:"expiresAt"`
	}{
		TokenID:     rec.TokenID.String(),
		Subject:     rec.Subject,
		Roles:       roles,
		Claims:      nonNilMap(rec.Claims),
		GitRefs:     rec.GitRefs,
		ContextKind: rec.ContextKind,
		ContextID:   rec.ContextID,
		AccessToken: issued.AccessToken,
		ExpiresIn:   issued.ExpiresIn,
		ExpiresAt:   exp,
	})
}

func (h *Handler) handleListTokens(w http.ResponseWriter, r *http.Request) {
	caller := h.requireBasicRoles(r.Context(), r, idpcrypto.RoleSystem, idpcrypto.RoleAgent)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "tokens:list:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	list, err := h.CommissionedTokens.ListByOwner(r.Context(), caller.client.ClientID)
	if err != nil {
		writeError(w, err)
		return
	}
	out := make([]tokenView, 0, len(list))
	for _, rec := range list {
		out = append(out, toTokenView(rec))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleReplaceTokenGitRefs(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("invalid request body"))
		return
	}
	caller := h.requireStaticSystem(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "tokens:git-refs:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	tokenID, err := uuid.Parse(r.PathValue("tokenId"))
	if err != nil {
		writeOAuthError(w, idpcrypto.NotFound("no such token"))
		return
	}
	var req struct {
		GitRefs []string `json:"gitRefs"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("malformed json"))
		return
	}
	rec, err := h.CommissionedTokens.ReplaceGitRefs(r.Context(), caller.client.ClientID, tokenID, req.GitRefs)
	if err != nil {
		var oerr *idpcrypto.OAuthError
		if errors.As(err, &oerr) && oerr.Code == "not_found" && h.Upstream != nil {
			if h.Upstream.Forward(w, r, body, "tokens:git-refs:not_found") {
				return
			}
		}
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toTokenView(rec))
}

func (h *Handler) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	tokenID, parseErr := uuid.Parse(r.PathValue("tokenId"))
	var callerID string
	if tok, ok := parseBearerHeader(auth); ok {
		if !strings.HasPrefix(tok, idpcrypto.TokenValuePrefix) {
			writeOAuthError(w, idpcrypto.InvalidClient("invalid bearer token"))
			return
		}
		rec, found, err := h.CommissionedTokens.Introspect(r.Context(), tok)
		if err != nil {
			writeError(w, err)
			return
		}
		if !found {
			if h.Upstream != nil && h.Upstream.Forward(w, r, nil, "tokens:delete:self_unknown") {
				return
			}
			writeOAuthError(w, idpcrypto.InvalidClient("invalid bearer token"))
			return
		}
		if parseErr != nil || rec.TokenID != tokenID {
			writeOAuthError(w, idpcrypto.NotFound("no such token"))
			return
		}
		callerID = rec.Subject
	} else {
		caller := h.requireStaticSystem(r.Context(), r)
		if caller.err != nil {
			if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "tokens:delete:caller") {
				return
			}
			writeError(w, caller.err)
			return
		}
		if parseErr != nil {
			writeOAuthError(w, idpcrypto.NotFound("no such token"))
			return
		}
		callerID = caller.client.ClientID
	}

	if err := h.CommissionedTokens.Delete(r.Context(), callerID, tokenID); err != nil {
		var oerr *idpcrypto.OAuthError
		if errors.As(err, &oerr) && oerr.Code == "not_found" && h.Upstream != nil {
			if h.Upstream.Forward(w, r, nil, "tokens:delete:not_found") {
				return
			}
		}
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func toTokenView(rec domain.CommissionedTokenRecord) tokenView {
	var exp *string
	if rec.ExpiresAt != nil {
		s := formatInstant(*rec.ExpiresAt)
		exp = &s
	}
	return tokenView{
		TokenID:     rec.TokenID.String(),
		Subject:     rec.Subject,
		Owner:       rec.Owner,
		ContextKind: rec.ContextKind,
		ContextID:   rec.ContextID,
		Claims:      nonNilMap(rec.Claims),
		GitRefs:     rec.GitRefs,
		CreatedAt:   formatInstant(rec.CreatedAt),
		ExpiresAt:   exp,
	}
}

// Service clients (/idp/api/service-clients)

type serviceClientView struct {
	ClientID  string  `json:"clientId"`
	Source    string  `json:"source"`
	CreatedAt string  `json:"createdAt"`
	RotatedAt *string `json:"rotatedAt"`
}

func toServiceClientView(rec domain.ServiceClientRecord) serviceClientView {
	var rot *string
	if rec.RotatedAt != nil {
		s := formatInstant(*rec.RotatedAt)
		rot = &s
	}
	return serviceClientView{
		ClientID:  rec.ClientID,
		Source:    rec.Source,
		CreatedAt: formatInstant(rec.CreatedAt),
		RotatedAt: rot,
	}
}

func (h *Handler) handleCreateServiceClient(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("invalid request body"))
		return
	}
	caller := h.requireStaticSystem(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "service-clients:create:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	var req struct {
		ClientID string `json:"clientId"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("malformed json"))
		return
	}
	created, err := h.ServiceClients.Create(r.Context(), req.ClientID, caller.client.ClientID)
	if err != nil {
		writeError(w, err)
		return
	}
	setNoStore(w)
	writeJSON(w, http.StatusCreated, struct {
		ClientID  string `json:"clientId"`
		Secret    string `json:"secret"`
		CreatedBy string `json:"createdBy"`
		CreatedAt string `json:"createdAt"`
	}{
		ClientID:  created.ClientID,
		Secret:    created.Secret,
		CreatedBy: created.CreatedBy,
		CreatedAt: formatInstant(created.CreatedAt),
	})
}

func (h *Handler) handleRotateServiceClientSecret(w http.ResponseWriter, r *http.Request) {
	caller := h.requireStaticSystem(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "service-clients:rotate:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	clientID := r.PathValue("clientId")
	rot, err := h.ServiceClients.Rotate(r.Context(), clientID)
	if err != nil {
		var oerr *idpcrypto.OAuthError
		if errors.As(err, &oerr) && oerr.Code == "not_found" && h.Upstream != nil {
			if h.Upstream.Forward(w, r, nil, "service-clients:rotate:not_found") {
				return
			}
		}
		writeError(w, err)
		return
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, struct {
		ClientID  string `json:"clientId"`
		Secret    string `json:"secret"`
		RotatedAt string `json:"rotatedAt"`
	}{
		ClientID:  rot.ClientID,
		Secret:    rot.Secret,
		RotatedAt: formatInstant(rot.RotatedAt),
	})
}

func (h *Handler) handleListServiceClients(w http.ResponseWriter, r *http.Request) {
	caller := h.requireServiceClientReader(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "service-clients:list:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	list, err := h.ServiceClients.List(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	out := make([]serviceClientView, 0, len(list))
	for _, rec := range list {
		out = append(out, toServiceClientView(rec))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleGetServiceClient(w http.ResponseWriter, r *http.Request) {
	caller := h.requireServiceClientReader(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "service-clients:get:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	clientID := r.PathValue("clientId")
	rec, err := h.ServiceClients.Get(r.Context(), clientID)
	if err != nil {
		var oerr *idpcrypto.OAuthError
		if errors.As(err, &oerr) && oerr.Code == "not_found" && h.Upstream != nil {
			if h.Upstream.Forward(w, r, nil, "service-clients:get:not_found") {
				return
			}
		}
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toServiceClientView(rec))
}

func (h *Handler) handleDeleteServiceClient(w http.ResponseWriter, r *http.Request) {
	caller := h.requireStaticSystem(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "service-clients:delete:caller") {
			return
		}
		writeError(w, caller.err)
		return
	}
	clientID := r.PathValue("clientId")
	if err := h.ServiceClients.Delete(r.Context(), clientID, caller.client.ClientID); err != nil {
		var oerr *idpcrypto.OAuthError
		if errors.As(err, &oerr) && oerr.Code == "not_found" && h.Upstream != nil {
			if h.Upstream.Forward(w, r, nil, "service-clients:delete:not_found") {
				return
			}
		}
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// GC (/idp/api/gc/service-clients)

func (h *Handler) handleCollectServiceClients(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("invalid request body"))
		return
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	var callerID string
	if tok, ok := parseBearerHeader(auth); ok {
		if strings.HasPrefix(tok, idpcrypto.TokenValuePrefix) {
			writeOAuthError(w, idpcrypto.AccessDenied("service client required"))
			return
		}
		claims, kidKnown, err := h.Keys.VerifyJWT(r.Context(), tok)
		if err != nil {
			if !kidKnown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "gc:unknown_kid") {
				return
			}
			writeOAuthError(w, idpcrypto.InvalidToken("invalid bearer token"))
			return
		}
		groups := claimStringSlice(claims["groups"])
		sub, _ := claims["sub"].(string)
		if !containsStr(groups, idpcrypto.RoleSystem) || strings.HasPrefix(sub, idpcrypto.DynamicClientPrefix) || !h.ServiceClients.Exists(r.Context(), sub) {
			writeOAuthError(w, idpcrypto.AccessDenied("live service client with qits:system required"))
			return
		}
		callerID = sub
	} else {
		caller := h.requireStaticSystem(r.Context(), r)
		if caller.err != nil {
			if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "gc:caller") {
				return
			}
			writeError(w, caller.err)
			return
		}
		callerID = caller.client.ClientID
	}

	var req struct {
		DryRun bool `json:"dryRun"`
		Claims []struct {
			ClientID string `json:"clientId"`
		} `json:"claims"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeOAuthError(w, idpcrypto.InvalidRequest("malformed json"))
		return
	}
	claimed := make(map[string]bool, len(req.Claims))
	for _, c := range req.Claims {
		id := strings.TrimSpace(c.ClientID)
		if id != "" {
			claimed[id] = true
		}
	}
	outcome, err := domain.CollectUnclaimedServiceClients(r.Context(), h.ServiceClients, req.DryRun, claimed, callerID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, outcome)
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
