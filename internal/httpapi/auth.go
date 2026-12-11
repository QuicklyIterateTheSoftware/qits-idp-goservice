package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/webauthn"
)

type sessionView struct {
	UserID    string   `json:"userId"`
	Username  string   `json:"username"`
	Roles     []string `json:"roles"`
	ExpiresAt string   `json:"expiresAt"`
}

type registeredView struct {
	UserID    string   `json:"userId"`
	Username  string   `json:"username"`
	Roles     []string `json:"roles"`
	ExpiresAt string   `json:"expiresAt"`
	Password  *string  `json:"password,omitempty"`
}

func formatInstant(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func (h *Handler) handleReturnLocation(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	loc := BrowserSsoReturnLocation(h.Cfg, q.Get("return_host"), q.Get("return_path"))
	setNoStore(w)
	writeJSON(w, http.StatusOK, struct {
		Location string `json:"location"`
	}{Location: loc})
}

func (h *Handler) checkOneChallengeCookie(r *http.Request) (string, error) {
	cookies := r.Header.Values("Cookie")
	if StrictCookieCount(cookies, h.WebAuthn.CookieName) > 1 {
		return "", idpcrypto.AuthInvalidRequest("duplicate webauthn challenge cookie")
	}
	val, _, _ := StrictCookieValue(cookies, h.WebAuthn.CookieName)
	return val, nil
}

type registerRequest struct {
	Username    string          `json:"username"`
	Token       string          `json:"token"`
	Password    string          `json:"password"`
	Attestation json.RawMessage `json:"attestation"`
}

func (h *Handler) handleRegisterOptions(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("invalid request body"))
		return
	}
	if _, err := h.checkOneChallengeCookie(r); err != nil {
		writeError(w, err)
		return
	}
	var req registerRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("malformed json"))
		return
	}

	var (
		username   string
		excludeIDs []string
	)
	if strings.TrimSpace(req.Token) != "" {
		validUser, err := domain.ValidateUsername(req.Username)
		if err != nil {
			writeError(w, err)
			return
		}
		known, unspent, err := h.RegisterTokens.CheckUnspent(r.Context(), strings.TrimSpace(req.Token))
		if err != nil {
			writeError(w, err)
			return
		}
		if !known {
			if h.Upstream != nil && h.Upstream.Forward(w, r, body, "register-options:unknown_token") {
				return
			}
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid register token"))
			return
		}
		if !unspent {
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("register token already used"))
			return
		}
		if _, exists, err := h.Users.ByUsername(r.Context(), validUser); err != nil {
			writeError(w, err)
			return
		} else if exists {
			writeAuthError(w, idpcrypto.AuthInvalidRequest("username already taken"))
			return
		}
		username = validUser
	} else {
		caller := h.requireBrowserSession(r.Context(), r)
		if caller.err != nil {
			if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "register-options:unknown_session") {
				return
			}
			writeError(w, caller.err)
			return
		}
		username = caller.account.Username
		pks, err := h.Users.ListPasskeys(r.Context(), caller.account.UserID)
		if err != nil {
			writeError(w, err)
			return
		}
		for _, pk := range pks {
			excludeIDs = append(excludeIDs, pk.CredentialID)
		}
	}

	opts, chalCookie, err := h.WebAuthn.BeginRegistration(username, excludeIDs)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Add("Set-Cookie", formatChallengeCookie(h.WebAuthn.CookieName, chalCookie, int64(webauthn.ChallengeTTL.Seconds()), IsSecureRequest(r)))
	writeJSON(w, http.StatusOK, opts)
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("invalid request body"))
		return
	}
	var req registerRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("malformed json"))
		return
	}
	if req.Password != "" {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("password cannot be chosen during registration"))
		return
	}
	hasAttestation := len(req.Attestation) > 0 && string(req.Attestation) != "null"

	if strings.TrimSpace(req.Token) != "" {
		validUser, err := domain.ValidateUsername(req.Username)
		if err != nil {
			writeError(w, err)
			return
		}
		var newPK *domain.NewPasskey
		if hasAttestation {
			chalVal, err := h.checkOneChallengeCookie(r)
			if err != nil {
				writeError(w, err)
				return
			}
			verified, err := h.WebAuthn.VerifyRegistration(validUser, chalVal, req.Attestation)
			if err != nil {
				if h.Upstream != nil && h.Upstream.Forward(w, r, body, "register:webauthn_upstream") {
					return
				}
				writeAuthError(w, idpcrypto.AuthInvalidCredentials("passkey verification failed"))
				return
			}
			newPK = &domain.NewPasskey{
				CredentialID:       verified.CredentialID,
				AAGUID:             verified.AAGUID,
				PublicKeySPKI:      verified.PublicKeySPKI,
				PublicKeyAlgorithm: verified.PublicKeyAlgorithm,
				Counter:            verified.Counter,
			}
		}
		res, tokenKnown, err := h.Registrations.WithToken(r.Context(), strings.TrimSpace(req.Token), validUser, newPK)
		if err != nil {
			if !tokenKnown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "register:unknown_token") {
				return
			}
			writeError(w, err)
			return
		}
		setSessionCookie(w, r, h.Cfg, res.SessionToken)
		setNoStore(w)
		writeJSON(w, http.StatusOK, registeredView{
			UserID:    res.Account.UserID.String(),
			Username:  res.Account.Username,
			Roles:     res.Account.Roles,
			ExpiresAt: formatInstant(res.SessionExpiresAt),
			Password:  res.GeneratedPassword,
		})
		return
	}

	// Session path: adding a passkey to the signed-in account.
	caller := h.requireBrowserSession(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "register:unknown_session") {
			return
		}
		writeError(w, caller.err)
		return
	}
	if !hasAttestation {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("attestation is required"))
		return
	}
	chalVal, err := h.checkOneChallengeCookie(r)
	if err != nil {
		writeError(w, err)
		return
	}
	verified, err := h.WebAuthn.VerifyRegistration(caller.account.Username, chalVal, req.Attestation)
	if err != nil {
		if h.Upstream != nil && h.Upstream.Forward(w, r, body, "register:session_webauthn_upstream") {
			return
		}
		writeAuthError(w, idpcrypto.AuthInvalidCredentials("passkey verification failed"))
		return
	}
	if err := h.Users.AddPasskey(r.Context(), caller.account.UserID, domain.NewPasskey{
		CredentialID:       verified.CredentialID,
		AAGUID:             verified.AAGUID,
		PublicKeySPKI:      verified.PublicKeySPKI,
		PublicKeyAlgorithm: verified.PublicKeyAlgorithm,
		Counter:            verified.Counter,
	}); err != nil {
		writeError(w, err)
		return
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, registeredView{
		UserID:    caller.account.UserID.String(),
		Username:  caller.account.Username,
		Roles:     caller.account.Roles,
		ExpiresAt: formatInstant(caller.session.ExpiresAt),
	})
}

type loginRequest struct {
	Username  string          `json:"username"`
	Password  string          `json:"password"`
	Assertion json.RawMessage `json:"assertion"`
	Remember  bool            `json:"remember"`
}

func (h *Handler) handleLoginOptions(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("invalid request body"))
		return
	}
	if _, err := h.checkOneChallengeCookie(r); err != nil {
		writeError(w, err)
		return
	}
	var req loginRequest
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeAuthError(w, idpcrypto.AuthInvalidRequest("malformed json"))
			return
		}
	}
	opts, chalCookie, err := h.WebAuthn.BeginLogin(strings.TrimSpace(req.Username))
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Add("Set-Cookie", formatChallengeCookie(h.WebAuthn.CookieName, chalCookie, int64(webauthn.ChallengeTTL.Seconds()), IsSecureRequest(r)))
	writeJSON(w, http.StatusOK, opts)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("invalid request body"))
		return
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("request body is required"))
		return
	}
	var req loginRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("malformed json"))
		return
	}

	var acct domain.Account
	hasAssertion := len(req.Assertion) > 0 && string(req.Assertion) != "null"

	if hasAssertion {
		chalVal, err := h.checkOneChallengeCookie(r)
		if err != nil {
			writeError(w, err)
			return
		}
		var (
			pkRec         domain.PasskeyRecord
			credNotFound  bool
		)
		credID, newCounter, err := h.WebAuthn.VerifyAssertion(chalVal, req.Assertion, func(id string) (webauthn.StoredCredential, error) {
			rec, found, lookupErr := h.Users.GetPasskey(r.Context(), id)
			if lookupErr != nil {
				return webauthn.StoredCredential{}, lookupErr
			}
			if !found {
				credNotFound = true
				return webauthn.StoredCredential{}, idpcrypto.AuthInvalidCredentials("no such credential")
			}
			pkRec = rec
			return webauthn.StoredCredential{
				CredentialID:       rec.CredentialID,
				PublicKeySPKI:      rec.PublicKeySPKI,
				PublicKeyAlgorithm: rec.PublicKeyAlgorithm,
				Counter:            rec.Counter,
			}, nil
		})
		if err != nil {
			if (credNotFound || h.Upstream != nil) && h.Upstream != nil {
				if h.Upstream.Forward(w, r, body, "login:passkey_upstream") {
					return
				}
			}
			if h.Log != nil {
				h.Log.Warn("webauthn assertion failed", "error", err)
			}
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid credentials"))
			return
		}
		loaded, found, err := h.Users.ByID(r.Context(), pkRec.UserID)
		if err != nil || !found {
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid credentials"))
			return
		}
		if u := strings.TrimSpace(req.Username); u != "" && u != loaded.Username {
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid credentials"))
			return
		}
		_ = h.Users.RecordPasskeyCounter(r.Context(), credID, newCounter)
		acct = loaded
	} else {
		loaded, userKnown, ok, err := h.Users.AuthenticatePassword(r.Context(), req.Username, req.Password)
		if err != nil {
			writeError(w, err)
			return
		}
		if !ok {
			if !userKnown && h.Upstream != nil {
				if h.Upstream.Forward(w, r, body, "login:unknown_user") {
					return
				}
			}
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid credentials"))
			return
		}
		acct = loaded
	}

	var opened domain.OpenedSession
	if req.Remember {
		rem, err := h.Devices.Remember(r.Context(), acct, r.UserAgent())
		if err != nil {
			writeError(w, err)
			return
		}
		opened = rem.Session
		setSessionCookie(w, r, h.Cfg, opened.Token)
		setDeviceCookie(w, r, h.Cfg, rem.Secret, rem.AbsoluteExpiresAt)
	} else {
		sess, err := h.Sessions.Open(r.Context(), acct, nil)
		if err != nil {
			writeError(w, err)
			return
		}
		opened = sess
		setSessionCookie(w, r, h.Cfg, opened.Token)
	}

	setNoStore(w)
	writeJSON(w, http.StatusOK, sessionView{
		UserID:    opened.Account.UserID.String(),
		Username:  opened.Account.Username,
		Roles:     opened.Account.Roles,
		ExpiresAt: formatInstant(opened.ExpiresAt),
	})
}

func (h *Handler) handleResume(w http.ResponseWriter, r *http.Request) {
	name := deviceCookieName(h.Cfg)
	val, present, dup := StrictCookieValue(r.Header.Values("Cookie"), name)
	if !present || dup || val == "" {
		if !dup {
			clearDeviceCookie(w, r, h.Cfg)
		}
		writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid device cookie"))
		return
	}
	res, known, ok, err := h.Devices.Resume(r.Context(), val)
	if err != nil {
		writeError(w, err)
		return
	}
	if !ok {
		if !known && h.Upstream != nil {
			if h.Upstream.Forward(w, r, nil, "resume:unknown_device") {
				return
			}
		}
		clearDeviceCookie(w, r, h.Cfg)
		writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid device cookie"))
		return
	}
	setSessionCookie(w, r, h.Cfg, res.Session.Token)
	if res.NewSecret != nil {
		setDeviceCookie(w, r, h.Cfg, *res.NewSecret, res.AbsoluteExpiresAt)
	}
	setNoStore(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	caller := h.requireBrowserSession(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "logout:unknown_session") {
			return
		}
		writeError(w, caller.err)
		return
	}
	_ = h.Sessions.Revoke(r.Context(), caller.session.SessionID)
	if caller.session.DeviceID != nil {
		_, _ = h.Devices.Revoke(r.Context(), caller.account.UserID, *caller.session.DeviceID)
	}
	if devVal, present, dup := StrictCookieValue(r.Header.Values("Cookie"), deviceCookieName(h.Cfg)); present && !dup && devVal != "" {
		_ = h.Devices.RevokeBySecret(r.Context(), caller.account.UserID, devVal)
	}
	clearSessionCookie(w, r, h.Cfg)
	clearDeviceCookie(w, r, h.Cfg)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("invalid request body"))
		return
	}
	caller := h.requireBrowserSession(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, body, "password:unknown_session") {
			return
		}
		writeError(w, caller.err)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("malformed json"))
		return
	}
	if err := h.Users.SetPassword(r.Context(), caller.account.UserID, req.Password); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Passkeys endpoints

type passkeyView struct {
	CredentialID string `json:"credentialId"`
	AAGUID       string `json:"aaguid"`
	CreatedAt    string `json:"createdAt"`
}

func (h *Handler) handleListPasskeys(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		writeOAuthError(w, idpcrypto.AccessDenied("browser session required"))
		return
	}
	caller := h.requireBrowserSession(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "passkeys:list") {
			return
		}
		writeError(w, caller.err)
		return
	}
	list, err := h.Users.ListPasskeys(r.Context(), caller.account.UserID)
	if err != nil {
		writeError(w, err)
		return
	}
	out := make([]passkeyView, 0, len(list))
	for _, pk := range list {
		out = append(out, passkeyView{
			CredentialID: pk.CredentialID,
			AAGUID:       pk.AAGUID.String(),
			CreatedAt:    formatInstant(pk.CreatedAt),
		})
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleDeletePasskey(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		writeOAuthError(w, idpcrypto.AccessDenied("browser session required"))
		return
	}
	caller := h.requireBrowserSession(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "passkeys:delete") {
			return
		}
		writeError(w, caller.err)
		return
	}
	credID := r.PathValue("credentialId")
	if err := h.Users.RemovePasskey(r.Context(), caller.account.UserID, credID); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Remembered devices endpoints

type rememberedDeviceView struct {
	ID                string `json:"id"`
	Label             string `json:"label"`
	CreatedAt         string `json:"createdAt"`
	LastUsedAt        string `json:"lastUsedAt"`
	ExpiresAt         string `json:"expiresAt"`
	AbsoluteExpiresAt string `json:"absoluteExpiresAt"`
	Current           bool   `json:"current"`
}

func (h *Handler) handleListRememberedDevices(w http.ResponseWriter, r *http.Request) {
	caller := h.requireSessionOrCLIBearer(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "remembered-devices:list") {
			return
		}
		writeError(w, caller.err)
		return
	}
	var currentDevID *uuid.UUID
	if caller.session != nil {
		currentDevID = caller.session.DeviceID
		if currentDevID == nil {
			if devVal, present, dup := StrictCookieValue(r.Header.Values("Cookie"), deviceCookieName(h.Cfg)); present && !dup && devVal != "" {
				currentDevID, _ = h.Devices.DeviceIDForSecret(r.Context(), caller.account.UserID, devVal)
			}
		}
	}
	list, err := h.Devices.ListLive(r.Context(), caller.account.UserID, currentDevID)
	if err != nil {
		writeError(w, err)
		return
	}
	out := make([]rememberedDeviceView, 0, len(list))
	for _, d := range list {
		out = append(out, rememberedDeviceView{
			ID:                d.ID.String(),
			Label:             d.Label,
			CreatedAt:         formatInstant(d.CreatedAt),
			LastUsedAt:        formatInstant(d.LastUsedAt),
			ExpiresAt:         formatInstant(d.ExpiresAt),
			AbsoluteExpiresAt: formatInstant(d.AbsoluteExpiresAt),
			Current:           d.Current,
		})
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleRevokeRememberedDevice(w http.ResponseWriter, r *http.Request) {
	caller := h.requireSessionOrCLIBearer(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "remembered-devices:revoke") {
			return
		}
		writeError(w, caller.err)
		return
	}
	devID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeOAuthError(w, idpcrypto.NotFound("no such device"))
		return
	}
	found, err := h.Devices.Revoke(r.Context(), caller.account.UserID, devID)
	if err != nil {
		writeError(w, err)
		return
	}
	if !found {
		if h.Upstream != nil && h.Upstream.Forward(w, r, nil, "remembered-devices:revoke:not_found") {
			return
		}
		writeOAuthError(w, idpcrypto.NotFound("no such device"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Public-client OAuth device families (/idp/api/devices & /idp/api/workstations)

type oauthDeviceView struct {
	ID        string  `json:"id"`
	ClientID  string  `json:"clientId"`
	Kind      string  `json:"kind"`
	CreatedAt string  `json:"createdAt"`
	ExpiresAt string  `json:"expiresAt"`
	RevokedAt *string `json:"revokedAt"`
}

func (h *Handler) handleListDevices(w http.ResponseWriter, r *http.Request) {
	caller := h.requireBrowserSession(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "devices:list") {
			return
		}
		writeError(w, caller.err)
		return
	}
	list, err := h.Workstations.List(r.Context(), caller.account.UserID)
	if err != nil {
		writeError(w, err)
		return
	}
	out := make([]oauthDeviceView, 0, len(list))
	for _, d := range list {
		var rev *string
		if d.RevokedAt != nil {
			s := formatInstant(*d.RevokedAt)
			rev = &s
		}
		out = append(out, oauthDeviceView{
			ID:        d.ID.String(),
			ClientID:  d.ClientID,
			Kind:      d.Kind,
			CreatedAt: formatInstant(d.CreatedAt),
			ExpiresAt: formatInstant(d.ExpiresAt),
			RevokedAt: rev,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	caller := h.requireBrowserSession(r.Context(), r)
	if caller.err != nil {
		if caller.proxyUnknown && h.Upstream != nil && h.Upstream.Forward(w, r, nil, "devices:revoke") {
			return
		}
		writeError(w, caller.err)
		return
	}
	familyID, err := uuid.Parse(r.PathValue("familyId"))
	if err != nil {
		writeOAuthError(w, idpcrypto.NotFound("no such device"))
		return
	}
	found, err := h.Workstations.Revoke(r.Context(), caller.account.UserID, familyID)
	if err != nil {
		writeError(w, err)
		return
	}
	if !found {
		if h.Upstream != nil && h.Upstream.Forward(w, r, nil, "devices:revoke:not_found") {
			return
		}
		writeOAuthError(w, idpcrypto.NotFound("no such device"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
