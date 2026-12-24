package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/webauthn"
)

func formatInstant(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func (h *Handler) checkOneChallengeCookie(r *http.Request) (string, error) {
	cookies := r.Header.Values("Cookie")
	if StrictCookieCount(cookies, h.WebAuthn.CookieName) > 1 {
		return "", idpcrypto.AuthInvalidRequest("duplicate webauthn challenge cookie")
	}
	val, _, _ := StrictCookieValue(cookies, h.WebAuthn.CookieName)
	return val, nil
}

func (h *Handler) GetRegisterOptions(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("invalid request body"))
		return
	}
	if _, err := h.checkOneChallengeCookie(r); err != nil {
		h.writeError(w, r, err)
		return
	}
	var req apigen.RegisterRequest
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
			h.writeError(w, r, err)
			return
		}
		known, unspent, err := h.RegisterTokens.CheckUnspent(r.Context(), strings.TrimSpace(req.Token))
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		if !known {
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid register token"))
			return
		}
		if !unspent {
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("register token already used"))
			return
		}
		if _, exists, err := h.Users.ByUsername(r.Context(), validUser); err != nil {
			h.writeError(w, r, err)
			return
		} else if exists {
			writeAuthError(w, idpcrypto.AuthInvalidRequest("username already taken"))
			return
		}
		username = validUser
	} else {
		caller := h.requireBrowserSession(r.Context(), r)
		if caller.err != nil {
			h.writeError(w, r, caller.err)
			return
		}
		username = caller.account.Username
		pks, err := h.Users.ListPasskeys(r.Context(), caller.account.UserID)
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		for _, pk := range pks {
			excludeIDs = append(excludeIDs, pk.CredentialID)
		}
	}

	opts, chalCookie, err := h.WebAuthn.BeginRegistration(username, excludeIDs)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	w.Header().Add("Set-Cookie", formatChallengeCookie(h.WebAuthn.CookieName, chalCookie, int64(webauthn.ChallengeTTL.Seconds()), IsSecureRequest(r)))
	writeJSON(w, http.StatusOK, opts)
}

func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("invalid request body"))
		return
	}
	var req apigen.RegisterRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("malformed json"))
		return
	}
	if req.Password != "" {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("the idp sets the password on registration; do not send one"))
		return
	}
	hasAttestation := len(req.Attestation) > 0 && string(req.Attestation) != "null"

	if strings.TrimSpace(req.Token) != "" {
		validUser, err := domain.ValidateUsername(req.Username)
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		var newPK *domain.NewPasskey
		if hasAttestation {
			chalVal, err := h.checkOneChallengeCookie(r)
			if err != nil {
				h.writeError(w, r, err)
				return
			}
			verified, err := h.WebAuthn.VerifyRegistration(validUser, chalVal, req.Attestation)
			if err != nil {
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
		res, _, err := h.Registrations.WithToken(r.Context(), strings.TrimSpace(req.Token), validUser, newPK)
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		generated := ""
		if res.GeneratedPassword != nil {
			generated = *res.GeneratedPassword
		}
		setSessionCookie(w, r, h.Cfg, res.SessionToken)
		setNoStore(w)
		writeJSON(w, http.StatusOK, apigen.RegisteredView{
			UserID:    res.Account.UserID.String(),
			Username:  res.Account.Username,
			Roles:     res.Account.Roles,
			ExpiresAt: formatInstant(res.SessionExpiresAt),
			Password:  generated,
		})
		return
	}

	// Session path: adding a passkey to the signed-in account.
	caller := h.requireBrowserSession(r.Context(), r)
	if caller.err != nil {
		h.writeError(w, r, caller.err)
		return
	}
	if !hasAttestation {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("attestation is required"))
		return
	}
	chalVal, err := h.checkOneChallengeCookie(r)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	verified, err := h.WebAuthn.VerifyRegistration(caller.account.Username, chalVal, req.Attestation)
	if err != nil {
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
		h.writeError(w, r, err)
		return
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, apigen.RegisteredView{
		UserID:    caller.account.UserID.String(),
		Username:  caller.account.Username,
		Roles:     caller.account.Roles,
		ExpiresAt: formatInstant(caller.session.ExpiresAt),
	})
}

func (h *Handler) GetLoginOptions(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("invalid request body"))
		return
	}
	if _, err := h.checkOneChallengeCookie(r); err != nil {
		h.writeError(w, r, err)
		return
	}
	var req apigen.LoginRequest
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeAuthError(w, idpcrypto.AuthInvalidRequest("malformed json"))
			return
		}
	}
	opts, chalCookie, err := h.WebAuthn.BeginLogin(strings.TrimSpace(req.Username))
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	w.Header().Add("Set-Cookie", formatChallengeCookie(h.WebAuthn.CookieName, chalCookie, int64(webauthn.ChallengeTTL.Seconds()), IsSecureRequest(r)))
	writeJSON(w, http.StatusOK, opts)
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("invalid request body"))
		return
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("request body is required"))
		return
	}
	var req apigen.LoginRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeAuthError(w, idpcrypto.AuthInvalidRequest("malformed json"))
		return
	}

	var acct domain.Account
	hasAssertion := len(req.Assertion) > 0 && string(req.Assertion) != "null"

	if hasAssertion {
		chalVal, err := h.checkOneChallengeCookie(r)
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		var (
			pkRec   domain.PasskeyRecord
			readErr error // no verdict on the assertion: its credential could not be read
		)
		credID, newCounter, err := h.WebAuthn.VerifyAssertion(chalVal, req.Assertion, func(id string) (webauthn.StoredCredential, error) {
			rec, found, lookupErr := h.Users.GetPasskey(r.Context(), id)
			if lookupErr != nil {
				readErr = lookupErr
				return webauthn.StoredCredential{}, lookupErr
			}
			if !found {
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
		if readErr != nil {
			h.writeError(w, r, readErr)
			return
		}
		if err != nil {
			if h.Log != nil {
				h.Log.Warn("webauthn assertion failed", "error", err)
			}
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid credentials"))
			return
		}
		loaded, found, err := h.Users.ByID(r.Context(), pkRec.UserID)
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		if !found {
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid credentials"))
			return
		}
		if u := strings.TrimSpace(req.Username); u != "" && u != loaded.Username {
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid credentials"))
			return
		}
		// Without the saved counter the next login could not tell a cloned key from this one.
		if err := h.Users.RecordPasskeyCounter(r.Context(), credID, newCounter); err != nil {
			h.writeError(w, r, fmt.Errorf("save the signature counter of a passkey: %w", err))
			return
		}
		acct = loaded
	} else {
		loaded, _, ok, err := h.Users.AuthenticatePassword(r.Context(), req.Username, req.Password)
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		if !ok {
			writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid credentials"))
			return
		}
		acct = loaded
	}

	var opened domain.OpenedSession
	if req.Remember != nil && *req.Remember {
		rem, err := h.Devices.Remember(r.Context(), acct, r.UserAgent())
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		opened = rem.Session
		setSessionCookie(w, r, h.Cfg, opened.Token)
		setDeviceCookie(w, r, h.Cfg, rem.Secret, rem.AbsoluteExpiresAt)
	} else {
		sess, err := h.Sessions.Open(r.Context(), acct, nil)
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		opened = sess
		setSessionCookie(w, r, h.Cfg, opened.Token)
	}

	setNoStore(w)
	writeJSON(w, http.StatusOK, apigen.SessionView{
		UserID:    opened.Account.UserID.String(),
		Username:  opened.Account.Username,
		Roles:     opened.Account.Roles,
		ExpiresAt: formatInstant(opened.ExpiresAt),
	})
}

func (h *Handler) Resume(w http.ResponseWriter, r *http.Request) {
	name := deviceCookieName(h.Cfg)
	val, present, dup := StrictCookieValue(r.Header.Values("Cookie"), name)
	if !present || dup || val == "" {
		if !dup {
			clearDeviceCookie(w, r, h.Cfg)
		}
		writeAuthError(w, idpcrypto.AuthInvalidCredentials("invalid device cookie"))
		return
	}
	res, _, ok, err := h.Devices.Resume(r.Context(), val)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	if !ok {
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

// Logout tries every revocation, also after one failed, and clears the cookies in any case. A
// failed one is answered as an error: the session or the device may still be alive.
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	caller := h.requireBrowserSession(r.Context(), r)
	if caller.err != nil {
		h.writeError(w, r, caller.err)
		return
	}
	var failed []error
	if err := h.Sessions.Revoke(r.Context(), caller.session.SessionID); err != nil {
		failed = append(failed, fmt.Errorf("revoke the session: %w", err))
	}
	if caller.session.DeviceID != nil {
		if _, err := h.Devices.Revoke(r.Context(), caller.account.UserID, *caller.session.DeviceID); err != nil {
			failed = append(failed, fmt.Errorf("revoke the device of the session: %w", err))
		}
	}
	if devVal, present, dup := StrictCookieValue(r.Header.Values("Cookie"), deviceCookieName(h.Cfg)); present && !dup && devVal != "" {
		if err := h.Devices.RevokeBySecret(r.Context(), caller.account.UserID, devVal); err != nil {
			failed = append(failed, fmt.Errorf("revoke the device of the cookie: %w", err))
		}
	}
	clearSessionCookie(w, r, h.Cfg)
	clearDeviceCookie(w, r, h.Cfg)
	if err := errors.Join(failed...); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
