package crypto

import (
	"fmt"
	"net/http"
)

// OAuthError maps to RFC 6749 error JSON (401 attaches WWW-Authenticate: Basic).
type OAuthError struct {
	Status      int
	Code        string
	Description string
}

func (e *OAuthError) Error() string {
	return fmt.Sprintf("oauth %d %s: %s", e.Status, e.Code, e.Description)
}

func InvalidRequest(desc string) *OAuthError {
	return &OAuthError{Status: http.StatusBadRequest, Code: "invalid_request", Description: desc}
}
func InvalidClient(desc string) *OAuthError {
	return &OAuthError{Status: http.StatusUnauthorized, Code: "invalid_client", Description: desc}
}
func InvalidToken(desc string) *OAuthError {
	return &OAuthError{Status: http.StatusUnauthorized, Code: "invalid_token", Description: desc}
}
func UnsupportedGrantType(desc string) *OAuthError {
	return &OAuthError{Status: http.StatusBadRequest, Code: "unsupported_grant_type", Description: desc}
}
func UnauthorizedClient(desc string) *OAuthError {
	return &OAuthError{Status: http.StatusBadRequest, Code: "unauthorized_client", Description: desc}
}
func InvalidGrant(desc string) *OAuthError {
	return &OAuthError{Status: http.StatusBadRequest, Code: "invalid_grant", Description: desc}
}
func AccessDenied(desc string) *OAuthError {
	return &OAuthError{Status: http.StatusForbidden, Code: "access_denied", Description: desc}
}
func NotFound(desc string) *OAuthError {
	return &OAuthError{Status: http.StatusNotFound, Code: "not_found", Description: desc}
}
func Conflict(desc string) *OAuthError {
	return &OAuthError{Status: http.StatusConflict, Code: "conflict", Description: desc}
}
func Unavailable(desc string) *OAuthError {
	return &OAuthError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable", Description: desc}
}

// AuthError maps to browser auth JSON (NEVER attaches WWW-Authenticate).
type AuthError struct {
	Status      int
	Code        string
	Description string
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("auth %d %s: %s", e.Status, e.Code, e.Description)
}

func AuthInvalidRequest(desc string) *AuthError {
	return &AuthError{Status: http.StatusBadRequest, Code: "invalid_request", Description: desc}
}
func AuthInvalidCredentials(desc string) *AuthError {
	return &AuthError{Status: http.StatusUnauthorized, Code: "invalid_credentials", Description: desc}
}
