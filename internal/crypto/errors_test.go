package crypto

import (
	"errors"
	"net/http"
	"testing"
)

func TestOAuthErrors(t *testing.T) {
	cases := []struct {
		name   string
		err    *OAuthError
		status int
		code   string
	}{
		{"InvalidRequest", InvalidRequest("d"), http.StatusBadRequest, "invalid_request"},
		{"InvalidClient", InvalidClient("d"), http.StatusUnauthorized, "invalid_client"},
		{"InvalidToken", InvalidToken("d"), http.StatusUnauthorized, "invalid_token"},
		{"UnsupportedGrantType", UnsupportedGrantType("d"), http.StatusBadRequest, "unsupported_grant_type"},
		{"UnauthorizedClient", UnauthorizedClient("d"), http.StatusBadRequest, "unauthorized_client"},
		{"InvalidGrant", InvalidGrant("d"), http.StatusBadRequest, "invalid_grant"},
		{"AccessDenied", AccessDenied("d"), http.StatusForbidden, "access_denied"},
		{"NotFound", NotFound("d"), http.StatusNotFound, "not_found"},
		{"Conflict", Conflict("d"), http.StatusConflict, "conflict"},
	}
	for _, c := range cases {
		if c.err.Status != c.status || c.err.Code != c.code || c.err.Description != "d" {
			t.Errorf("%s = %+v", c.name, *c.err)
		}
		var err error = c.err
		var oe *OAuthError
		if !errors.As(err, &oe) {
			t.Errorf("%s not an OAuthError", c.name)
		}
		if want := "oauth " + itoa(c.status) + " " + c.code + ": d"; err.Error() != want {
			t.Errorf("%s Error() = %q, want %q", c.name, err.Error(), want)
		}
	}
}

func TestAuthErrors(t *testing.T) {
	a := AuthInvalidRequest("bad")
	if a.Status != 400 || a.Code != "invalid_request" || a.Error() != "auth 400 invalid_request: bad" {
		t.Errorf("%+v %q", *a, a.Error())
	}
	b := AuthInvalidCredentials("nope")
	if b.Status != 401 || b.Code != "invalid_credentials" || b.Error() != "auth 401 invalid_credentials: nope" {
		t.Errorf("%+v %q", *b, b.Error())
	}
}
