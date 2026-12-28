package httpapi_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// The access token of a removed phone lives for some minutes, and makes no link and no invitation any more.
func TestTheTokenOfARemovedPhoneMakesNoLinks(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	_, session := signedIn(t, env, "android-carol")
	phone := uuid.New()
	loc, _ := url.Parse(authorize(t, env, session, androidQuery(phone.String())).Header.Get("Location"))
	_, app := postToken(t, env, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"qits-android"}, "code": {loc.Query().Get("code")},
		"redirect_uri": {config.AndroidRedirectURI}, "code_verifier": {androidVerifier},
	})
	if app.AccessToken == "" {
		t.Fatalf("no access token: %+v", app)
	}
	calls := map[string][2]string{
		"an invitation":                     {"/idp/api/register-tokens", `{}`},
		"an invitation that connects":       {"/idp/api/register-tokens", `{"connect":true}`},
		"a link for a device":               {"/idp/api/device-tokens", `{}`},
	}
	want := func(when string, status int) {
		t.Helper()
		for what, call := range calls {
			req, _ := http.NewRequest(http.MethodPost, env.URL+call[0], strings.NewReader(call[1]))
			req.Header.Set("Authorization", "Bearer "+app.AccessToken)
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != status {
				t.Errorf("%s, %s: %d, want %d", when, what, resp.StatusCode, status)
			}
		}
	}
	want("signed in", http.StatusCreated)
	var made int
	if err := env.Pool.QueryRow(t.Context(), `select count(*) from idp_register_token where made_on = $1`, phone).Scan(&made); err != nil || made != len(calls) {
		t.Errorf("%d tokens remember the phone, %v", made, err)
	}
	if _, err := env.Workstations.RevokeByPeer(t.Context(), phone); err != nil {
		t.Fatal(err)
	}
	want("removed", http.StatusForbidden)
}
