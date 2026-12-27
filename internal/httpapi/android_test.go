package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

const androidVerifier = "android-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"

func androidChallenge() string {
	sum := sha256.Sum256([]byte(androidVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// signedIn registers a person and opens a browser session for them.
func signedIn(t *testing.T, env *testkit.Env, name string) (domain.Account, string) {
	t.Helper()
	ctx := context.Background()
	mint, err := env.RegisterTokens.Mint(ctx, "bootstrap", domain.RegisterTokenTTL)
	if err != nil {
		t.Fatalf("mint register token: %v", err)
	}
	reg, _, err := env.Registrations.WithToken(ctx, mint.Token, name, nil, false)
	if err != nil {
		t.Fatalf("register %s: %v", name, err)
	}
	opened, err := env.Sessions.Open(ctx, reg.Account, nil)
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	return reg.Account, opened.Token
}

func noRedirects() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func authorize(t *testing.T, env *testkit.Env, session string, q url.Values) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, env.URL+"/idp/authorize?"+q.Encode(), nil)
	req.Header.Set("Cookie", "qits-session="+session)
	resp, err := noRedirects().Do(req)
	if err != nil {
		t.Fatalf("GET /idp/authorize: %v", err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func androidQuery(peer string) url.Values {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {"qits-android"},
		"redirect_uri":          {config.AndroidRedirectURI},
		"code_challenge":        {androidChallenge()},
		"code_challenge_method": {"S256"},
		"state":                 {"s1"},
	}
	if peer != "" {
		q.Set("peer_id", peer)
	}
	return q
}

func TestAndroidAuthorize(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	_, session := signedIn(t, env, "android-alice")
	peer := uuid.New().String()

	t.Run("with peer_id issues a code to the fixed loopback callback", func(t *testing.T) {
		resp := authorize(t, env, session, androidQuery(peer))
		if resp.StatusCode != http.StatusSeeOther {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
		}
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse Location: %v", err)
		}
		if got := loc.Scheme + "://" + loc.Host + loc.Path; got != config.AndroidRedirectURI {
			t.Fatalf("redirected to %q, want %q", got, config.AndroidRedirectURI)
		}
		if loc.Query().Get("code") == "" || loc.Query().Get("state") != "s1" {
			t.Fatalf("Location carries no code/state: %s", loc)
		}
	})

	refused := map[string]url.Values{
		"without peer_id":        androidQuery(""),
		"with a peer_id no UUID": androidQuery("not-a-uuid"),
	}
	for _, redirect := range []string{
		"http://127.0.0.1:8080/qits-android/callback",
		"http://127.0.0.1/qits-android/other",
		"http://localhost/qits-android/callback",
		"https://127.0.0.1/qits-android/callback",
		"http://127.0.0.1:53682/callback",
	} {
		q := androidQuery(peer)
		q.Set("redirect_uri", redirect)
		refused["redirect "+redirect] = q
	}
	cli := androidQuery(peer)
	cli.Set("client_id", "qits-cli")
	cli.Set("redirect_uri", "http://127.0.0.1:53682/callback")
	refused["another client with peer_id"] = cli
	spa := androidQuery(peer)
	spa.Set("client_id", "qits-landing-dev")
	spa.Set("redirect_uri", "http://localhost:4200/auth/callback")
	refused["the dev SPA with peer_id"] = spa

	for name, q := range refused {
		t.Run(name, func(t *testing.T) {
			resp := authorize(t, env, session, q)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d (Location %q), want 400", resp.StatusCode, resp.Header.Get("Location"))
			}
		})
	}

	t.Run("the CLI without peer_id still works", func(t *testing.T) {
		q := androidQuery("")
		q.Set("client_id", "qits-cli")
		q.Set("redirect_uri", "http://127.0.0.1:53682/callback")
		if resp := authorize(t, env, session, q); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("status = %d, want 303", resp.StatusCode)
		}
	})
}

type tokenAnswer struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	RefreshExpiresIn int64  `json:"refresh_expires_in"`
	Error            string `json:"error"`
}

func postToken(t *testing.T, env *testkit.Env, form url.Values) (int, tokenAnswer) {
	t.Helper()
	resp, err := http.Post(env.URL+"/idp/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("POST /idp/token: %v", err)
	}
	defer resp.Body.Close()
	var ans tokenAnswer
	_ = json.NewDecoder(resp.Body).Decode(&ans)
	return resp.StatusCode, ans
}

func refreshWith(t *testing.T, env *testkit.Env, rt string) (int, tokenAnswer) {
	return postToken(t, env, url.Values{"grant_type": {"refresh_token"}, "client_id": {"qits-android"}, "refresh_token": {rt}})
}

func TestAndroidTokenAndRefreshLiveLikeARememberedDevice(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	_, session := signedIn(t, env, "android-bob")
	peer := uuid.New()

	resp := authorize(t, env, session, androidQuery(peer.String()))
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("no code: status %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	status, first := postToken(t, env, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"qits-android"},
		"code":          {code},
		"redirect_uri":  {config.AndroidRedirectURI},
		"code_verifier": {androidVerifier},
	})
	if status != http.StatusOK || first.AccessToken == "" || first.RefreshToken == "" {
		t.Fatalf("code exchange: status %d, %+v", status, first)
	}
	if want := int64(env.Cfg.DeviceIdleTTL.Seconds()); first.RefreshExpiresIn != want {
		t.Fatalf("refresh_expires_in = %d, want the idle TTL %d", first.RefreshExpiresIn, want)
	}

	var (
		familyID uuid.UUID
		absolute time.Time
		boundTo  uuid.UUID
	)
	if err := env.Pool.QueryRow(ctx,
		"SELECT family_id, absolute_expires_at, peer_id FROM idp_workstation_refresh_token WHERE client_id = 'qits-android'",
	).Scan(&familyID, &absolute, &boundTo); err != nil {
		t.Fatalf("read the family: %v", err)
	}
	if boundTo != peer {
		t.Fatalf("family bound to %s, want %s", boundTo, peer)
	}
	if d := time.Until(absolute) - env.Cfg.DeviceAbsoluteTTL; d > time.Minute || d < -time.Minute {
		t.Fatalf("absolute expiry %s is not DeviceAbsoluteTTL from now", absolute)
	}

	// Rotation renews the idle expiry but keeps the absolute one and the peer.
	status, second := refreshWith(t, env, first.RefreshToken)
	if status != http.StatusOK || second.RefreshExpiresIn != int64(env.Cfg.DeviceIdleTTL.Seconds()) {
		t.Fatalf("refresh 1: status %d, %+v", status, second)
	}
	var rows, carried int
	if err := env.Pool.QueryRow(ctx,
		"SELECT count(*), count(*) FILTER (WHERE peer_id = $2 AND absolute_expires_at = $3) FROM idp_workstation_refresh_token WHERE family_id = $1",
		familyID, peer, absolute).Scan(&rows, &carried); err != nil {
		t.Fatalf("count the family: %v", err)
	}
	if rows != 2 || carried != 2 {
		t.Fatalf("family has %d tokens, %d carrying peer and absolute expiry; want 2 and 2", rows, carried)
	}

	// Near the absolute expiry, the idle expiry is capped by it.
	soon := time.Now().UTC().Add(time.Hour)
	if _, err := env.Pool.Exec(ctx,
		"UPDATE idp_workstation_refresh_token SET absolute_expires_at = $2, expires_at = LEAST(expires_at, $2) WHERE family_id = $1",
		familyID, soon); err != nil {
		t.Fatalf("move the absolute expiry: %v", err)
	}
	status, third := refreshWith(t, env, second.RefreshToken)
	if status != http.StatusOK || third.RefreshExpiresIn > 3600 || third.RefreshExpiresIn < 3500 {
		t.Fatalf("refresh 2 near the absolute expiry: status %d, %+v", status, third)
	}

	// Past the absolute expiry the family is over, however recently it rotated.
	if _, err := env.Pool.Exec(ctx,
		"UPDATE idp_workstation_refresh_token SET absolute_expires_at = $2 WHERE family_id = $1",
		familyID, time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatalf("expire the family: %v", err)
	}
	if status, ans := refreshWith(t, env, third.RefreshToken); status != http.StatusBadRequest || ans.Error != "invalid_grant" {
		t.Fatalf("refresh past the absolute expiry: status %d, %+v", status, ans)
	}

	// listDevices names the client and the peer.
	req, _ := http.NewRequest(http.MethodGet, env.URL+"/idp/api/devices", nil)
	req.Header.Set("Cookie", "qits-session="+session)
	lr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /idp/api/devices: %v", err)
	}
	defer lr.Body.Close()
	var devices []struct {
		ID       string  `json:"id"`
		ClientID string  `json:"clientId"`
		Kind     string  `json:"kind"`
		PeerID   *string `json:"peerId"`
	}
	if err := json.NewDecoder(lr.Body).Decode(&devices); err != nil {
		t.Fatalf("decode devices: %v", err)
	}
	if len(devices) != 1 || devices[0].ClientID != "qits-android" || devices[0].Kind != "android" ||
		devices[0].PeerID == nil || *devices[0].PeerID != peer.String() {
		t.Fatalf("devices = %+v", devices)
	}
}

func TestOtherPublicClientsKeepTheirRefreshLifetime(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	acct, _ := signedIn(t, env, "cli-carol")
	code, err := env.Workstations.Authorize(ctx, env.Cfg.CLIClient, acct.UserID, "http://127.0.0.1:9999/cb", androidChallenge(), nil)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	g, _, err := env.Workstations.ExchangeCode(ctx, env.Cfg.CLIClient, code, "http://127.0.0.1:9999/cb", androidVerifier)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if g.RefreshExpiresIn != int64(env.Cfg.RefreshTokenTTL.Seconds()) {
		t.Fatalf("refresh_expires_in = %d, want %d", g.RefreshExpiresIn, int64(env.Cfg.RefreshTokenTTL.Seconds()))
	}
	var nulls bool
	if err := env.Pool.QueryRow(ctx,
		"SELECT absolute_expires_at IS NULL AND peer_id IS NULL FROM idp_workstation_refresh_token WHERE user_id = $1",
		acct.UserID).Scan(&nulls); err != nil || !nulls {
		t.Fatalf("a CLI family carries an absolute expiry or a peer (err %v)", err)
	}
	if _, err := env.Workstations.Authorize(ctx, env.Cfg.AndroidClient, acct.UserID, config.AndroidRedirectURI, androidChallenge(), nil); err == nil {
		t.Fatal("an android code without a peer was issued")
	}
}
