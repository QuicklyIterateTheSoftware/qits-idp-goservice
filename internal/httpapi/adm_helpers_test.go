package httpapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/httpapi"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// admEnv is a testkit environment plus one static service client ("test-broad")
// that every admin scenario uses as its Basic caller, like the Java suites do.
type admEnv struct {
	*testkit.Env
	t         *testing.T
	sysID     string
	sysSecret string
	// agentsSecret is the secret of qits-workspaces, once it is asked for (workspaces).
	agentsSecret string
}

func admStart(t *testing.T) *admEnv {
	t.Helper()
	env := testkit.Start(t, testkit.Options{ServiceClientManagers: []string{"test-broad"}, RegisterTokenMinters: []string{"test-broad"}, ServiceClientCollectors: []string{"test-broad"}})
	e := &admEnv{Env: env, t: t, sysID: "test-broad"}
	e.sysSecret = e.createServiceClient("test-broad")
	return e
}

// createServiceClient creates a database service client and answers its secret.
func (e *admEnv) createServiceClient(id string) string {
	e.t.Helper()
	created, err := e.ServiceClients.Create(context.Background(), id, "test")
	if err != nil {
		e.t.Fatalf("create service client %s: %v", id, err)
	}
	return created.Secret
}

func (e *admEnv) serviceClientExists(id string) bool {
	e.t.Helper()
	exists, err := e.ServiceClients.Exists(context.Background(), id)
	if err != nil {
		e.t.Fatalf("read service client %s: %v", id, err)
	}
	return exists
}

func admBasic(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

func (e *admEnv) sysBasic() string { return admBasic(e.sysID, e.sysSecret) }

// admResp is one answered request.
type admResp struct {
	status int
	header http.Header
	raw    []byte
}

func (r admResp) obj() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(r.raw, &m)
	return m
}

func (r admResp) list() []map[string]any {
	var l []map[string]any
	_ = json.Unmarshal(r.raw, &l)
	return l
}

func (r admResp) str(key string) string {
	s, _ := r.obj()[key].(string)
	return s
}

func (r admResp) errCode() string { return r.str("error") }

// admOpt shapes a request.
type admOpt func(*http.Request)

func admAuth(v string) admOpt {
	return func(r *http.Request) {
		if v != "" {
			r.Header.Set("Authorization", v)
		}
	}
}

func admBearer(tok string) admOpt { return admAuth("Bearer " + tok) }

// admSession sends a qits-session cookie, from a platform page (the origin gate
// refuses a cookie-bearing write from anywhere else).
func admSession(tok string) admOpt {
	return func(r *http.Request) {
		r.Header.Add("Cookie", httpapi.SessionCookieName+"="+tok)
		r.Header.Set("Origin", "http://localhost:8080")
	}
}

func admHeader(k, v string) admOpt {
	return func(r *http.Request) { r.Header.Add(k, v) }
}

func (e *admEnv) do(method, path, body string, opts ...admOpt) admResp {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.URL+path, rd)
	if err != nil {
		e.t.Fatalf("build %s %s: %v", method, path, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return admResp{status: resp.StatusCode, header: resp.Header, raw: raw}
}

// expect fails the test unless r answered want (and, when given, the error code).
func admExpect(t *testing.T, what string, r admResp, want int, code ...string) {
	t.Helper()
	if r.status != want {
		t.Fatalf("%s: status = %d, want %d; body = %s", what, r.status, want, r.raw)
	}
	if len(code) > 0 && r.errCode() != code[0] {
		t.Fatalf("%s: error = %q, want %q; body = %s", what, r.errCode(), code[0], r.raw)
	}
}

// person creates an account directly in the store holding exactly roles.
func (e *admEnv) person(prefix string, roles ...string) (uuid.UUID, string) {
	e.t.Helper()
	ctx := context.Background()
	id := uuid.New()
	name := prefix + strings.ReplaceAll(id.String(), "-", "")[:12]
	now := time.Now().UTC()
	if _, err := e.Pool.Exec(ctx, "INSERT INTO idp_user (id, username, created_at) VALUES ($1, $2, $3)", id, name, now); err != nil {
		e.t.Fatalf("insert user: %v", err)
	}
	for _, role := range roles {
		if _, err := e.Pool.Exec(ctx, "INSERT INTO idp_user_role (user_id, role, created_at) VALUES ($1, $2, $3)", id, role, now); err != nil {
			e.t.Fatalf("insert role: %v", err)
		}
	}
	return id, name
}

// sessionOf opens a browser session for the account and answers its cookie value.
func (e *admEnv) sessionOf(id uuid.UUID) string {
	e.t.Helper()
	ctx := context.Background()
	acct, found, err := e.Users.ByID(ctx, id)
	if err != nil || !found {
		e.t.Fatalf("user %s: found=%v err=%v", id, found, err)
	}
	opened, err := e.Sessions.Open(ctx, acct, nil)
	if err != nil {
		e.t.Fatalf("open session: %v", err)
	}
	return opened.Token
}

// cliBearer mints the person's CLI access token, as the code exchange does.
func (e *admEnv) cliBearer(id uuid.UUID) string {
	e.t.Helper()
	acct, found, err := e.Users.ByID(context.Background(), id)
	if err != nil || !found {
		e.t.Fatalf("user %s: found=%v err=%v", id, found, err)
	}
	tok, err := e.Tokens.ForPublicClient(e.Cfg.CLIClient, id, acct.Roles)
	if err != nil {
		e.t.Fatalf("cli bearer: %v", err)
	}
	return tok.AccessToken
}

// signed answers a JWT signed with the idp's own active key carrying groups.
func (e *admEnv) signed(sub string, groups []string, extra jwt.MapClaims) string {
	e.t.Helper()
	active := e.Keys.Active()
	now := time.Now().Unix()
	claims := jwt.MapClaims{
		"iss":    e.Cfg.Issuer,
		"sub":    sub,
		"aud":    []string{idpcrypto.PlatformAudience},
		"groups": groups,
		"iat":    now,
		"exp":    now + 300,
		"jti":    uuid.NewString(),
	}
	for k, v := range extra {
		claims[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = active.Kid
	s, err := tok.SignedString(active.Private)
	if err != nil {
		e.t.Fatalf("sign: %v", err)
	}
	return s
}

// clientToken runs client_credentials at /idp/token with Basic credentials.
func (e *admEnv) clientToken(id, secret string) admResp {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.URL+"/idp/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", admBasic(id, secret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("POST /idp/token: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return admResp{status: resp.StatusCode, header: resp.Header, raw: raw}
}

func (e *admEnv) mustClientToken(id, secret string) string {
	e.t.Helper()
	r := e.clientToken(id, secret)
	admExpect(e.t, "client_credentials for "+id, r, http.StatusOK)
	return r.str("access_token")
}

// commissionClient commissions a client as the given Basic caller.
func (e *admEnv) commissionClient(auth, body string) admResp {
	e.t.Helper()
	return e.do(http.MethodPost, "/idp/api/clients", body, admAuth(auth))
}

func (e *admEnv) mustCommissionClient(kind, ctxID string) (string, string) {
	e.t.Helper()
	r := e.commissionClient(e.sysBasic(), `{"contextKind":"`+kind+`","contextId":"`+ctxID+`"}`)
	admExpect(e.t, "commission "+kind, r, http.StatusCreated)
	return r.str("clientId"), r.str("secret")
}

func (e *admEnv) mustCommissionToken(body string) admResp {
	e.t.Helper()
	r := e.do(http.MethodPost, "/idp/api/tokens", body, admAuth(e.sysBasic()))
	admExpect(e.t, "commission token", r, http.StatusCreated)
	return r
}

// admClaims decodes a JWT payload without verifying it.
func admClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("payload json: %v", err)
	}
	return m
}

func admStrings(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func admContains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
