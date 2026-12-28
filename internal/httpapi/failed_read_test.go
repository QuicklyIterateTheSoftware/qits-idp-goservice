package httpapi_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
)

// failedReadLog collects what the handler logs.
type failedReadLog struct {
	mu  sync.Mutex
	raw strings.Builder
}

func (l *failedReadLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.raw.Write(p)
}

// take answers the lines since the last take.
func (l *failedReadLog) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.raw.String()
	l.raw.Reset()
	return s
}

func failedReadStart(t *testing.T) (*admEnv, *failedReadLog) {
	t.Helper()
	e, log := admStart(t), &failedReadLog{}
	e.Handler.Log = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return e, log
}

// coldClient is a service client that is in the database and in no cache.
func (e *admEnv) coldClient(id string) string {
	e.t.Helper()
	secret := "secret-of-" + id
	if _, err := e.Pool.Exec(context.Background(),
		"INSERT INTO idp_service_client (client_id, secret_hash, created_by, created_at) VALUES ($1, $2, 'test', now())",
		id, idpcrypto.HashSecret(secret)); err != nil {
		e.t.Fatalf("insert %s: %v", id, err)
	}
	return secret
}

func (e *admEnv) token(form url.Values) admResp {
	e.t.Helper()
	return e.do(http.MethodPost, "/idp/token", form.Encode(), admHeader("Content-Type", "application/x-www-form-urlencoded"))
}

// failedReadExpect wants the 500 of the service and its cause in the log, once and without a secret.
func failedReadExpect(t *testing.T, log *failedReadLog, what string, r admResp, secrets ...string) {
	t.Helper()
	const body = `{"error":"server_error","error_description":"internal server error"}`
	if r.status != http.StatusInternalServerError || strings.TrimSpace(string(r.raw)) != body {
		t.Errorf("%s: %d %s", what, r.status, r.raw)
	}
	if r.header.Get("WWW-Authenticate") != "" || len(r.header.Values("Set-Cookie")) > 0 {
		t.Errorf("%s: headers %v", what, r.header)
	}
	lines := log.take()
	if strings.Count(lines, "level=ERROR") != 1 || strings.Count(lines, "\n") != 1 || !strings.Contains(lines, "error=") {
		t.Errorf("%s: logged %q", what, lines)
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(lines, s) {
			t.Errorf("%s: the log holds a secret", what)
		}
	}
}

func failedReadRefused(t *testing.T, log *failedReadLog, what string, r admResp, status int, body string) {
	t.Helper()
	if r.status != status || strings.TrimSpace(string(r.raw)) != body {
		t.Errorf("%s: %d %s, want %d %s", what, r.status, r.raw, status, body)
	}
	if lines := log.take(); strings.Contains(lines, "ERROR") {
		t.Errorf("%s: a refusal logged %q", what, lines)
	}
}

const failedReadInvalidClient = `{"error":"invalid_client","error_description":"invalid client credentials"}`

func TestAFailedReadIsNotAWrongClientCredential(t *testing.T) {
	e, log := failedReadStart(t)
	secret := e.coldClient("svc-cold")
	dynID, dynSecret := e.mustCommissionClient("workspace", "w")
	e.DynamicClients.ClearCache()
	ofForm := func(id, secret string) url.Values {
		return url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {secret}}
	}
	exchange := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {"svc-cold"}, "client_secret": {secret}}

	// With a database: a refusal is what it was.
	for what, r := range map[string]admResp{
		"wrong secret":                 e.token(ofForm(e.sysID, "wrong")),
		"unknown client":               e.token(ofForm("svc-none", "x")),
		"unknown commissioned client":  e.token(ofForm("dyn-none", "x")),
		"an id no column can hold":     e.token(ofForm("svc-\x00\xff", "x")),
		"wrong secret at a gate":       e.do(http.MethodGet, "/idp/api/tokens", "", admAuth(admBasic(e.sysID, "wrong"))),
		"unknown client at a gate":     e.do(http.MethodGet, "/idp/api/tokens", "", admAuth(admBasic("svc-none", "x"))),
		"an unstorable id at the gate": e.do(http.MethodGet, "/idp/api/tokens", "", admAuth(admBasic("svc-\x00\xff", "x"))),
	} {
		failedReadRefused(t, log, what, r, http.StatusUnauthorized, failedReadInvalidClient)
		if r.header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s: no challenge", what)
		}
	}

	e.Pool.Close()
	failedReadExpect(t, log, "client credentials", e.token(ofForm("svc-cold", secret)), secret)
	failedReadExpect(t, log, "client credentials of a commissioned client", e.token(ofForm(dynID, dynSecret)), dynSecret)
	failedReadExpect(t, log, "token exchange", e.token(exchange), secret)
	failedReadExpect(t, log, "a gate", e.do(http.MethodGet, "/idp/api/tokens", "", admAuth(admBasic("svc-cold", secret))), secret)
	failedReadExpect(t, log, "a client handing itself back", e.do(http.MethodDelete, "/idp/api/clients/"+dynID, "", admAuth(admBasic(dynID, dynSecret))), dynSecret)
	failedReadExpect(t, log, "a cached client with another secret", e.token(ofForm(e.sysID, "rotated-elsewhere")), "rotated-elsewhere")

	// A cached client keeps signing in.
	if r := e.token(ofForm(e.sysID, e.sysSecret)); r.status != http.StatusOK || r.str("access_token") == "" {
		t.Errorf("a cached client without a database: %d %s", r.status, r.raw)
	}
}

func TestAFailedReadIsNotAnUnknownToken(t *testing.T) {
	e, log := failedReadStart(t)
	ctx := context.Background()
	e.coldClient("svc-cold")
	tok, err := e.CommissionedTokens.Commission(ctx, "svc-cold", "workspace", "w", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	orphan, err := e.CommissionedTokens.Commission(ctx, "svc-gone", "workspace", "w", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	introspect := func(token string) admResp {
		raw, _ := json.Marshal(map[string]string{"token": token})
		return e.do(http.MethodPost, "/idp/api/tokens/introspect", string(raw), admAuth(e.sysBasic()))
	}
	const unknown = `{"error":"not_found","error_description":"no live token"}`
	failedReadRefused(t, log, "unknown token", introspect("qits_tok_none"), http.StatusNotFound, unknown)
	failedReadRefused(t, log, "a token whose owner is gone", introspect(orphan.Token), http.StatusNotFound, unknown)

	authflowDrop(t, e.Env, "idp_service_client")
	failedReadExpect(t, log, "a token whose owner could not be read", introspect(tok.Token), tok.Token)
	e.Pool.Close()
	failedReadExpect(t, log, "a token that could not be read", introspect(tok.Token), tok.Token)
}

func TestAFailedReadIsNoRefusalAtTheOtherGates(t *testing.T) {
	e, log := failedReadStart(t)
	system := []string{idpcrypto.RoleSystem}
	onboarding := e.Cfg.OnboardingClientID()
	collectorToken := e.signed("svc-cold", system, nil)
	onboardingToken := e.signed(onboarding, []string{idpcrypto.SelfRolePrefix + onboarding}, nil)
	dynID, _ := e.mustCommissionClient("workspace", "w")
	e.DynamicClients.ClearCache()
	const claims = `{"claims":[{"clientId":"svc-claimed"}]}`

	// With a database, a client that does not exist is refused.
	admExpect(t, "collector", e.do(http.MethodPost, "/idp/api/gc/service-clients", claims, admBearer(collectorToken)), http.StatusForbidden, "access_denied")
	admExpect(t, "onboarding", e.do(http.MethodPost, "/idp/api/register-tokens", "", admBearer(onboardingToken)), http.StatusForbidden, "access_denied")
	log.take()

	e.Pool.Close()
	failedReadExpect(t, log, "collector", e.do(http.MethodPost, "/idp/api/gc/service-clients", claims, admBearer(collectorToken)), collectorToken)
	failedReadExpect(t, log, "onboarding", e.do(http.MethodPost, "/idp/api/register-tokens", "", admBearer(onboardingToken)), onboardingToken)
	failedReadExpect(t, log, "decommission", e.do(http.MethodDelete, "/idp/api/clients/"+dynID, "", admAuth(e.sysBasic())))

	// A JWT whose signing key is not held: whether there is such a key is not known.
	active := *e.Keys.Active()
	e.Keys.Active().Kid = "key-of-a-replica"
	strange := e.signed("x", system, nil)
	e.Keys.Active().Kid = active.Kid
	for what, r := range map[string][2]string{
		"admin":              {http.MethodGet, "/idp/api/users"},
		"service clients":    {http.MethodGet, "/idp/api/service-clients"},
		"remembered devices": {http.MethodGet, "/idp/api/remembered-devices"},
		"register tokens":    {http.MethodPost, "/idp/api/register-tokens"},
		"collection":         {http.MethodPost, "/idp/api/gc/service-clients"},
	} {
		failedReadExpect(t, log, what+" with an unknown key", e.do(r[0], r[1], "", admBearer(strange)), strange)
	}
}

// The rule that a repo-read token pushes nothing must hold when the token could not be read.
func TestAFailedReadDoesNotGrantARepoReadTokenARef(t *testing.T) {
	e, log := failedReadStart(t)
	ctx := context.Background()
	ttl := int64(600)
	tok, err := e.CommissionedTokens.Commission(ctx, e.sysID, idpcrypto.ContextKindRepoRead, "r",
		map[string]string{"project": repoReadProject, "repository": repoReadRepo}, []string{}, &ttl, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The first read of the token fails; the UPDATE after it would not.
	for _, sql := range []string{
		"CREATE SEQUENCE reads",
		`CREATE FUNCTION first_read_fails() RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN
			IF nextval('reads') = 1 THEN RAISE EXCEPTION 'refused by test'; END IF; RETURN true; END $$`,
		"ALTER TABLE idp_token RENAME TO idp_token_rows",
		"CREATE VIEW idp_token AS SELECT * FROM idp_token_rows WHERE first_read_fails()",
	} {
		if _, err := e.Pool.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	r := e.do(http.MethodPut, "/idp/api/tokens/"+tok.TokenID.String()+"/git-refs", `{"gitRefs":["refs/heads/x"]}`, admAuth(e.sysBasic()))
	failedReadExpect(t, log, "replace git refs", r)
	if got, live, err := e.CommissionedTokens.Introspect(ctx, tok.Token); err != nil || !live || len(got.GitRefs) != 0 {
		t.Errorf("the token now: %+v %v %v", got, live, err)
	}
}

// A caller who left is no failure of the service.
func TestACallerWhoLeftIsNotLoggedAsAnError(t *testing.T) {
	e, log := failedReadStart(t)
	secret := e.coldClient("svc-cold")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h := e.Handler.Build()
	for _, path := range []string{"/idp/token", "/idp/api/tokens/introspect"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("grant_type=client_credentials")).WithContext(ctx)
		req.Header.Set("Authorization", admBasic("svc-cold", secret))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusInternalServerError {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
		if lines := log.take(); strings.Contains(lines, "ERROR") || strings.Count(lines, "level=DEBUG") != 1 {
			t.Errorf("%s: logged %q", path, lines)
		}
	}
}
