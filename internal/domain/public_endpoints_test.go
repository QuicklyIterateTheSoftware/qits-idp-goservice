package domain_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

const (
	pubClient = "dev-nodes-control"
	pubCaller = "dev-qits-deployments-goservice"
)

// pubGrant states paths, open and without cookies.
func pubGrant(paths ...string) publicgrant.Grant {
	g := publicgrant.Grant{Host: "nodes.public.localhost"}
	for _, p := range paths {
		g.Paths = append(g.Paths, publicgrant.Path{Path: p, Access: publicgrant.AccessOpen})
	}
	return g.Normal()
}

func pubState(t *testing.T, svc *domain.ServiceClients, g publicgrant.Grant) domain.ServiceClientRecord {
	t.Helper()
	rec, err := svc.ReplacePublicEndpoints(context.Background(), pubClient, pubCaller, g)
	if err != nil {
		t.Fatalf("state %v: %v", g, err)
	}
	return rec
}

func pubCreate(t *testing.T, env *testkit.Env) domain.CreatedServiceClient {
	t.Helper()
	created, err := env.ServiceClients.Create(context.Background(), pubClient, "test")
	if err != nil {
		t.Fatal(err)
	}
	return created
}

// pubToken signs pubClient in at one task of the idp and mints its token, as client_credentials does.
func pubToken(t *testing.T, env *testkit.Env, svc *domain.ServiceClients, secret string) string {
	t.Helper()
	ctx := context.Background()
	c, _, ok, err := svc.Authenticate(ctx, pubClient, secret)
	if err != nil || !ok {
		t.Fatalf("authenticate: %v %v", ok, err)
	}
	tok, err := domain.NewTokenService(env.Keys, svc, env.Cfg).ForClient(ctx, c)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	return tok.AccessToken
}

// pubStated is the claim of a token, nil when it has none.
func pubStated(t *testing.T, env *testkit.Env, token string) *publicgrant.Grant {
	t.Helper()
	claim, has := domClaims(t, env, token)[publicgrant.Claim]
	if !has {
		return nil
	}
	if _, object := claim.(map[string]any); !object {
		t.Fatalf("the claim is a %T, no object", claim)
	}
	raw, err := json.Marshal(claim)
	if err != nil {
		t.Fatal(err)
	}
	g, err := publicgrant.Parse(raw)
	if err != nil {
		t.Fatalf("the claim %s: %v", raw, err)
	}
	return &g
}

func pubWant(t *testing.T, what string, got *publicgrant.Grant, want publicgrant.Grant) {
	t.Helper()
	if got == nil || !got.Equal(want) {
		t.Errorf("%s: the token states %+v, want %+v", what, got, want)
	}
}

func TestAServiceClientsTokenStatesItsPublicEndpoints(t *testing.T) {
	env := domEnv(t)
	created := pubCreate(t, env)

	// Without a statement the token has the members it always had.
	names := slices.Sorted(maps.Keys(domClaims(t, env, pubToken(t, env, env.ServiceClients, created.Secret))))
	if want := []string{"aud", "exp", "groups", "iat", "iss", "jti", "project", "sub"}; !slices.Equal(names, want) {
		t.Errorf("the claims without a statement are %v, want %v", names, want)
	}

	g := publicgrant.Grant{Host: "nodes.public.localhost", Issuer: true, Paths: []publicgrant.Path{
		{Path: "/join", Access: "open", Cookies: []string{"state", "a"}}, {Path: "/files", Access: "key"},
	}}
	pubState(t, env.ServiceClients, g)
	pubWant(t, "stated", pubStated(t, env, pubToken(t, env, env.ServiceClients, created.Secret)), g)

	rotated, err := env.ServiceClients.Rotate(context.Background(), pubClient)
	if err != nil {
		t.Fatal(err)
	}
	pubWant(t, "after a rotation", pubStated(t, env, pubToken(t, env, env.ServiceClients, rotated.Secret)), g)

	if rec := pubState(t, env.ServiceClients, publicgrant.Grant{}); rec.PublicEndpoints != nil {
		t.Errorf("cleared: the record has %s", rec.PublicEndpoints)
	}
	var null bool
	if err := env.Pool.QueryRow(context.Background(), "SELECT public_endpoints IS NULL FROM idp_service_client WHERE client_id = $1", pubClient).Scan(&null); err != nil || !null {
		t.Errorf("cleared: NULL is %v, %v", null, err)
	}
	if got := pubStated(t, env, pubToken(t, env, env.ServiceClients, rotated.Secret)); got != nil {
		t.Errorf("cleared: the token states %+v", got)
	}
}

// Two tasks of the idp run side by side during a deployment, each with its own cache.
func TestAnotherTaskMintsWithTheNewStatementAtOnce(t *testing.T) {
	env := domEnv(t)
	created := pubCreate(t, env)
	other := domain.NewServiceClients(env.Pool, env.Cfg, nil)
	if err := other.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, g := range []publicgrant.Grant{pubGrant("/a"), pubGrant("/a", "/b"), pubGrant("/b")} {
		pubState(t, env.ServiceClients, g)
		pubWant(t, "the other task", pubStated(t, env, pubToken(t, env, other, created.Secret)), g)
	}
	pubState(t, env.ServiceClients, publicgrant.Grant{})
	if got := pubStated(t, env, pubToken(t, env, other, created.Secret)); got != nil {
		t.Errorf("cleared at one task, the other states %+v", got)
	}
}

func TestWithoutADatabaseATokenStatesWhatIsCached(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	created := pubCreate(t, env)
	other := domain.NewServiceClients(env.Pool, env.Cfg, nil)
	if err := other.Start(ctx); err != nil {
		t.Fatal(err)
	}
	// A mint refreshes the cached statement, so the last one read is what remains.
	pubState(t, env.ServiceClients, pubGrant("/a"))
	pubToken(t, env, other, created.Secret)

	// A pool with no connection to give answers nothing, not even an error.
	func() {
		for range env.Pool.Config().MaxConns {
			conn, err := env.Pool.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Release()
		}
		pubWant(t, "a database that does not answer", pubStated(t, env, pubToken(t, env, other, created.Secret)), pubGrant("/a"))
	}()

	env.Pool.Close()
	pubWant(t, "a closed database", pubStated(t, env, pubToken(t, env, other, created.Secret)), pubGrant("/a"))
}

func TestAnUnchangedStatementWritesAndLogsNothing(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	created := pubCreate(t, env)
	var out bytes.Buffer
	svc := domain.NewServiceClients(env.Pool, env.Cfg, slog.New(slog.NewTextHandler(&out, nil)))

	g := pubGrant("/b", "/a")
	pubState(t, svc, g)
	line := out.String()
	for _, want := range []string{"level=INFO", pubClient, pubCaller, "/a", "/b"} {
		if !strings.Contains(line, want) {
			t.Errorf("the log lacks %q: %s", want, line)
		}
	}
	if strings.Contains(line, created.Secret) || strings.Contains(line, "sha-256:") {
		t.Error("the log has a secret")
	}

	domRefuse(t, env.Pool, "idp_service_client", "UPDATE")
	out.Reset()
	slices.Reverse(g.Paths)
	if rec := pubState(t, svc, g); rec.PublicEndpoints == nil {
		t.Error("the unchanged record states nothing")
	}
	if out.Len() != 0 {
		t.Errorf("an unchanged statement logs %s", out.String())
	}
	if _, err := svc.ReplacePublicEndpoints(ctx, pubClient, pubCaller, pubGrant("/c")); domCode(err) != "other" {
		t.Errorf("a refused write: %v", err)
	}
	for _, id := range []string{"dev-none", "dev-\x00"} {
		_, err := svc.ReplacePublicEndpoints(ctx, id, pubCaller, g)
		domWant(t, err, "not_found")
	}
}

func TestAStoredStatementThatDoesNotParseIsLeftOut(t *testing.T) {
	env := domEnv(t)
	created := pubCreate(t, env)
	var out bytes.Buffer
	svc := domain.NewServiceClients(env.Pool, env.Cfg, slog.New(slog.NewTextHandler(&out, nil)))
	for _, stored := range []string{`{`, ``, `{"host":"nodes.public.localhost","paths":[{"path":"/idp","access":"open"}]}`} {
		domExec(t, env.Pool, "UPDATE idp_service_client SET public_endpoints = $1", stored)
		out.Reset()
		if got := pubStated(t, env, pubToken(t, env, svc, created.Secret)); got != nil {
			t.Errorf("%q: the token states %+v", stored, got)
		}
		if n := strings.Count(out.String(), "level=ERROR"); n != 1 {
			t.Errorf("%q: %d ERROR lines: %s", stored, n, out.String())
		}
		if rec, err := svc.Get(context.Background(), pubClient); err != nil || rec.PublicEndpoints != nil {
			t.Errorf("%q: the record has %s, %v", stored, rec.PublicEndpoints, err)
		}
	}
	pubState(t, svc, pubGrant("/a"))
	pubWant(t, "stated again", pubStated(t, env, pubToken(t, env, svc, created.Secret)), pubGrant("/a"))
}

// Only the token a service client gets for itself states public endpoints.
func TestNoOtherTokenStatesPublicEndpoints(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	created := pubCreate(t, env)
	pubState(t, env.ServiceClients, pubGrant("/a"))
	own := pubToken(t, env, env.ServiceClients, created.Secret)
	pubWant(t, "its own", pubStated(t, env, own), pubGrant("/a"))

	if slices.Contains(idpcrypto.GrantableClaimNames, publicgrant.Claim) || slices.Contains(idpcrypto.ExchangedClaimNames, publicgrant.Claim) {
		t.Error("the claim can be granted or exchanged")
	}
	stated := map[string]string{publicgrant.Claim: "x"}
	_, err := env.DynamicClients.Commission(ctx, pubClient, "workspace", "w", stated, nil)
	domWant(t, err, "invalid_request")
	_, err = env.CommissionedTokens.Commission(ctx, pubClient, "workspace", "w", stated, nil, nil, nil)
	domWant(t, err, "invalid_request")

	// Commissioned by the client, and with the claim written past the check.
	client, err := env.DynamicClients.Commission(ctx, pubClient, "workspace", "w", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := env.CommissionedTokens.Commission(ctx, pubClient, "workspace", "w", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	domExec(t, env.Pool, "UPDATE idp_client SET claims = 'public_endpoints=x'")
	domExec(t, env.Pool, "UPDATE idp_token SET claims = 'public_endpoints=x'")
	env.DynamicClients.ClearCache()

	tokens := map[string]string{}
	c, _, ok, err := env.Clients.Authenticate(ctx, client.ClientID, client.Secret)
	if err != nil || !ok {
		t.Fatalf("authenticate: %v %v", ok, err)
	}
	issued, err := env.Tokens.ForClient(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	tokens["a commissioned client's"] = issued.AccessToken

	rec, live, err := env.CommissionedTokens.Introspect(ctx, opaque.Token)
	if err != nil || !live {
		t.Fatalf("introspect: %v %v", live, err)
	}
	if issued, _, err = env.Tokens.ForCommissionedToken(ctx, rec); err != nil {
		t.Fatal(err)
	}
	tokens["an introspected"] = issued.AccessToken

	actor := domain.Client{ClientID: "dev-qits-egress"}
	for what, subject := range map[string]string{"an exchanged service client's": own, "an exchanged commissioned": opaque.Token} {
		if issued, _, err = env.Tokens.Exchanged(ctx, actor, subject, env.CommissionedTokens); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		tokens[what] = issued.AccessToken
	}
	for what, token := range tokens {
		if claim, has := domClaims(t, env, token)[publicgrant.Claim]; has {
			t.Errorf("%s token states %v", what, claim)
		}
	}
}
