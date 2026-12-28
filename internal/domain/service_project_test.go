package domain_test

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func projectIs(t *testing.T, svc *domain.ServiceClients, project string) {
	t.Helper()
	rec, err := svc.ReplaceProject(context.Background(), pubClient, pubCaller, project)
	if err != nil || rec.ServiceProject != project {
		t.Fatalf("project %q: %+v %v", project, rec, err)
	}
}

func wantProject(t *testing.T, env *testkit.Env, what, token string, want any) {
	t.Helper()
	claims := domClaims(t, env, token)
	if got := claims[idpcrypto.ServiceProjectClaim]; got != want {
		t.Errorf("%s: service_project is %v, want %v", what, got, want)
	}
	if want != nil && claims["project"] != "*" {
		t.Errorf("%s: project is %v", what, claims["project"])
	}
}

func TestAServiceClientsTokenNamesItsProject(t *testing.T) {
	env := domEnv(t)
	created := pubCreate(t, env)
	other := domain.NewServiceClients(env.Pool, env.Cfg, nil) // another task, with its own cache
	if err := other.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantProject(t, env, "unknown", pubToken(t, env, env.ServiceClients, created.Secret), nil)
	for _, project := range []string{"nodes", "qits"} {
		projectIs(t, env.ServiceClients, project)
		wantProject(t, env, "this task", pubToken(t, env, env.ServiceClients, created.Secret), project)
		wantProject(t, env, "the other task", pubToken(t, env, other, created.Secret), project)
	}
	pubState(t, env.ServiceClients, pubGrant("/a"))
	rotated, err := env.ServiceClients.Rotate(context.Background(), pubClient)
	if err != nil {
		t.Fatal(err)
	}
	wantProject(t, env, "after a rotation and a statement", pubToken(t, env, env.ServiceClients, rotated.Secret), "qits")
	env.Pool.Close()
	wantProject(t, env, "without a database", pubToken(t, env, env.ServiceClients, rotated.Secret), "qits")
}

func TestOnlyAChangedProjectIsWrittenAndOnlyASlug(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	pubCreate(t, env)
	var out bytes.Buffer
	svc := domain.NewServiceClients(env.Pool, env.Cfg, slog.New(slog.NewTextHandler(&out, nil)))
	projectIs(t, svc, "nodes")
	for _, want := range []string{"level=INFO", pubClient, pubCaller, "nodes"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the log lacks %q: %s", want, out.String())
		}
	}
	domRefuse(t, env.Pool, "idp_service_client", "UPDATE")
	out.Reset()
	if projectIs(t, svc, "nodes"); out.Len() != 0 {
		t.Errorf("the same project logs %s", out.String())
	}
	if _, err := svc.ReplaceProject(ctx, pubClient, pubCaller, "qits"); domCode(err) != "other" {
		t.Errorf("a refused write: %v", err)
	}
	for _, project := range []string{"", "*", "Qits", " qits", "-qits", "qits-", "a/b", "..", "qi\nts", strings.Repeat("a", 41), "5ca0e7e9-7dd8-4128-bbdd-58aa40d9b397"} {
		_, err := svc.ReplaceProject(ctx, pubClient, pubCaller, project)
		domWant(t, err, "invalid_request")
	}
	for _, id := range []string{"dev-none", "dev-\x00"} {
		_, err := svc.ReplaceProject(ctx, id, pubCaller, "nodes")
		domWant(t, err, "not_found")
	}
}

// Only the token a service client gets for itself names its project.
func TestNoOtherTokenNamesTheProjectOfAService(t *testing.T) {
	const claim = idpcrypto.ServiceProjectClaim
	env := domEnv(t)
	ctx := context.Background()
	created := pubCreate(t, env)
	projectIs(t, env.ServiceClients, "nodes")
	own := pubToken(t, env, env.ServiceClients, created.Secret)
	wantProject(t, env, "its own", own, "nodes")

	if slices.Contains(idpcrypto.GrantableClaimNames, claim) || slices.Contains(idpcrypto.ExchangedClaimNames, claim) {
		t.Error("the claim can be granted or exchanged")
	}
	stated := map[string]string{claim: "nodes"}
	_, err := env.DynamicClients.Commission(ctx, pubClient, "workspace", "w", stated, nil)
	domWant(t, err, "invalid_request")
	_, err = env.CommissionedTokens.Commission(ctx, pubClient, "workspace", "w", stated, nil, nil, nil)
	domWant(t, err, "invalid_request")

	client, err := env.DynamicClients.Commission(ctx, pubClient, "workspace", "w", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := env.CommissionedTokens.Commission(ctx, pubClient, "workspace", "w", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Written past the check.
	domExec(t, env.Pool, "UPDATE idp_client SET claims = 'service_project=nodes'")
	domExec(t, env.Pool, "UPDATE idp_token SET claims = 'service_project=nodes'")
	env.DynamicClients.ClearCache()

	c, _, ok, err := env.Clients.Authenticate(ctx, client.ClientID, client.Secret)
	if err != nil || !ok {
		t.Fatalf("authenticate: %v %v", ok, err)
	}
	issued, err := env.Tokens.ForClient(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	wantProject(t, env, "a commissioned client's", issued.AccessToken, nil)
	rec, live, err := env.CommissionedTokens.Introspect(ctx, opaque.Token)
	if err != nil || !live {
		t.Fatalf("introspect: %v %v", live, err)
	}
	if issued, _, err = env.Tokens.ForCommissionedToken(ctx, rec); err != nil {
		t.Fatal(err)
	}
	wantProject(t, env, "an introspected", issued.AccessToken, nil)
	for what, subject := range map[string]string{"an exchanged service client's": own, "an exchanged commissioned": opaque.Token} {
		if issued, _, err = env.Tokens.Exchanged(ctx, domain.Client{ClientID: "dev-qits-egress"}, subject, env.CommissionedTokens); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		wantProject(t, env, what, issued.AccessToken, nil)
	}
}
