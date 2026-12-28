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

const workspacesClient = "dev-qits-workspaces-goservice"

// ownRoles are the groups of the token that a service client gets for itself.
func ownRoles(t *testing.T, env *testkit.Env, svc *domain.ServiceClients, id, secret string) ([]string, string) {
	t.Helper()
	ctx := context.Background()
	c, _, ok, err := svc.Authenticate(ctx, id, secret)
	if err != nil || !ok {
		t.Fatalf("%s: authenticate: %v %v", id, ok, err)
	}
	issued, err := env.Tokens.ForClient(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	return domStrings(domClaims(t, env, issued.AccessToken)["groups"]), issued.AccessToken
}

func wantCommissioner(t *testing.T, what string, env *testkit.Env, svc *domain.ServiceClients, id, secret string, want bool) {
	t.Helper()
	roles := []string{idpcrypto.RoleSystem, "clients/" + id}
	if want {
		roles = []string{idpcrypto.RoleSystem, idpcrypto.RoleAdminAgentCommissioner, "clients/" + id}
	}
	if got, _ := ownRoles(t, env, svc, id, secret); !domEqual(got, roles) {
		t.Errorf("%s: the token of %s has %v, want %v", what, id, got, roles)
	}
	rec, err := svc.Get(context.Background(), id)
	if err != nil || rec.CommissionsAdminAgents != want {
		t.Errorf("%s: the field of %s is %v (%v), want %v", what, id, rec.CommissionsAdminAgents, err, want)
	}
}

// Criteria 1 and 2 of qits-5597, on a new platform: the deployer creates the clients.
func TestOnlyTheClientOfQitsWorkspacesIsCreatedAsACommissionerOfAdminAgents(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	svc := env.ServiceClients
	for _, id := range []string{workspacesClient, "dev-qits-workspaces", "prod-qits-workspaces-goservice", "dev-qits-landing"} {
		created, err := svc.Create(ctx, id, "deployer")
		if err != nil {
			t.Fatal(err)
		}
		wantCommissioner(t, "created", env, svc, id, created.Secret, id == workspacesClient)
	}

	rotated, err := svc.Rotate(ctx, workspacesClient)
	if err != nil {
		t.Fatal(err)
	}
	wantCommissioner(t, "with a new secret", env, svc, workspacesClient, rotated.Secret, true)
	if err := svc.Delete(ctx, workspacesClient, "gc"); err != nil {
		t.Fatal(err)
	}
	again, err := svc.Create(ctx, workspacesClient, "deployer")
	if err != nil {
		t.Fatal(err)
	}
	wantCommissioner(t, "deleted and created again", env, svc, workspacesClient, again.Secret, true)
}

// On the running platform the clients are older than the field, and a start sets it.
func TestAStartSetsWhoCommissionsAdminAgents(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	secrets := map[string]string{}
	for _, id := range []string{workspacesClient, "dev-qits-landing"} {
		created, err := env.ServiceClients.Create(ctx, id, "deployer")
		if err != nil {
			t.Fatal(err)
		}
		secrets[id] = created.Secret
	}
	// As the release before left the one row, and as nobody may leave the other.
	domExec(t, env.Pool, "UPDATE idp_service_client SET commissions_admin_agents = (client_id = 'dev-qits-landing')")

	var out bytes.Buffer
	start := func() *domain.ServiceClients {
		svc := domain.NewServiceClients(env.Pool, env.Cfg, slog.New(slog.NewTextHandler(&out, nil)))
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		return svc
	}
	svc := start()
	for _, want := range []string{
		"clientId=" + workspacesClient + " commissionsAdminAgents=true",
		"clientId=dev-qits-landing commissionsAdminAgents=false",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the log lacks %q: %s", want, out.String())
		}
	}
	for id, secret := range secrets {
		wantCommissioner(t, "after a start", env, svc, id, secret, id == workspacesClient)
	}
	if !strings.Contains(out.String(), "clientId="+workspacesClient+` secret=current roles="[qits:system qits:admin-agent-commissioner]"`) {
		t.Errorf("the log does not show the roles: %s", out.String())
	}
	out.Reset()
	if start(); out.Len() != 0 {
		t.Errorf("a second start logs %s", out.String())
	}
}

// An adopted client gets the field at the same start.
func TestAnAdoptedClientOfQitsWorkspacesCommissionsAdminAgents(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Adopt: map[string]string{workspacesClient: "one", "dev-qits-landing": "two"}})
	wantCommissioner(t, "adopted", env, env.ServiceClients, workspacesClient, "one", true)
	wantCommissioner(t, "adopted", env, env.ServiceClients, "dev-qits-landing", "two", false)
}

// Nothing that the client commissions, and nobody who acts for it, has the role.
func TestNoOtherTokenHasTheRoleToCommissionAdminAgents(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	created, err := env.ServiceClients.Create(ctx, workspacesClient, "deployer")
	if err != nil {
		t.Fatal(err)
	}
	_, own := ownRoles(t, env, env.ServiceClients, workspacesClient, created.Secret)
	check := func(what, token string, others ...string) {
		t.Helper()
		if got := domStrings(domClaims(t, env, token)["groups"]); !domEqual(got, others) {
			t.Errorf("%s has %v, want %v", what, got, others)
		}
	}
	egress := domain.Client{ClientID: "dev-qits-egress"}
	exchanged, _, err := env.Tokens.Exchanged(ctx, egress, own, env.CommissionedTokens)
	if err != nil {
		t.Fatal(err)
	}
	check("its exchanged token", exchanged.AccessToken, idpcrypto.RoleSystem, "clients/"+workspacesClient)

	client, err := env.DynamicClients.Commission(ctx, workspacesClient, "workspace-admin", "a", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, _, ok, err := env.Clients.Authenticate(ctx, client.ClientID, client.Secret)
	if err != nil || !ok {
		t.Fatalf("authenticate: %v %v", ok, err)
	}
	issued, err := env.Tokens.ForClient(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	check("an admin agent's client", issued.AccessToken, idpcrypto.RoleAgent, idpcrypto.RoleAdminAgent, "clients/"+client.ClientID)

	tok, err := env.CommissionedTokens.Commission(ctx, workspacesClient, "workspace-admin", "a", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if issued, _, err = env.Tokens.ForCommissionedToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	check("an admin agent's token", issued.AccessToken, idpcrypto.RoleAgent, idpcrypto.RoleAdminAgent, "clients/"+tok.Subject)
	if issued, _, err = env.Tokens.Exchanged(ctx, egress, tok.Token, env.CommissionedTokens); err != nil {
		t.Fatal(err)
	}
	check("an admin agent's exchanged token", issued.AccessToken, idpcrypto.RoleAgent, idpcrypto.RoleAdminAgent, "clients/"+tok.Subject)

	for _, kind := range []string{"workspace", "agent-container", "refinement", "desk-session", "named-agent", "project-agent", "node-mirror",
		"workspace-admin", "desk-delivery", "ci-run", "bootstrap-publish", "repo-read", "target-runner", "target-runner-registration", "anything"} {
		if slices.Contains(idpcrypto.CommissionRoles(kind), idpcrypto.RoleAdminAgentCommissioner) {
			t.Errorf("the kind %s has the role", kind)
		}
	}
}
