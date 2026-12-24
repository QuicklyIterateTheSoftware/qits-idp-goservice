package domain_test

import (
	"context"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func TestClientHasRole(t *testing.T) {
	c := domain.Client{Roles: []string{idpcrypto.RoleSystem}}
	if !c.HasRole(idpcrypto.RoleSystem) || c.HasRole(idpcrypto.RoleAdmin) {
		t.Fatalf("HasRole wrong for %v", c.Roles)
	}
}

// ServiceClientSeedTest.
func TestServiceClientSeed(t *testing.T) {
	ctx := context.Background()
	pool := testkit.Database(t)
	cfg := config.Config{SeedClientID: "dev-qits-seed", SeedClientSecret: "seed-secret"}

	// theSeedClientMintsFromTheFirstBoot
	svc := domain.NewServiceClients(pool, cfg, domLog())
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	c, known, ok, _ := svc.Authenticate(ctx, "dev-qits-seed", "seed-secret")
	if !known || !ok || c.ClientID != "dev-qits-seed" || !c.HasRole(idpcrypto.RoleSystem) || c.Claims["project"] != "*" {
		t.Fatalf("seed client = %+v known=%v ok=%v", c, known, ok)
	}
	rec, err := svc.Get(ctx, "dev-qits-seed")
	if err != nil || rec.CreatedBy != "bootstrap" || rec.Source != "database" || rec.RotatedAt != nil {
		t.Fatalf("seed record = %+v, %v", rec, err)
	}

	// aLaterCallWithTheSameVariablesStillSetDoesNothingTwice
	if err := domain.NewServiceClients(pool, cfg, nil).Start(ctx); err != nil {
		t.Fatal(err)
	}
	// aLaterCallWithAChangedVariableIsIgnored
	changed := config.Config{SeedClientID: "dev-qits-other", SeedClientSecret: "other"}
	again := domain.NewServiceClients(pool, changed, nil)
	if err := again.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if domExists(t, again, "dev-qits-other") {
		t.Fatal("a changed seed variable minted a second client")
	}
	if _, _, ok, _ := again.Authenticate(ctx, "dev-qits-seed", "other"); ok {
		t.Fatal("a changed seed secret replaced the stored one")
	}
	// aLaterCallWithBlankVariablesDoesNothing
	if err := domain.NewServiceClients(pool, config.Config{SeedClientID: "x"}, nil).Start(ctx); err != nil {
		t.Fatal(err)
	}
	list, _ := again.List(ctx)
	if len(list) != 1 {
		t.Fatalf("clients = %+v, want only the seed", list)
	}

	t.Run("an invalid seed id fails the start", func(t *testing.T) {
		for _, id := range []string{"Bad_Id", "dyn-x", "qits-cli"} {
			p := testkit.Database(t)
			c := config.Config{SeedClientID: id, SeedClientSecret: "s", CLIClient: config.PublicClient{ID: "qits-cli"}}
			if err := domain.NewServiceClients(p, c, nil).Start(ctx); err == nil {
				t.Fatalf("seed id %q accepted", id)
			}
		}
	})
	t.Run("a closed pool fails the seed", func(t *testing.T) {
		if err := domain.NewServiceClients(domClosedPool(t), cfg, nil).Start(ctx); err == nil {
			t.Fatal("seed on a closed pool succeeded")
		}
	})
	t.Run("a refused insert fails the seed", func(t *testing.T) {
		p := testkit.Database(t)
		domRefuse(t, p, "idp_service_client", "INSERT")
		if err := domain.NewServiceClients(p, cfg, nil).Start(ctx); err == nil {
			t.Fatal("seed with a refused insert succeeded")
		}
	})
	t.Run("a refused marker fails the seed", func(t *testing.T) {
		p := testkit.Database(t)
		domRefuse(t, p, "idp_seed", "INSERT")
		if err := domain.NewServiceClients(p, cfg, nil).Start(ctx); err == nil {
			t.Fatal("seed with a refused marker succeeded")
		}
	})
}

// EnvironmentClientAdoptionTest.
func TestServiceClientAdoption(t *testing.T) {
	ctx := context.Background()

	t.Run("the first start adopts every configured client with a secret", func(t *testing.T) {
		env := testkit.Start(t, testkit.Options{Adopt: map[string]string{
			"dev-qits-ci":    "ci-secret",
			"dev-qits-blank": "",
			"Bad_Id":         "s",
		}})
		if _, _, ok, _ := env.ServiceClients.Authenticate(ctx, "dev-qits-ci", "ci-secret"); !ok {
			t.Fatal("adopted client does not authenticate")
		}
		rec, err := env.ServiceClients.Get(ctx, "dev-qits-ci")
		if err != nil || rec.CreatedBy != "adopted" {
			t.Fatalf("adopted record = %+v %v", rec, err)
		}
		if domExists(t, env.ServiceClients, "dev-qits-blank") || domExists(t, env.ServiceClients, "Bad_Id") {
			t.Fatal("a blank secret or an invalid id was adopted")
		}
	})

	t.Run("existing rows are left alone and the marker stops a second pass", func(t *testing.T) {
		pool := testkit.Database(t)
		first := domain.NewServiceClients(pool, config.Config{}, nil)
		if err := first.Start(ctx); err != nil {
			t.Fatal(err)
		}
		made, err := first.Create(ctx, "dev-qits-ci", "someone")
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Config{AdoptClientIDs: []string{"dev-qits-ci", "dev-qits-new"},
			AdoptSecrets: map[string]string{"dev-qits-ci": "env-secret", "dev-qits-new": "new-secret"}}
		svc := domain.NewServiceClients(pool, cfg, nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if _, _, ok, _ := svc.Authenticate(ctx, "dev-qits-ci", "env-secret"); ok {
			t.Fatal("adoption overwrote an existing row's secret")
		}
		if _, _, ok, _ := svc.Authenticate(ctx, "dev-qits-ci", made.Secret); !ok {
			t.Fatal("the existing row's own secret stopped working")
		}
		later := config.Config{AdoptClientIDs: []string{"dev-qits-later"}, AdoptSecrets: map[string]string{"dev-qits-later": "s"}}
		svc2 := domain.NewServiceClients(pool, later, nil)
		if err := svc2.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if domExists(t, svc2, "dev-qits-later") {
			t.Fatal("a second adoption pass ran")
		}
	})

	cfg := config.Config{AdoptClientIDs: []string{"dev-qits-ci"}, AdoptSecrets: map[string]string{"dev-qits-ci": "s"}}
	t.Run("a closed pool fails the adoption", func(t *testing.T) {
		if err := domain.NewServiceClients(domClosedPool(t), cfg, nil).Start(ctx); err == nil {
			t.Fatal("adoption on a closed pool succeeded")
		}
	})
	t.Run("a refused insert fails the adoption", func(t *testing.T) {
		p := testkit.Database(t)
		domRefuse(t, p, "idp_service_client", "INSERT")
		if err := domain.NewServiceClients(p, cfg, nil).Start(ctx); err == nil {
			t.Fatal("adoption with a refused insert succeeded")
		}
	})
	t.Run("a refused marker fails the adoption", func(t *testing.T) {
		p := testkit.Database(t)
		domRefuse(t, p, "idp_adoption", "INSERT")
		if err := domain.NewServiceClients(p, cfg, nil).Start(ctx); err == nil {
			t.Fatal("adoption with a refused marker succeeded")
		}
	})
	t.Run("a closed pool fails the plain load", func(t *testing.T) {
		if err := domain.NewServiceClients(domClosedPool(t), config.Config{}, nil).Start(ctx); err == nil {
			t.Fatal("start on a closed pool succeeded")
		}
	})
}

// ClientSecretTest and IdpTokenTest's authentication refusals at the domain level.
func TestServiceClientAuthenticate(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	svc := env.ServiceClients

	made, err := svc.Create(ctx, "  dev-qits-ci  ", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if made.ClientID != "dev-qits-ci" || made.CreatedBy != "admin" || made.Secret == "" || made.CreatedAt.IsZero() {
		t.Fatalf("created = %+v", made)
	}

	// aDatabaseServiceClientAcceptsItsCurrentHash
	c, known, ok, _ := svc.Authenticate(ctx, "dev-qits-ci", made.Secret)
	if !known || !ok || c.Commissioned || !domEqual(c.Roles, []string{idpcrypto.RoleSystem}) {
		t.Fatalf("current secret: %+v %v %v", c, known, ok)
	}
	// twice, so the authenticated log line is only written once
	if _, _, ok, _ := svc.Authenticate(ctx, "dev-qits-ci", made.Secret); !ok {
		t.Fatal("second authentication failed")
	}

	refusals := []struct {
		name, id, secret string
		known            bool
	}{
		{"blank id", "", made.Secret, false},
		{"a dyn- id is never a service client", "dyn-x", made.Secret, false},
		{"an unknown client", "dev-qits-unknown", "x", false},
		{"the wrong secret", "dev-qits-ci", "wrong", true},
		{"a blank secret", "dev-qits-ci", "", true},
	}
	for _, r := range refusals {
		t.Run(r.name, func(t *testing.T) {
			_, known, ok, _ := svc.Authenticate(ctx, r.id, r.secret)
			if ok || known != r.known {
				t.Fatalf("known=%v ok=%v, want known=%v ok=false", known, ok, r.known)
			}
		})
	}

	// aPreviousHashAuthenticatesWhileItIsStillLive
	rot, err := svc.Rotate(ctx, "dev-qits-ci")
	if err != nil || rot.Secret == "" || rot.Secret == made.Secret || rot.RotatedAt.IsZero() {
		t.Fatalf("rotate = %+v %v", rot, err)
	}
	for _, s := range []string{rot.Secret, made.Secret} {
		if _, _, ok, _ := svc.Authenticate(ctx, "dev-qits-ci", s); !ok {
			t.Fatalf("secret %q refused within the grace", s)
		}
	}
	rec, err := svc.Get(ctx, "dev-qits-ci")
	if err != nil || rec.RotatedAt == nil {
		t.Fatalf("rotated record = %+v %v", rec, err)
	}

	// aPreviousHashStopsAuthenticatingOnceItsGraceHasPassed
	domExec(t, env.Pool, "UPDATE idp_service_client SET previous_valid_until = now() - interval '1 minute'")
	if err := svc.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if _, known, ok, _ := svc.Authenticate(ctx, "dev-qits-ci", made.Secret); ok || !known {
		t.Fatal("the previous secret authenticated past its grace")
	}
	if _, _, ok, _ := svc.Authenticate(ctx, "dev-qits-ci", rot.Secret); !ok {
		t.Fatal("the current secret stopped working")
	}

	t.Run("a secret rotated by another replica is picked up", func(t *testing.T) {
		domExec(t, env.Pool, "UPDATE idp_service_client SET secret_hash = $1 WHERE client_id = 'dev-qits-ci'", idpcrypto.HashSecret("replica"))
		if _, _, ok, _ := svc.Authenticate(ctx, "dev-qits-ci", "replica"); !ok {
			t.Fatal("a secret written elsewhere was not re-read")
		}
	})

	t.Run("a row written elsewhere is found on a cache miss", func(t *testing.T) {
		domExec(t, env.Pool, `INSERT INTO idp_service_client (client_id, secret_hash, created_by, created_at)
			VALUES ('dev-qits-migrated', $1, 'migration', now())`, idpcrypto.HashSecret("m"))
		if !domExists(t, svc, "dev-qits-migrated") {
			t.Fatal("migrated row not found")
		}
		if _, _, ok, _ := svc.Authenticate(ctx, "dev-qits-migrated", "m"); !ok {
			t.Fatal("migrated row does not authenticate")
		}
		if domExists(t, svc, "dev-qits-nowhere") {
			t.Fatal("an unknown client exists")
		}
	})

	t.Run("a row deleted elsewhere stays refused for a wrong secret", func(t *testing.T) {
		domExec(t, env.Pool, "DELETE FROM idp_service_client WHERE client_id = 'dev-qits-migrated'")
		if _, known, ok, _ := svc.Authenticate(ctx, "dev-qits-migrated", "other"); ok || !known {
			t.Fatalf("known=%v ok=%v", known, ok)
		}
	})

	t.Run("a nil logger never logs", func(t *testing.T) {
		quiet := domain.NewServiceClients(env.Pool, env.Cfg, nil)
		if _, _, ok, _ := quiet.Authenticate(ctx, "dev-qits-ci", "replica"); !ok {
			t.Fatal("refused")
		}
	})
}

func TestServiceClientAdministration(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	svc := env.ServiceClients

	for _, id := range []string{"", "Upper", "dyn-commissioned", "-dash", env.Cfg.CLIClient.ID, strings.Repeat("a", 129)} {
		_, err := svc.Create(ctx, id, "admin")
		domWant(t, err, "invalid_request")
	}
	if _, err := svc.Create(ctx, "dev-qits-a", "admin"); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Create(ctx, "dev-qits-a", "admin")
	domWant(t, err, "conflict")

	_, err = svc.Rotate(ctx, "dev-qits-none")
	domWant(t, err, "not_found")
	_, err = svc.Get(ctx, "dev-qits-none")
	domWant(t, err, "not_found")

	list, err := svc.List(ctx)
	if err != nil || len(list) != 1 || list[0].ClientID != "dev-qits-a" {
		t.Fatalf("list = %+v %v", list, err)
	}

	domWant(t, svc.Delete(ctx, "dev-qits-a", "dev-qits-a"), "conflict")
	domWant(t, svc.Delete(ctx, "dev-qits-none", ""), "not_found")
	if err := svc.Delete(ctx, "dev-qits-a", "admin"); err != nil {
		t.Fatal(err)
	}
	if domExists(t, svc, "dev-qits-a") {
		t.Fatal("deleted client still exists")
	}

	t.Run("a closed pool fails every write and read", func(t *testing.T) {
		broken := domain.NewServiceClients(domClosedPool(t), env.Cfg, nil)
		if _, err := broken.Create(ctx, "dev-qits-b", "admin"); domCode(err) != "other" {
			t.Fatalf("create: %v", err)
		}
		if _, err := broken.Rotate(ctx, "dev-qits-b"); domCode(err) != "other" {
			t.Fatalf("rotate: %v", err)
		}
		if _, err := broken.List(ctx); err == nil {
			t.Fatal("list succeeded")
		}
		if _, err := broken.Get(ctx, "dev-qits-b"); domCode(err) != "other" {
			t.Fatalf("get: %v", err)
		}
		if err := broken.Delete(ctx, "dev-qits-b", ""); domCode(err) != "other" {
			t.Fatalf("delete: %v", err)
		}
		if err := broken.Reload(ctx); err == nil {
			t.Fatal("reload succeeded")
		}
	})
}

// CommissionedClaimsTest, GitRefsTest, CommissionRolesTest and CommissionRefusalsIT for clients.
func TestDynamicClientCommission(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	dyn := env.DynamicClients

	refusals := []struct {
		name, kind, id string
		claims         map[string]string
		refs           []string
	}{
		{"an invalid kind", "Bad Kind", "ws-1", nil, nil},
		{"repo-read is never a client", idpcrypto.ContextKindRepoRead, "ws-1", nil, nil},
		{"a blank context id", "workspace", "   ", nil, nil},
		{"an overlong context id", "workspace", strings.Repeat("x", idpcrypto.MaxContextIDLength+1), nil, nil},
		{"the wildcard claim", "workspace", "ws-1", map[string]string{"project": "*"}, nil},
		{"a minted claim", "workspace", "ws-1", map[string]string{"sub": "someone"}, nil},
		{"an injection", "workspace", "ws-1", map[string]string{"project": "a\nb=c"}, nil},
		{"a ref outside refs/heads", "workspace", "ws-1", nil, []string{"refs/tags/x"}},
		{"a star inside a ref", "workspace", "ws-1", nil, []string{"refs/heads/*/x"}},
		{"a repeated ref", "workspace", "ws-1", nil, []string{"refs/heads/a", "refs/heads/a"}},
	}
	for _, r := range refusals {
		t.Run(r.name, func(t *testing.T) {
			_, err := dyn.Commission(ctx, "dev-qits-workspaces", r.kind, r.id, r.claims, r.refs)
			domWant(t, err, "invalid_request")
		})
	}
	owned, err := dyn.ListByOwner(ctx, "dev-qits-workspaces")
	if err != nil || len(owned) != 0 {
		t.Fatalf("a refusal wrote a row: %+v %v", owned, err)
	}

	rec, err := dyn.Commission(ctx, "dev-qits-workspaces", " workspace ", " My Workspace #1 ",
		map[string]string{"project": " qits ", "agent": "agent-7"}, []string{"refs/heads/ws/*"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rec.ClientID, "dyn-workspace-my-workspace-1-") || rec.Secret == "" ||
		rec.ContextKind != "workspace" || rec.ContextID != "My Workspace #1" ||
		rec.Claims["project"] != "qits" || rec.Claims["agent"] != "agent-7" ||
		!domEqual(rec.GitRefs, []string{"refs/heads/ws/*"}) {
		t.Fatalf("commissioned = %+v", rec)
	}

	// authenticate: from the commission cache, then from the store after a cache clear
	for i := 0; i < 2; i++ {
		c, known, ok, _ := env.Clients.Authenticate(ctx, rec.ClientID, rec.Secret)
		if !known || !ok || !c.Commissioned || c.Owner != "dev-qits-workspaces" ||
			!domEqual(c.Roles, []string{idpcrypto.RoleAgent}) || c.Claims["project"] != "qits" {
			t.Fatalf("authenticate #%d = %+v %v %v", i, c, known, ok)
		}
		dyn.ClearCache()
	}
	if _, known, ok, _ := dyn.Authenticate(ctx, rec.ClientID, "wrong"); !known || ok {
		t.Fatal("a wrong secret authenticated")
	}
	if _, known, ok, _ := dyn.Authenticate(ctx, "dyn-unknown", "x"); known || ok {
		t.Fatal("an unknown commissioned client is known")
	}
	if _, known, ok, _ := dyn.Authenticate(ctx, "dev-qits-ci", "x"); known || ok {
		t.Fatal("a service id was looked up as commissioned")
	}

	// statingNothingIsTheOrdinaryCaseAndNoFailure; noListStaysNoList
	plain, err := dyn.Commission(ctx, "dev-qits-ci", "ci-run", "run-1", nil, nil)
	if err != nil || len(plain.Claims) != 0 || plain.GitRefs != nil {
		t.Fatalf("plain = %+v %v", plain, err)
	}
	c, _, _, _ := env.Clients.Authenticate(ctx, plain.ClientID, plain.Secret)
	if !domEqual(c.Roles, []string{idpcrypto.RoleCIRun}) || c.GitRefs != nil {
		t.Fatalf("ci-run client = %+v", c)
	}
	// aKindWithoutAShippedLineGetsNoRoleAtAll
	odd, err := dyn.Commission(ctx, "dev-qits-ci", "uf-guard", "x", nil, []string{})
	if err != nil {
		t.Fatal(err)
	}
	c, _, _, _ = env.Clients.Authenticate(ctx, odd.ClientID, odd.Secret)
	if len(c.Roles) != 0 || c.GitRefs == nil || len(c.GitRefs) != 0 {
		t.Fatalf("unknown-kind client = %+v", c)
	}

	list, err := dyn.ListByOwner(ctx, "dev-qits-ci")
	if err != nil || len(list) != 2 {
		t.Fatalf("listing = %+v %v", list, err)
	}
	for _, l := range list {
		if l.Secret != "" || l.Owner != "dev-qits-ci" {
			t.Fatalf("listing carries %+v", l)
		}
	}

	t.Run("a closed pool fails commission and listing", func(t *testing.T) {
		broken := domain.NewDynamicClients(domClosedPool(t))
		if _, err := broken.Commission(ctx, "o", "workspace", "w", nil, nil); domCode(err) != "other" {
			t.Fatalf("commission: %v", err)
		}
		if _, err := broken.ListByOwner(ctx, "o"); err == nil {
			t.Fatal("listing succeeded")
		}
		if _, err := broken.ReplaceGitRefs(ctx, "o", "dyn-x", []string{}); domCode(err) != "other" {
			t.Fatalf("replace: %v", err)
		}
	})
}

// CommissionedGitRefsTest#theOwnerReplacesTheListAndTheNextTokenCarriesIt and its refusals;
// CommissionRefusalsIT's decommission rules.
func TestDynamicClientGitRefsAndDecommission(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	dyn := env.DynamicClients

	rec, err := dyn.Commission(ctx, "dev-qits-workspaces", "workspace", "ws-1", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = dyn.ReplaceGitRefs(ctx, "dev-qits-workspaces", rec.ClientID, nil)
	domWant(t, err, "invalid_request")
	_, err = dyn.ReplaceGitRefs(ctx, "dev-qits-workspaces", rec.ClientID, []string{"main"})
	domWant(t, err, "invalid_request")
	_, err = dyn.ReplaceGitRefs(ctx, "dev-qits-other", rec.ClientID, []string{"refs/heads/a"})
	domWant(t, err, "not_found")

	got, err := dyn.ReplaceGitRefs(ctx, "dev-qits-workspaces", rec.ClientID, []string{"refs/heads/b", "refs/heads/a"})
	if err != nil || !domEqual(got.GitRefs, []string{"refs/heads/b", "refs/heads/a"}) {
		t.Fatalf("replace = %+v %v", got, err)
	}
	c, _, ok, _ := dyn.Authenticate(ctx, rec.ClientID, rec.Secret)
	if !ok || !domEqual(c.GitRefs, []string{"refs/heads/b", "refs/heads/a"}) {
		t.Fatalf("the next authentication carries %+v", c.GitRefs)
	}
	got, err = dyn.ReplaceGitRefs(ctx, "dev-qits-workspaces", rec.ClientID, []string{})
	if err != nil || got.GitRefs == nil || len(got.GitRefs) != 0 {
		t.Fatalf("empty replace = %+v %v", got, err)
	}

	// another owner and an unknown id are the same 404
	domWant(t, dyn.Decommission(ctx, "dev-qits-other", rec.ClientID), "not_found")
	domWant(t, dyn.Decommission(ctx, "dev-qits-workspaces", "dyn-unknown"), "not_found")
	domWant(t, dyn.Decommission(ctx, "dev-qits-workspaces", "dev-qits-ci"), "not_found")
	if err := dyn.Decommission(ctx, "dev-qits-workspaces", rec.ClientID); err != nil {
		t.Fatal(err)
	}
	if _, known, _, _ := dyn.Authenticate(ctx, rec.ClientID, rec.Secret); known {
		t.Fatal("a decommissioned client is still known")
	}

	// a credential may hand itself back
	self, _ := dyn.Commission(ctx, "dev-qits-workspaces", "workspace", "ws-2", nil, nil)
	if err := dyn.Decommission(ctx, self.ClientID, self.ClientID); err != nil {
		t.Fatalf("self decommission: %v", err)
	}

	t.Run("a row deleted under the cache is not found", func(t *testing.T) {
		r, _ := dyn.Commission(ctx, "o", "workspace", "ws-3", nil, nil)
		domExec(t, env.Pool, "DELETE FROM idp_client WHERE client_id = $1", r.ClientID)
		domWant(t, dyn.Decommission(ctx, "o", r.ClientID), "not_found")
	})
	t.Run("a refused delete is an error", func(t *testing.T) {
		r, _ := dyn.Commission(ctx, "o", "workspace", "ws-4", nil, nil)
		domRefuse(t, env.Pool, "idp_client", "DELETE")
		if err := dyn.Decommission(ctx, "o", r.ClientID); domCode(err) != "other" {
			t.Fatalf("decommission: %v", err)
		}
	})
	t.Run("a refused insert fails the commission", func(t *testing.T) {
		domRefuse(t, env.Pool, "idp_client", "INSERT")
		if _, err := dyn.Commission(ctx, "o", "workspace", "ws-5", nil, nil); domCode(err) != "other" {
			t.Fatalf("commission: %v", err)
		}
	})
}

// ServiceClientGcTest.
func TestCollectUnclaimedServiceClients(t *testing.T) {
	ctx := context.Background()

	setup := func(t *testing.T) *testkit.Env {
		env := domEnv(t)
		for _, id := range []string{"dev-qits-old", "dev-qits-claimed", "dev-qits-caller", "dev-qits-young"} {
			if _, err := env.ServiceClients.Create(ctx, id, "admin"); err != nil {
				t.Fatal(err)
			}
		}
		domExec(t, env.Pool, "UPDATE idp_service_client SET created_at = now() - interval '7 hours' WHERE client_id <> 'dev-qits-young'")
		if _, err := env.DynamicClients.Commission(ctx, "dev-qits-caller", "workspace", "w", nil, nil); err != nil {
			t.Fatal(err)
		}
		return env
	}
	claimed := map[string]bool{"dev-qits-claimed": true}

	t.Run("missing claims delete nothing", func(t *testing.T) {
		env := setup(t)
		_, err := domain.CollectUnclaimedServiceClients(ctx, env.ServiceClients, false, nil, "dev-qits-caller")
		domWant(t, err, "invalid_request")
	})

	t.Run("a dry run judges the same and deletes nothing", func(t *testing.T) {
		env := setup(t)
		out, err := domain.CollectUnclaimedServiceClients(ctx, env.ServiceClients, true, claimed, "dev-qits-caller")
		if err != nil {
			t.Fatal(err)
		}
		if !out.DryRun || len(out.Removed) != 1 || out.Removed[0].ClientID != "dev-qits-old" || out.Removed[0].Reason != "unclaimed" {
			t.Fatalf("outcome = %+v", out)
		}
		if !domExists(t, env.ServiceClients, "dev-qits-old") {
			t.Fatal("a dry run deleted")
		}
	})

	t.Run("an unclaimed client past its grace is deleted", func(t *testing.T) {
		env := setup(t)
		out, err := domain.CollectUnclaimedServiceClients(ctx, env.ServiceClients, false, claimed, "dev-qits-caller")
		if err != nil {
			t.Fatal(err)
		}
		if out.DryRun || len(out.Removed) != 1 || out.Removed[0].ClientID != "dev-qits-old" {
			t.Fatalf("removed = %+v", out.Removed)
		}
		want := map[string]int{"claimed": 1, "grace": 1, "caller": 1}
		for k, v := range want {
			if out.KeptCounts[k] != v {
				t.Fatalf("keptCounts = %+v", out.KeptCounts)
			}
		}
		// kept in id order; commissioned clients never judged
		ids := []string{}
		for _, k := range out.Kept {
			ids = append(ids, k.ClientID)
		}
		if !domEqual(ids, []string{"dev-qits-caller", "dev-qits-claimed", "dev-qits-young"}) {
			t.Fatalf("kept = %v", ids)
		}
		if domExists(t, env.ServiceClients, "dev-qits-old") {
			t.Fatal("the unclaimed client survived")
		}
	})

	t.Run("a refused delete fails the collection", func(t *testing.T) {
		env := setup(t)
		domRefuse(t, env.Pool, "idp_service_client", "DELETE")
		if _, err := domain.CollectUnclaimedServiceClients(ctx, env.ServiceClients, false, claimed, "dev-qits-caller"); err == nil {
			t.Fatal("collection succeeded")
		}
	})

	t.Run("a closed pool fails the collection", func(t *testing.T) {
		broken := domain.NewServiceClients(domClosedPool(t), config.Config{}, nil)
		if _, err := domain.CollectUnclaimedServiceClients(ctx, broken, false, claimed, ""); err == nil {
			t.Fatal("collection succeeded")
		}
	})
}
