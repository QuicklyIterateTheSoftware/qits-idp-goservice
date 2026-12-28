package domain_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

const domOwner = "dev-qits-projects"

// domTokEnv is an env whose domOwner is a live service client.
func domTokEnv(t *testing.T) *testkit.Env {
	t.Helper()
	env := domEnv(t)
	if _, err := env.ServiceClients.Create(context.Background(), domOwner, "admin"); err != nil {
		t.Fatal(err)
	}
	return env
}

// CommissionedTokensTest, CommissionedTokensApiTest and ReleaseStepTokensTest refusals.
func TestCommissionedTokenRefusals(t *testing.T) {
	env := domTokEnv(t)
	ctx := context.Background()
	repo := uuid.NewString()

	cases := []struct {
		name, kind, id string
		claims         map[string]string
		refs           []string
		expiresIn      *int64
	}{
		{"an invalid kind", "Nope!", "x", nil, nil, nil},
		{"a blank context id", "workspace", " ", nil, nil, nil},
		{"an overlong context id", "workspace", strings.Repeat("x", idpcrypto.MaxContextIDLength+1), nil, nil, nil},
		{"a wildcard claim", "workspace", "x", map[string]string{"agent": "*"}, nil, nil},
		{"a blank repository", "workspace", "x", map[string]string{"repository": " "}, nil, nil},
		{"a repository outside the charset", "workspace", "x", map[string]string{"repository": "a b"}, nil, nil},
		{"a ref with a star inside", "ci-run", "x", nil, []string{"refs/heads/a*b"}, nil},
		{"a ref outside a branch", "ci-run", "x", nil, []string{"refs/tags/v1"}, nil},
		{"an expiresIn of zero", "ci-run", "x", nil, nil, domPtr[int64](0)},
		{"an expiresIn past the maximum", "ci-run", "x", nil, nil, domPtr(env.Cfg.TokenMaxExpiresInSeconds + 1)},
		{"repo-read without the repository", idpcrypto.ContextKindRepoRead, "x", map[string]string{"project": "p"}, nil, domPtr[int64](60)},
		{"repo-read with a repository name", idpcrypto.ContextKindRepoRead, "x", map[string]string{"project": "p", "repository": "name"}, nil, domPtr[int64](60)},
		{"repo-read that pushes", idpcrypto.ContextKindRepoRead, "x", map[string]string{"project": "p", "repository": repo}, []string{"refs/heads/a"}, domPtr[int64](60)},
		{"repo-read that never ends", idpcrypto.ContextKindRepoRead, "x", map[string]string{"project": "p", "repository": repo}, nil, nil},
		{"repo-read past two hours", idpcrypto.ContextKindRepoRead, "x", map[string]string{"project": "p", "repository": repo}, nil, domPtr[int64](7201)},
		{"project-agent not project-dash-agent", "project-agent", "Not Valid", nil, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := env.CommissionedTokens.Commission(ctx, domOwner, c.kind, c.id, c.claims, c.refs, c.expiresIn, nil)
			domWant(t, err, "invalid_request")
		})
	}
	list, err := env.CommissionedTokens.ListByOwner(ctx, domOwner)
	if err != nil || len(list) != 0 {
		t.Fatalf("a refusal wrote a row: %+v %v", list, err)
	}
}

// CommissionedTokensTest#aTokenIsMintedOnceStoredAsAHashAndIntrospectedByItsValue and the lifecycle.
func TestCommissionedTokenLifecycle(t *testing.T) {
	env := domTokEnv(t)
	ctx := context.Background()
	ct := env.CommissionedTokens

	rec, err := ct.Commission(ctx, domOwner, "named-agent", "Project Qits", map[string]string{"project": "qits", "agent": "a-1"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rec.Token, idpcrypto.TokenValuePrefix) || !strings.HasPrefix(rec.Subject, "tok-named-agent-project-qits-") ||
		rec.ExpiresAt != nil || rec.GitRefs != nil || rec.Claims["agent"] != "a-1" {
		t.Fatalf("commissioned = %+v", rec)
	}
	var stored string
	if err := env.Pool.QueryRow(ctx, "SELECT token_hash FROM idp_token WHERE id = $1", rec.TokenID).Scan(&stored); err != nil ||
		stored != idpcrypto.HashSecret(rec.Token) {
		t.Fatalf("stored hash = %q (%v)", stored, err)
	}

	got, ok, err := ct.Introspect(ctx, rec.Token)
	if err != nil || !ok || got.TokenID != rec.TokenID || got.Token != "" {
		t.Fatalf("introspect = %+v %v %v", got, ok, err)
	}
	for _, raw := range []string{"not-a-token", idpcrypto.TokenValuePrefix + "unknown"} {
		if _, ok, err := ct.Introspect(ctx, raw); ok || err != nil {
			t.Fatalf("introspect(%q) = %v %v", raw, ok, err)
		}
	}

	// severalNamedAgentTokensShareOneProjectContextId
	second, err := ct.Commission(ctx, domOwner, "named-agent", "Project Qits", nil, nil, nil, nil)
	if err != nil || second.Subject == rec.Subject {
		t.Fatalf("second = %+v %v", second, err)
	}

	// ReplaceGitRefs
	_, err = ct.ReplaceGitRefs(ctx, domOwner, rec.TokenID, nil)
	domWant(t, err, "invalid_request")
	_, err = ct.ReplaceGitRefs(ctx, domOwner, rec.TokenID, []string{"bad"})
	domWant(t, err, "invalid_request")
	_, err = ct.ReplaceGitRefs(ctx, "dev-qits-other", rec.TokenID, []string{"refs/heads/a"})
	domWant(t, err, "not_found")
	_, err = ct.ReplaceGitRefs(ctx, domOwner, uuid.New(), []string{"refs/heads/a"})
	domWant(t, err, "not_found")
	upd, err := ct.ReplaceGitRefs(ctx, domOwner, rec.TokenID, []string{"refs/heads/agent/*"})
	if err != nil || !domEqual(upd.GitRefs, []string{"refs/heads/agent/*"}) {
		t.Fatalf("replace = %+v %v", upd, err)
	}
	upd, err = ct.ReplaceGitRefs(ctx, domOwner, rec.TokenID, []string{})
	if err != nil || upd.GitRefs == nil || len(upd.GitRefs) != 0 {
		t.Fatalf("empty replace = %+v %v", upd, err)
	}

	list, err := ct.ListByOwner(ctx, domOwner)
	if err != nil || len(list) != 2 {
		t.Fatalf("listing = %+v %v", list, err)
	}
	for _, l := range list {
		if l.Token != "" {
			t.Fatal("the listing carries a value")
		}
	}

	// onlyTheOwnerOrTheTokenItselfMayDelete
	domWant(t, ct.Delete(ctx, "dev-qits-other", rec.TokenID), "not_found")
	domWant(t, ct.Delete(ctx, domOwner, uuid.New()), "not_found")
	if err := ct.Delete(ctx, rec.Subject, rec.TokenID); err != nil {
		t.Fatalf("self delete: %v", err)
	}
	if _, ok, _ := ct.Introspect(ctx, rec.Token); ok {
		t.Fatal("a deleted token introspects")
	}
	if err := ct.Delete(ctx, domOwner, second.TokenID); err != nil {
		t.Fatalf("owner delete: %v", err)
	}

	t.Run("a refused delete is an error", func(t *testing.T) {
		r, _ := ct.Commission(ctx, domOwner, "workspace", "w", nil, nil, nil, nil)
		domRefuse(t, env.Pool, "idp_token", "DELETE")
		if err := ct.Delete(ctx, domOwner, r.TokenID); domCode(err) != "other" {
			t.Fatalf("delete: %v", err)
		}
	})
}

// ReleaseStepTokensTest: expiry rules.
func TestCommissionedTokenExpiry(t *testing.T) {
	env := domTokEnv(t)
	ctx := context.Background()
	ct := env.CommissionedTokens

	rec, err := ct.Commission(ctx, domOwner, "ci-run", "rr-1", map[string]string{"project": "qits", "repository": "qits-ci"},
		[]string{"refs/heads/automation/rr-1"}, domPtr[int64](600), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ExpiresAt == nil || rec.ExpiresAt.Sub(rec.CreatedAt) != 600*time.Second {
		t.Fatalf("expiresAt = %v (created %v)", rec.ExpiresAt, rec.CreatedAt)
	}
	got, ok, _ := ct.Introspect(ctx, rec.Token)
	if !ok || got.ExpiresAt == nil {
		t.Fatalf("introspect = %+v %v", got, ok)
	}

	// anExpiredTokenIsRefusedEverywhereButStillListedForItsOwner
	domExec(t, env.Pool, "UPDATE idp_token SET expires_at = now() - interval '1 second' WHERE id = $1", rec.TokenID)
	if _, ok, _ := ct.Introspect(ctx, rec.Token); ok {
		t.Fatal("an expired token introspects")
	}
	list, _ := ct.ListByOwner(ctx, domOwner)
	if len(list) != 1 {
		t.Fatalf("listing = %+v", list)
	}

	// a repo-read token: exactly project + repository, no refs, ends
	repo := uuid.NewString()
	rr, err := ct.Commission(ctx, domOwner, idpcrypto.ContextKindRepoRead, "rr-1", map[string]string{"project": "qits", "repository": repo}, nil, domPtr[int64](600), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rr.GitRefs == nil || len(rr.GitRefs) != 0 || rr.ExpiresAt == nil {
		t.Fatalf("repo-read = %+v", rr)
	}
	_, err = ct.ReplaceGitRefs(ctx, domOwner, rr.TokenID, []string{"refs/heads/a"})
	domWant(t, err, "invalid_request")
	if _, err := ct.ReplaceGitRefs(ctx, domOwner, rr.TokenID, []string{}); err != nil {
		t.Fatalf("repo-read empty replace: %v", err)
	}
}

// CommissionedTokensApiTest: project-agent fixed subjects.
func TestCommissionedTokenProjectAgent(t *testing.T) {
	env := domTokEnv(t)
	ctx := context.Background()
	ct := env.CommissionedTokens

	first, err := ct.Commission(ctx, domOwner, "project-agent", "qits-claude", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.Subject != "tok-project-agent-qits-claude" || first.ExpiresAt != nil {
		t.Fatalf("first = %+v", first)
	}
	// theSameOwnerCommissioningAgainRotatesTheOneRowInPlace; rotatingAFixedSubjectTokenTakesTheNewCommissionsExpiry
	again, err := ct.Commission(ctx, domOwner, "project-agent", "qits-claude", map[string]string{"project": "qits"}, []string{}, domPtr[int64](60), nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.TokenID != first.TokenID || again.Token == first.Token || again.ExpiresAt == nil || again.Claims["project"] != "qits" {
		t.Fatalf("again = %+v", again)
	}
	if _, ok, _ := ct.Introspect(ctx, first.Token); ok {
		t.Fatal("the rotated-away value still introspects")
	}
	// aLongProjectAgentContextIdKeepsItsWholeSubject
	long := strings.Repeat("p", 60) + "-" + strings.Repeat("a", 30)
	lr, err := ct.Commission(ctx, domOwner, "project-agent", long, nil, nil, nil, nil)
	if err != nil || lr.Subject != "tok-project-agent-"+long {
		t.Fatalf("long = %+v %v", lr, err)
	}

	// anotherOwnerCommissioningTheSameSubjectIsA409
	_, err = ct.Commission(ctx, "dev-qits-other", "project-agent", "qits-claude", nil, nil, nil, nil)
	domWant(t, err, "conflict")

	// a retired owner's fixed subject is reclaimed
	domExec(t, env.Pool, "DELETE FROM idp_service_client WHERE client_id = $1", domOwner)
	re, err := ct.Commission(ctx, "dev-qits-other", "project-agent", "qits-claude", nil, nil, nil, nil)
	if err != nil || re.Owner != "dev-qits-other" || re.TokenID != first.TokenID {
		t.Fatalf("reclaim = %+v %v", re, err)
	}

	t.Run("a refused rotation is an error", func(t *testing.T) {
		domRefuse(t, env.Pool, "idp_token", "UPDATE")
		if _, err := ct.Commission(ctx, "dev-qits-other", "project-agent", "qits-claude", nil, nil, nil, nil); domCode(err) != "other" {
			t.Fatalf("rotate: %v", err)
		}
	})
	t.Run("a refused insert is an error", func(t *testing.T) {
		domRefuse(t, env.Pool, "idp_token", "INSERT")
		if _, err := ct.Commission(ctx, domOwner, "project-agent", "qits-fresh", nil, nil, nil, nil); domCode(err) != "other" {
			t.Fatalf("insert fixed: %v", err)
		}
		if _, err := ct.Commission(ctx, domOwner, "workspace", "w", nil, nil, nil, nil); domCode(err) != "other" {
			t.Fatalf("insert: %v", err)
		}
	})
}

func TestCommissionedTokensOnAClosedPool(t *testing.T) {
	ctx := context.Background()
	ct := domain.NewCommissionedTokens(domClosedPool(t), config.Config{TokenMaxExpiresInSeconds: 60})
	if _, err := ct.Commission(ctx, "o", "project-agent", "p-a", nil, nil, nil, nil); domCode(err) != "other" {
		t.Fatalf("commission fixed: %v", err)
	}
	if _, _, err := ct.Introspect(ctx, idpcrypto.TokenValuePrefix+"x"); err == nil {
		t.Fatal("introspect succeeded")
	}
	if _, err := ct.ListByOwner(ctx, "o"); err == nil {
		t.Fatal("listing succeeded")
	}
	if _, err := ct.ReplaceGitRefs(ctx, "o", uuid.New(), []string{}); domCode(err) != "other" {
		t.Fatalf("replace: %v", err)
	}
	if err := ct.Delete(ctx, "o", uuid.New()); domCode(err) != "other" {
		t.Fatalf("delete: %v", err)
	}
}

// IdpTokenTest, CommissionedGitRefsTest and ReservedRoleNamespaceIT: what a client token carries.
func TestTokenServiceForClient(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()

	// aServiceTokenHasTheOneAudienceTheFixedRolesAndItsSelfRole; the self-role is minted, never granted
	svc := domain.Client{ClientID: "dev-qits-ci", Roles: []string{idpcrypto.RoleSystem}}
	tok, err := env.Tokens.ForClient(ctx, svc)
	if err != nil || tok.ExpiresIn != int64(env.Cfg.TokenTTL.Seconds()) {
		t.Fatalf("issued = %+v %v", tok, err)
	}
	c := domClaims(t, env, tok.AccessToken)
	if c["sub"] != "dev-qits-ci" || c["project"] != "*" || c["iss"] != env.Cfg.Issuer ||
		!domEqual(domStrings(c["aud"]), []string{idpcrypto.PlatformAudience}) ||
		!domEqual(domStrings(c["groups"]), []string{idpcrypto.RoleSystem, "clients/dev-qits-ci"}) {
		t.Fatalf("service claims = %v", c)
	}
	if _, has := c["git_refs"]; has {
		t.Fatal("a static client token carries git_refs")
	}

	rec, err := env.DynamicClients.Commission(ctx, "dev-qits-ci", "workspace-admin", "ws-1",
		map[string]string{"project": "qits", "repository": "qits-ci"}, []string{"refs/heads/ws/*"})
	if err != nil {
		t.Fatal(err)
	}
	client, _, _, _ := env.Clients.Authenticate(ctx, rec.ClientID, rec.Secret)
	tok, err = env.Tokens.ForClient(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	c = domClaims(t, env, tok.AccessToken)
	if c["project"] != "qits" || c["repository"] != "qits-ci" || c["context_kind"] != "workspace-admin" || c["context_id"] != "ws-1" ||
		!domEqual(domStrings(c["git_refs"]), []string{"refs/heads/ws/*"}) ||
		!domEqual(domStrings(c["groups"]), []string{idpcrypto.RoleAgent, idpcrypto.RoleAdminAgent, "clients/" + rec.ClientID}) {
		t.Fatalf("commissioned claims = %v", c)
	}

	// aCommissionThatStatesNoListCarriesItsKindAndNoRefs
	norefs, _ := env.DynamicClients.Commission(ctx, "dev-qits-ci", "workspace", "ws-2", nil, nil)
	client, _, _, _ = env.Clients.Authenticate(ctx, norefs.ClientID, norefs.Secret)
	tok, _ = env.Tokens.ForClient(ctx, client)
	c = domClaims(t, env, tok.AccessToken)
	if _, has := c["git_refs"]; has || c["context_kind"] != "workspace" {
		t.Fatalf("no-list claims = %v", c)
	}
	if _, has := c["project"]; has {
		t.Fatal("a commission that stated no project carries one")
	}
}

// CommissionedTokensApiTest#introspectionAnswersTheTokenAndAJwtMintedAsForACommissionedClient;
// ReleaseStepTokensTest#theIntrospectionJwtIsCutToWhatTheTokenHasLeft.
func TestTokenServiceForCommissionedToken(t *testing.T) {
	env := domTokEnv(t)
	ctx := context.Background()

	rec, err := env.CommissionedTokens.Commission(ctx, domOwner, "agent-container", "c-1",
		map[string]string{"agent": "a-1"}, []string{"refs/heads/a"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, ok, err := env.Tokens.ForCommissionedToken(ctx, rec)
	if err != nil || !ok || tok.ExpiresIn != int64(env.Cfg.TokenIntrospectionJWTTTL.Seconds()) {
		t.Fatalf("issued = %+v %v %v", tok, ok, err)
	}
	c := domClaims(t, env, tok.AccessToken)
	if c["sub"] != rec.Subject || c["agent"] != "a-1" || c["context_kind"] != "agent-container" ||
		!domEqual(domStrings(c["groups"]), []string{idpcrypto.RoleAgent, "clients/" + rec.Subject}) ||
		!domEqual(domStrings(c["git_refs"]), []string{"refs/heads/a"}) {
		t.Fatalf("claims = %v", c)
	}

	short := rec
	short.GitRefs = nil
	soon := time.Now().Add(100 * time.Second)
	short.ExpiresAt = &soon
	tok, ok, _ = env.Tokens.ForCommissionedToken(ctx, short)
	if !ok || tok.ExpiresIn > 100 || tok.ExpiresIn < 98 {
		t.Fatalf("cut ttl = %d", tok.ExpiresIn)
	}
	if _, has := domClaims(t, env, tok.AccessToken)["git_refs"]; has {
		t.Fatal("a token that stated no refs carries git_refs")
	}

	past := time.Now().Add(-time.Second)
	short.ExpiresAt = &past
	if _, ok, _ := env.Tokens.ForCommissionedToken(ctx, short); ok {
		t.Fatal("an ended token minted a jwt")
	}
	orphan := rec
	orphan.Owner = "dev-qits-gone"
	if _, ok, _ := env.Tokens.ForCommissionedToken(ctx, orphan); ok {
		t.Fatal("a token whose owner is gone minted a jwt")
	}
}

// TokenExchangeTest.
func TestTokenServiceExchanged(t *testing.T) {
	env := domTokEnv(t)
	ctx := context.Background()
	actor := domain.Client{ClientID: "dev-qits-egress"}
	signSubject := func(claims jwt.MapClaims) string {
		k := env.Keys.Active()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = k.Kid
		s, err := tok.SignedString(k.Private)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	base := func(exp time.Duration) jwt.MapClaims {
		return jwt.MapClaims{"iss": env.Cfg.Issuer, "aud": []string{idpcrypto.PlatformAudience}, "exp": time.Now().Add(exp).Unix()}
	}

	// aClientThatIsNoActorIsUnauthorized
	_, _, err := env.Tokens.Exchanged(ctx, domain.Client{ClientID: "dev-qits-ci"}, "x", env.CommissionedTokens)
	domWant(t, err, "unauthorized_client")

	// aJwtSubjectIsExchangedForATokenNamingItsActor; theExchangeCopiesOnlyTheListedClaims
	subj := base(time.Hour)
	subj["sub"] = "user-1"
	subj["groups"] = []string{"qits:admin"}
	subj["credential_type"] = "cli"
	subj["agent_id"] = "a-1"
	subj["custom"] = "dropped"
	tok, known, err := env.Tokens.Exchanged(ctx, actor, signSubject(subj), env.CommissionedTokens)
	if err != nil || !known || tok.ExpiresIn != int64(env.Cfg.TokenExchangeTTL.Seconds()) {
		t.Fatalf("exchange = %+v %v %v", tok, known, err)
	}
	c := domClaims(t, env, tok.AccessToken)
	act, _ := c["act"].(map[string]any)
	if c["sub"] != "user-1" || act["sub"] != "dev-qits-egress" || c["credential_type"] != "cli" || c["agent_id"] != "a-1" ||
		!domEqual(domStrings(c["groups"]), []string{"qits:admin"}) {
		t.Fatalf("exchanged claims = %v", c)
	}
	if _, has := c["custom"]; has {
		t.Fatal("an unlisted claim was copied")
	}

	// anExchangedTokenIsNeverASubjectAgain
	_, _, err = env.Tokens.Exchanged(ctx, actor, tok.AccessToken, env.CommissionedTokens)
	domWant(t, err, "invalid_grant")

	// theExchangedTokenNeverOutlivesItsSubject
	shortSubj := base(100 * time.Second)
	shortSubj["sub"] = "user-1"
	tok, _, err = env.Tokens.Exchanged(ctx, actor, signSubject(shortSubj), env.CommissionedTokens)
	if err != nil || tok.ExpiresIn > 100 {
		t.Fatalf("short exchange = %+v %v", tok, err)
	}

	noSub := base(time.Hour)
	noSub["sub"] = " "
	// anythingButALiveTokenFromThisIdpIsAnInvalidGrant
	for name, raw := range map[string]string{
		"garbage":           "garbage",
		"no sub":            signSubject(noSub),
		"an expired jwt":    signSubject(base(-time.Minute)),
		"an unknown opaque": idpcrypto.TokenValuePrefix + "nope",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := env.Tokens.Exchanged(ctx, actor, raw, env.CommissionedTokens)
			domWant(t, err, "invalid_grant")
		})
	}
	_, known, err = env.Tokens.Exchanged(ctx, actor, idpcrypto.TokenValuePrefix+"x", nil)
	if domCode(err) != "invalid_grant" || known {
		t.Fatalf("opaque without a store: %v %v", known, err)
	}

	// anOpaqueSubjectIsResolvedAsIntrospectionResolvesIt
	rec, err := env.CommissionedTokens.Commission(ctx, domOwner, "ci-run", "rr-1",
		map[string]string{"project": "qits", "repository": "qits-ci"}, []string{"refs/heads/automation/x"}, domPtr[int64](100), nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, known, err = env.Tokens.Exchanged(ctx, actor, rec.Token, env.CommissionedTokens)
	if err != nil || !known || tok.ExpiresIn > 100 {
		t.Fatalf("opaque exchange = %+v %v %v", tok, known, err)
	}
	c = domClaims(t, env, tok.AccessToken)
	act, _ = c["act"].(map[string]any)
	if c["sub"] != rec.Subject || c["repository"] != "qits-ci" || act["sub"] != "dev-qits-egress" ||
		!domEqual(domStrings(c["groups"]), []string{idpcrypto.RoleCIRun, "clients/" + rec.Subject}) ||
		!domEqual(domStrings(c["git_refs"]), []string{"refs/heads/automation/x"}) {
		t.Fatalf("opaque exchanged claims = %v", c)
	}

	// an opaque token about to end is expired for exchange
	domExec(t, env.Pool, "UPDATE idp_token SET expires_at = now() + interval '900 milliseconds' WHERE id = $1", rec.TokenID)
	_, _, err = env.Tokens.Exchanged(ctx, actor, rec.Token, env.CommissionedTokens)
	domWant(t, err, "invalid_grant")

	// a token without refs or expiry
	plain, _ := env.CommissionedTokens.Commission(ctx, domOwner, "workspace", "w", nil, nil, nil, nil)
	tok, _, err = env.Tokens.Exchanged(ctx, actor, plain.Token, env.CommissionedTokens)
	if err != nil || tok.ExpiresIn != int64(env.Cfg.TokenExchangeTTL.Seconds()) {
		t.Fatalf("plain opaque exchange = %+v %v", tok, err)
	}

	// an opaque token whose owner is gone
	domExec(t, env.Pool, "DELETE FROM idp_service_client WHERE client_id = $1", domOwner)
	if err := env.ServiceClients.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	_, known, err = env.Tokens.Exchanged(ctx, actor, plain.Token, env.CommissionedTokens)
	if domCode(err) != "invalid_grant" || known {
		t.Fatalf("orphan exchange: %v %v", known, err)
	}

	// a store that fails is an error, not a refusal
	broken := domain.NewCommissionedTokens(domClosedPool(t), env.Cfg)
	_, _, err = env.Tokens.Exchanged(ctx, actor, plain.Token, broken)
	if domCode(err) != "other" {
		t.Fatalf("broken store: %v", err)
	}
}

// IdpTokenTest / TokenExchangeTest#aPersonsCliTokenKeepsItsRolesItsCredentialTypeAndItsGitRefs.
func TestTokenServiceForPublicClient(t *testing.T) {
	env := domEnv(t)
	uid := uuid.New()

	tok, err := env.Tokens.ForPublicClient(env.Cfg.WorkstationClient, uid, []string{idpcrypto.RoleAdmin})
	if err != nil || tok.ExpiresIn != 900 {
		t.Fatalf("workstation = %+v %v", tok, err)
	}
	c := domClaims(t, env, tok.AccessToken)
	if c["sub"] != uid.String() || c["credential_type"] != "workstation" || c["git_ref_pattern"] != idpcrypto.PersonGitRefPattern ||
		!domEqual(domStrings(c["groups"]), []string{idpcrypto.RoleGitExternal}) {
		t.Fatalf("workstation claims = %v", c)
	}

	tok, err = env.Tokens.ForPublicClient(env.Cfg.CLIClient, uid, []string{"qits:z", "clients/sneaky", idpcrypto.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	c = domClaims(t, env, tok.AccessToken)
	if c["credential_type"] != "cli" || !domEqual(domStrings(c["groups"]), []string{idpcrypto.RoleAdmin, "qits:z"}) ||
		!domEqual(domStrings(c["git_refs"]), []string{idpcrypto.PersonGitRefPattern}) {
		t.Fatalf("cli claims = %v", c)
	}
}

// Every mint fails without an active signing key.
func TestTokenServiceWithoutASigningKey(t *testing.T) {
	env := domTokEnv(t)
	ctx := context.Background()
	unloaded := domain.NewSigningKeys(env.Pool, env.Cfg, nil)
	ts := domain.NewTokenService(unloaded, env.ServiceClients, env.Cfg)

	if _, err := ts.ForClient(ctx, domain.Client{ClientID: "x"}); err == nil {
		t.Fatal("ForClient signed")
	}
	if _, err := ts.ForPublicClient(env.Cfg.CLIClient, uuid.New(), nil); err == nil {
		t.Fatal("ForPublicClient signed")
	}
	rec, _ := env.CommissionedTokens.Commission(ctx, domOwner, "workspace", "w", nil, nil, nil, nil)
	if _, _, err := ts.ForCommissionedToken(ctx, rec); err == nil {
		t.Fatal("ForCommissionedToken signed")
	}
	actor := domain.Client{ClientID: "dev-qits-egress"}
	if _, _, err := ts.Exchanged(ctx, actor, rec.Token, env.CommissionedTokens); domCode(err) != "other" {
		t.Fatalf("opaque exchange: %v", err)
	}
	if _, err := domain.NewSelfTokenSource(ts, "dev-qits-idp").Token(ctx); err == nil {
		t.Fatal("self token signed")
	}
	// (a JWT subject cannot reach the signer unloaded: verifying it reloads the keys first)
}

// SelfIssuedTokenTest#theQitsClientMintsAPlatformTokenFromThisVeryProcess.
func TestSelfTokenSource(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()

	if _, err := domain.NewSelfTokenSource(env.Tokens, "").Token(ctx); err == nil {
		t.Fatal("a source without a client id minted")
	}
	src := domain.NewSelfTokenSource(env.Tokens, "dev-qits-idp")
	first, err := src.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := domClaims(t, env, first)
	if c["sub"] != "dev-qits-idp" || c["project"] != "*" ||
		!domEqual(domStrings(c["groups"]), []string{idpcrypto.RoleSystem, "clients/dev-qits-idp"}) {
		t.Fatalf("self claims = %v", c)
	}
	cached, _ := src.Token(ctx)
	if cached != first {
		t.Fatal("the cached token was not reused")
	}
	src.Invalidate()
	fresh, err := src.Token(ctx)
	if err != nil || fresh == first {
		t.Fatalf("after invalidate: same=%v err=%v", fresh == first, err)
	}
}
