package domain_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// A read that failed is no verdict on a credential (qits-5114).
func TestAFailedReadIsNoVerdictOnAClient(t *testing.T) {
	ctx := context.Background()
	env := domEnv(t)
	service, err := env.ServiceClients.Create(ctx, "dev-qits-ci", "test")
	if err != nil {
		t.Fatal(err)
	}
	commissioned, err := env.DynamicClients.Commission(ctx, "dev-qits-ci", "workspace", "w", nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	cold := &domain.ClientRegistry{
		Service: domain.NewServiceClients(env.Pool, env.Cfg, nil),
		Dynamic: domain.NewDynamicClients(env.Pool),
	}
	// While the database answers, what is no id at all is an unknown client, not a failure.
	for _, id := range []string{"", "dev-qits-none", "dyn-none", "dev-\x00", "dev-\xff", "dyn-\x00", "dyn-\xff"} {
		if _, known, ok, err := cold.Authenticate(ctx, id, "s"); known || ok || err != nil {
			t.Errorf("%q: known=%v ok=%v err=%v", id, known, ok, err)
		}
	}

	env.Pool.Close()
	for id, secret := range map[string]string{service.ClientID: service.Secret, commissioned.ClientID: commissioned.Secret, "dyn-none": "s"} {
		if _, _, ok, err := cold.Authenticate(ctx, id, secret); ok || domCode(err) != "other" {
			t.Errorf("%s, not cached: ok=%v err=%v", id, ok, err)
		}
	}
	if exists, err := cold.Service.Exists(ctx, service.ClientID); exists || domCode(err) != "other" {
		t.Errorf("exists: %v %v", exists, err)
	}

	// The cached row serves a right secret without the database, and does not refuse a wrong one:
	// the secret may have been rotated elsewhere.
	if _, _, ok, err := env.Clients.Authenticate(ctx, service.ClientID, service.Secret); !ok || err != nil {
		t.Errorf("cached: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := env.Clients.Authenticate(ctx, service.ClientID, "rotated"); ok || domCode(err) != "other" {
		t.Errorf("cached, another secret: ok=%v err=%v", ok, err)
	}
	// A commissioned client's secret never changes, so its cached row is the verdict.
	if _, known, ok, err := env.Clients.Authenticate(ctx, commissioned.ClientID, "wrong"); !known || ok || err != nil {
		t.Errorf("cached commissioned, a wrong secret: known=%v ok=%v err=%v", known, ok, err)
	}
	// Whoever decommissions must not hear that the client is gone.
	if err := cold.Dynamic.Decommission(ctx, "dev-qits-ci", commissioned.ClientID); domCode(err) != "other" {
		t.Errorf("decommission: %v", err)
	}
}

func TestADeletedClientWithAnotherSecretIsStillRefused(t *testing.T) {
	ctx := context.Background()
	env := domEnv(t)
	if _, err := env.ServiceClients.Create(ctx, "dev-qits-ci", "test"); err != nil {
		t.Fatal(err)
	}
	domExec(t, env.Pool, "DELETE FROM idp_service_client")
	if _, known, ok, err := env.ServiceClients.Authenticate(ctx, "dev-qits-ci", "wrong"); !known || ok || err != nil {
		t.Errorf("known=%v ok=%v err=%v", known, ok, err)
	}
}

func TestAnOwnerThatCouldNotBeReadIsNotGone(t *testing.T) {
	ctx := context.Background()
	env := domEnv(t)
	if _, err := env.ServiceClients.Create(ctx, "dev-qits-ci", "test"); err != nil {
		t.Fatal(err)
	}
	tok, err := env.CommissionedTokens.Commission(ctx, "dev-qits-ci", "workspace", "w", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	broken := domain.NewTokenService(env.Keys, domain.NewServiceClients(domClosedPool(t), config.Config{}, nil), env.Cfg)
	if issued, live, err := broken.ForCommissionedToken(ctx, tok); live || issued.AccessToken != "" || domCode(err) != "other" {
		t.Errorf("introspection: live=%v err=%v", live, err)
	}
	actor := domain.Client{ClientID: "dev-qits-egress"}
	if issued, _, err := broken.Exchanged(ctx, actor, tok.Token, env.CommissionedTokens); issued.AccessToken != "" || domCode(err) != "other" {
		t.Errorf("exchange: %v", err)
	}
}

// A JWT whose key could not be looked up is not judged; one with a known key needs no database.
func TestAJWTWhoseKeyCouldNotBeReadIsNotJudged(t *testing.T) {
	ctx := context.Background()
	env := domEnv(t)
	sign := func(kid string) string {
		now := time.Now().Unix()
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": env.Cfg.Issuer, "sub": "x", "aud": []string{idpcrypto.PlatformAudience}, "iat": now, "exp": now + 60,
		})
		tok.Header["kid"] = kid
		raw, err := tok.SignedString(env.Keys.Active().Private)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	known, unknown := sign(env.Keys.Active().Kid), sign("another-kid")
	if _, _, err := env.Keys.VerifyJWT(ctx, unknown); err == nil || errors.Is(err, domain.ErrKeysUnread) {
		t.Errorf("unknown key: %v", err)
	}
	env.Pool.Close()
	if _, _, err := env.Keys.VerifyJWT(ctx, known); err != nil {
		t.Errorf("known key: %v", err)
	}
	if _, _, err := env.Keys.VerifyJWT(ctx, unknown); !errors.Is(err, domain.ErrKeysUnread) {
		t.Errorf("unknown key without a database: %v", err)
	}
	actor := domain.Client{ClientID: "dev-qits-egress"}
	if _, _, err := env.Tokens.Exchanged(ctx, actor, unknown, env.CommissionedTokens); domCode(err) != "other" {
		t.Errorf("exchange: %v", err)
	}
}

// domUnreadable makes every use of table fail until the returned function is called.
func domUnreadable(t *testing.T, env *testkit.Env, table string) (restore func()) {
	t.Helper()
	domExec(t, env.Pool, "ALTER TABLE "+table+" RENAME TO "+table+"_away")
	return func() { domExec(t, env.Pool, "ALTER TABLE "+table+"_away RENAME TO "+table) }
}

// domSpend is one way to spend a single-use credential of the public clients: spend uses it with
// w, and spent is the query that says whether it is spent.
type domSpend struct {
	name  string
	spend func(w *domain.WorkstationCredentials) (domain.RefreshGrant, error)
	spent string
}

func domSpends(t *testing.T, env *testkit.Env, name string) []domSpend {
	t.Helper()
	ctx, cli := context.Background(), env.Cfg.CLIClient
	refresh := signIn(t, env, cli, name+"-refresh", domRedirect, nil)
	code, err := env.Workstations.Authorize(ctx, cli, domRegister(t, env, name+"-code").Account.UserID, domRedirect, challenge(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return []domSpend{
		{"a refresh token", func(w *domain.WorkstationCredentials) (domain.RefreshGrant, error) {
			g, _, err := w.Refresh(ctx, cli, refresh)
			return g, err
		}, "SELECT used_at IS NOT NULL FROM idp_workstation_refresh_token WHERE token_hash = '" + hashOf(refresh) + "'"},
		{"a code", func(w *domain.WorkstationCredentials) (domain.RefreshGrant, error) {
			g, _, err := w.ExchangeCode(ctx, cli, code, domRedirect, verifier)
			return g, err
		}, "SELECT consumed_at IS NOT NULL FROM idp_authorization_code WHERE code_hash = '" + hashOf(code) + "'"},
	}
}

// What fails before the person has the new tokens leaves the old credential usable (qits-5115).
func TestAFailureSpendsNoCredential(t *testing.T) {
	env := domEnv(t)
	unsigned := domain.NewTokenService(domain.NewSigningKeys(env.Pool, env.Cfg, nil), env.ServiceClients, env.Cfg)
	noKey := domain.NewWorkstationCredentials(env.Pool, env.Cfg, env.Users, unsigned)
	for _, s := range domSpends(t, env, "alice") {
		for _, table := range []string{"idp_user", "idp_user_role"} {
			restore := domUnreadable(t, env, table)
			g, err := s.spend(env.Workstations)
			restore()
			if domCode(err) != "other" || g != (domain.RefreshGrant{}) {
				t.Errorf("%s without %s: %+v %v", s.name, table, g, err)
			}
		}
		if g, err := s.spend(noKey); domCode(err) != "other" || g != (domain.RefreshGrant{}) {
			t.Errorf("%s without a signing key: %+v %v", s.name, g, err)
		}
		g, err := s.spend(env.Workstations)
		if err != nil || g.RefreshToken == "" {
			t.Fatalf("%s after the failures: %v", s.name, err)
		}
		if sub := domClaims(t, env, g.Access.AccessToken)["sub"]; sub != g.UserID.String() {
			t.Errorf("%s: sub = %v, want %s", s.name, sub, g.UserID)
		}
		if _, err := s.spend(env.Workstations); domCode(err) != "invalid_grant" {
			t.Errorf("%s spent twice: %v", s.name, err)
		}
	}
}

// The credential of a user who is gone is refused and spent. The foreign keys follow the renamed
// table, so the view is a user the transaction does not see.
func TestTheCredentialOfADeletedUserIsSpent(t *testing.T) {
	env := domEnv(t)
	spends := domSpends(t, env, "alice")
	domUnreadable(t, env, "idp_user")
	domExec(t, env.Pool, "CREATE VIEW idp_user AS SELECT * FROM idp_user_away WHERE false")
	for _, s := range spends {
		if g, err := s.spend(env.Workstations); domCode(err) != "invalid_grant" || g != (domain.RefreshGrant{}) {
			t.Errorf("%s: %+v %v", s.name, g, err)
		}
		var spent bool
		if err := env.Pool.QueryRow(context.Background(), s.spent).Scan(&spent); err != nil || !spent {
			t.Errorf("%s is spent: %v %v", s.name, spent, err)
		}
	}
}

// Of parallel uses one succeeds, and none waits for a second connection while it holds one.
func TestParallelUsesOfACredentialSucceedOnce(t *testing.T) {
	env := domEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	spends := domSpends(t, env, "alice")
	for free := env.Pool.Config().MaxConns; free > 1; free-- {
		conn, err := env.Pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
	}
	done := make(chan error)
	for _, s := range spends {
		for range 3 {
			go func() {
				_, err := s.spend(env.Workstations)
				done <- err
			}()
		}
		won := 0
		for range 3 {
			select {
			case err := <-done:
				if err == nil {
					won++
				} else if domCode(err) != "invalid_grant" {
					t.Errorf("%s: %v", s.name, err)
				}
			case <-ctx.Done():
				t.Fatalf("%s: waits for a connection", s.name)
			}
		}
		if won != 1 {
			t.Errorf("%s: %d uses succeeded", s.name, won)
		}
	}
}

// A family that could not be revoked is an error; the reused token stays refused and its next use
// revokes.
func TestAFailedRevocationAfterReuseIsAnError(t *testing.T) {
	ctx := context.Background()
	env := domEnv(t)
	cli := env.Cfg.CLIClient
	first := signIn(t, env, cli, "alice", domRedirect, nil)
	g, _, err := env.Workstations.Refresh(ctx, cli, first)
	if err != nil {
		t.Fatal(err)
	}
	domRefuse(t, env.Pool, "idp_workstation_refresh_token", "UPDATE")
	if g, known, err := env.Workstations.Refresh(ctx, cli, first); domCode(err) != "other" || !known || g != (domain.RefreshGrant{}) {
		t.Errorf("reuse without a revocation: %+v %v %v", g, known, err)
	}
	domExec(t, env.Pool, "DROP TRIGGER dom_refuse_idp_workstation_refresh_token_UPDATE ON idp_workstation_refresh_token")
	_, _, err = env.Workstations.Refresh(ctx, cli, first)
	domWant(t, err, "invalid_grant")
	_, _, err = env.Workstations.Refresh(ctx, cli, g.RefreshToken)
	domWant(t, err, "invalid_grant")
}

func TestADeviceSecretThatCouldNotBeReadIsNotRevoked(t *testing.T) {
	env := domEnv(t)
	defer domUnreadable(t, env, "idp_device_secret")()
	if err := env.Devices.RevokeBySecret(context.Background(), domRegister(t, env, "alice").Account.UserID, "s"); domCode(err) != "other" {
		t.Errorf("revoke by secret: %v", err)
	}
}
