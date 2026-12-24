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
	tok, err := env.CommissionedTokens.Commission(ctx, "dev-qits-ci", "workspace", "w", nil, nil, nil)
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
