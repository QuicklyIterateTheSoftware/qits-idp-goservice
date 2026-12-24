package domain_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// domInsertKey stores a freshly generated key with status and createdAt, returning its kid.
func domInsertKey(t *testing.T, env *testkit.Env, status string, createdAt time.Time) string {
	t.Helper()
	kid, _, privPEM, pubPEM, err := idpcrypto.GenerateRSAKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	domExec(t, env.Pool, `INSERT INTO idp_signing_key (kid, algorithm, status, private_key_pem, public_key_pem, created_at)
		VALUES ($1, 'RS256', $2, $3, $4, $5)`, kid, status, privPEM, pubPEM, createdAt)
	return kid
}

// SigningKeyPersistenceTest: reloadingReadsTheStoredKeyRatherThanMakingANewOne,
// theStoredKeyIsActiveAndIsTheOnePublished, theCachedKeySetIsNotRebuiltPerCall.
func TestSigningKeysPersistAndPublishTheStoredKey(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()

	active := env.Keys.Active()
	if active == nil || active.Status != "ACTIVE" || active.Algorithm != domain.SigningAlgorithm {
		t.Fatalf("active = %+v", active)
	}
	again := domain.NewSigningKeys(env.Pool, env.Cfg, nil)
	if err := again.EnsureLoaded(ctx); err != nil {
		t.Fatal(err)
	}
	if again.Active().Kid != active.Kid {
		t.Fatalf("a second load made a new key: %s != %s", again.Active().Kid, active.Kid)
	}
	var n int
	if err := env.Pool.QueryRow(ctx, "SELECT count(*) FROM idp_signing_key").Scan(&n); err != nil || n != 1 {
		t.Fatalf("key rows = %d (%v), want 1", n, err)
	}
	pub := env.Keys.Published()
	if len(pub) != 1 || pub[0].Kid != active.Kid {
		t.Fatalf("published = %+v", pub)
	}
	jwks := env.Keys.JWKS()
	if len(jwks) != 1 || jwks[0].Kid != active.Kid || jwks[0].Kty != "RSA" || jwks[0].Alg != "RS256" || jwks[0].Use != "sig" {
		t.Fatalf("jwks = %+v", jwks)
	}
	if env.Keys.Active() != active {
		t.Fatal("the cached key was rebuilt on a read")
	}
	if got, err := env.Keys.ByKid(ctx, active.Kid); err != nil || got != active {
		t.Fatalf("ByKid(active) = %+v %v", got, err)
	}
}

func TestSigningKeysReload(t *testing.T) {
	ctx := context.Background()

	t.Run("an externally migrated key is found on a ByKid miss", func(t *testing.T) {
		env := domEnv(t)
		kid := domInsertKey(t, env, "RETIRED", time.Now().Add(-time.Hour))
		got, err := env.Keys.ByKid(ctx, kid)
		if err != nil || got == nil || got.Status != "RETIRED" {
			t.Fatalf("ByKid(migrated) = %+v %v", got, err)
		}
		if len(env.Keys.Published()) != 2 {
			t.Fatalf("published = %d, want 2", len(env.Keys.Published()))
		}
		if got, err := env.Keys.ByKid(ctx, "no-such-kid"); err != nil || got != nil {
			t.Fatalf("an unknown kid: %+v %v", got, err)
		}
	})

	t.Run("a newer active key becomes the signer on reload", func(t *testing.T) {
		env := domEnv(t)
		old := env.Keys.Active().Kid
		domExec(t, env.Pool, "UPDATE idp_signing_key SET status = 'RETIRED', retired_at = now()")
		kid := domInsertKey(t, env, "ACTIVE", time.Now().Add(time.Hour))
		if err := env.Keys.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		if env.Keys.Active().Kid != kid {
			t.Fatalf("active = %s, want %s", env.Keys.Active().Kid, kid)
		}
		retired, err := env.Keys.ByKid(ctx, old)
		if err != nil || retired == nil || retired.RetiredAt == nil {
			t.Fatalf("retired key = %+v %v", retired, err)
		}
	})

	t.Run("an empty table generates a key again", func(t *testing.T) {
		env := domEnv(t)
		old := env.Keys.Active().Kid
		domExec(t, env.Pool, "DELETE FROM idp_signing_key")
		if err := env.Keys.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		if env.Keys.Active().Kid == old {
			t.Fatal("no new key was generated")
		}
	})

	t.Run("only retired keys is no signer", func(t *testing.T) {
		env := domEnv(t)
		kid := env.Keys.Active().Kid
		domExec(t, env.Pool, "UPDATE idp_signing_key SET status = 'RETIRED'")
		if err := env.Keys.Reload(ctx); err == nil {
			t.Fatal("reload without an active key succeeded")
		}
		if env.Keys.Active().Kid != kid {
			t.Fatal("a failed reload dropped the cached signer")
		}
	})

	t.Run("an unreadable private key fails the load", func(t *testing.T) {
		env := domEnv(t)
		domExec(t, env.Pool, "UPDATE idp_signing_key SET private_key_pem = 'garbage'")
		if err := env.Keys.Reload(ctx); err == nil {
			t.Fatal("reload of a garbage private key succeeded")
		}
	})

	t.Run("an unreadable public key fails the load", func(t *testing.T) {
		env := domEnv(t)
		domExec(t, env.Pool, "UPDATE idp_signing_key SET public_key_pem = 'garbage'")
		if err := env.Keys.Reload(ctx); err == nil {
			t.Fatal("reload of a garbage public key succeeded")
		}
	})

	// SigningKeyCutoverTest#aReloadAnswersAfterTheReadLosesItsConnection: Go has no retry; a lost
	// connection fails the reload and keeps the cached signer.
	t.Run("a lost connection keeps the cached signer", func(t *testing.T) {
		env := domEnv(t)
		kid := env.Keys.Active().Kid
		env.Pool.Close()
		if err := env.Keys.Reload(ctx); err == nil {
			t.Fatal("reload on a closed pool succeeded")
		}
		if got, err := env.Keys.ByKid(ctx, "missing"); got != nil || !errors.Is(err, domain.ErrKeysUnread) {
			t.Fatalf("a miss on a closed pool: %+v %v", got, err)
		}
		if env.Keys.Active().Kid != kid {
			t.Fatal("the signer was dropped")
		}
	})
}

func TestSigningKeysEnsureLoadedFailures(t *testing.T) {
	ctx := context.Background()
	env := domEnv(t)

	if err := domain.NewSigningKeys(domClosedPool(t), env.Cfg, nil).EnsureLoaded(ctx); err == nil {
		t.Fatal("EnsureLoaded on a closed pool succeeded")
	}

	pool := testkit.Database(t)
	domRefuse(t, pool, "idp_signing_key", "INSERT")
	if err := domain.NewSigningKeys(pool, env.Cfg, domLog()).EnsureLoaded(ctx); err == nil {
		t.Fatal("EnsureLoaded with a refused insert succeeded")
	}
}

func TestVerifyJWT(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	active := env.Keys.Active()

	sign := func(claims jwt.MapClaims, kid any) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		if kid != nil {
			tok.Header["kid"] = kid
		}
		s, err := tok.SignedString(active.Private)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	now := time.Now().Unix()
	good := jwt.MapClaims{"iss": env.Cfg.Issuer, "aud": []string{idpcrypto.PlatformAudience}, "sub": "x", "exp": now + 60}

	claims, known, err := env.Keys.VerifyJWT(ctx, sign(good, active.Kid))
	if err != nil || !known || claims["sub"] != "x" {
		t.Fatalf("valid jwt: %v %v %v", claims, known, err)
	}

	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, good)
	hs.Header["kid"] = active.Kid
	hsRaw, _ := hs.SignedString([]byte("secret"))

	cases := []struct {
		name      string
		raw       string
		wantKnown bool
	}{
		{"garbage", "not-a-jwt", true},
		{"no kid", sign(good, nil), false},
		{"unknown kid", sign(good, "nope"), false},
		{"expired", sign(jwt.MapClaims{"iss": env.Cfg.Issuer, "aud": idpcrypto.PlatformAudience, "exp": now - 60}, active.Kid), true},
		{"no expiry", sign(jwt.MapClaims{"iss": env.Cfg.Issuer, "aud": idpcrypto.PlatformAudience}, active.Kid), true},
		{"another audience", sign(jwt.MapClaims{"iss": env.Cfg.Issuer, "aud": "other", "exp": now + 60}, active.Kid), true},
		{"another issuer", sign(jwt.MapClaims{"iss": "https://evil", "aud": idpcrypto.PlatformAudience, "exp": now + 60}, active.Kid), true},
		{"hs256", hsRaw, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, known, err := env.Keys.VerifyJWT(ctx, tc.raw)
			if err == nil {
				t.Fatal("verified")
			}
			if known != tc.wantKnown {
				t.Fatalf("kidKnown = %v, want %v", known, tc.wantKnown)
			}
		})
	}
}
