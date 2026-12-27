package domain_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

// domEnv starts a fully wired idp against a fresh schema.
func domEnv(t *testing.T) *testkit.Env {
	t.Helper()
	return testkit.Start(t, testkit.Options{})
}

// domLog discards everything.
func domLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// domClosedPool is a migrated pool that is already closed, so every query fails.
func domClosedPool(t *testing.T) *db.Pool {
	t.Helper()
	p := testkit.Database(t)
	p.Close()
	return p
}

// domExec runs one statement against pool and fails the test on error.
func domExec(t *testing.T, pool *db.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("exec %q: %v", sql, err)
	}
}

// domCode is the error code of an OAuthError or AuthError, "" for nil, "other" otherwise.
func domCode(err error) string {
	if err == nil {
		return ""
	}
	var oerr *idpcrypto.OAuthError
	if errors.As(err, &oerr) {
		return oerr.Code
	}
	var aerr *idpcrypto.AuthError
	if errors.As(err, &aerr) {
		return aerr.Code
	}
	return "other"
}

// domWant fails unless err carries code.
func domWant(t *testing.T, err error, code string) {
	t.Helper()
	if got := domCode(err); got != code {
		t.Fatalf("error = %v (code %q), want code %q", err, got, code)
	}
}

// domRegister registers a new password account named name and returns its registration.
func domRegister(t *testing.T, env *testkit.Env, name string) domain.RegistrationResult {
	t.Helper()
	ctx := context.Background()
	mint, err := env.RegisterTokens.Mint(ctx, "bootstrap", domain.RegisterTokenTTL)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	reg, _, err := env.Registrations.WithToken(ctx, mint.Token, name, nil, false)
	if err != nil {
		t.Fatalf("register %s: %v", name, err)
	}
	return reg
}

// domClaims verifies a JWT this idp signed and returns its claims.
func domClaims(t *testing.T, env *testkit.Env, raw string) jwt.MapClaims {
	t.Helper()
	claims, _, err := env.Keys.VerifyJWT(context.Background(), raw)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return claims
}

// domStrings reads a []any JWT claim as strings.
func domStrings(v any) []string {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func domEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func domPtr[T any](v T) *T { return &v }

// domRefuse makes every op ("INSERT", "UPDATE" or "DELETE") on table fail from now on, so a
// test reaches the error branch of a statement that runs after earlier ones succeeded.
func domRefuse(t *testing.T, pool *db.Pool, table, op string) {
	t.Helper()
	domExec(t, pool, `CREATE OR REPLACE FUNCTION dom_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by test'; END $$`)
	name := "dom_refuse_" + table + "_" + op
	domExec(t, pool, "CREATE TRIGGER "+name+" BEFORE "+op+" ON "+table+" FOR EACH ROW EXECUTE FUNCTION dom_refuse()")
}

// domSkip makes every op on table silently affect no row (a BEFORE trigger returning NULL), so a
// test reaches the "nothing was deleted" branch that only a concurrent writer reaches otherwise.
func domSkip(t *testing.T, pool *db.Pool, table, op string) {
	t.Helper()
	domExec(t, pool, `CREATE OR REPLACE FUNCTION dom_skip() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$`)
	name := "dom_skip_" + table + "_" + op
	domExec(t, pool, "CREATE TRIGGER "+name+" BEFORE "+op+" ON "+table+" FOR EACH ROW EXECUTE FUNCTION dom_skip()")
}

// domExists is svc.Exists, for a database that answers.
func domExists(t *testing.T, svc *domain.ServiceClients, id string) bool {
	t.Helper()
	exists, err := svc.Exists(context.Background(), id)
	if err != nil {
		t.Fatalf("exists %s: %v", id, err)
	}
	return exists
}
