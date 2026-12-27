package migrations_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-idp-goservice/migrations"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Run(m)) }

// emptySchema is a pool on a schema of its own.
func emptySchema(t *testing.T) (*db.Pool, string) {
	t.Helper()
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "mig_" + hex.EncodeToString(b)
	dsn := pgtest.DSN(t)
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	if _, err := admin.Exec(ctx, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "drop schema "+schema+" cascade") })
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	raw, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	pool := &db.Pool{Pool: raw}
	t.Cleanup(pool.Close)
	return pool, schema
}

func TestApplyMigratesAnEmptySchemaOnce(t *testing.T) {
	ctx := context.Background()
	pool, schema := emptySchema(t)

	files, err := fs.Glob(migrations.FS, "V*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("embedded migrations: %v %v", files, err)
	}
	n, err := migrations.Apply(ctx, pool)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if n != len(files) {
		t.Fatalf("applied %d, want every embedded file (%d)", n, len(files))
	}
	if n, err := migrations.Apply(ctx, pool); err != nil || n != 0 {
		t.Fatalf("second apply = %d, %v; want 0, nil", n, err)
	}
	// The android refresh-family binding (V0002) is there.
	var col int
	if err := pool.QueryRow(ctx, `select count(*) from information_schema.columns
		where table_schema = $1 and column_name = 'peer_id'`, schema).Scan(&col); err != nil || col == 0 {
		t.Fatalf("peer_id column: %d %v", col, err)
	}
}

// Criterion 2 of qits-5478: what was open before ends 7 days after the migration, however old it is, and
// what was spent stays spent.
func TestRegisterTokensFromBeforeEndSevenDaysAfterTheMigration(t *testing.T) {
	ctx := context.Background()
	pool, _ := emptySchema(t)
	before := fstest.MapFS{}
	files, err := fs.Glob(migrations.FS, "V000[1-4]__*.sql")
	if err != nil || len(files) != 4 {
		t.Fatalf("the migrations before: %v %v", files, err)
	}
	for _, name := range files {
		raw, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			t.Fatal(err)
		}
		before[name] = &fstest.MapFile{Data: raw}
	}
	if _, err := db.Migrate(ctx, pool, before, db.MigrateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO idp_user (id, username, created_at) VALUES ('00000000-0000-4000-8000-000000000001', 'alice', now());
		INSERT INTO idp_register_token (id, token_hash, minted_by, created_at, consumed_at, created_user_id) VALUES
			('00000000-0000-4000-8000-00000000000a', 'open', 'x', now() - interval '90 days', NULL, NULL),
			('00000000-0000-4000-8000-00000000000b', 'spent', 'x', now() - interval '90 days', now() - interval '80 days', '00000000-0000-4000-8000-000000000001'),
			('00000000-0000-4000-8000-00000000000c', 'gone', 'x', now() - interval '90 days', now() - interval '80 days', NULL)`); err != nil {
		t.Fatal(err)
	}

	// A lock held by somebody else ends the migration soon, instead of blocking every sign-up behind it.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT 1 FROM idp_register_token"); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.Apply(ctx, pool); err == nil || !strings.Contains(err.Error(), "lock timeout") {
		t.Errorf("against a lock: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := migrations.Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var ends int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM idp_register_token
		WHERE revoked_at IS NULL AND expires_at BETWEEN now() + interval '167 hours' AND now() + interval '168 hours'`).Scan(&ends); err != nil || ends != 3 {
		t.Errorf("%d of 3 end in 7 days: %v", ends, err)
	}
	var ids, kept int
	if err := pool.QueryRow(ctx, `SELECT count(DISTINCT user_id), count(*) FILTER (WHERE user_id = created_user_id) FROM idp_register_token`).Scan(&ids, &kept); err != nil || ids != 3 || kept != 1 {
		t.Errorf("%d reserved ids, %d of them of a user who exists: %v", ids, kept, err)
	}
	var spent, named int
	if err := pool.QueryRow(ctx, `SELECT count(consumed_at), count(*) FILTER (WHERE created_username = 'alice' AND token_hash = 'spent')
		FROM idp_register_token`).Scan(&spent, &named); err != nil || spent != 2 || named != 1 {
		t.Errorf("spent %d, named %d: %v", spent, named, err)
	}
}
