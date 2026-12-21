package migrations_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-idp-goservice/migrations"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Run(m)) }

func TestApplyMigratesAnEmptySchemaOnce(t *testing.T) {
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
