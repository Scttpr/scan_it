// Package testdb gives each integration test its own freshly migrated
// database on the server named by DATABASE_URL. Tests are skipped when the
// variable is unset, unless SCANIT_REQUIRE_DB=1 (set in CI): then they fail,
// so a broken CI database setup cannot pass silently.
package testdb

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/db"
	"scanit.local/scanit/internal/server/store"
)

// templateName depends on the migration files, so a schema change builds a
// new template instead of reusing a stale one.
var templateName = func() string {
	h := sha256.New()
	_ = fs.WalkDir(db.Migrations, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			data, _ := db.Migrations.ReadFile(p)
			h.Write([]byte(p))
			h.Write(data)
		}
		return nil
	})
	return "scanit_tpl_" + hex.EncodeToString(h.Sum(nil))[:16]
}()

// New returns a pool on a new database that is dropped when the test ends.
func New(t testing.TB) *pgxpool.Pool {
	t.Helper()
	base := URL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("testdb: connect: %v", err)
	}
	defer func() { _ = admin.Close(context.Background()) }()

	// One migrated template shared by every test process; serialised by an
	// advisory lock because packages run in parallel.
	if _, err := admin.Exec(ctx, "select pg_advisory_lock(7226001)"); err != nil {
		t.Fatalf("testdb: lock: %v", err)
	}
	var exists bool
	if err := admin.QueryRow(ctx, "select exists(select 1 from pg_database where datname = $1)",
		templateName).Scan(&exists); err != nil {
		t.Fatalf("testdb: %v", err)
	}
	if !exists {
		tmp := templateName + "_building"
		_, _ = admin.Exec(ctx, "drop database if exists "+tmp+" with (force)")
		if _, err := admin.Exec(ctx, "create database "+tmp); err != nil {
			t.Fatalf("testdb: create template: %v", err)
		}
		if _, err := store.Migrate(ctx, withDatabase(t, base, tmp)); err != nil {
			t.Fatalf("testdb: migrate template: %v", err)
		}
		if _, err := admin.Exec(ctx, "alter database "+tmp+" rename to "+templateName); err != nil {
			t.Fatalf("testdb: rename template: %v", err)
		}
	}
	if _, err := admin.Exec(ctx, "select pg_advisory_unlock(7226001)"); err != nil {
		t.Fatalf("testdb: unlock: %v", err)
	}

	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	name := "scanit_t_" + hex.EncodeToString(raw[:])
	if _, err := admin.Exec(ctx, "create database "+name+" template "+templateName); err != nil {
		t.Fatalf("testdb: create database: %v", err)
	}
	pool, err := store.Open(ctx, withDatabase(t, base, name))
	if err != nil {
		t.Fatalf("testdb: open: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, base)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close(ctx) }()
		_, _ = conn.Exec(ctx, "drop database if exists "+name+" with (force)")
	})
	return pool
}

// URL returns DATABASE_URL. It skips the test when the variable is unset, or
// fails it when SCANIT_REQUIRE_DB=1.
func URL(t testing.TB) string {
	t.Helper()
	base := os.Getenv("DATABASE_URL")
	if base == "" {
		if os.Getenv("SCANIT_REQUIRE_DB") == "1" {
			t.Fatal("DATABASE_URL is not set and SCANIT_REQUIRE_DB=1")
		}
		t.Skip("DATABASE_URL is not set; skipping database test")
	}
	return base
}

func withDatabase(t testing.TB, base, name string) string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("testdb: parse DATABASE_URL: %v", err)
	}
	u.Path = "/" + name
	return u.String()
}
