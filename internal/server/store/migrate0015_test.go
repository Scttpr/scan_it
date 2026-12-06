package store_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"scanit.local/scanit/db"
	"scanit.local/scanit/internal/server/testdb"
)

// Migration 0015 adds the retention classes, the run columns and edge
// provenance; conversations get the collectors of their volume reports;
// down removes it all and up applies again.
func TestMigration0015Retention(t *testing.T) {
	base := testdb.URL(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	var raw [6]byte
	_, _ = rand.Read(raw[:])
	name := "scanit_m_" + hex.EncodeToString(raw[:])
	if _, err := admin.Exec(ctx, "create database "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "drop database if exists "+name+" with (force)") })
	u, _ := url.Parse(base)
	u.Path = "/" + name
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDB(*cfg)
	defer func() { _ = sqlDB.Close() }()
	migrations, _ := fs.Sub(db.Migrations, "migrations")
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 13); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var site, col, a, b, reported, silent string
	scan := func(dst *string, q string, args ...any) {
		t.Helper()
		if err := conn.QueryRow(ctx, q, args...).Scan(dst); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	scan(&site, "insert into sites (name) values ('s') returning id")
	scan(&col, "insert into collectors (name, site_id, cert_fingerprint) values ('c', $1, '\\x01') returning id", site)
	scan(&a, "insert into devices (site_id) values ($1) returning id", site)
	scan(&b, "insert into devices (site_id) values ($1) returning id", site)
	conv := `insert into conversations (site_id, src_device, dst_device, flow_class, transport, dst_port) values ($1, $2, $3, 'internal', 'tcp', $4) returning id`
	scan(&reported, conv, site, a, b, 80)
	scan(&silent, conv, site, a, b, 81)
	if _, err := conn.Exec(ctx, `insert into flow_stats_src (conversation_id, bucket, source_class, collector_id, bytes_out)
		values ($1, now(), 2, $2, 1), ($1, now(), 2, '00000000-0000-0000-0000-000000000000', 1)`, reported, col); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 15); err != nil {
		t.Fatal(err)
	}
	var got, empty string
	scan(&got, "select collectors::text from conversations where id = $1", reported)
	scan(&empty, "select collectors::text from conversations where id = $1", silent)
	if got != "{"+col+"}" || empty != "{}" {
		t.Fatalf("backfilled provenance: %s and %s", got, empty)
	}
	var classes string
	scan(&classes, "select count(*)::text from retention where data_class in ('jobs', 'stale_attributes', 'maintenance_windows') and last_run is null")
	if classes != "3" {
		t.Fatalf("new classes: %s", classes)
	}
	if _, err := conn.Exec(ctx, "insert into retention (data_class, days) values ('bogus', 1)"); err == nil {
		t.Fatal("an unknown class was accepted")
	}
	if _, err := provider.DownTo(ctx, 13); err != nil {
		t.Fatalf("down: %v", err)
	}
	var left string
	scan(&left, `select ((select count(*) from information_schema.columns where column_name = 'collectors'
		and table_name in ('conversations', 'physical_links')) + (select count(*) from retention where data_class = 'jobs'))::text`)
	if left != "0" {
		t.Fatal("down removes the columns and the classes")
	}
	if _, err := provider.UpTo(ctx, 15); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
