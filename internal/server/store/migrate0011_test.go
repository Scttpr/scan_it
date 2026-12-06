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

// Migration 0011 writes the device_history baseline: one open row per
// device that is not a placeholder, without the name and address of a
// person's machine; existing sites wait for the event backfill.
func TestMigration0011Baseline(t *testing.T) {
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
	if _, err := provider.UpTo(ctx, 10); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var site, plc, laptop string
	if err := conn.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
	ins := `insert into devices (site_id, kind, display_name, primary_ip, firmware, first_seen, placeholder) values ($1, $2, $3, $4, $5, $6, $7) returning id`
	if err := conn.QueryRow(ctx, ins, site, "plc", "plc-1", "192.168.10.5", "V4.5", first, false).Scan(&plc); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, ins, site, "workstation", "alice-pc", "10.10.0.5", "", first, false).Scan(&laptop); err != nil {
		t.Fatal(err)
	}
	var ph string
	if err := conn.QueryRow(ctx, ins, site, "unspecified", "", nil, "", first, true).Scan(&ph); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Up(ctx); err != nil {
		t.Fatal(err)
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := conn.QueryRow(ctx, "select count(*) from "+q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("device_history") != 2 ||
		count("device_history where device_id = $1 and valid_to is null and valid_from = $2 and firmware = 'V4.5' and display_name = 'plc-1' and host(primary_ip) = '192.168.10.5'", plc, first) != 1 ||
		count("device_history where device_id = $1 and display_name is null and primary_ip is null and kind = 'workstation'", laptop) != 1 {
		t.Fatal("baseline history rows")
	}
	if count("sites where changes_backfilled_at is null and not track_personal_history") != 1 {
		t.Fatal("an existing site waits for the backfill; personal history is off")
	}
	if count("retention where data_class in ('change_events', 'device_history', 'device_coverage', 'merge_decisions')") != 4 {
		t.Fatal("retention classes")
	}
	// Down to 0010: later migrations are rolled back first.
	if _, err := provider.DownTo(ctx, 10); err != nil {
		t.Fatalf("down: %v", err)
	}
	if count("information_schema.tables where table_name in ('change_events', 'device_history')") != 0 {
		t.Fatal("down removes the tables")
	}
}
