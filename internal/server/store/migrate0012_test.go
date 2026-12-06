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

// Migration 0012 adds maintenance windows: the zone requirement follows the
// kind until set, a window is weekly or one-off, and down removes both.
func TestMigration0012MaintenanceWindows(t *testing.T) {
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
	if _, err := provider.UpTo(ctx, 12); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var site, ot, it string
	if err := conn.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, "insert into zones (site_id, name, kind) values ($1, 'cell', 'ot') returning id", site).Scan(&ot); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, "insert into zones (site_id, name, kind) values ($1, 'office', 'it') returning id", site).Scan(&it); err != nil {
		t.Fatal(err)
	}
	var otReq, itReq bool
	if err := conn.QueryRow(ctx, `select (select coalesce(active_requires_window, kind = 'ot') from zones where id = $1),
		(select coalesce(active_requires_window, kind = 'ot') from zones where id = $2)`, ot, it).Scan(&otReq, &itReq); err != nil {
		t.Fatal(err)
	}
	if !otReq || itReq {
		t.Fatalf("default requirement: ot %v, it %v", otReq, itReq)
	}
	ins := `insert into maintenance_windows (site_id, zone_id, label, days, start_minute, duration_minutes, time_zone, starts_at, ends_at, created_by)
		values ($1, $2, 'l', $3, $4, $5, $6, $7, $8, 'test')`
	now := time.Now()
	if _, err := conn.Exec(ctx, ins, site, ot, 4, 120, 120, "Europe/Paris", nil, nil); err != nil {
		t.Fatalf("weekly: %v", err)
	}
	if _, err := conn.Exec(ctx, ins, site, nil, 0, nil, nil, nil, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("one-off: %v", err)
	}
	for name, args := range map[string][]any{
		"both":         {site, ot, 4, 120, 120, "UTC", now, now.Add(time.Hour)},
		"neither":      {site, ot, 0, nil, nil, nil, nil, nil},
		"reversed":     {site, ot, 0, nil, nil, nil, now, now.Add(-time.Hour)},
		"over 31 days": {site, ot, 0, nil, nil, nil, now, now.Add(32 * 24 * time.Hour)},
		"weekly no tz": {site, ot, 4, 120, 120, nil, nil, nil},
	} {
		if _, err := conn.Exec(ctx, ins, args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := provider.DownTo(ctx, 11); err != nil {
		t.Fatalf("down: %v", err)
	}
	var n int
	if err := conn.QueryRow(ctx, `select (select count(*) from information_schema.tables where table_name = 'maintenance_windows')
		+ (select count(*) from information_schema.columns where table_name = 'zones' and column_name = 'active_requires_window')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("down removes the table and the column")
	}
	if _, err := provider.UpTo(ctx, 12); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
