package main

import (
	"context"
	"strings"
	"testing"
)

func TestAdminRetention(t *testing.T) {
	pool := database(t)
	if err := run([]string{"admin", "retention", "list"}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"admin", "retention", "set", "audit_log", "90"},   // below the minimum
		{"admin", "retention", "set", "nope", "30"},        // unknown class
		{"admin", "retention", "set", "audit_log", "1y"},   // unknown unit
		{"admin", "retention", "set", "audit_log"},         // missing period
		{"admin", "retention", "frobnicate"},               // unknown subcommand
		{"admin", "retention", "set", "jobs", "0", "-yes"}, // unknown flag
	} {
		if err := run(args); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
	if err := run([]string{"admin", "retention", "set", "audit_log", "60w"}); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "retention where data_class = 'audit_log' and days = 420") != 1 ||
		count(t, pool, `audit_log where actor = 'cli' and action = 'retention-set' and target = 'audit_log'
			and (detail->>'old_days')::int = 365 and (detail->>'days')::int = 420`) != 1 {
		t.Fatal("the period must change and the change be audited")
	}
}

func TestAdminPurge(t *testing.T) {
	pool := database(t)
	ctx := context.Background()
	var site, col, dev string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "insert into collectors (name, site_id, cert_fingerprint) values ('importer', $1, '\\x01') returning id", site).Scan(&col); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "insert into devices (site_id) values ($1) returning id", site).Scan(&dev); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into attributes (device_id, key, source, collector_id, value) values ($1, 'vendor', 'import', $2, 'Acme')`, dev, col); err != nil {
		t.Fatal(err)
	}
	// a dry run changes nothing; executing needs the collector revoked
	if err := run([]string{"admin", "purge", "collector", "importer"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"admin", "purge", "collector", "importer", "--yes"}); err == nil || !strings.Contains(err.Error(), "not revoked") {
		t.Fatalf("a live collector: %v", err)
	}
	if count(t, pool, "attributes") != 1 || count(t, pool, "audit_log") != 0 {
		t.Fatal("nothing changes before --yes")
	}
	if err := run([]string{"admin", "purge", "collector", "importer", "--yes", "--dry-run"}); err == nil {
		t.Fatal("--yes with --dry-run accepted")
	}
	if err := run([]string{"admin", "purge", "collector", "importer", "--yes", "--revoke"}); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "devices") != 0 || count(t, pool, "collectors where revoked_at is not null") != 1 ||
		count(t, pool, "audit_log where action = 'revoke-collector' and target = $1", col) != 1 ||
		count(t, pool, "audit_log where action = 'purge-collector' and target = $1 and (detail->>'devices')::int = 1 and detail->>'name' = 'importer'", col) != 1 {
		t.Fatal("the collector is revoked, its device purged, both audited")
	}
	// device erasure
	if err := pool.QueryRow(ctx, "insert into devices (site_id) values ($1) returning id", site).Scan(&dev); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"admin", "purge", "device", dev}); err != nil || count(t, pool, "devices") != 1 {
		t.Fatalf("dry run: %v", err)
	}
	if err := run([]string{"admin", "purge", "device", dev, "--yes"}); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "devices") != 0 || count(t, pool, "audit_log where action = 'purge-device' and target = $1", dev) != 1 {
		t.Fatal("the device is erased and the erasure audited")
	}
	for _, args := range [][]string{
		{"admin", "purge"},
		{"admin", "purge", "site", "x"},
		{"admin", "purge", "device"},
		{"admin", "purge", "device", "00000000-0000-0000-0000-000000000009", "--yes"},
		{"admin", "purge", "collector", "nobody"},
	} {
		if err := run(args); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}
