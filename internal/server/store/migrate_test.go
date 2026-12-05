package store_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"scanit.local/scanit/db"
	"scanit.local/scanit/internal/server/store"
)

// Migration 0005 folds conversations that differ only by app_proto (a
// port-based guess and a decoded name of the same edge) into one, keeping
// the decoded name, every source and every byte.
func TestMigration0005FoldsGuessedAndDecodedEdges(t *testing.T) {
	base := os.Getenv("DATABASE_URL")
	if base == "" {
		t.Skip("DATABASE_URL is not set; skipping database test")
	}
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
	if _, err := provider.UpTo(ctx, 4); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	var site, a, b string
	if err := conn.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*string{&a, &b} {
		if err := conn.QueryRow(ctx, "insert into devices (site_id) values ($1) returning id", site).Scan(p); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	ins := `insert into conversations (site_id, src_device, dst_device, flow_class, transport, dst_port, app_proto, sources, dst_domains, first_seen, last_seen)
		values ($1, $2, $3, $4, 'tcp', 102, $5, $6, $7, $8, $9) returning id`
	var guess, decoded, other string
	if err := conn.QueryRow(ctx, ins, site, a, b, "internal", "iso-tsap", []string{"flow"}, []string{"x.example"}, at, at.Add(time.Hour)).Scan(&guess); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, ins, site, a, b, "third_party", "s7comm", []string{"zeek"}, []string{}, at.Add(time.Minute), at.Add(2*time.Hour)).Scan(&decoded); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, ins, site, b, a, "internal", "s7comm", []string{"zeek"}, []string{}, at, at).Scan(&other); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id    string
		bytes int
	}{{guess, 10}, {decoded, 32}} {
		exec(`insert into flow_stats (conversation_id, bucket, granularity, bytes_out) values ($1, $2, 60, $3), ($1, $4, 60, $3)`,
			c.id, at, c.bytes, at.Add(time.Duration(c.bytes)*time.Minute))
	}
	// 0006: one shared external endpoint, used by two sites, plus one nobody uses
	var site2, c2, ext string
	if err := conn.QueryRow(ctx, "insert into sites (name) values ('s2') returning id").Scan(&site2); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, "insert into devices (site_id) values ($1) returning id", site2).Scan(&c2); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, "insert into external_endpoints (ip, domain) values ('198.51.100.9', 'x.example') returning id").Scan(&ext); err != nil {
		t.Fatal(err)
	}
	exec("insert into external_endpoints (ip) values ('198.51.100.10')")
	for _, sd := range [][2]string{{site, a}, {site, b}, {site2, c2}} {
		exec(`insert into conversations (site_id, src_device, dst_external, flow_class, transport, dst_port) values ($1, $2, $3, 'internet', 'tcp', 443)`,
			sd[0], sd[1], ext)
	}
	// 0008: a placement made before the zone-authority rule (0006 marked it
	// authoritative) becomes "migrated", not authoritative by fiat
	var zoneA, placed string
	if err := conn.QueryRow(ctx, "insert into zones (site_id, name, cidrs) values ($1, 'za', '{10.9.0.0/16}') returning id", site).Scan(&zoneA); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, "insert into devices (site_id, zone_id) values ($1, $2) returning id", site, zoneA).Scan(&placed); err != nil {
		t.Fatal(err)
	}
	exec("insert into identifiers (device_id, kind, value, site_id, zone_id) values ($1, 'ip', '10.9.0.1', $2, $3)", placed, site, zoneA)
	if _, err := provider.Up(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	var id, proto, class string
	var dec bool
	var sources, domains []string
	var first, last time.Time
	var bytes int64
	if err := conn.QueryRow(ctx, `select count(*) over (), id, app_proto, app_proto_decoded, flow_class, sources, dst_domains, first_seen, last_seen,
			(select sum(bytes_out) from flow_stats f where f.conversation_id = c.id)
		from conversations c where src_device = $1 and dst_device is not null`, a).Scan(&n, &id, &proto, &dec, &class, &sources, &domains, &first, &last, &bytes); err != nil {
		t.Fatal(err)
	}
	if n != 1 || id != decoded || proto != "s7comm" || !dec || class != "third_party" || len(sources) != 2 || len(domains) != 1 ||
		!first.Equal(at) || !last.Equal(at.Add(2*time.Hour)) || bytes != 84 {
		t.Fatalf("folded edge: n=%d id=%v proto=%s decoded=%v class=%s sources=%v domains=%v first=%v last=%v bytes=%d",
			n, id == decoded, proto, dec, class, sources, domains, first, last, bytes)
	}
	var orphans int
	if err := conn.QueryRow(ctx, "select count(*) from flow_stats where conversation_id = $1", guess).Scan(&orphans); err != nil || orphans != 0 {
		t.Fatalf("buckets of the folded edge: %d %v", orphans, err)
	}
	var copies, wrong int
	if err := conn.QueryRow(ctx, `select (select count(*) from external_endpoints where host(ip) = '198.51.100.9' and domain = 'x.example'),
		(select count(*) from conversations c join external_endpoints e on e.id = c.dst_external where e.site_id <> c.site_id)
			+ (select count(*) from external_endpoints where host(ip) = '198.51.100.10')`).Scan(&copies, &wrong); err != nil || copies != 2 || wrong != 0 {
		t.Fatalf("0006 split of shared endpoints: copies %d, wrong %d, %v", copies, wrong, err)
	}
	var migratedFacts, migratedPlacement int
	if err := conn.QueryRow(ctx, `select (select count(*) from external_facts where source = 'migrated' and trust = 7 and domain = 'x.example'),
		(select count(*) from devices where id = $1 and placement_migrated and not zone_authoritative)`, placed).Scan(&migratedFacts, &migratedPlacement); err != nil ||
		migratedFacts != 2 || migratedPlacement != 1 {
		t.Fatalf("0008: migrated facts %d, migrated placement %d, %v", migratedFacts, migratedPlacement, err)
	}
	// the other direction is another edge; the new key refuses a second app_proto
	if _, err := conn.Exec(ctx, ins, site, a, b, "internal", "other", []string{"flow"}, []string{}, at, at); !store.IsCode(err, "23505") {
		t.Fatalf("the edge key no longer includes app_proto: %v", err)
	}
	// and the migration goes down again
	if _, err := provider.DownTo(ctx, 4); err != nil { // through 0006 and 0005
		t.Fatal(err)
	}
}
