package tasks

import (
	"context"
	"testing"
	"time"

	"scanit.local/scanit/internal/server/testdb"
)

func TestPartitionsRollupRetention(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 4, 10, 30, 0, 0, time.UTC)
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, "select count(*) from "+q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	// partitions: idempotent, and rows land in them
	for range 2 {
		if err := EnsurePartitions(ctx, pool, now); err != nil {
			t.Fatal(err)
		}
	}
	if n := count("pg_class where relname ~ '^(observations|flow_stats)_y[0-9]{4}m[0-9]{2}$'"); n != 4+17 {
		t.Fatalf("want 21 partitions, got %d", n)
	}
	if count("pg_class where relname in ('observations_y2027m02', 'flow_stats_y2025m10', 'flow_stats_y2027m02')") != 3 {
		t.Fatal("year roll-over partition missing")
	}

	var site, d1, d2, d3, conv, oldConv string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*string{&d1, &d2, &d3} {
		if err := pool.QueryRow(ctx, "insert into devices (site_id, last_seen) values ($1, $2) returning id", site, now).Scan(p); err != nil {
			t.Fatal(err)
		}
	}
	exec("update devices set last_seen = $2 where id = $1", d3, now.AddDate(-2, 0, 0))
	ins := `insert into conversations (site_id, src_device, dst_device, flow_class, transport, dst_port, last_seen)
		values ($1, $2, $3, 'internal', 'tcp', $4, $5) returning id`
	if err := pool.QueryRow(ctx, ins, site, d1, d2, 80, now).Scan(&conv); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, ins, site, d1, d2, 81, now.AddDate(0, 0, -200)).Scan(&oldConv); err != nil {
		t.Fatal(err)
	}
	var staleDevConv string
	if err := pool.QueryRow(ctx, ins, site, d1, d3, 82, now).Scan(&staleDevConv); err != nil {
		t.Fatal(err)
	}
	bucket := func(c string, at time.Time, gran int, bytes int) {
		exec(`insert into flow_stats (conversation_id, bucket, granularity, bytes_out, bytes_in, packets, flows)
			values ($1, $2, $3, $4::bigint, $4::bigint * 2, 1, 1)`, c, at, gran, bytes)
	}
	h := now.Truncate(time.Hour)
	bucket(conv, h.Add(1*time.Minute), 60, 10)
	bucket(conv, h.Add(5*time.Minute), 60, 20)
	bucket(conv, h.Add(-30*time.Minute), 60, 5)
	bucket(conv, h.Add(-26*time.Hour), 60, 7)      // previous day
	bucket(conv, now.AddDate(0, 0, -8), 60, 1)     // beyond 7 days of 60 s retention
	bucket(conv, now.AddDate(0, 0, -100), 3600, 1) // beyond 90 days of hourly retention
	bucket(oldConv, now.AddDate(0, 0, -200), 86400, 1)
	bucket(staleDevConv, h, 60, 1)
	if count("flow_stats_y2026m12") < 4 || count("flow_stats_default") != 0 || count("observations_default") != 0 {
		t.Fatal("buckets should be routed to the monthly partitions and the default partition stay empty")
	}

	// roll-up: run twice, totals are replaced not doubled
	for range 2 {
		if err := Rollup(ctx, pool, now.AddDate(0, 0, -3), now.AddDate(0, 0, -3)); err != nil {
			t.Fatal(err)
		}
	}
	var out, in int64
	if err := pool.QueryRow(ctx, "select bytes_out, bytes_in from flow_stats where conversation_id = $1 and granularity = 3600 and bucket = $2",
		conv, h).Scan(&out, &in); err != nil || out != 30 || in != 60 {
		t.Fatalf("hourly bucket: %d/%d %v", out, in, err)
	}
	if err := pool.QueryRow(ctx, "select bytes_out from flow_stats where conversation_id = $1 and granularity = 86400 and bucket = $2",
		conv, now.Truncate(24*time.Hour)).Scan(&out); err != nil || out != 35 {
		t.Fatalf("daily bucket: %d %v", out, err)
	}
	if count("flow_stats where conversation_id = $1 and granularity = 86400", conv) != 2 {
		t.Fatal("want two daily buckets (today and yesterday)")
	}

	// retention
	exec("insert into observations (received_at, observed_at, collector_id, source, kind, payload) values ($1, $1, $2, 'nmap', 'device', '{}'), ($3, $3, $2, 'nmap', 'device', '{}'), ($4, $4, $2, 'nmap', 'device', '{}')",
		now, site, now.AddDate(0, 0, -31), now.AddDate(0, -2, 0))
	exec("insert into audit_log (at, actor, action) values ($1, 'a', 'x'), ($2, 'a', 'x')", now, now.AddDate(-2, 0, 0))
	exec(`insert into processes (device_id, name, last_seen) values ($1, 'old', $2), ($1, 'new', $3)`, d1, now.AddDate(0, 0, -31), now)
	exec(`insert into services (device_id, transport, port, source, last_seen) values ($1, 'tcp', 1, 'nmap', $2), ($1, 'tcp', 2, 'nmap', $3)`,
		d1, now.AddDate(0, 0, -181), now)
	exec(`insert into software (device_id, product, source, last_seen) values ($1, 'old', 'agent', $2), ($1, 'new', 'agent', $3)`,
		d1, now.AddDate(0, 0, -181), now)
	exec(`insert into external_endpoints (site_id, ip, last_seen) values ($1, '198.51.100.1', $2), ($1, '198.51.100.2', $3)`, site, now.AddDate(0, 0, -181), now)
	removed, err := Retention(ctx, pool, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("removed: %v", removed)
	if count("pg_class where relname = 'observations_y2026m11'") != 1 {
		t.Fatal("a partition that still holds data inside the retention must stay")
	}
	checks := map[string]int{
		"observations": 1, "audit_log where action = 'x'": 1, "processes": 1, "services": 1, "software": 1, "external_endpoints": 1,
		"devices": 2, "conversations": 1,
		"flow_stats where granularity = 60":    4, // 8-day-old bucket and the stale device's bucket are gone
		"flow_stats where granularity = 3600":  3,
		"flow_stats where granularity = 86400": 2,
		"flow_stats f where not exists (select 1 from conversations c where c.id = f.conversation_id)": 0,
	}
	for q, want := range checks {
		if got := count(q); got != want {
			t.Errorf("after retention: %s = %d, want %d", q, got, want)
		}
	}
	if removed["stale_devices"].Rows != 1 || removed["stale_conversations"].Rows != 1 || removed["flow_stats_60"].Rows != 1 {
		t.Errorf("removed counts: %v", removed)
	}
}

// Rows that reached the default partition (a month nobody prepared) are
// moved when that month's partition is created.
func TestPartitionCreatedOverDefaultRows(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	old := time.Date(2024, 3, 10, 0, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `insert into flow_stats (conversation_id, bucket, granularity, bytes_out)
		values (gen_random_uuid(), $1, 86400, 42), (gen_random_uuid(), $2, 86400, 7)`, old, old.AddDate(0, 1, 0)); err != nil {
		t.Fatal(err)
	}
	if err := createPartition(ctx, pool, "flow_stats", monthStart(old)); err != nil {
		t.Fatal(err)
	}
	var inPart, inDefault, total int
	if err := pool.QueryRow(ctx, `select (select count(*) from flow_stats_y2024m03), (select count(*) from flow_stats_default),
		(select sum(bytes_out) from flow_stats)`).Scan(&inPart, &inDefault, &total); err != nil {
		t.Fatal(err)
	}
	if inPart != 1 || inDefault != 1 || total != 49 {
		t.Fatalf("partition %d, default %d, total bytes %d", inPart, inDefault, total)
	}
}

// F-07: evidence stored before ingest scrubbed it is cleaned by the task.
func TestScrubPayloads(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	var site, quiet, open string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "insert into zones (site_id, name) values ($1, 'quiet') returning id", site).Scan(&quiet); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into zones (site_id, name, collect_usernames, collect_snmp_contact)
		values ($1, 'open', true, true) returning id`, site).Scan(&open); err != nil {
		t.Fatal(err)
	}
	payload := `{"source":"SOURCE_SNMP","device":{"attributes":[{"key":"contact","value":"Jane Doe"},{"key":"vendor","value":"Acme"}],
		"processes":[{"name":"winword.exe","user":"CORP\\jdupont"},{"name":"svchost.exe"}]}}`
	for _, zone := range []any{quiet, open, nil} {
		if _, err := pool.Exec(ctx, `insert into observations (observed_at, collector_id, source, kind, zone_id, payload)
			values (now(), $1, 'snmp', 'device', $2, $3::jsonb)`, site, zone, payload); err != nil {
			t.Fatal(err)
		}
	}
	n, err := ScrubPayloads(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	count := func(q string, args ...any) int {
		var c int
		if err := pool.QueryRow(ctx, "select count(*) from observations where "+q, args...).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if n != 4 || count("payload::text like '%jdupont%' or payload::text like '%Jane Doe%'") != 1 {
		t.Fatalf("scrubbed %d rows; %d still hold private data (want only the zone that opted in)", n, count("payload::text like '%jdupont%' or payload::text like '%Jane Doe%'"))
	}
	if count("zone_id = $1 and payload::text like '%jdupont%'", open) != 1 {
		t.Fatal("a zone that opted in keeps its data")
	}
	if count("payload::text like '%winword.exe%' and payload::text like '%Acme%'") != 3 {
		t.Fatal("only the gated fields may be removed")
	}
	if again, err := ScrubPayloads(ctx, pool); err != nil || again != 0 {
		t.Fatalf("second run: %d %v", again, err)
	}
}

// Observations that reached the default partition (the month's partition
// was missing) are moved when the partition is created, like flow_stats.
func TestObservationsPartitionCreatedOverDefaultRows(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	old := time.Date(2024, 3, 10, 0, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `insert into observations (received_at, observed_at, collector_id, source, kind, payload)
		values ($1, $1, gen_random_uuid(), 'nmap', 'device', '{"a":1}'), ($2, $2, gen_random_uuid(), 'nmap', 'device', '{"a":2}')`,
		old, old.AddDate(0, 1, 0)); err != nil {
		t.Fatal(err)
	}
	var idBefore int64
	if err := pool.QueryRow(ctx, "select id from observations where received_at = $1", old).Scan(&idBefore); err != nil {
		t.Fatal(err)
	}
	if err := createPartition(ctx, pool, "observations", monthStart(old)); err != nil {
		t.Fatal(err)
	}
	var inPart, inDefault, idAfter int64
	if err := pool.QueryRow(ctx, `select (select count(*) from observations_y2024m03), (select count(*) from observations_default),
		(select id from observations where received_at = $1)`, old).Scan(&inPart, &inDefault, &idAfter); err != nil {
		t.Fatal(err)
	}
	if inPart != 1 || inDefault != 1 || idAfter != idBefore {
		t.Fatalf("partition %d, default %d, id %d (was %d)", inPart, inDefault, idAfter, idBefore)
	}
	// new rows still get fresh ids
	if _, err := pool.Exec(ctx, `insert into observations (observed_at, collector_id, source, kind, payload)
		values (now(), gen_random_uuid(), 'nmap', 'device', '{}')`); err != nil {
		t.Fatal(err)
	}
}

func TestQuarantineRetention(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 4, 10, 30, 0, 0, time.UTC)
	var site, col string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "insert into collectors (name, site_id, cert_fingerprint) values ('c', $1, '\\x01') returning id", site).Scan(&col); err != nil {
		t.Fatal(err)
	}
	for i, age := range []int{1, 29, 31, 400} {
		if _, err := pool.Exec(ctx, `insert into quarantined_sightings (site_id, collector_id, reason, fingerprint, last_seen, status)
			values ($1, $2, 'r', $3, $4, $5)`, site, col, []byte{byte(i)}, now.AddDate(0, 0, -age), []string{"open", "discarded", "open", "applied"}[i]); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := Retention(ctx, pool, now)
	if err != nil {
		t.Fatal(err)
	}
	var left int
	if err := pool.QueryRow(ctx, "select count(*) from quarantined_sightings").Scan(&left); err != nil {
		t.Fatal(err)
	}
	if removed["quarantined_sightings"].Rows != 2 || left != 2 {
		t.Fatalf("removed %d, left %d (30 days by default)", removed["quarantined_sightings"].Rows, left)
	}
}

// The reconciliation roll-up writes only the rows whose totals changed.
func TestRollupWritesOnlyChanges(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	now := time.Now().UTC()
	h := now.Truncate(time.Hour)
	if _, err := pool.Exec(ctx, `insert into flow_stats (conversation_id, bucket, granularity, bytes_out) values
		('00000000-0000-0000-0000-000000000001', $1, 60, 5), ('00000000-0000-0000-0000-000000000001', $2, 3600, 5)`, h, h); err != nil {
		t.Fatal(err)
	}
	var before, after int64
	read := func(dst *int64) {
		if err := pool.QueryRow(ctx, "select xmin::text::bigint from flow_stats where granularity = 3600").Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	read(&before)
	if err := Rollup(ctx, pool, now.Add(-time.Hour), now.AddDate(0, 0, -1)); err != nil {
		t.Fatal(err)
	}
	read(&after)
	if before != after {
		t.Fatal("an unchanged hourly row was rewritten")
	}
}

// Change history retention: old events, closed history rows and merge
// decisions age out; human split and pin decisions stay; a deleted device
// takes its events with it.
func TestChangeHistoryRetention(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	now := time.Now().UTC()
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, "select count(*) from "+q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := EnsurePartitions(ctx, pool, now); err != nil {
		t.Fatal(err)
	}
	var site, live, stale string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "insert into devices (site_id) values ($1) returning id", site).Scan(&live); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "insert into devices (site_id, last_seen) values ($1, now() - interval '400 days') returning id", site).Scan(&stale); err != nil {
		t.Fatal(err)
	}
	ev := `insert into change_events (recorded_at, occurred_at, site_id, kind, severity, device_id) values ($1, $1, $2, 'device.appeared', 0, $3)`
	exec(ev, now.AddDate(0, 0, -200), site, live) // older than 180 days
	exec(ev, now.AddDate(0, 0, -1), site, live)
	exec(ev, now.AddDate(0, 0, -1), site, stale) // its device goes
	exec(`insert into device_history (device_id, valid_from, valid_to) values ($1, now() - interval '500 days', now() - interval '400 days'),
		($1, now() - interval '400 days', null)`, live)
	exec(`insert into merge_decisions (action, device_a, device_b, decided_by, created_at) values
		('merge', $1, $1, 'auto', now() - interval '200 days'), ('move', $1, $1, 'auto', now() - interval '200 days'),
		('split', $1, $1, 'local:a', now() - interval '200 days'), ('merge', $1, $1, 'auto', now())`, live)
	if _, err := Retention(ctx, pool, now); err != nil {
		t.Fatal(err)
	}
	if count("change_events") != 1 || count("change_events where device_id = $1", live) != 1 {
		t.Fatalf("change events left: %d", count("change_events"))
	}
	if count("device_history") != 1 || count("device_history where valid_to is null") != 1 {
		t.Fatal("closed history rows age out, the open one stays")
	}
	if count("merge_decisions") != 2 || count("merge_decisions where action = 'split'") != 1 {
		t.Fatal("merge and move decisions age out; a human split stays")
	}
}

// F-43: remote-access accounts stored where the zone does not allow them
// (evidence and inventory) are removed at migrate time.
func TestScrubPayloadsAccounts(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	var site, quiet, open string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "insert into zones (site_id, name) values ($1, 'quiet') returning id", site).Scan(&quiet); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "insert into zones (site_id, name, collect_access_accounts) values ($1, 'open', true) returning id", site).Scan(&open); err != nil {
		t.Fatal(err)
	}
	payload := `{"source":"SOURCE_VPN_LOG","conversation":{"remoteAccessTool":"openvpn","remoteAccessAccount":"jdoe"}}`
	for _, zone := range []any{quiet, open, nil} {
		if _, err := pool.Exec(ctx, `insert into observations (observed_at, collector_id, source, kind, zone_id, payload)
			values (now(), $1, 'vpn_log', 'conversation', $2, $3::jsonb)`, site, zone, payload); err != nil {
			t.Fatal(err)
		}
		var src, dst string
		if err := pool.QueryRow(ctx, "insert into devices (site_id, zone_id) values ($1, $2) returning id", site, zone).Scan(&src); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, "insert into devices (site_id, zone_id) values ($1, $2) returning id", site, zone).Scan(&dst); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `insert into conversations (site_id, src_device, dst_device, flow_class, transport, dst_port, app_proto,
			remote_access_tool, remote_access_account) values ($1, $2, $3, 'internal', 'udp', 1194, 'openvpn', 'openvpn', 'jdoe')`, site, src, dst); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ScrubPayloads(ctx, pool); err != nil {
		t.Fatal(err)
	}
	count := func(q string) int {
		var c int
		if err := pool.QueryRow(ctx, "select count(*) from "+q).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if count("observations where payload::text like '%jdoe%'") != 1 || count("observations where payload::text like '%openvpn%'") != 3 {
		t.Fatal("only the zone that opted in keeps the account in its evidence")
	}
	if count("conversations where remote_access_account = 'jdoe'") != 1 || count("conversations where remote_access_tool = 'openvpn'") != 3 {
		t.Fatal("only the zone that opted in keeps the account in its conversations")
	}
}
