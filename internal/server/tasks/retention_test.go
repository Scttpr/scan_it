package tasks

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"scanit.local/scanit/internal/server/store"
	"scanit.local/scanit/internal/server/testdb"
)

// Every class of the registry is in the table with its default, has a run,
// and the bounds contain the default.
func TestRetentionRegistryMatchesTable(t *testing.T) {
	pool := testdb.New(t)
	list, err := ListRetention(context.Background(), pool)
	if err != nil {
		t.Fatal(err)
	}
	var inTable int
	if err := pool.QueryRow(context.Background(), "select count(*) from retention").Scan(&inTable); err != nil {
		t.Fatal(err)
	}
	if inTable != len(RetentionClasses) || len(list) != len(RetentionClasses) {
		t.Fatalf("table has %d classes, registry %d", inTable, len(RetentionClasses))
	}
	for _, s := range list {
		if s.Days != s.Default {
			t.Errorf("%s: table %d days, registry default %d", s.Name, s.Days, s.Default)
		}
		if s.Default < s.Min || s.Default > s.Max {
			t.Errorf("%s: default %d outside %d..%d", s.Name, s.Default, s.Min, s.Max)
		}
		if retentionRuns[s.Name] == nil {
			t.Errorf("%s: no run", s.Name)
		}
		if s.LastRun != nil {
			t.Errorf("%s: ran before any run", s.Name)
		}
	}
}

func TestSetRetentionBounds(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	set := func(class string, days int) (int, error) {
		var old int
		err := store.InTx(ctx, pool, func(tx pgx.Tx) error {
			var err error
			old, err = SetRetention(ctx, tx, class, days)
			return err
		})
		return old, err
	}
	for _, c := range []struct {
		class string
		days  int
	}{{"audit_log", 179}, {"audit_log", 3651}, {"merge_decisions", 29}, {"observations", 0}, {"ingest_batches", 6}, {"nope", 30}} {
		if _, err := set(c.class, c.days); !errors.Is(err, ErrRetention) {
			t.Errorf("%s %d: want a bounds error, got %v", c.class, c.days, err)
		}
	}
	if old, err := set("audit_log", 400); err != nil || old != 365 {
		t.Fatalf("set audit_log 400: old %d, %v", old, err)
	}
	if old, err := set("audit_log", 180); err != nil || old != 400 {
		t.Fatalf("set audit_log 180: old %d, %v", old, err)
	}
	for in, want := range map[string]int{"30": 30, "30d": 30, "4w": 28, " 7D ": 7} {
		if got, err := ParsePeriod(in); err != nil || got != want {
			t.Errorf("ParsePeriod(%q) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0", "-3", "3y", "d", "1.5"} {
		if _, err := ParsePeriod(in); err == nil {
			t.Errorf("ParsePeriod(%q) accepted", in)
		}
	}
}

// The classes added by migration 0015: each prunes what is stale and keeps
// the current inventory.
func TestRetentionCoverage(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	ago := func(days int) time.Time { return now.AddDate(0, 0, -days) }
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	id := func(q string, args ...any) string {
		t.Helper()
		var s string
		if err := pool.QueryRow(ctx, q, args...).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, "select count(*) from "+q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	site := id("insert into sites (name) values ('s') returning id")
	col := id("insert into collectors (name, site_id, cert_fingerprint) values ('c', $1, '\\x01') returning id", site)
	col2 := id("insert into collectors (name, site_id, cert_fingerprint) values ('c2', $1, '\\x02') returning id", site)
	user := id("insert into users (subject) values ('local:a') returning id")
	dev := id("insert into devices (site_id, vendor) values ($1, 'Acme') returning id", site)
	peer := id("insert into devices (site_id) values ($1) returning id", site)

	// jobs: finished long ago go, running and recent stay
	exec(`insert into jobs (collector_id, kind, status, finished_at) values
		($1, 'nmap', 'succeeded', $2), ($1, 'nmap', 'failed', $2), ($1, 'nmap', 'succeeded', $3), ($1, 'nmap', 'running', null)`,
		col, ago(200), ago(1))
	// ingest batches
	exec(`insert into ingest_batches (batch_id, collector_id, received_at) values (gen_random_uuid(), $1, $2), (gen_random_uuid(), $1, $3)`,
		col, ago(31), ago(1))
	// attributes: per key, the current value (by rank) stays however old
	attr := `insert into attributes (device_id, key, source, collector_id, value, confidence, observed_at, trust) values ($1, $2, $3, $4, $5, 50, $6, $7)`
	exec(attr, dev, "vendor", "agent", col, "Acme", ago(400), 1)       // current (trust 1), stale: stays
	exec(attr, dev, "vendor", "nmap", col2, "Acme Corp", ago(300), 4)  // outvoted and stale: goes
	exec(attr, dev, "vendor", "arp", col2, "ACME", ago(1), 6)          // outvoted but fresh: stays
	exec(attr, dev, "location", "snmp", col, "Room 1", ago(400), 2)    // only value of its key: stays
	exec(attr, dev, "location", "import", col2, "Room 0", ago(500), 5) // superseded: goes
	// identifiers: the latest of each weak kind stays, strong ones stay
	ident := `insert into identifiers (device_id, kind, value, site_id, last_seen) values ($1, $2, $3, $4, $5)`
	exec(ident, dev, "ip", "10.0.0.1", site, ago(1))
	exec(ident, dev, "ip", "10.0.0.2", site, ago(200))
	exec(ident, dev, "ip", "10.0.0.3", site, ago(190))
	exec(ident, dev, "hostname", "old-name", site, ago(400))
	exec(ident, dev, "mac", "aa:bb:cc:dd:ee:ff", site, ago(900))
	exec(ident, peer, "ip", "10.0.0.9", site, ago(900)) // a device's only address stays
	// interfaces and links
	exec(`insert into interfaces (device_id, name, source, last_seen) values ($1, 'eth0', 'snmp', $2), ($1, 'eth1', 'snmp', $3)`, dev, ago(1), ago(181))
	a, b := dev, peer
	if b < a {
		a, b = b, a
	}
	exec(`insert into physical_links (site_id, a_device, a_interface, b_device, b_interface, kind, source, last_seen) values
		($1, $2, 'p1', $3, 'p1', 'lldp', 'lldp', $4), ($1, $2, 'p2', $3, 'p2', 'lldp', 'lldp', $5)`, site, a, b, ago(1), ago(181))
	// sessions, known browsers, tokens
	exec(`insert into sessions (id_hash, user_id, expires_at, revoked_at) values ('\x01', $1, $2, null), ('\x02', $1, $3, null),
		('\x03', $1, $4, $3)`, user, now.Add(time.Hour), ago(2), now.Add(time.Hour))
	exec(`insert into known_devices (id_hash, user_id, expires_at) values ('\x01', $1, $2), ('\x02', $1, $3)`, user, now.Add(time.Hour), ago(2))
	exec(`insert into enrolment_tokens (token_hash, site_id, created_by, expires_at) values ('\x01', $1, 'a', $2), ('\x02', $1, 'a', $3)`,
		site, ago(31), ago(1))
	// change expectations and maintenance windows: one-off ones after their end; weekly ones never
	exec(`insert into change_expectations (site_id, starts_at, ends_at, reason, created_by) values ($1, $2, $3, 'r', 'a'), ($1, $4, $5, 'r', 'a')`,
		site, ago(40), ago(31), ago(2), ago(1))
	exec(`insert into maintenance_windows (site_id, label, starts_at, ends_at, created_by) values ($1, 'old', $2, $3, 'a'), ($1, 'new', $4, $5, 'a')`,
		site, ago(40), ago(31), ago(2), ago(1))
	exec(`insert into maintenance_windows (site_id, label, days, start_minute, duration_minutes, time_zone, created_by, created_at)
		values ($1, 'weekly', 2, 60, 60, 'UTC', 'a', $2)`, site, ago(900))
	// merge decisions about a device that no longer exists go, whatever the action
	exec(`insert into merge_decisions (action, device_a, device_b, decided_by) values
		('split', $1, $2, 'local:a'), ('split', $1, gen_random_uuid(), 'local:a'), ('pin', gen_random_uuid(), $1, 'local:a')`, dev, peer)
	// a stale survivor takes the device merged into it along
	staleKeep := id("insert into devices (site_id, last_seen) values ($1, $2) returning id", site, ago(400))
	merged := id("insert into devices (site_id, last_seen, merged_into) values ($1, $2, $3) returning id", site, ago(1), staleKeep)
	// audit rows: pruning them leaves a trace
	exec(`insert into audit_log (at, actor, action) values ($1, 'a', 'x'), ($2, 'a', 'y')`, ago(366), ago(1))

	pruned, err := Retention(ctx, pool, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pruned: %v", pruned)
	checks := []struct {
		q    string
		want int
	}{
		{"jobs", 2},
		{"ingest_batches", 1},
		{"attributes", 3},
		{"attributes where key = 'vendor' and source = 'agent'", 1},
		{"attributes where key = 'location' and value = 'Room 1'", 1},
		{"identifiers where device_id = '" + dev + "'", 3}, // 10.0.0.1, old-name, the MAC
		{"identifiers where value in ('10.0.0.1', 'old-name', 'aa:bb:cc:dd:ee:ff', '10.0.0.9')", 4},
		{"interfaces", 1},
		{"physical_links", 1},
		{"sessions", 1},
		{"known_devices", 1},
		{"enrolment_tokens", 1},
		{"change_expectations", 1},
		{"maintenance_windows", 2},
		{"maintenance_windows where label = 'weekly'", 1},
		{"merge_decisions", 1},
		{"devices where id in ('" + staleKeep + "', '" + merged + "')", 0},
		{"audit_log where action = 'x'", 0},
		{"audit_log where action = 'y'", 1},
		{"audit_log where action = 'retention.audit_pruned' and actor = 'retention' and (detail->>'removed')::int = 1", 1},
	}
	for _, c := range checks {
		if got := count(c.q); got != c.want {
			t.Errorf("%s: %d, want %d", c.q, got, c.want)
		}
	}
	for class, want := range map[string]int64{
		"jobs": 2, "ingest_batches": 1, "stale_attributes": 2, "stale_identifiers": 2, "stale_interfaces": 1, "stale_links": 1,
		"sessions": 2, "known_devices": 1, "enrolment_tokens": 1, "change_expectations": 1, "maintenance_windows": 1,
		"merge_decisions": 2, "stale_devices": 2, "audit_log": 1,
	} {
		if pruned[class].Rows != want {
			t.Errorf("pruned[%s] = %d, want %d", class, pruned[class].Rows, want)
		}
	}
	// The device row still shows the current values; its search text lost
	// the pruned address.
	var vendor string
	var stillSearchable bool
	if err := pool.QueryRow(ctx, "select vendor, search @@ to_tsquery('simple', '10.0.0.2') from devices where id = $1", dev).
		Scan(&vendor, &stillSearchable); err != nil {
		t.Fatal(err)
	}
	if vendor != "Acme" || stillSearchable {
		t.Errorf("device after pruning: vendor %q, old address searchable %v", vendor, stillSearchable)
	}
	// Each class records its run.
	list, err := ListRetention(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list {
		if s.LastRun == nil || !s.LastRun.Equal(now) {
			t.Errorf("%s: last run %v", s.Name, s.LastRun)
		}
		if s.LastRemoved != pruned[s.Name].Rows {
			t.Errorf("%s: recorded %d, pruned %d", s.Name, s.LastRemoved, pruned[s.Name].Rows)
		}
	}
	// A second run finds nothing more.
	again, err := Retention(ctx, pool, now)
	if err != nil {
		t.Fatal(err)
	}
	for class, p := range again {
		if p.Rows != 0 {
			t.Errorf("second run: %s removed %d", class, p.Rows)
		}
	}
}

// Deletes run in batches: more rows than one batch all go.
func TestRetentionBatches(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := pool.Exec(ctx, `insert into audit_log (at, actor, action) select $1, 'a', 'x' from generate_series(1, $2)`,
		now.AddDate(-2, 0, 0), batchRows*2+7); err != nil {
		t.Fatal(err)
	}
	n, err := deleteBatched(ctx, pool, "audit_log", "ctid", "at < $1", now.AddDate(-1, 0, 0))
	if err != nil || n != batchRows*2+7 {
		t.Fatalf("deleted %d, %v", n, err)
	}
}

// The per-site walk goes past one batch of devices.
func TestRetentionWalksEveryDevice(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	old := time.Now().AddDate(-1, 0, 0)
	var site string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `with d as (insert into devices (site_id) select $1 from generate_series(1, $2) returning id)
		insert into attributes (device_id, key, source, value, observed_at, trust)
		select id, 'vendor', 'agent', 'A', $3::timestamptz, 1 from d union all select id, 'vendor', 'nmap', 'B', $3::timestamptz, 4 from d`,
		site, siteBatch*2+3, old); err != nil {
		t.Fatal(err)
	}
	n, err := retentionRuns["stale_attributes"](ctx, pool, time.Now().AddDate(0, 0, -180))
	if err != nil || n.Rows != siteBatch*2+3 {
		t.Fatalf("pruned %d, %v", n.Rows, err)
	}
	var left int
	if err := pool.QueryRow(ctx, "select count(*) from attributes where source = 'agent'").Scan(&left); err != nil || left != siteBatch*2+3 {
		t.Fatalf("current values left: %d %v", left, err)
	}
}
