package changes_test

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/changes"
	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/testdb"
)

func TestBackfill(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var site, zone, col string
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		must(pool.QueryRow(ctx, "select count(*) from "+q, args...).Scan(&n))
		return n
	}
	must(pool.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site))
	must(pool.QueryRow(ctx, "insert into zones (site_id, name, kind, cidrs) values ($1, 'cell', 'ot', '{192.168.10.0/24}') returning id", site).Scan(&zone))
	fp := make([]byte, 32)
	_, _ = rand.Read(fp)
	must(pool.QueryRow(ctx, "insert into collectors (name, site_id, zone_id, cert_fingerprint) values ('c', $1, $2, $3) returning id",
		site, zone, fp).Scan(&col))
	ing := ingest.New(pool, log)
	device := func(mac, ip string) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_SNMP, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
			Identifiers: []*scanitv1.Identifier{
				{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: mac},
				{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: ip},
			},
		}}}
	}
	if _, err := ing.IngestBatch(ctx, ingest.Collector{ID: col, SiteID: site, ZoneID: zone}, uuid.NewString(), "",
		[]*scanitv1.Observation{
			device("00:1b:1b:00:00:01", "192.168.10.1"), device("00:1b:1b:00:00:02", "192.168.10.2"),
			device("00:1b:1b:00:00:03", "192.168.10.3"),
		}); err != nil {
		t.Fatal(err)
	}
	// The state before migration 0011: events of two devices are missing
	// (the third was announced by ingest already), one device is older than
	// the window, the site is not backfilled, a user exists, the audit log
	// holds a passive_only change.
	must2 := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	must2(`delete from change_events where device_id in (select device_id from identifiers where value in ('00:1b:1b:00:00:01', '00:1b:1b:00:00:02'))`)
	must2(`update devices set first_seen = now() - interval '60 days' where id = (select device_id from identifiers where value = '00:1b:1b:00:00:02')`)
	must2("update sites set changes_backfilled_at = null where id = $1", site)
	must2("insert into users (subject, role) values ('local:bob', 'viewer')")
	must2(`insert into audit_log (actor, action, target, detail) values ('local:admin', 'UpsertZone', $1,
		'{"passive_only": false, "passive_only_before": true}')`, zone)

	res, err := changes.Backfill(ctx, pool, log, time.Now())
	must(err)
	if res.Sites != 1 || res.Events != 2 {
		t.Fatalf("backfill: %+v, want 1 site and 2 events (one device, one policy change)", res)
	}
	if count("change_events where kind = 'device.appeared' and backfilled and actor = 'backfill' and severity = 2") != 1 ||
		count("change_events where kind = 'device.appeared'") != 2 {
		t.Fatal("only the recent device without an event is backfilled, ranked like ingest would")
	}
	if count("change_events where kind = 'zone.policy_changed' and severity = 3 and old_value = 'true' and new_value = 'false' and backfilled") != 1 {
		t.Fatal("clearing passive_only is backfilled as critical")
	}
	var cursor, latest int64
	must(pool.QueryRow(ctx, "select seen_through from change_cursors c join users u on u.id = c.user_id where u.subject = 'local:bob'").Scan(&cursor))
	must(pool.QueryRow(ctx, "select max(id) from change_events where site_id = $1", site).Scan(&latest))
	if cursor != latest {
		t.Fatalf("cursor %d, want the newest event %d", cursor, latest)
	}
	// A second run does nothing.
	res, err = changes.Backfill(ctx, pool, log, time.Now())
	must(err)
	if res.Sites != 0 || count("change_events") != 3 {
		t.Fatalf("second run: %+v, %d events", res, count("change_events"))
	}
	// A site created now is born backfilled.
	must2("insert into sites (name) values ('later')")
	if count("sites where name = 'later' and changes_backfilled_at is null") != 0 {
		t.Fatal("a new site must not wait for a backfill that would move its cursors")
	}
}
