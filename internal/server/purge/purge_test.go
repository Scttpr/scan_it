package purge

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/testdb"
)

type env struct {
	t    *testing.T
	pool *pgxpool.Pool
	ing  *ingest.Ingester
	site string
	a, b ingest.Collector // a is purged, b stays
	now  time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := testdb.New(t)
	ctx := context.Background()
	e := &env{
		t: t, pool: pool, ing: ingest.New(pool, slog.New(slog.NewTextHandler(io.Discard, nil))),
		now: time.Now().UTC().Truncate(time.Hour).Add(-time.Hour),
	}
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('plant') returning id").Scan(&e.site); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "insert into zones (site_id, name, cidrs, collect_domains) values ($1, 'office', '{10.10.0.0/16}', true)", e.site); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*ingest.Collector{&e.a, &e.b} {
		fp := make([]byte, 32)
		_, _ = rand.Read(fp)
		c.SiteID = e.site
		name := "col-a"
		if c == &e.b {
			name = "col-b"
		}
		if err := pool.QueryRow(ctx, "insert into collectors (name, site_id, cert_fingerprint) values ($1, $2, $3) returning id",
			name, e.site, fp).Scan(&c.ID); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *env) push(col ingest.Collector, obs ...*scanitv1.Observation) {
	e.t.Helper()
	res, err := e.ing.IngestBatch(context.Background(), col, uuid.NewString(), "", obs)
	if err != nil {
		e.t.Fatalf("ingest: %v", err)
	}
	if res.Rejected != 0 {
		e.t.Fatalf("rejected: %v", res.Errors)
	}
}

func (e *env) count(q string, args ...any) int64 {
	e.t.Helper()
	var n int64
	if err := e.pool.QueryRow(context.Background(), "select count(*) from "+q, args...).Scan(&n); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
	return n
}

func (e *env) str(q string, args ...any) string {
	e.t.Helper()
	var s string
	if err := e.pool.QueryRow(context.Background(), q, args...).Scan(&s); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
	return s
}

func (e *env) device(mac string) string {
	e.t.Helper()
	var id string
	err := e.pool.QueryRow(context.Background(), `select coalesce(max(device_id::text), '') from identifiers where kind = 'mac' and value = $1`, mac).Scan(&id)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func idents(vals ...string) []*scanitv1.Identifier {
	out := make([]*scanitv1.Identifier, 0, len(vals))
	for i := 0; i+1 < len(vals); i += 2 {
		kind := map[string]scanitv1.IdentifierKind{
			"mac": scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, "ip": scanitv1.IdentifierKind_IDENTIFIER_KIND_IP,
			"host": scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME,
		}[vals[i]]
		out = append(out, &scanitv1.Identifier{Kind: kind, Value: vals[i+1]})
	}
	return out
}

func device(src scanitv1.Source, idents []*scanitv1.Identifier, attrs ...string) *scanitv1.Observation {
	d := &scanitv1.DeviceSighting{Identifiers: idents}
	for i := 0; i+1 < len(attrs); i += 2 {
		d.Attributes = append(d.Attributes, &scanitv1.Attribute{Key: attrs[i], Value: attrs[i+1], Confidence: 80})
	}
	return &scanitv1.Observation{Source: src, Kind: &scanitv1.Observation_Device{Device: d}}
}

func conv(src scanitv1.Source, from, to string, port uint32, bucket time.Time, bytes uint64) *scanitv1.Observation {
	return &scanitv1.Observation{Source: src, Kind: &scanitv1.Observation_Conversation{Conversation: &scanitv1.ConversationSighting{
		Src: &scanitv1.Endpoint{Identifiers: idents("ip", from)}, Dst: &scanitv1.Endpoint{Identifiers: idents("ip", to)},
		Transport: scanitv1.Transport_TRANSPORT_TCP, DstPort: port, BucketStart: timestamppb.New(bucket), BucketSeconds: 60,
		BytesOut: bytes, BytesIn: bytes, Packets: 1, Flows: 1,
	}}}
}

func lldp(a, b string) *scanitv1.Observation {
	return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_LLDP, Kind: &scanitv1.Observation_Link{Link: &scanitv1.LinkSighting{
		A: &scanitv1.Endpoint{Identifiers: idents("mac", a)}, B: &scanitv1.Endpoint{Identifiers: idents("mac", b)},
		Kind: scanitv1.LinkKind_LINK_KIND_LLDP,
	}}}
}

const (
	macShared = "aa:00:00:00:00:01" // reported by both collectors
	macOnlyA  = "aa:00:00:00:00:02" // reported by a only
	macPeer   = "aa:00:00:00:00:03" // reported by b only
)

// seed builds the scenario: a shared device, a device only a reports, a
// device only b reports, edges of each kind, an external endpoint only a
// talks to.
func (e *env) seed() {
	e.t.Helper()
	nmap, snmp := scanitv1.Source_SOURCE_NMAP, scanitv1.Source_SOURCE_SNMP
	zeek, flow := scanitv1.Source_SOURCE_ZEEK, scanitv1.Source_SOURCE_FLOW
	m1, m2 := e.now.Add(time.Minute), e.now.Add(2*time.Minute)
	e.push(e.a,
		device(snmp, idents("mac", macShared, "ip", "10.10.0.1", "host", "shared"), "vendor", "Acme", "model", "X1"),
		device(nmap, idents("mac", macOnlyA, "ip", "10.10.0.2", "host", "only-a"), "vendor", "Lonely"),
		device(nmap, idents("ip", "10.10.0.3")),
	)
	e.push(e.b,
		device(nmap, idents("mac", macShared, "ip", "10.10.0.1"), "vendor", "Acme", "model", "X0"),
		device(snmp, idents("mac", macPeer, "ip", "10.10.0.3", "host", "peer"), "vendor", "Other"),
	)
	e.push(e.a,
		conv(zeek, "10.10.0.2", "10.10.0.1", 22, m1, 1000), // only a
		conv(zeek, "10.10.0.1", "10.10.0.3", 443, m1, 500), // both, a's class wins
		conv(zeek, "10.10.0.1", "10.10.0.3", 443, m2, 70),  // both, a minute only a saw
		conv(zeek, "10.10.0.1", "203.0.113.9", 443, m1, 9), // only a, to the internet
		lldp(macShared, macOnlyA), lldp(macShared, macPeer),
	)
	e.push(e.b,
		conv(flow, "10.10.0.1", "10.10.0.3", 443, m1, 200),
		lldp(macShared, macPeer),
	)
}

func (e *env) revokeA() {
	e.t.Helper()
	if _, err := e.pool.Exec(context.Background(), "update collectors set revoked_at = now() where id = $1", e.a.ID); err != nil {
		e.t.Fatal(err)
	}
}

func TestPurgeCollector(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.seed()
	shared, onlyA, peer := e.device(macShared), e.device(macOnlyA), e.device(macPeer)
	if shared == "" || onlyA == "" || peer == "" {
		t.Fatal("setup: three devices expected")
	}
	if got := e.str("select model from devices where id = $1", shared); got != "X1" {
		t.Fatalf("setup: model %q (a's SNMP value should win)", got)
	}
	col := CollectorInfo{ID: e.a.ID, Name: "col-a", Site: e.site}
	if _, err := Collector(ctx, e.pool, col, true); !errors.Is(err, ErrNotRevoked) {
		t.Fatalf("a live collector: %v", err)
	}
	e.revokeA()
	if found, revoked, err := FindCollector(ctx, e.pool, "col-a", ""); err != nil || found.ID != e.a.ID || !revoked {
		t.Fatalf("find by name: %+v %v %v", found, revoked, err)
	}
	dry, err := Collector(ctx, e.pool, col, false)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := Collector(ctx, e.pool, col, false); again.Total() != dry.Total() || e.count("attributes where collector_id = $1", e.a.ID) == 0 {
		t.Fatal("a dry run changes nothing")
	}
	done, err := Collector(ctx, e.pool, col, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("dry run %v", dry)
	for _, class := range Classes {
		if dry[class] != done[class] {
			t.Errorf("%s: dry run %d, purge %d", class, dry[class], done[class])
		}
	}
	for class, want := range map[string]int64{
		"devices": 1, "conversations": 2, "conversations_kept": 1, "physical_links": 1, "physical_links_kept": 1,
		"external_endpoints": 1, "devices_kept": 2,
	} {
		if done[class] != want {
			t.Errorf("%s: %d, want %d", class, done[class], want)
		}
	}
	// nothing of a is left
	for _, q := range []string{
		"observations where collector_id = $1", "attributes where collector_id = $1", "services where collector_id = $1",
		"flow_stats_src where collector_id = $1", "conversations where $1 = any(collectors)", "physical_links where $1 = any(collectors)",
		"external_facts where collector_id = $1", "ingest_batches where collector_id = $1",
	} {
		if n := e.count(q, e.a.ID); n != 0 {
			t.Errorf("%s: %d left", q, n)
		}
	}
	if e.count("devices where id = $1", onlyA) != 0 || e.count("identifiers where value in ('only-a', '10.10.0.2')") != 0 {
		t.Error("the device only a reported is gone with its identifiers")
	}
	if e.count("external_endpoints") != 0 {
		t.Error("the external endpoint only a talked to is gone")
	}
	if e.count("collectors where id = $1", e.a.ID) != 1 {
		t.Error("the collector row stays (revoked)")
	}
	// the shared device: b's facts survive and are shown
	if got := e.str("select concat_ws('|', vendor, model) from devices where id = $1", shared); got != "Acme|X0" {
		t.Errorf("shared device derived again: %s", got)
	}
	if got := e.str("select string_agg(key || '=' || value, ',' order by key) from attributes where device_id = $1", shared); got != "model=X0,vendor=Acme" {
		t.Errorf("shared device facts: %s", got)
	}
	if got := e.str("select array_to_string(sources, ',') from devices where id = $1", shared); got != "flow,lldp,nmap,zeek" { // zeek stays: the shared conversation keeps its source names
		t.Errorf("shared device sources: %s", got)
	}
	// the shared conversation: b's volume now, the minute only a saw is gone
	var minutes, hourly int64
	if err := e.pool.QueryRow(ctx, `select (select coalesce(sum(bytes_out), 0) from flow_stats where granularity = 60 and conversation_id = c.id),
		(select coalesce(sum(bytes_out), 0) from flow_stats where granularity = 3600 and conversation_id = c.id)
		from conversations c where c.dst_port = 443 and c.dst_device is not null`).Scan(&minutes, &hourly); err != nil {
		t.Fatal(err)
	}
	if minutes != 200 || hourly != 200 {
		t.Errorf("shared conversation volumes: minutes %d, hourly %d, want 200 (b's report)", minutes, hourly)
	}
	if again, err := Collector(ctx, e.pool, col, false); err != nil || again.Total() != 0 {
		t.Errorf("after the purge a dry run finds %v (%v)", again, err)
	}
}

// The devices a collector reported keep everything the other collector
// sends while the purge runs.
func TestPurgeCollectorDuringIngest(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.seed()
	e.revokeA()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	errs := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			at := e.now.Add(time.Duration(10+i%40) * time.Minute)
			_, err := e.ing.IngestBatch(ctx, e.b, uuid.NewString(), "", []*scanitv1.Observation{
				device(scanitv1.Source_SOURCE_NMAP, idents("mac", macShared, "ip", "10.10.0.1"), "vendor", "Acme", "model", "X0"),
				conv(scanitv1.Source_SOURCE_FLOW, "10.10.0.1", "10.10.0.3", 443, at, 5),
				lldp(macShared, macPeer),
			})
			if err != nil {
				errs <- err
				return
			}
		}
	}()
	col := CollectorInfo{ID: e.a.ID, Name: "col-a", Site: e.site}
	_, err := Collector(ctx, e.pool, col, true)
	close(stop)
	wg.Wait()
	select {
	case err := <-errs:
		t.Fatalf("concurrent ingest: %v", err)
	default:
	}
	if err != nil {
		t.Fatal(err)
	}
	if n := e.count("attributes where collector_id = $1", e.a.ID) + e.count("observations where collector_id = $1", e.a.ID) +
		e.count("flow_stats_src where collector_id = $1", e.a.ID); n != 0 {
		t.Errorf("%d rows of a left", n)
	}
	shared := e.device(macShared)
	if shared == "" || e.count("attributes where device_id = $1 and collector_id = $2", shared, e.b.ID) != 2 {
		t.Error("b's facts on the shared device survive")
	}
	if e.count("conversations where dst_port = 443 and collectors = array[$1::uuid]", e.b.ID) != 1 {
		t.Error("the shared conversation stays with b alone")
	}
	if got := e.str("select model from devices where id = $1", shared); got != "X0" {
		t.Errorf("model %q", got)
	}
}

// Erasing a device removes it and everything that names it, and nothing
// else.
func TestPurgeDevice(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.seed()
	shared, onlyA, peer := e.device(macShared), e.device(macOnlyA), e.device(macPeer)
	// a merged-away record of it, a decision and a change event naming it
	ghost := e.str("insert into devices (site_id, merged_into) values ($1, $2) returning id::text", e.site, onlyA)
	if _, err := e.pool.Exec(ctx, `insert into merge_decisions (action, device_a, device_b, decided_by, detail)
		values ('merge', $1, $2, 'auto', '{"gone_name":"only-a"}')`, onlyA, ghost); err != nil {
		t.Fatal(err)
	}
	if _, err := Device(ctx, e.pool, ghost, false); !errors.Is(err, ErrMerged) {
		t.Fatalf("a merged record: %v", err)
	}
	if _, err := Device(ctx, e.pool, uuid.NewString(), false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
	dry, err := Device(ctx, e.pool, onlyA, false)
	if err != nil {
		t.Fatal(err)
	}
	done, err := Device(ctx, e.pool, onlyA, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("dry run %v", dry)
	for _, class := range Classes {
		if dry[class] != done[class] {
			t.Errorf("%s: dry run %d, purge %d", class, dry[class], done[class])
		}
	}
	if done["devices"] != 2 || done["conversations"] != 1 || done["merge_decisions"] != 1 || done["observations"] == 0 || done["device_history"] == 0 {
		t.Errorf("counts: %v", done)
	}
	for _, q := range []string{
		"devices where id in ($1, $2)", "observations where device_id = $1", "identifiers where device_id = $1",
		"change_events where device_id = $1 or peer_device_id = $1", "merge_decisions where device_a = $1 or device_b = $1",
		"device_history where device_id = $1", "physical_links where a_device = $1 or b_device = $1",
	} {
		args := []any{onlyA}
		if len(q) > 0 && q[len(q)-1] == ')' && q[:7] == "devices" {
			args = append(args, ghost)
		}
		if n := e.count(q, args...); n != 0 {
			t.Errorf("%s: %d left", q, n)
		}
	}
	if e.count("identifiers where value = 'only-a'") != 0 || e.count("observations where payload::text like '%only-a%'") != 0 {
		t.Error("its host name is gone from identifiers and from its raw evidence")
	}
	if e.count("devices where id in ($1, $2)", shared, peer) != 2 || e.count("conversations") != 2 {
		t.Error("other devices and their conversations stay")
	}
}
