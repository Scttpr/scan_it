package ingest

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/testdb"
)

// env is a site with five zones; cell-a and cell-b reuse one address range.
type env struct {
	t     *testing.T
	pool  *pgxpool.Pool
	ing   *Ingester
	site  string
	zones map[string]string
	cols  map[string]Collector // one collector per zone
	now   time.Time
}

var testZones = map[string][]string{
	"office":  {"10.10.0.0/16"},
	"servers": {"10.20.0.0/24"},
	"dmz":     {"172.16.50.0/24"},
	"cell-a":  {"192.168.10.0/24"},
	"cell-b":  {"192.168.10.0/24"},
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pool := testdb.New(t)
	ctx := context.Background()
	e := &env{
		t: t, pool: pool, zones: map[string]string{}, cols: map[string]Collector{},
		now: time.Now().UTC().Truncate(time.Minute),
		ing: New(pool, slog.New(slog.NewTextHandler(io.Discard, nil))),
	}
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('test') returning id").Scan(&e.site); err != nil {
		t.Fatal(err)
	}
	for name, cidrs := range testZones {
		var id string
		// domains are kept in the test zones (collect_domains); the switch is
		// tested on its own (TestCollectDomainsSwitch)
		if err := pool.QueryRow(ctx, "insert into zones (site_id, name, cidrs, collect_domains, collect_access_accounts) values ($1, $2, $3::cidr[], true, true) returning id",
			e.site, name, cidrs).Scan(&id); err != nil {
			t.Fatal(err)
		}
		e.zones[name] = id
		fp := make([]byte, 32)
		_, _ = rand.Read(fp)
		c := Collector{SiteID: e.site, ZoneID: id, Agent: true}
		if err := pool.QueryRow(ctx, `insert into collectors (name, site_id, zone_id, cert_fingerprint)
			values ($1, $2, $3, $4) returning id`, "col-"+name, e.site, id, fp).Scan(&c.ID); err != nil {
			t.Fatal(err)
		}
		e.cols[name] = c
	}
	// a site-level collector (not bound to a zone, not an agent)
	fp := make([]byte, 32)
	_, _ = rand.Read(fp)
	c := Collector{SiteID: e.site}
	if err := pool.QueryRow(ctx, `insert into collectors (name, site_id, cert_fingerprint)
		values ('col-site', $1, $2) returning id`, e.site, fp).Scan(&c.ID); err != nil {
		t.Fatal(err)
	}
	e.cols["site"] = c
	return e
}

// push ingests observations from the collector of a zone and fails the test
// on any error or rejection.
func (e *env) push(zone string, obs ...*scanitv1.Observation) {
	e.t.Helper()
	res := e.pushRes(zone, obs...)
	if res.Rejected != 0 {
		e.t.Fatalf("rejected %d: %v", res.Rejected, res.Errors)
	}
}

func (e *env) pushRes(zone string, obs ...*scanitv1.Observation) *Result {
	e.t.Helper()
	res, err := e.ing.IngestBatch(context.Background(), e.cols[zone], uuid.NewString(), "", obs)
	if err != nil {
		e.t.Fatalf("ingest: %v", err)
	}
	return res
}

func (e *env) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), "select count(*) from "+query, args...).Scan(&n); err != nil {
		e.t.Fatalf("count %s: %v", query, err)
	}
	return n
}

func (e *env) str(query string, args ...any) string {
	e.t.Helper()
	var s *string
	if err := e.pool.QueryRow(context.Background(), query, args...).Scan(&s); err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
	if s == nil {
		return ""
	}
	return *s
}

// device returns the live device holding an identifier ("" when none).
func (e *env) device(kind, value string) string {
	e.t.Helper()
	var id *string
	err := e.pool.QueryRow(context.Background(), `select max(i.device_id::text) from identifiers i
		join devices d on d.id = i.device_id and d.merged_into is null
		where i.kind = $1 and i.value = $2 having count(distinct i.device_id) <= 1`, kind, value).Scan(&id)
	if err != nil {
		e.t.Fatalf("device(%s=%s): %v (identifier on several devices?)", kind, value, err)
	}
	if id == nil {
		return ""
	}
	return *id
}

func (e *env) deviceIn(zone, kind, value string) string {
	e.t.Helper()
	return e.str(`select device_id::text from identifiers where kind = $1 and value = $2 and zone_id = $3`,
		kind, value, e.zones[zone])
}

func (e *env) liveDevices() int { return e.count("devices where merged_into is null") }

// ---- observation builders

type idOpt = *scanitv1.Identifier

func mac(v string) idOpt {
	return &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: v}
}

func ip(v string) idOpt {
	return &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: v}
}

func host(v string) idOpt {
	return &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME, Value: v}
}

func serial(v string) idOpt {
	return &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, Value: v}
}

func agent(v string) idOpt {
	return &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID, Value: v}
}

func attr(k, v string, conf uint32) *scanitv1.Attribute {
	return &scanitv1.Attribute{Key: k, Value: v, Confidence: conf}
}

func dev(src scanitv1.Source, ids ...idOpt) *scanitv1.Observation {
	return &scanitv1.Observation{Source: src, Kind: &scanitv1.Observation_Device{
		Device: &scanitv1.DeviceSighting{Identifiers: ids},
	}}
}

func withAttrs(o *scanitv1.Observation, attrs ...*scanitv1.Attribute) *scanitv1.Observation {
	o.GetDevice().Attributes = append(o.GetDevice().Attributes, attrs...)
	return o
}

func at(o *scanitv1.Observation, t time.Time) *scanitv1.Observation {
	o.ObservedAt = timestamppb.New(t)
	return o
}

func inZone(o *scanitv1.Observation, zone string) *scanitv1.Observation {
	o.Zone = zone
	return o
}

func ep(ids ...idOpt) *scanitv1.Endpoint { return &scanitv1.Endpoint{Identifiers: ids} }

func link(a, b *scanitv1.Endpoint, kind scanitv1.LinkKind) *scanitv1.Observation {
	src := scanitv1.Source_SOURCE_LLDP
	if kind == scanitv1.LinkKind_LINK_KIND_MAC_TABLE {
		src = scanitv1.Source_SOURCE_MAC_TABLE
	}
	return &scanitv1.Observation{Source: src, Kind: &scanitv1.Observation_Link{
		Link: &scanitv1.LinkSighting{A: a, B: b, Kind: kind},
	}}
}

func (e *env) conv(src, dst string, port uint32, proto string, bucket time.Time, bytesOut uint64) *scanitv1.Observation {
	return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_FLOW, Kind: &scanitv1.Observation_Conversation{
		Conversation: &scanitv1.ConversationSighting{
			Src: ep(ip(src)), Dst: ep(ip(dst)), Transport: scanitv1.Transport_TRANSPORT_TCP, DstPort: port,
			AppProto: proto, BucketStart: timestamppb.New(bucket), BucketSeconds: 60,
			BytesOut: bytesOut, BytesIn: bytesOut * 2, Packets: 10, Flows: 1,
		},
	}}
}

const (
	nmap   = scanitv1.Source_SOURCE_NMAP
	arp    = scanitv1.Source_SOURCE_ARP
	snmp   = scanitv1.Source_SOURCE_SNMP
	agentS = scanitv1.Source_SOURCE_AGENT
)
