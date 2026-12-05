package ingest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

func decodedConv(o *scanitv1.Observation, decoded, sampled bool) *scanitv1.Observation {
	o.GetConversation().AppProtoDecoded, o.GetConversation().Sampled = decoded, sampled
	if decoded {
		o.Source = scanitv1.Source_SOURCE_ZEEK
	}
	return o
}

// A protocol decoded by the passive sensor replaces the port-based guess of
// flow export on the same edge: one edge, both sources, the decoded name.
func TestDecodedProtocolReplacesGuess(t *testing.T) {
	e := newEnv(t)
	at := e.now.Add(-10 * time.Minute)
	edge := func() (n int, proto string, decoded, sampled bool, sources []string) {
		t.Helper()
		if err := e.pool.QueryRow(context.Background(), `select count(*) over (), app_proto, app_proto_decoded, sampled, sources
			from conversations where dst_port = 102`).Scan(&n, &proto, &decoded, &sampled, &sources); err != nil {
			t.Fatal(err)
		}
		return
	}
	// flow export first (a guess, sampled), then the sensor
	e.push("cell-a", decodedConv(e.conv("192.168.10.20", "192.168.10.10", 102, "iso-tsap", at, 100), false, true))
	e.push("cell-a", decodedConv(e.conv("192.168.10.20", "192.168.10.10", 102, "s7comm", at.Add(time.Minute), 100), true, false))
	if n, proto, dec, smp, src := edge(); n != 1 || proto != "s7comm" || !dec || !smp || len(src) != 2 {
		t.Fatalf("want one decoded edge with both sources: n=%d proto=%s decoded=%v sampled=%v sources=%v", n, proto, dec, smp, src)
	}
	// a later guess, or another decoder's name, does not change it
	e.push("cell-a", decodedConv(e.conv("192.168.10.20", "192.168.10.10", 102, "iso-tsap", at.Add(2*time.Minute), 100), false, false))
	e.push("cell-a", decodedConv(e.conv("192.168.10.20", "192.168.10.10", 102, "cotp", at.Add(3*time.Minute), 100), true, false))
	if n, proto, dec, _, _ := edge(); n != 1 || proto != "s7comm" || !dec {
		t.Fatalf("the decoded name must stay: n=%d proto=%s decoded=%v", n, proto, dec)
	}
	if e.count("flow_stats where granularity = 60") != 4 {
		t.Fatal("every sighting's volume lands on the one edge")
	}

	// both in one batch, the guess after the decoded name
	e.push("cell-b",
		decodedConv(e.conv("192.168.10.21", "192.168.10.11", 502, "modbus", at, 1), true, false),
		decodedConv(e.conv("192.168.10.21", "192.168.10.11", 502, "mbap", at, 1), false, true))
	var proto string
	var dec, smp bool
	if err := e.pool.QueryRow(context.Background(), `select app_proto, app_proto_decoded, sampled from conversations
		where dst_port = 502`).Scan(&proto, &dec, &smp); err != nil {
		t.Fatal(err)
	}
	if proto != "modbus" || !dec || !smp || e.count("conversations where dst_port = 502") != 1 {
		t.Fatalf("one batch: %s decoded=%v sampled=%v", proto, dec, smp)
	}

	// a guess fills an empty name; a decoded flag without a name decodes nothing
	e.push("office", decodedConv(e.conv("10.10.1.1", "10.10.1.2", 9999, "", at, 1), true, false))
	e.push("office", e.conv("10.10.1.1", "10.10.1.2", 9999, "custom", at, 1))
	if got := e.str("select app_proto || '/' || app_proto_decoded::text from conversations where dst_port = 9999"); got != "custom/false" {
		t.Fatalf("guess on an unnamed edge: %s", got)
	}
}

// Merging two devices folds their edges; the decoded name wins there too.
func TestMergeFoldsDecodedEdge(t *testing.T) {
	e := newEnv(t)
	at := e.now.Add(-10 * time.Minute)
	e.push("office", dev(arp, mac("aa:00:00:00:30:01"), ip("10.10.3.1")), dev(arp, mac("aa:00:00:00:30:02"), ip("10.10.3.2")),
		dev(arp, mac("aa:00:00:00:30:03"), ip("10.10.3.3")))
	e.push("office", e.conv("10.10.3.1", "10.10.3.3", 80, "http", at, 10))
	e.push("office", decodedConv(e.conv("10.10.3.2", "10.10.3.3", 80, "websocket", at, 20), true, true))
	keep, gone := e.device("ip", "10.10.3.1"), e.device("ip", "10.10.3.2")
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := MergeDevices(ctx, tx, keep, gone, "test", "", nil); err != nil {
		t.Fatal(err)
	}
	var n int
	var proto string
	var dec, smp bool
	if err := tx.QueryRow(ctx, `select count(*) over (), app_proto, app_proto_decoded, sampled from conversations where dst_port = 80`).
		Scan(&n, &proto, &dec, &smp); err != nil {
		t.Fatal(err)
	}
	if n != 1 || proto != "websocket" || !dec || !smp {
		t.Fatalf("merged edge: n=%d %s decoded=%v sampled=%v", n, proto, dec, smp)
	}
}

// The passive OT sensor: attributes feed the display columns, a serial the
// device gives away is a strong identifier, ot.protocols is normalised, and
// a passive-only zone never blocks passive sightings.
func TestPassiveSensorSightings(t *testing.T) {
	e := newEnv(t)
	e.exec("update zones set passive_only = true where id = $1", e.zones["cell-a"])
	zeek := func(ids ...idOpt) *scanitv1.Observation { return dev(scanitv1.Source_SOURCE_ZEEK, ids...) }
	res := e.pushRes("cell-a", withAttrs(zeek(ip("192.168.10.10"), mac("00:1b:1b:00:40:10")),
		attr("vendor", "Siemens", 80), attr("order_number", "6ES7 315-2EH14-0AB0", 80), attr("firmware", "V3.2.17", 80),
		attr("serial", "S C-X4U123456", 85), attr("device_kind", "plc", 80), attr("ot.protocols", "S7COMM, modbus,s7comm", 80),
		attr("s7.module", "CPU 315-2 PN/DP", 80), attr("modbus.unit_ids", "1,2", 60)))
	if res.Rejected != 0 || res.Quarantined != 0 || res.Accepted != 1 {
		t.Fatalf("a passive sighting in a passive-only zone must be applied: %+v", res)
	}
	plc := e.device("mac", "00:1b:1b:00:40:10")
	got := e.str(`select vendor || '|' || model || '|' || firmware || '|' || kind || '|' || provisional::text from devices where id = $1`, plc)
	if got != "Siemens|6ES7 315-2EH14-0AB0|V3.2.17|plc|false" {
		t.Fatalf("display columns: %s", got)
	}
	if e.device("passive_serial", "S C-X4U123456") != plc || e.device("serial", "S C-X4U123456") != "" {
		t.Fatal("a serial decoded from traffic is a good identifier (passive_serial), not a strong one (F-40)")
	}
	if v := e.str("select value from attributes where device_id = $1 and key = 'ot.protocols'", plc); v != "modbus,s7comm" {
		t.Fatalf("ot.protocols not normalised: %q", v)
	}
	if e.count("attributes where device_id = $1 and key in ('s7.module', 'modbus.unit_ids', 'serial')", plc) != 3 {
		t.Fatal("per-protocol keys and the serial are kept as facts")
	}
	// a model from another source wins over the order number
	e.push("cell-a", withAttrs(zeek(mac("00:1b:1b:00:40:10")), attr("model", "S7-300", 90)))
	if m := e.str("select model from devices where id = $1", plc); m != "S7-300" {
		t.Fatalf("model: %s", m)
	}
	// F-40: a forged sensor serial can neither block nor override the serial
	// SNMP reports: the device takes the SNMP serial as its strong identifier
	// next to the decoded one, without a conflict.
	e.push("cell-a", dev(snmp, serial("REAL-SN-0001"), mac("00:1b:1b:00:40:10")))
	if e.device("serial", "REAL-SN-0001") != plc || e.liveDevices() != 1 || e.count("merge_candidates") != 0 {
		t.Fatalf("the SNMP serial must join the device (%d devices)", e.liveDevices())
	}
	// and a passive serial alone never merges two established devices
	e.push("cell-a", dev(snmp, mac("00:1b:1b:00:40:20"), ip("192.168.10.20")))
	e.push("cell-a", dev(scanitv1.Source_SOURCE_ZEEK, serial("S C-X4U123456"), mac("00:1b:1b:00:40:20")))
	if e.liveDevices() != 2 {
		t.Fatalf("a decoded serial merged two devices (%d left)", e.liveDevices())
	}
}

// F-01 queue: the sighting is kept, repeats about one target fold into one
// row, a collector cannot flood the queue, and a reviewer can apply or
// discard.
func TestQuarantineFoldCapApply(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	// two claims about the same foreign address with different MACs: one row
	e.pushRes("office", dev(arp, mac("aa:00:00:00:50:01"), ip("10.20.0.50")))
	h1 := e.str("select encode(content_hash, 'hex') from quarantined_sightings")
	res := e.pushRes("office", withAttrs(dev(arp, mac("aa:00:00:00:50:02"), ip("10.20.0.50")), attr("vendor", "Acme", 50)))
	if res.Quarantined != 1 || e.count("quarantined_sightings") != 1 ||
		e.count("quarantined_sightings where seen_count = 2 and target_zone_id = $1 and device_id is null and status = 'open'", e.zones["servers"]) != 1 {
		t.Fatal("claims about one target fold into one row")
	}
	h2 := e.str("select encode(content_hash, 'hex') from quarantined_sightings")
	if h1 == h2 || e.count("quarantined_sightings where observation->'device'->'identifiers' @> '[{\"value\": \"aa:00:00:00:50:02\"}]'") != 1 {
		t.Fatal("the row keeps the latest sighting, and its hash changes with the content")
	}
	// same content again: same hash
	e.pushRes("office", withAttrs(at(dev(arp, mac("aa:00:00:00:50:02"), ip("10.20.0.50")), e.now.Add(-time.Minute)), attr("vendor", "Acme", 50)))
	if e.str("select encode(content_hash, 'hex') from quarantined_sightings") != h2 {
		t.Fatal("a repeat with the same content keeps the hash (observed_at is not content)")
	}

	// flood guard
	var flood []*scanitv1.Observation
	for i := 0; i < MaxOpenQuarantinePerCollector+5; i++ {
		flood = append(flood, dev(arp, mac(fmt.Sprintf("aa:00:00:01:%02x:%02x", i/256, i%256)), ip(fmt.Sprintf("10.20.0.%d", i%200+1))))
	}
	for i := range flood { // spread over another zone's addresses: distinct targets
		flood[i].GetDevice().Identifiers[1].Value = fmt.Sprintf("10.20.%d.%d", 1+i/250, 1+i%250)
	}
	e.exec("update zones set cidrs = '{10.20.0.0/16}' where id = $1", e.zones["servers"])
	res = e.pushRes("office", flood...)
	if res.Quarantined != uint32(len(flood)) {
		t.Fatalf("quarantined %d of %d", res.Quarantined, len(flood))
	}
	if n := e.count("quarantined_sightings where collector_id = $1", e.cols["office"].ID); n != MaxOpenQuarantinePerCollector+1 {
		t.Fatalf("the queue of one collector must stay bounded: %d rows", n)
	}
	if e.count("quarantined_sightings where reason like '%too many%' and seen_count >= 5") != 1 {
		t.Fatal("the overflow folds into one row per zone")
	}

	// apply the first row: site-wide authority for that sighting only
	var id int64
	var payload []byte
	if err := e.pool.QueryRow(ctx, "select id, observation from quarantined_sightings where fingerprint is not null order by id limit 1").Scan(&id, &payload); err != nil {
		t.Fatal(err)
	}
	apply := func(col Collector, zone string, payload []byte) error {
		return pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) error {
			if err := LockSite(ctx, tx, e.site); err != nil {
				return err
			}
			return e.ing.ApplyQuarantined(ctx, tx, col, zone, payload)
		})
	}
	if err := apply(e.cols["office"], "office", payload); err != nil {
		t.Fatal(err)
	}
	d := e.device("mac", "aa:00:00:00:50:02")
	if d == "" || e.str("select zone_id::text from devices where id = $1", d) != e.zones["servers"] ||
		e.count("attributes where device_id = $1 and value = 'Acme' and collector_id = $2", d, e.cols["office"].ID) != 1 {
		t.Fatal("the applied sighting creates the device in its own zone, with the facts of the collector that sent it")
	}
	if e.count("observations where device_id = $1 and collector_id = $2", d, e.cols["office"].ID) != 1 {
		t.Fatal("the applied sighting is stored again as evidence of its collector")
	}
	// a stored sighting that does not validate any more is refused, not applied
	if err := apply(e.cols["office"], "office", []byte(`{"source":"SOURCE_ARP","device":{"identifiers":[{"kind":"IDENTIFIER_KIND_IP","value":"not an ip"}]}}`)); !IsRejection(err) {
		t.Fatalf("an invalid sighting must be rejected: %v", err)
	}
	if err := apply(e.cols["office"], "office", []byte(`{"source":"SOURCE_FLOW","conversation":{}}`)); !IsRejection(err) {
		t.Fatalf("only device sightings can be applied: %v", err)
	}

	// discarded rows stay discarded and only count repeats
	target := e.str(`select id::text from quarantined_sightings where observation->'device'->'identifiers' @> '[{"value": "10.20.1.1"}]'`)
	e.exec("update quarantined_sightings set status = 'discarded' where id = $1::bigint", target)
	before := e.str("select encode(content_hash, 'hex') || '/' || seen_count from quarantined_sightings where id = $1::bigint", target)
	e.pushRes("office", withAttrs(dev(arp, mac("aa:00:00:00:50:03"), ip("10.20.1.1")), attr("vendor", "Evil", 50)))
	after := e.str("select encode(content_hash, 'hex') || '/' || seen_count from quarantined_sightings where id = $1::bigint", target)
	if e.count("quarantined_sightings where id = $1::bigint and status = 'discarded'", target) != 1 ||
		after[:len(after)-2] != before[:len(before)-2] || after[len(after)-1:] != "2" {
		t.Fatalf("a discarded row must not reopen or take new content, only count: %s -> %s", before, after)
	}
	// an applied row is reopened by a new sighting about its target
	e.exec("update quarantined_sightings set status = 'applied' where id = $1::bigint", target)
	e.pushRes("office", withAttrs(dev(arp, mac("aa:00:00:00:50:04"), ip("10.20.1.1")), attr("vendor", "Again", 50)))
	if e.count("quarantined_sightings where id = $1::bigint and status = 'open' and seen_count = 1 and observation::text like '%Again%'", target) != 1 {
		t.Fatal("a new sighting about an applied target needs a new decision")
	}
	e.exec("update zones set cidrs = '{10.20.0.0/24}' where id = $1", e.zones["servers"])
}

func (e *env) exec(query string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(context.Background(), query, args...); err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
}
