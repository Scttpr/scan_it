package ingest

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// The change feed of phase 1 (docs/design/change-history.md): appearances,
// identity events, digests, device_history, idempotency.

func (e *env) events(kind string) int {
	e.t.Helper()
	return e.count("change_events where site_id = $1 and kind = $2", e.site, kind)
}

func (e *env) setZoneKind(zone, kind string) {
	e.t.Helper()
	if _, err := e.pool.Exec(context.Background(), "update zones set kind = $2 where id = $1", e.zones[zone], kind); err != nil {
		e.t.Fatal(err)
	}
}

func TestChangeDeviceAppeared(t *testing.T) {
	e := newEnv(t)
	e.setZoneKind("cell-a", "ot")
	e.push("cell-a", withAttrs(dev(snmp, mac("00:1b:1b:00:00:01"), ip("192.168.10.5")), attr("device_kind", "plc", 90)))
	plc := e.device("mac", "00:1b:1b:00:00:01")
	if e.count("change_events where kind = 'device.appeared' and device_id = $1 and severity = 2 and zone_id = $2 and new_value = 'plc'",
		plc, e.zones["cell-a"]) != 1 {
		t.Fatal("a new PLC in an OT zone is a warning-level device.appeared")
	}
	if e.count("device_history where device_id = $1 and valid_to is null and kind = 'plc'", plc) != 1 {
		t.Fatal("the device gets an open history row")
	}
	e.push("office", dev(arp, mac("aa:00:00:00:00:01"), ip("10.10.0.9")))
	if e.count("change_events where kind = 'device.appeared' and severity = 0 and zone_id = $1", e.zones["office"]) != 1 {
		t.Fatal("a new IT device is info level")
	}
	// Seen again: nothing new; a new attribute keeps the history current.
	before := e.count("change_events")
	e.push("cell-a", withAttrs(dev(snmp, mac("00:1b:1b:00:00:01")), attr("firmware", "V4.5", 90)))
	if e.count("change_events") != before {
		t.Fatal("a device seen again must not appear again (attribute events are phase 2)")
	}
	if e.count("device_history where device_id = $1", plc) != 2 ||
		e.count("device_history where device_id = $1 and valid_to is null and firmware = 'V4.5'", plc) != 1 ||
		e.count("device_history where device_id = $1 and valid_to is not null and firmware = ''", plc) != 1 {
		t.Fatal("a firmware change closes the open history row and opens a new one")
	}
}

func TestChangeResentBatchWritesNothing(t *testing.T) {
	e := newEnv(t)
	e.setZoneKind("dmz", "dmz")
	ctx := context.Background()
	e.push("dmz", dev(snmp, mac("00:1b:1b:00:00:07"), ip("172.16.50.7")))
	batch := uuid.NewString()
	obs := []*scanitv1.Observation{
		dev(arp, mac("aa:00:00:00:00:10"), ip("10.10.0.10")),
		e.conv("10.10.0.10", "8.8.8.8", 443, "https", e.now, 100),
		e.conv("10.10.0.10", "172.16.50.7", 443, "https", e.now, 100),
		link(ep(mac("aa:00:00:00:00:10")), ep(mac("aa:00:00:00:00:99")), scanitv1.LinkKind_LINK_KIND_LLDP),
	}
	if _, err := e.ing.IngestBatch(ctx, e.cols["office"], batch, "", obs); err != nil {
		t.Fatal(err)
	}
	n := e.count("change_events")
	if n == 0 {
		t.Fatal("the batch should have produced events")
	}
	res, err := e.ing.IngestBatch(ctx, e.cols["office"], batch, "", obs)
	if err != nil || !res.Duplicate {
		t.Fatalf("resend: %v %+v", err, res)
	}
	if e.count("change_events") != n {
		t.Fatal("a resent batch must not write events again")
	}
	// The same facts in a new batch: nothing is new.
	if _, err := e.ing.IngestBatch(ctx, e.cols["office"], uuid.NewString(), "", obs); err != nil {
		t.Fatal(err)
	}
	if e.count("change_events where kind = 'conversation.appeared'") != 1 || e.count("change_events where kind = 'link.appeared'") != 1 {
		e.dumpEvents()
		t.Fatal("conversations and links appear once")
	}
	var digests, count int
	if err := e.pool.QueryRow(ctx, "select count(*), coalesce(sum((detail->>'count')::int), 0) from change_events where kind = 'digest' and field = 'conversation.appeared'").
		Scan(&digests, &count); err != nil || digests != 1 || count != 1 {
		t.Fatalf("one digest counting the one IT-to-internet conversation: %d rows, count %d (%v)", digests, count, err)
	}
}

func TestChangeConversationVolumeControl(t *testing.T) {
	e := newEnv(t)
	e.setZoneKind("cell-a", "ot")
	e.setZoneKind("dmz", "dmz")
	e.push("cell-a", withAttrs(dev(snmp, mac("00:1b:1b:00:00:02"), ip("192.168.10.6")), attr("device_kind", "plc", 90)))
	e.push("office", dev(arp, mac("aa:00:00:00:00:20"), ip("10.10.0.20")))
	// IT to internet: digest-only, and the new endpoint with it.
	e.push("site", e.conv("10.10.0.20", "8.8.8.8", 443, "https", e.now, 100), e.conv("10.10.0.20", "1.1.1.1", 443, "https", e.now, 100))
	if e.events("conversation.appeared") != 0 || e.events("external.appeared") != 0 {
		t.Fatal("IT-to-internet conversations are digest-only")
	}
	firstDigest := e.str("select max(id)::text from change_events where kind = 'digest' and field = 'conversation.appeared'")
	// More in the same hour: the digest row is replaced with a new id and the sum.
	e.push("site", e.conv("10.10.0.20", "9.9.9.9", 443, "https", e.now, 100))
	if e.count("change_events where kind = 'digest' and field = 'conversation.appeared'") != 1 ||
		e.str("select (detail->>'count') from change_events where kind = 'digest' and field = 'conversation.appeared'") != "3" ||
		e.str("select max(id)::text from change_events where kind = 'digest' and field = 'conversation.appeared'") == firstDigest {
		t.Fatal("a digest that grows is replaced by a newer row with the sum")
	}
	if e.str("select (detail->>'count') from change_events where kind = 'digest' and field = 'external.appeared'") != "3" {
		t.Fatal("new endpoints of digested conversations are counted too")
	}
	// IT to an OT PLC with writes: materialised, critical.
	w := e.conv("10.10.0.20", "192.168.10.6", 502, "modbus", e.now, 100)
	w.GetConversation().WritesObserved = true
	e.push("cell-a", w)
	if e.count("change_events where kind = 'conversation.appeared' and severity = 3 and peer_device_id = $1",
		e.device("mac", "00:1b:1b:00:00:02")) != 1 {
		e.dumpEvents()
		t.Fatal("writes toward a PLC on a new conversation are critical")
	}
	// OT device to the internet: conversation and endpoint, critical.
	e.push("cell-a", e.conv("192.168.10.6", "203.0.113.9", 443, "https", e.now, 100))
	if e.count("change_events where kind = 'conversation.appeared' and severity = 3 and external_id is not null") != 1 ||
		e.count("change_events where kind = 'external.appeared' and severity = 3") != 1 {
		t.Fatal("a new internet peer of an OT device is critical, with its endpoint")
	}
	// The same endpoint from another device later: not a new endpoint.
	e.push("site", e.conv("10.10.0.20", "203.0.113.9", 80, "http", e.now, 100))
	if e.count("change_events where kind = 'external.appeared'") != 1 {
		t.Fatal("an endpoint appears once per site")
	}
}

func TestChangeIdentityEvents(t *testing.T) {
	e := newEnv(t)
	e.push("office", dev(arp, mac("aa:00:00:00:03:01"), ip("10.10.3.50")))
	first := e.device("mac", "aa:00:00:00:03:01")
	e.push("office", dev(arp, mac("aa:00:00:00:03:02"), ip("10.10.3.50")))
	second := e.device("mac", "aa:00:00:00:03:02")
	if e.count(`change_events e join merge_decisions m on m.id = (e.detail->>'decision_id')::bigint
		where e.kind = 'identity.moved' and e.device_id = $1 and e.peer_device_id = $2 and e.field = 'ip' and e.new_value = '10.10.3.50'
			and e.severity = 0 and m.action = 'move'`, second, first) != 1 {
		t.Fatal("a DHCP move is an info-level identity.moved pointing at its decision")
	}
	// Manual merge (as the admin API does it).
	ctx := context.Background()
	err := pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) error {
		if err := LockSite(ctx, tx, e.site); err != nil {
			return err
		}
		if err := MergeDevices(ctx, tx, first, second, "local:alice", "same box", nil); err != nil {
			return err
		}
		return RefreshDevices(ctx, tx, []string{first})
	})
	if err != nil {
		t.Fatal(err)
	}
	if e.count("change_events where kind = 'identity.merged' and device_id = $1 and peer_device_id = $2 and actor = 'local:alice' and severity = 1",
		first, second) != 1 {
		t.Fatal("a manual merge is a notice-level identity.merged by its author")
	}
	if e.count("device_history where device_id = $1 and valid_to is null and merged_into = $2", second, first) != 1 {
		t.Fatal("the absorbed device's history says where it went")
	}
	var decision int64
	if err := e.pool.QueryRow(ctx, "select id from merge_decisions where action = 'merge'").Scan(&decision); err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) error {
		_, _, err := UndoMerge(ctx, tx, decision, "local:alice", "wrong")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if e.events("identity.split") != 1 || e.events("device.appeared") != 2 {
		t.Fatal("undo is an identity.split; the restored device does not appear again")
	}
}

func TestChangePersonalHistory(t *testing.T) {
	e := newEnv(t)
	e.push("office", withAttrs(dev(agentS, agent("agent-1"), host("alice-laptop"), ip("10.10.0.30")), attr("device_kind", "workstation", 90)))
	laptop := e.device("agent_id", "agent-1")
	if e.count("device_history where device_id = $1 and valid_to is null and kind = 'workstation' and display_name is null and primary_ip is null", laptop) != 1 {
		t.Fatal("no name or address history of a personal device by default")
	}
	// A new address: the history row does not change (nothing it stores did).
	e.push("office", dev(agentS, agent("agent-1"), ip("10.10.0.31")))
	if e.count("device_history where device_id = $1", laptop) != 1 {
		t.Fatal("an address change of a personal device leaves no trace")
	}
	// The site opts in: names and addresses are recorded from now on.
	if _, err := e.pool.Exec(context.Background(), "update sites set track_personal_history = true where id = $1", e.site); err != nil {
		t.Fatal(err)
	}
	e.push("office", dev(agentS, agent("agent-1"), ip("10.10.0.31")))
	if e.count("device_history where device_id = $1 and valid_to is null and display_name = 'alice-laptop' and primary_ip is not null", laptop) != 1 {
		t.Fatal("with the opt-in the open row holds the name and address")
	}
}

func TestChangeHourlyCap(t *testing.T) {
	e := newEnv(t)
	e.setZoneKind("cell-a", "ot")
	e.push("cell-a", dev(snmp, mac("00:1b:1b:00:00:03"), ip("192.168.10.8")))
	// pretend the hour's budget is nearly used
	e.ing.mu.Lock()
	e.ing.events = map[string]*deviceBudget{e.site: {start: e.ing.Now(), created: 20000 - 1}}
	e.ing.mu.Unlock()
	e.push("cell-a", e.conv("10.10.0.40", "192.168.10.8", 502, "modbus", e.now, 1), e.conv("10.10.0.41", "192.168.10.8", 502, "modbus", e.now, 1))
	if e.events("conversation.appeared") != 1 ||
		e.str("select detail->>'count' from change_events where kind = 'digest' and field = 'conversation.appeared'") != "1" {
		e.dumpEvents()
		t.Fatal("over the hourly cap, events go into the digest")
	}
}

func (e *env) dumpEvents() {
	rows, _ := e.pool.Query(context.Background(), "select kind, severity, field, coalesce(new_value,''), detail::text, coalesce(device_id::text,''), coalesce(peer_device_id::text,''), coalesce(external_id::text,'') from change_events order by id")
	for rows.Next() {
		var k, f, nv, d, a, b, x string
		var s int16
		_ = rows.Scan(&k, &s, &f, &nv, &d, &a, &b, &x)
		e.t.Logf("%s sev=%d field=%s new=%s %s dev=%s peer=%s ext=%s", k, s, f, nv, d, a, b, x)
	}
}
