package ingest

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/store"
)

func TestProvisionalThenUpgraded(t *testing.T) {
	e := newEnv(t)
	e.push("office", withAttrs(dev(nmap, ip("10.10.1.5"), host("PC-0005.")),
		attr("os_family", "Windows", 40), attr("vendor", "Dell", 30)))
	d := e.device("ip", "10.10.1.5")
	if d == "" || e.liveDevices() != 1 {
		t.Fatalf("want one device, got %d", e.liveDevices())
	}
	var name, os, zone, primaryIP string
	var provisional bool
	var sources []string
	if err := e.pool.QueryRow(context.Background(), `select display_name, os, zone_id::text, host(primary_ip), provisional, sources
		from devices where id = $1`, d).Scan(&name, &os, &zone, &primaryIP, &provisional, &sources); err != nil {
		t.Fatal(err)
	}
	if name != "pc-0005" || os != "Windows" || zone != e.zones["office"] || primaryIP != "10.10.1.5" || !provisional ||
		len(sources) != 1 || sources[0] != "nmap" {
		t.Fatalf("got name=%q os=%q zone=%q ip=%q provisional=%v sources=%v", name, os, zone, primaryIP, provisional, sources)
	}
	// ARP adds the MAC: same device, no longer provisional.
	e.push("office", dev(arp, mac("AA-BB-CC-00-00-05"), ip("10.10.1.5")))
	if got := e.device("mac", "aa:bb:cc:00:00:05"); got != d || e.liveDevices() != 1 {
		t.Fatalf("MAC went to %s, want %s (devices: %d)", got, d, e.liveDevices())
	}
	if e.count("devices where id = $1 and not provisional and primary_mac = 'aa:bb:cc:00:00:05'", d) != 1 {
		t.Fatal("device should be confirmed with its MAC")
	}
	if e.count("merge_decisions") != 0 {
		t.Fatal("an upgrade is not a merge")
	}
}

func TestZoneScopingOfWeakIdentifiers(t *testing.T) {
	e := newEnv(t)
	// The same address and host name in two OT cells are two devices.
	e.push("cell-a", dev(scanitv1.Source_SOURCE_ZEEK, ip("192.168.10.5"), host("plc-1")))
	e.push("cell-b", dev(scanitv1.Source_SOURCE_ZEEK, ip("192.168.10.5"), host("plc-1")))
	a, b := e.deviceIn("cell-a", "ip", "192.168.10.5"), e.deviceIn("cell-b", "ip", "192.168.10.5")
	if a == "" || b == "" || a == b || e.liveDevices() != 2 {
		t.Fatalf("want two devices, got a=%s b=%s n=%d", a, b, e.liveDevices())
	}
	if e.str("select zone_id::text from devices where id = $1", b) != e.zones["cell-b"] {
		t.Fatal("device zone must follow the zone it was seen in")
	}
	// Seen again from cell-a: still the cell-a device.
	e.push("cell-a", dev(scanitv1.Source_SOURCE_ZEEK, ip("192.168.10.5")))
	if e.liveDevices() != 2 {
		t.Fatal("repeat sighting created a device")
	}
	// A collector elsewhere reports an address that belongs to exactly one
	// zone: it is scoped to that zone, not to the observer's.
	e.push("dmz", dev(nmap, ip("10.20.0.9")))
	e.push("servers", dev(nmap, ip("10.20.0.9")))
	if e.liveDevices() != 3 || e.deviceIn("servers", "ip", "10.20.0.9") == "" {
		t.Fatalf("address should be scoped by CIDR; devices=%d", e.liveDevices())
	}
	// The observation may name its zone explicitly.
	// only when it has no zone of its own: a zone-bound collector cannot speak for another zone.
	e.push("site", inZone(dev(nmap, ip("192.168.10.77")), "cell-b"))
	if e.deviceIn("cell-b", "ip", "192.168.10.77") == "" {
		t.Fatal("explicit zone not honoured")
	}
	e.push("cell-b", inZone(dev(nmap, ip("192.168.10.77")), "CELL-B"))
	if res := e.pushRes("dmz", inZone(dev(nmap, ip("192.168.10.78")), "cell-b")); res.Rejected != 1 ||
		!strings.Contains(res.Errors[0], "may not report for zone") {
		t.Fatalf("a zone-bound collector reported for another zone: %+v", res)
	}
	if res := e.pushRes("site", dev(agentS, agent("A-1"))); res.Rejected != 1 || !strings.Contains(res.Errors[0], "agent collectors") {
		t.Fatalf("agent_id accepted from a non-agent collector: %+v", res)
	}
	// A MAC is site-wide: seen in both cells it is one device.
	e.push("cell-a", dev(arp, mac("00:1b:1b:00:00:01"), ip("192.168.10.99")))
	e.push("cell-b", dev(arp, mac("00:1b:1b:00:00:01"), ip("192.168.10.99")))
	if e.liveDevices() != 5 {
		t.Fatalf("MAC must not be zone scoped; devices=%d", e.liveDevices())
	}
}

func TestEstablishedDevicesAreQueuedThenMerged(t *testing.T) {
	e := newEnv(t)
	now := e.now
	// Device 1: known by serial and one NIC. Device 2: the other NIC with an IP.
	e.push("servers", withAttrs(dev(snmp, serial("SRV-0001"), mac("aa:00:00:00:00:01"), ip("10.20.0.9")), attr("vendor", "HPE", 80)))
	e.push("servers", withAttrs(dev(arp, mac("aa:00:00:00:00:02"), ip("10.20.0.10")), attr("vendor", "hp", 20),
		attr("location", "rack 4", 50)))
	one, two := e.device("serial", "SRV-0001"), e.device("mac", "aa:00:00:00:00:02")
	if one == two || e.liveDevices() != 2 {
		t.Fatal("setup: want two devices")
	}
	// Edges on the device that will disappear, one of them duplicated on the survivor.
	e.push("servers",
		dev(arp, mac("aa:00:00:00:00:09"), ip("10.20.0.99")),
		dev(arp, mac("aa:00:00:00:00:01"), ip("10.20.0.11")),
		e.conv("10.20.0.10", "10.20.0.99", 443, "https", now.Add(-time.Minute), 100),
		e.conv("10.20.0.11", "10.20.0.99", 443, "https", now.Add(-time.Minute), 1000),
		e.conv("10.20.0.10", "10.20.0.11", 22, "ssh", now.Add(-time.Minute), 5),
		link(ep(mac("aa:00:00:00:00:02")), ep(mac("aa:00:00:00:00:09")), scanitv1.LinkKind_LINK_KIND_MAC_TABLE),
	)
	if e.count("conversations") != 3 {
		t.Fatalf("setup: want 3 conversations, got %d", e.count("conversations"))
	}
	// The agent reports both NICs: the two devices are one.
	e.push("servers", &scanitv1.Observation{Source: snmp, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
		Identifiers: []*scanitv1.Identifier{serial("SRV-0001")},
		Interfaces: []*scanitv1.InterfaceSighting{
			{Name: "eth0", Mac: "aa:00:00:00:00:01", Ips: []string{"10.20.0.11/24"}},
			{Name: "eth1", Mac: "aa:00:00:00:00:02", Ips: []string{"10.20.0.10/24", "fe80::1/64"}},
			{Name: "docker0", Mac: "02:42:ac:11:00:01", Ips: []string{"172.17.0.1/16"}},
		},
	}}})
	// Both are established devices: one sighting must not fold them.
	if e.liveDevices() != 3 || e.count("merge_decisions") != 0 {
		t.Fatalf("established devices were merged on a single sighting; devices=%d", e.liveDevices())
	}
	if e.count("merge_candidates where status = 'open' and reason = 'shared_anchor_identifier'") != 1 {
		t.Fatal("the pair should be queued for review")
	}
	// A human accepts the candidate.
	err := store.InTx(context.Background(), e.pool, func(tx pgx.Tx) error {
		if err := MergeDevices(context.Background(), tx, one, two, "local:op", "review", nil); err != nil {
			return err
		}
		return RefreshDevices(context.Background(), tx, []string{one})
	})
	if err != nil {
		t.Fatal(err)
	}
	if e.liveDevices() != 2 || e.count("merge_candidates where status = 'merged'") != 1 {
		t.Fatalf("want 2 live devices after merge, got %d", e.liveDevices())
	}
	keep := e.device("serial", "SRV-0001")
	if e.device("mac", "aa:00:00:00:00:02") != keep || e.device("ip", "10.20.0.10") != keep {
		t.Fatal("identifiers did not move to the survivor")
	}
	gone := two
	if keep == two {
		gone = one
	}
	if e.str("select merged_into::text from devices where id = $1", gone) != keep {
		t.Fatal("merged row must be kept with merged_into set")
	}
	if e.count("merge_decisions where action = 'merge' and decided_by = 'local:op' and device_a = $1 and device_b = $2", keep, gone) != 1 {
		t.Fatal("merge decision not recorded")
	}
	if e.count("attributes where device_id = $1", gone) != 0 || e.count("attributes where device_id = $1 and key = 'location'", keep) != 1 {
		t.Fatal("attributes did not move")
	}
	if e.str("select vendor from devices where id = $1", keep) != "HPE" {
		t.Fatal("best-confidence vendor must win after merge")
	}
	// conversations: .10->.99 and .11->.99 fold into one edge with summed
	// volume; .10->.11 became a self-conversation and is gone.
	if n := e.count("conversations"); n != 1 {
		t.Fatalf("want 1 conversation after merge, got %d", n)
	}
	if got := e.str("select sum(bytes_out)::text from flow_stats where granularity = 60"); got != "1100" {
		t.Fatalf("folded volume = %s, want 1100", got)
	}
	if e.count("flow_stats f where not exists (select 1 from conversations c where c.id = f.conversation_id)") != 0 {
		t.Fatal("orphan flow buckets left behind")
	}
	if e.count("physical_links where a_device = $1 or b_device = $1", keep) != 1 || e.count("physical_links") != 1 {
		t.Fatal("link did not move to the survivor")
	}
	if e.count("identifiers where value like '172.17.%' or value = '02:42:ac:11:00:01' or value like 'fe80%'") != 0 {
		t.Fatal("virtual interface or link-local address became an identifier")
	}
	if e.count("observations where device_id = $1", gone) != 0 {
		t.Fatal("observations still point to the merged device")
	}
}

func TestWeakConflictsAreNotMerged(t *testing.T) {
	e := newEnv(t)
	// Two machines (two MACs) claim the same host name.
	e.push("office", dev(arp, mac("aa:00:00:00:01:01"), host("laptop-7"), ip("10.10.1.71")))
	e.push("office", dev(arp, mac("aa:00:00:00:01:02"), host("laptop-7"), ip("10.10.1.72")))
	a, b := e.device("mac", "aa:00:00:00:01:01"), e.device("mac", "aa:00:00:00:01:02")
	if a == b || e.liveDevices() != 2 || e.count("merge_decisions") != 0 {
		t.Fatal("devices sharing only a host name must not be merged")
	}
	if e.count("merge_candidates where status = 'open' and reason = 'shared_hostname'") != 1 {
		t.Fatal("conflict should be queued for review")
	}
	if e.device("hostname", "laptop-7") != a {
		t.Fatal("host name must stay with its first owner")
	}
	// Seen again: the candidate is counted, not duplicated.
	e.push("office", dev(arp, mac("aa:00:00:00:01:02"), host("laptop-7"), ip("10.10.1.72")))
	if e.count("merge_candidates") != 1 || e.count("merge_candidates where seen_count = 2") != 1 {
		t.Fatal("candidate should be deduplicated")
	}

	// A sighting with weak identifiers only, pointing at two devices.
	e.push("office", dev(arp, mac("aa:00:00:00:02:01"), ip("10.10.2.1")))
	e.push("office", dev(arp, mac("aa:00:00:00:02:02"), host("printer-2"), ip("10.10.2.2")))
	e.push("office", dev(nmap, ip("10.10.2.1"), host("printer-2")))
	if e.liveDevices() != 4 || e.count("merge_decisions") != 0 {
		t.Fatalf("weak-only sighting must not merge or create; devices=%d", e.liveDevices())
	}
	if e.count("merge_candidates where reason = 'weak_identifiers_point_to_two_devices'") != 1 {
		t.Fatal("weak conflict should be queued")
	}
	if e.device("ip", "10.10.2.1") != e.device("mac", "aa:00:00:00:02:01") {
		t.Fatal("a weak-only sighting must not move identifiers")
	}
}

func TestDHCPChurn(t *testing.T) {
	e := newEnv(t)
	e.push("office", dev(arp, mac("aa:00:00:00:03:01"), ip("10.10.3.50")))
	first := e.device("mac", "aa:00:00:00:03:01")
	// The lease moves to a machine never seen before.
	e.push("office", dev(arp, mac("aa:00:00:00:03:02"), ip("10.10.3.50")))
	second := e.device("mac", "aa:00:00:00:03:02")
	if second == first || e.liveDevices() != 2 {
		t.Fatal("a new MAC on a known address is a new device")
	}
	if e.device("ip", "10.10.3.50") != second {
		t.Fatal("the address must move to its new holder")
	}
	if e.count("merge_decisions where action <> 'move'") != 0 || e.count("devices where merged_into is not null") != 0 {
		t.Fatal("churn must never merge")
	}
	if e.str("select coalesce(host(primary_ip), '') from devices where id = $1", first) != "" {
		t.Fatal("the old holder must lose its primary address")
	}
	// The first machine gets another lease; then takes back the first one
	// (both MACs are known devices now).
	e.push("office", dev(arp, mac("aa:00:00:00:03:01"), ip("10.10.3.51")))
	e.push("office", dev(arp, mac("aa:00:00:00:03:01"), ip("10.10.3.50")))
	if e.device("ip", "10.10.3.50") != first || e.device("ip", "10.10.3.51") != first {
		t.Fatal("address should have moved back")
	}
	if e.liveDevices() != 2 || e.count("merge_decisions where action <> 'move'") != 0 {
		t.Fatalf("churn between known devices must not merge; devices=%d", e.liveDevices())
	}
	// F-11: every move of an address is recorded, with both devices
	if e.count("merge_decisions where action = 'move' and decided_by = 'auto' and detail->>'value' = '10.10.3.50'") != 2 ||
		e.count("merge_decisions where action = 'move' and device_a = $1 and device_b = $2", second, first) != 1 {
		t.Fatal("identifier moves must be recorded in merge_decisions")
	}
	if e.count("identifiers where device_id = $1", second) != 1 {
		t.Fatal("second device keeps only its MAC")
	}
}

func TestUnusableIdentifiersNeverMatch(t *testing.T) {
	e := newEnv(t)
	junk := []idOpt{
		mac("ff:ff:ff:ff:ff:ff"), mac("00:00:00:00:00:00"), mac("01:00:5e:00:00:fb"), mac("33:33:00:00:00:01"),
		ip("0.0.0.0"), ip("169.254.10.10"), ip("fe80::1"), ip("224.0.0.1"), ip("::"), ip("255.255.255.255"),
		host("localhost"), serial("To Be Filled By O.E.M."),
	}
	e.push("office", dev(arp, append([]idOpt{mac("aa:00:00:00:04:01"), ip("10.10.4.1")}, junk...)...))
	e.push("office", dev(arp, append([]idOpt{mac("aa:00:00:00:04:02"), ip("10.10.4.2")}, junk...)...))
	if e.liveDevices() != 2 || e.count("merge_decisions") != 0 || e.count("merge_candidates") != 0 {
		t.Fatalf("junk identifiers linked two devices; devices=%d", e.liveDevices())
	}
	if n := e.count("identifiers"); n != 4 {
		t.Fatalf("want only the two real MACs and addresses stored, got %d identifiers", n)
	}
	// A sighting with nothing usable is rejected, not turned into a device.
	res := e.pushRes("office", dev(arp, junk...))
	if res.Rejected != 1 || res.Accepted != 0 || !strings.Contains(res.Errors[0], "no usable identifier") {
		t.Fatalf("want rejection, got %+v", res)
	}
	// So is a link to the broadcast address.
	res = e.pushRes("office", link(ep(mac("aa:00:00:00:04:01")), ep(mac("ff:ff:ff:ff:ff:ff")), scanitv1.LinkKind_LINK_KIND_MAC_TABLE))
	if res.Rejected != 1 || e.count("physical_links") != 0 {
		t.Fatalf("link to broadcast accepted: %+v", res)
	}
	if e.liveDevices() != 2 {
		t.Fatal("rejected observations created devices")
	}
}

func TestProvisionalDeviceIsAbsorbed(t *testing.T) {
	e := newEnv(t)
	// A flow reveals an address; a switch reveals a MAC; ARP ties them.
	e.push("servers", e.conv("10.20.0.30", "10.20.0.31", 502, "modbus", e.now.Add(-time.Minute), 10))
	e.push("servers", link(ep(mac("aa:00:00:00:05:99"), host("sw-1")), ep(mac("aa:00:00:00:05:30")), scanitv1.LinkKind_LINK_KIND_MAC_TABLE))
	if e.liveDevices() != 4 {
		t.Fatalf("setup: want 4 devices, got %d", e.liveDevices())
	}
	e.push("servers", dev(arp, mac("aa:00:00:00:05:30"), ip("10.20.0.30")))
	d := e.device("mac", "aa:00:00:00:05:30")
	if e.liveDevices() != 3 || e.device("ip", "10.20.0.30") != d {
		t.Fatalf("provisional device should be absorbed; devices=%d", e.liveDevices())
	}
	if e.count("conversations where src_device = $1", d) != 1 || e.count("physical_links where a_device = $1 or b_device = $1", d) != 1 {
		t.Fatal("edges of the absorbed device must follow")
	}
	if e.count("merge_decisions where decided_by = 'auto' and reason = 'absorb_provisional'") != 1 {
		t.Fatal("absorption must be recorded")
	}
}

func TestContradictingSerialsBlockAutoMerge(t *testing.T) {
	e := newEnv(t)
	e.push("servers", dev(snmp, serial("AAA-111"), mac("aa:00:00:00:06:01"), ip("10.20.0.61")))
	e.push("servers", dev(snmp, serial("BBB-222"), mac("aa:00:00:00:06:02"), ip("10.20.0.62")))
	// One sighting ties serial AAA-111 to the MAC of the other machine.
	e.push("servers", dev(snmp, serial("AAA-111"), mac("aa:00:00:00:06:02")))
	if e.liveDevices() != 2 || e.count("merge_decisions") != 0 {
		t.Fatal("devices with different serial numbers must not be merged automatically")
	}
	if e.count("merge_candidates where reason = 'conflicting_strong_identifiers'") != 1 {
		t.Fatal("conflict should be queued for review")
	}
}

func TestSplitDecisionBlocksAutoMerge(t *testing.T) {
	e := newEnv(t)
	e.push("servers", dev(arp, mac("aa:00:00:00:07:01"), ip("10.20.0.71")))
	e.push("servers", dev(arp, mac("aa:00:00:00:07:02"), ip("10.20.0.72")))
	a, b := e.device("mac", "aa:00:00:00:07:01"), e.device("mac", "aa:00:00:00:07:02")
	if _, err := e.pool.Exec(context.Background(), `insert into merge_decisions (action, device_a, device_b, decided_by)
		values ('split', $1, $2, 'local:admin')`, a, b); err != nil {
		t.Fatal(err)
	}
	e.push("servers", dev(snmp, mac("aa:00:00:00:07:01"), mac("aa:00:00:00:07:02")))
	if e.liveDevices() != 2 || e.count("merge_candidates") != 0 {
		t.Fatal("a human split must not be undone or re-queued by the next sighting")
	}
}

func TestAttributeProvenanceAndFacts(t *testing.T) {
	e := newEnv(t)
	old := e.now.Add(-48 * time.Hour)
	// the agent reports first (F-41: it binds to a brand-new device only)
	e.push("servers",
		withAttrs(dev(agentS, agent("AGENT-40"), mac("aa:00:00:00:08:01"), ip("10.20.0.40")),
			attr("os", "Debian 13", 95), attr("device_kind", "DEVICE_KIND_HYPERVISOR", 90), attr("device_kind", "toaster", 100),
			attr("model", "PowerEdge R750\x00\x07", 90)),
		at(withAttrs(dev(nmap, ip("10.20.0.40"), mac("aa:00:00:00:08:01")),
			attr("os", "Linux 2.6.x", 40), attr("device_kind", "server", 30), attr("vendor", "Dell", 0)), old),
	)
	d := e.device("agent_id", "agent-40")
	var os, kind, model, vendor string
	if err := e.pool.QueryRow(context.Background(), "select os, kind, model, vendor from devices where id = $1", d).
		Scan(&os, &kind, &model, &vendor); err != nil {
		t.Fatal(err)
	}
	if os != "Debian 13" || kind != "hypervisor" || model != "PowerEdge R750" || vendor != "Dell" {
		t.Fatalf("got os=%q kind=%q model=%q vendor=%q", os, kind, model, vendor)
	}
	if e.count("attributes where device_id = $1 and key = 'os'", d) != 2 {
		t.Fatal("conflicting values from two sources must coexist")
	}
	if e.count("attributes where device_id = $1 and key = 'vendor' and confidence = 50", d) != 1 {
		t.Fatal("unset confidence should default to 50")
	}
	// An older observation from the same source does not overwrite a newer one.
	e.push("servers", withAttrs(dev(nmap, ip("10.20.0.40")), attr("os", "Linux 6.x", 45)))
	e.push("servers", at(withAttrs(dev(nmap, ip("10.20.0.40")), attr("os", "stale", 45)), old))
	if e.str("select value from attributes where device_id = $1 and key = 'os' and source = 'nmap'", d) != "Linux 6.x" {
		t.Fatal("older observation overwrote a newer fact")
	}

	sighting := &scanitv1.DeviceSighting{
		Identifiers: []*scanitv1.Identifier{agent("AGENT-40")},
		Services: []*scanitv1.ServiceSighting{
			{Ip: "10.20.0.40", Transport: scanitv1.Transport_TRANSPORT_TCP, Port: 22, Name: "SSH", Product: "OpenSSH", Version: "9.9"},
			{Transport: scanitv1.Transport_TRANSPORT_UDP, Port: 161},
		},
		Software: []*scanitv1.SoftwareSighting{
			{Vendor: "  PostgreSQL Global ", Product: " PostgreSQL ", Version: "18.1"},
			{Vendor: "x", Product: ""},
		},
		Processes: []*scanitv1.ProcessSighting{
			{Name: "postgres", Path: "/usr/bin/postgres", User: "postgres", Listening: []*scanitv1.ListeningSocket{
				{Ip: "0.0.0.0", Transport: scanitv1.Transport_TRANSPORT_TCP, Port: 5432},
			}},
		},
	}
	obs := &scanitv1.Observation{Source: agentS, Kind: &scanitv1.Observation_Device{Device: sighting}}
	e.push("servers", obs)
	e.push("servers", obs) // upserts, not duplicates
	if e.count("services where device_id = $1", d) != 2 || e.count("software where device_id = $1", d) != 1 ||
		e.count("processes where device_id = $1", d) != 1 {
		t.Fatal("services, software or processes not upserted once")
	}
	if e.count("software where vendor = 'postgresql global' and product = 'postgresql' and version = '18.1'") != 1 {
		t.Fatal("software vendor/product must be lower-case and trimmed")
	}
	if e.count("services where name = 'ssh' and ip = '10.20.0.40' and port = 22") != 1 {
		t.Fatal("service not stored as expected")
	}
	if e.count("processes where username <> ''") != 0 || e.count("observations where payload::text like '%\"user\"%'") != 0 {
		t.Fatal("account names must be dropped unless the zone opted in, in the inventory and in the stored evidence")
	}
	if _, err := e.pool.Exec(context.Background(), "update zones set collect_usernames = true where id = $1", e.zones["servers"]); err != nil {
		t.Fatal(err)
	}
	sighting.Processes[0].User = "postgres" // the earlier pushes scrubbed the message in place
	e.push("servers", obs)
	if e.count("processes where username = 'postgres'") != 1 {
		t.Fatal("account name should be kept once the zone opted in")
	}
	if e.count("observations where kind = 'device' and device_id = $1", d) < 5 {
		t.Fatal("raw observations must be stored with the resolved device")
	}
}

func TestLinks(t *testing.T) {
	e := newEnv(t)
	swA := ep(mac("aa:00:00:00:09:01"), host("sw-core"))
	swA.InterfaceName = "Gi1/0/1"
	swB := ep(mac("aa:00:00:00:09:02"), host("sw-access-1"))
	swB.InterfaceName = "Gi0/24"
	e.push("servers", link(swA, swB, scanitv1.LinkKind_LINK_KIND_LLDP))
	e.push("servers", link(swB, swA, scanitv1.LinkKind_LINK_KIND_LLDP)) // seen from the other side
	if e.count("physical_links") != 1 || e.count("physical_links where a_device < b_device and kind = 'lldp'") != 1 {
		t.Fatalf("want one canonical link row, got %d", e.count("physical_links"))
	}
	a := e.device("hostname", "sw-core")
	var ifName string
	if err := e.pool.QueryRow(context.Background(), `select case when a_device = $1 then a_interface else b_interface end
		from physical_links`, a).Scan(&ifName); err != nil || ifName != "Gi1/0/1" {
		t.Fatalf("interface names must follow their device through the swap: %q %v", ifName, err)
	}
	// A MAC-table sighting of the same pair does not downgrade the LLDP link.
	e.push("servers", link(swA, swB, scanitv1.LinkKind_LINK_KIND_MAC_TABLE))
	if e.count("physical_links where kind = 'lldp'") != 1 {
		t.Fatal("LLDP link was downgraded")
	}
	// Unknown end device behind an access port: created from its MAC.
	port := ep(mac("aa:00:00:00:09:02"))
	port.InterfaceName = "Gi0/3"
	e.push("servers", link(port, ep(mac("aa:00:00:00:09:77")), scanitv1.LinkKind_LINK_KIND_MAC_TABLE))
	end := e.device("mac", "aa:00:00:00:09:77")
	// F-19: its zone is only claimed (no address): provisional until the
	// collector with authority over its zone places it by an address.
	if end == "" || e.count("devices where id = $1 and provisional and not zone_authoritative", end) != 1 {
		t.Fatal("end device should exist, provisional while its zone is only claimed")
	}
	e.push("servers", dev(arp, mac("aa:00:00:00:09:77"), ip("10.20.0.77")))
	if e.device("mac", "aa:00:00:00:09:77") != end || e.count("devices where id = $1 and not provisional and zone_authoritative", end) != 1 {
		t.Fatal("an address in the collector's zone confirms the device")
	}
	// Known only by name: provisional.
	e.push("servers", link(swA, ep(host("ap-lobby")), scanitv1.LinkKind_LINK_KIND_LLDP))
	if e.count("devices where display_name = 'ap-lobby' and provisional") != 1 {
		t.Fatal("neighbour known by name only should be provisional")
	}
	res := e.pushRes("servers", link(swA, swA, scanitv1.LinkKind_LINK_KIND_LLDP))
	if res.Rejected != 1 {
		t.Fatal("self link must be rejected")
	}
	if e.count("physical_links") != 3 {
		t.Fatalf("want 3 links, got %d", e.count("physical_links"))
	}
}

func TestConversations(t *testing.T) {
	e := newEnv(t)
	now := e.now
	b1, b2 := now.Add(-10*time.Minute), now.Add(-9*time.Minute)
	e.push("office", dev(arp, mac("aa:00:00:00:0a:01"), ip("10.10.5.1")))
	ws := e.device("mac", "aa:00:00:00:0a:01")

	// internal, twice in the same bucket and once in the next
	e.push("office",
		e.conv("10.10.5.1", "10.20.0.5", 445, "smb", b1, 100),
		e.conv("10.10.5.1", "10.20.0.5", 445, "smb", b1.Add(20*time.Second), 50),
		e.conv("10.10.5.1", "10.20.0.5", 445, "smb", b2, 7),
	)
	e.push("office", e.conv("10.10.5.1", "10.20.0.5", 445, "smb", b1, 1)) // another batch, same bucket
	if e.count("conversations") != 1 || e.count("conversations where flow_class = 'internal' and src_device = $1", ws) != 1 {
		t.Fatal("want one internal conversation edge")
	}
	if e.count("flow_stats where granularity = 60") != 2 {
		t.Fatalf("want 2 buckets, got %d", e.count("flow_stats"))
	}
	if got := e.str("select bytes_out::text || '/' || bytes_in::text || '/' || flows::text from flow_stats where granularity = 60 and bucket = $1", b1); got != "151/302/3" {
		t.Fatalf("bucket not incremented: %s", got)
	}
	srv := e.deviceIn("servers", "ip", "10.20.0.5")
	if srv == "" || e.count("devices where id = $1 and provisional and zone_id = $2", srv, e.zones["servers"]) != 1 {
		t.Fatal("unknown destination should become a provisional device in the zone of its CIDR")
	}

	// internet: destination outside every zone
	ext := e.conv("10.10.5.1", "93.184.216.34", 443, "tls", b1, 10)
	ext.GetConversation().DstDomain = "WWW.Example.COM."
	e.push("office", ext)
	if e.count("external_endpoints where ip = '93.184.216.34' and domain = 'www.example.com'") != 1 {
		t.Fatal("external endpoint not created")
	}
	if e.count("conversations where flow_class = 'internet' and dst_external is not null and dst_device is null and dst_domains = '{www.example.com}'") != 1 {
		t.Fatal("internet conversation not stored")
	}
	if e.count("identifiers where value = '93.184.216.34'") != 0 {
		t.Fatal("an external address must not become a device")
	}

	// third party: hinted, to an external address and to an internal one
	tp := e.conv("10.10.5.1", "185.188.32.1", 5938, "teamviewer", b1, 10)
	tp.GetConversation().ClassHint = scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY
	vpn := e.conv("172.16.50.200", "192.168.10.5", 102, "s7comm", b1, 10)
	vpn.GetConversation().ClassHint = scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY
	vpn.Zone = "cell-a"
	e.push("office", tp)
	e.push("site", vpn)
	if e.count("conversations where flow_class = 'third_party'") != 2 {
		t.Fatal("class hint not honoured")
	}
	if e.deviceIn("cell-a", "ip", "192.168.10.5") == "" || e.deviceIn("dmz", "ip", "172.16.50.200") == "" {
		t.Fatal("endpoints of a cross-zone conversation are scoped to their own zones")
	}
	// A later sighting without the hint does not downgrade the class, one with it upgrades.
	e.push("office", e.conv("10.10.5.1", "185.188.32.1", 5938, "teamviewer", b2, 10))
	up := e.conv("10.10.5.1", "93.184.216.34", 443, "tls", b2, 10)
	up.GetConversation().ClassHint = scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY
	e.push("office", up)
	if e.count("conversations where flow_class = 'third_party'") != 3 || e.count("conversations where flow_class = 'internet'") != 0 {
		t.Fatal("third_party class must be sticky")
	}

	// inbound from the internet: stored from the device's side, flagged
	e.push("dmz", dev(arp, mac("aa:00:00:00:0a:50"), ip("172.16.50.10")))
	e.push("dmz", e.conv("203.0.113.9", "172.16.50.10", 443, "https", b1, 40))
	if got := e.str(`select bytes_out::text || '/' || bytes_in::text from flow_stats f join conversations c on c.id = f.conversation_id
		where f.granularity = 60 and c.inbound and c.src_device = $1`, e.device("ip", "172.16.50.10")); got != "80/40" {
		t.Fatalf("inbound conversation not stored from the device's side: %q", got)
	}

	// transit between two external addresses is refused
	res := e.pushRes("dmz", e.conv("203.0.113.9", "198.51.100.7", 443, "https", b1, 1))
	if res.Rejected != 1 || !strings.Contains(res.Errors[0], "neither endpoint") {
		t.Fatalf("transit accepted: %+v", res)
	}
	// a private address outside every zone is an unknown internal device, not an external
	e.push("office", e.conv("10.10.5.1", "10.77.0.1", 53, "dns", b1, 1))
	if e.count("external_endpoints where ip = '10.77.0.1'") != 0 || e.device("ip", "10.77.0.1") == "" {
		t.Fatal("private address should be a provisional device")
	}
	// a public address that a known device holds is that device
	e.push("dmz", dev(arp, mac("aa:00:00:00:0a:51"), ip("198.51.100.20")))
	e.push("office", e.conv("10.10.5.1", "198.51.100.20", 25, "smtp", b1, 1))
	if e.count("external_endpoints where ip = '198.51.100.20'") != 0 ||
		e.count("conversations where dst_device = $1", e.device("mac", "aa:00:00:00:0a:51")) != 1 {
		t.Fatal("known device with a public address must not become external")
	}

	// context arrays are capped
	var many []*scanitv1.Observation
	for n := 0; n < 40; n++ {
		o := e.conv("10.10.5.1", "93.184.216.34", 443, "tls", b2, 1)
		o.GetConversation().DstDomain = fmt.Sprintf("h%02d.example.com", n)
		o.GetConversation().SrcProcess = fmt.Sprintf("proc%02d", n)
		many = append(many, o)
	}
	e.push("office", many[:20]...)
	e.push("office", many[20:]...)
	if got := e.str(`select cardinality(dst_domains)::text || '/' || cardinality(src_processes)::text from conversations
		where dst_external = (select id from external_endpoints where ip = '93.184.216.34')`); got != "16/16" {
		t.Fatalf("context arrays not capped: %s", got)
	}
	if e.count("observations where kind = 'conversation'") < 50 {
		t.Fatal("raw conversation sightings must be stored")
	}
}

// The external.* attribute convention of round one was removed in round
// three: ExternalSighting is the only way to describe an external address.
// A sighting still using it is rejected (it would otherwise create a device
// for an internet address).
func TestExternalAttributeConventionRemoved(t *testing.T) {
	e := newEnv(t)
	e.push("office", e.conv("10.10.5.1", "13.107.42.14", 443, "tls", e.now.Add(-time.Minute), 1))
	res := e.pushRes("office", withAttrs(dev(scanitv1.Source_SOURCE_IMPORT, ip("13.107.42.14")),
		attr("external.asn", "AS8075", 0), attr("external.as_org", "Microsoft Corporation", 0)))
	if res.Rejected != 1 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "ExternalSighting") {
		t.Fatalf("the removed convention must be refused with a pointer to ExternalSighting: %+v", res)
	}
	if e.device("ip", "13.107.42.14") != "" || e.count("external_endpoints where asn is not null") != 0 {
		t.Fatal("nothing may be stored from the refused sighting")
	}
}

func TestBatchIdempotencyAndValidation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	huge := e.conv("10.10.5.1", "10.20.0.5", 1, "", e.now, 1)
	huge.GetConversation().BytesOut = 1 << 60
	future := e.conv("10.10.5.1", "10.20.0.5", 1, "", e.now.Add(48*time.Hour), 1)
	badPort := e.conv("10.10.5.1", "10.20.0.5", 70000, "", e.now, 1)
	noBucket := e.conv("10.10.5.1", "10.20.0.5", 1, "", e.now, 1)
	noBucket.GetConversation().BucketStart = nil
	tooMany := dev(nmap)
	for n := 0; n < maxIdentifiers+1; n++ {
		tooMany.GetDevice().Identifiers = append(tooMany.GetDevice().Identifiers, ip(fmt.Sprintf("10.10.9.%d", n)))
	}
	obs := []*scanitv1.Observation{
		dev(nmap, ip("10.10.6.1")), // ok
		nil,
		{Source: nmap},          // no kind
		dev(0, ip("10.10.6.2")), // no source
		dev(scanitv1.Source(99), ip("10.10.6.2")), // unknown source
		dev(nmap, ip("not an ip")),
		dev(nmap, mac("aa:bb")),
		dev(nmap, &scanitv1.Identifier{Value: "x"}),
		dev(nmap, nil),
		inZone(dev(nmap, ip("10.10.6.3")), "no-such-zone"),
		{Source: nmap, ObservedAt: &timestamppb.Timestamp{Seconds: 1 << 60}, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{}}},
		huge, future, badPort, noBucket, tooMany,
		{Source: nmap, Kind: &scanitv1.Observation_Link{Link: &scanitv1.LinkSighting{A: ep(ip("10.10.6.1"))}}},
		withAttrs(dev(nmap, ip("10.10.6.4"), host("ok\x00host")), attr("ve\x00ndor", "A\x00cme\x01", 250)), // host name invalid after cleaning? no: cleaned to okhost
	}
	batchID := uuid.NewString()
	res, err := e.ing.IngestBatch(ctx, e.cols["office"], batchID, "", obs)
	if err != nil {
		t.Fatal(err)
	}
	if res.Accepted != 2 || res.Rejected != 16 || len(res.Errors) != 16 {
		t.Fatalf("accepted=%d rejected=%d errors=%d\n%s", res.Accepted, res.Rejected, len(res.Errors), strings.Join(res.Errors, "\n"))
	}
	if e.liveDevices() != 2 || e.count("observations") != 2 {
		t.Fatalf("devices=%d observations=%d", e.liveDevices(), e.count("observations"))
	}
	if e.count("attributes where key = 'vendor' and value = 'Acme' and confidence = 100") != 1 || e.device("hostname", "okhost") == "" {
		t.Fatal("control characters should be stripped and confidence clamped")
	}
	// Same batch again: nothing happens, same counts come back.
	again, err := e.ing.IngestBatch(ctx, e.cols["office"], batchID, "", obs)
	if err != nil || !again.Duplicate || again.Accepted != 2 || again.Rejected != 16 {
		t.Fatalf("resend: %+v %v", again, err)
	}
	if e.count("observations") != 2 || e.count("ingest_batches") != 1 {
		t.Fatal("resent batch was ingested twice")
	}
	// Batch ids are per collector: another collector using the same id is
	// neither blocked nor told that it exists.
	other, err := e.ing.IngestBatch(ctx, e.cols["dmz"], batchID, "", obs[:1])
	if err != nil || other.Duplicate || other.Accepted != 1 {
		t.Fatalf("same batch id from another collector: %+v %v", other, err)
	}
	// More than 20 errors are truncated; an oversized batch is refused outright.
	bad := make([]*scanitv1.Observation, 30)
	res = e.pushRes("office", bad...)
	if res.Rejected != 30 || len(res.Errors) != MaxErrors {
		t.Fatalf("want 30 rejected with %d errors, got %d/%d", MaxErrors, res.Rejected, len(res.Errors))
	}
	if _, err := e.ing.IngestBatch(ctx, e.cols["office"], uuid.NewString(), "", make([]*scanitv1.Observation, MaxBatchObservations+1)); !IsRejection(err) {
		t.Fatalf("oversized batch: %v", err)
	}
}

// A database error caused by one observation must reject that observation
// only: the batch is redone with a savepoint per observation.
func TestPoisonObservationIsIsolated(t *testing.T) {
	e := newEnv(t)
	bucket := e.now.Add(-5 * time.Minute)
	e.push("office", e.conv("10.10.7.1", "10.10.7.2", 80, "http", bucket, 1))
	// Bring one bucket to the edge of bigint so the next increment overflows.
	if _, err := e.pool.Exec(context.Background(), "update flow_stats_src set bytes_out = 9223372036854775800"); err != nil {
		t.Fatal(err)
	}
	res := e.pushRes("office",
		dev(arp, mac("aa:00:00:00:0b:01"), ip("10.10.7.9")),
		e.conv("10.10.7.1", "10.10.7.2", 80, "http", bucket, 1000), // overflows
		e.conv("10.10.7.1", "10.10.7.2", 80, "http", bucket.Add(time.Minute), 5),
	)
	if res.Accepted != 2 || res.Rejected != 1 || !strings.Contains(res.Errors[0], "observation 1") {
		t.Fatalf("got %+v", res)
	}
	if e.device("mac", "aa:00:00:00:0b:01") == "" || e.count("flow_stats where granularity = 60") != 2 || e.count("observations") != 3 {
		t.Fatalf("the healthy observations must be stored: flow_stats=%d observations=%d", e.count("flow_stats"), e.count("observations"))
	}
}

func TestConcurrentBatches(t *testing.T) {
	e := newEnv(t)
	const workers, devices = 8, 40
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			var obs []*scanitv1.Observation
			for n := 0; n < devices; n++ {
				m := fmt.Sprintf("aa:00:00:00:0c:%02x", n)
				addr := fmt.Sprintf("10.10.8.%d", n+1)
				// every worker sees the same devices, by different identifier subsets
				switch (w + n) % 3 {
				case 0:
					obs = append(obs, dev(arp, mac(m), ip(addr)))
				case 1:
					obs = append(obs, dev(nmap, ip(addr), host(fmt.Sprintf("pc-%d", n))))
				default:
					obs = append(obs, e.conv(addr, "10.20.0.5", 443, "https", e.now.Add(-time.Minute), 10))
				}
			}
			zone := []string{"office", "servers"}[w%2]
			res, err := e.ing.IngestBatch(context.Background(), e.cols[zone], uuid.NewString(), "", obs)
			if err == nil && res.Rejected > 0 {
				err = fmt.Errorf("rejected: %v", res.Errors)
			}
			errs <- err
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	// 40 devices plus the shared destination; no duplicates whatever the interleaving.
	if n := e.liveDevices(); n != devices+1 {
		t.Fatalf("want %d devices, got %d", devices+1, n)
	}
	if e.count("identifiers where kind = 'ip'") != devices+1 || e.count("conversations") != devices {
		t.Fatalf("identifiers=%d conversations=%d", e.count("identifiers where kind = 'ip'"), e.count("conversations"))
	}
	if got := e.str("select sum(bytes_out)::text from flow_stats"); got == "" {
		t.Fatal("no flow stats")
	}
}
