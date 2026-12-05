package ingest

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// addCollector adds another collector bound to a zone.
func (e *env) addCollector(name, zone string) {
	e.t.Helper()
	fp := make([]byte, 32)
	_, _ = rand.Read(fp)
	c := Collector{SiteID: e.site, ZoneID: e.zones[zone]}
	if err := e.pool.QueryRow(context.Background(), `insert into collectors (name, site_id, zone_id, cert_fingerprint)
		values ($1, $2, $3, $4) returning id`, name, e.site, e.zones[zone], fp).Scan(&c.ID); err != nil {
		e.t.Fatal(err)
	}
	e.cols[name] = c
}

// F-01: a collector bound to one zone has no say over devices and addresses
// of another zone.
func TestF01ZoneBoundCollectorCannotTouchOtherZones(t *testing.T) {
	e := newEnv(t)
	e.push("servers", withAttrs(dev(arp, mac("aa:00:00:00:f1:01"), ip("10.20.0.5"), host("fs-01")), attr("vendor", "Siemens", 80)))
	server := e.device("mac", "aa:00:00:00:f1:01")
	state := func() string {
		return e.str(`select host(primary_ip) || '/' || vendor || '/' || display_name || '/' ||
			(select count(*) from identifiers where device_id = d.id)::text from devices d where id = $1`, server)
	}
	before := state()

	// The reviewer's case: the office collector invents a device that holds the server's address.
	res := e.pushRes("office", dev(arp, mac("aa:00:00:00:f1:66"), ip("10.20.0.5")))
	if res.Accepted != 1 || res.Rejected != 0 || res.Quarantined != 1 {
		t.Fatalf("want the sighting stored but quarantined: %+v", res)
	}
	if e.device("ip", "10.20.0.5") != server || state() != before || e.liveDevices() != 1 || e.device("mac", "aa:00:00:00:f1:66") != "" {
		t.Fatalf("the server's address was taken or a device was invented: %s (was %s), %d devices", state(), before, e.liveDevices())
	}
	if e.count("observations where device_id is null and payload::text like '%aa:00:00:00:f1:66%'") != 1 {
		t.Fatal("the raw observation must be kept as evidence")
	}
	if e.count("quarantined_sightings where collector_id = $1 and seen_count = 1 and detail->'identifiers' @> '[{\"value\": \"10.20.0.5\"}]'", e.cols["office"].ID) != 1 {
		t.Fatal("the sighting must be queued for review")
	}
	e.pushRes("office", dev(arp, mac("aa:00:00:00:f1:66"), ip("10.20.0.5")))
	if e.count("quarantined_sightings") != 1 || e.count("quarantined_sightings where seen_count = 2") != 1 {
		t.Fatal("repeats are counted, not duplicated")
	}

	// F-02: knowing the MAC of a device elsewhere does not let a collector rewrite its facts.
	res = e.pushRes("office", &scanitv1.Observation{Source: arp, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
		Identifiers: []*scanitv1.Identifier{mac("aa:00:00:00:f1:01")},
		Attributes:  []*scanitv1.Attribute{attr("vendor", "EVIL", 100)},
		Services:    []*scanitv1.ServiceSighting{{Transport: scanitv1.Transport_TRANSPORT_TCP, Port: 31337, Name: "backdoor"}},
		Software:    []*scanitv1.SoftwareSighting{{Product: "evil"}},
		Interfaces:  []*scanitv1.InterfaceSighting{{Name: "eth9", Mac: "aa:00:00:00:f1:67"}},
	}}})
	if res.Quarantined != 1 || state() != before || e.count("attributes where value = 'EVIL'") != 0 ||
		e.count("services") != 0 || e.count("software") != 0 || e.count("interfaces") != 0 || e.liveDevices() != 1 {
		t.Fatalf("a collector of another zone changed the device: %s", state())
	}
	if e.count("quarantined_sightings where device_id = $1", server) != 1 {
		t.Fatal("the quarantine entry should name the device it concerned")
	}

	// Links and conversations may name the remote device; they change nothing about it.
	e.push("office", dev(arp, mac("aa:00:00:00:f1:10"), ip("10.10.1.10")))
	e.push("office",
		link(ep(mac("aa:00:00:00:f1:10")), ep(mac("aa:00:00:00:f1:01"), host("spoofed-name")), scanitv1.LinkKind_LINK_KIND_LLDP),
		e.conv("10.10.1.10", "10.20.0.5", 445, "smb", e.now.Add(-time.Minute), 10),
	)
	if state() != before || e.count("physical_links where a_device = $1 or b_device = $1", server) != 1 ||
		e.count("conversations where dst_device = $1", server) != 1 || e.device("hostname", "spoofed-name") != "" {
		t.Fatalf("a link or conversation changed the remote device: %s", state())
	}
	// A conversation endpoint that pairs a new MAC with the server's address resolves to the server and adds nothing.
	spoof := e.conv("10.10.1.10", "10.20.0.5", 22, "ssh", e.now.Add(-time.Minute), 1)
	spoof.GetConversation().Dst.Identifiers = append(spoof.GetConversation().Dst.Identifiers, mac("aa:00:00:00:f1:68"))
	e.push("office", spoof)
	if state() != before || e.device("mac", "aa:00:00:00:f1:68") != "" || e.count("conversations where dst_device = $1", server) != 2 {
		t.Fatalf("an endpoint identifier was attached to a device of another zone: %s", state())
	}

	// An unknown remote address becomes a provisional device with only that address, in its own zone.
	e.push("office", e.conv("10.10.1.10", "10.20.0.77", 443, "https", e.now.Add(-time.Minute), 1))
	remote := e.deviceIn("servers", "ip", "10.20.0.77")
	if remote == "" || e.count("devices where id = $1 and provisional and seen_from_outside and zone_id = $2", remote, e.zones["servers"]) != 1 ||
		e.count("identifiers where device_id = $1", remote) != 1 {
		t.Fatal("unknown remote end should be a provisional, seen-from-outside device holding one address")
	}
	// The collector of that zone then describes it: same device, now established.
	e.push("servers", dev(arp, mac("aa:00:00:00:f1:77"), ip("10.20.0.77")))
	if e.device("mac", "aa:00:00:00:f1:77") != remote || e.count("devices where id = $1 and not provisional and not seen_from_outside", remote) != 1 {
		t.Fatal("the zone's own collector should take the remote device over")
	}

	// F-19 (round 5): a link end a zone's collector named by its MAC only is
	// not placed by it (unplaced); the first authoritative sighting places
	// it, whatever the order (TestF19LinkEndpointEveryArrivalOrder). A
	// device a zone placed (with an address) is never taken over: see
	// TestF19EveryArrivalOrder.
	e.push("servers", link(ep(mac("aa:00:00:00:f1:01")), ep(mac("aa:00:00:00:f1:20")), scanitv1.LinkKind_LINK_KIND_LLDP))
	res = e.pushRes("office", dev(arp, mac("aa:00:00:00:f1:20"), ip("10.10.1.20")))
	if d := e.device("mac", "aa:00:00:00:f1:20"); res.Quarantined != 0 || d == "" || e.device("ip", "10.10.1.20") != d ||
		e.str("select zone_id::text from devices where id = $1", d) != e.zones["office"] || e.count("physical_links") < 1 {
		t.Fatal("an unplaced link end is placed by the authoritative sighting")
	}

	// A site-wide collector is high-trust and keeps full authority (DHCP churn across the site).
	e.push("site", dev(arp, mac("aa:00:00:00:f1:99"), ip("10.20.0.5")))
	if e.device("ip", "10.20.0.5") == server {
		t.Fatal("a site-wide collector should still be able to move an address")
	}
}

// F-02: facts are kept per collector; the winner is chosen by confidence,
// then recency, never by who wrote last.
func TestF02FactsFromTwoCollectorsCoexist(t *testing.T) {
	e := newEnv(t)
	e.addCollector("office-2", "office")
	sighting := func(vendor string, conf uint32) *scanitv1.Observation {
		return withAttrs(dev(nmap, mac("aa:00:00:00:f2:01"), ip("10.10.2.1")), attr("vendor", vendor, conf))
	}
	e.push("office", sighting("Siemens", 80))
	e.push("office-2", sighting("EVIL", 30)) // same source, same key, another collector, written last
	d := e.device("mac", "aa:00:00:00:f2:01")
	if e.count("attributes where device_id = $1 and key = 'vendor' and source = 'nmap'", d) != 2 {
		t.Fatal("the two collectors' values must coexist")
	}
	if got := e.str("select vendor from devices where id = $1", d); got != "Siemens" {
		t.Fatalf("the last writer won: vendor = %q", got)
	}
	e.push("office-2", sighting("EVIL", 80)) // equal confidence: the more recent wins, which is the documented rule
	e.push("office", sighting("Siemens AG", 80))
	if got := e.str("select vendor from devices where id = $1", d); got != "Siemens AG" {
		t.Fatalf("vendor = %q", got)
	}
	if e.count("attributes where device_id = $1 and value = 'EVIL' and collector_id = $2", d, e.cols["office-2"].ID) != 1 {
		t.Fatal("each value keeps the collector it came from")
	}
}

// F-06: a device keeps a bounded number of rows whatever is sent over time,
// and a collector has a budget of new devices per hour.
func TestF06CapsAndNewDeviceBudget(t *testing.T) {
	e := newEnv(t)
	for round := 0; round < 5; round++ { // the reviewer's case: five sightings, each with 128 new keys
		o := dev(nmap, mac("aa:00:00:00:f6:01"), ip("10.10.6.1"))
		for k := 0; k < maxAttributes; k++ {
			o.GetDevice().Attributes = append(o.GetDevice().Attributes, attr(fmt.Sprintf("junk_%d_%d", round, k), "x", uint32(1+round)))
		}
		if round == 0 {
			o.GetDevice().Attributes[0] = attr("vendor", "Siemens", 90)
		}
		e.push("office", o)
	}
	d := e.device("mac", "aa:00:00:00:f6:01")
	if n := e.count("attributes where device_id = $1", d); n != MaxAttributesPerDevice {
		t.Fatalf("attribute rows = %d, want the cap %d", n, MaxAttributesPerDevice)
	}
	if e.count("attributes where device_id = $1 and key = 'vendor'", d) != 1 || e.count("attributes where device_id = $1 and confidence = 1", d) != 0 {
		t.Fatal("the lowest-confidence rows go first; trusted facts stay")
	}

	e.ing.NewDevicesPerHour = 3
	res := e.pushRes("servers",
		dev(arp, mac("aa:00:00:00:f6:11"), ip("10.20.0.11")), dev(arp, mac("aa:00:00:00:f6:12"), ip("10.20.0.12")),
		dev(arp, mac("aa:00:00:00:f6:13"), ip("10.20.0.13")), dev(arp, mac("aa:00:00:00:f6:14"), ip("10.20.0.14")),
		dev(arp, mac("aa:00:00:00:f6:15"), ip("10.20.0.15")),
		withAttrs(dev(arp, mac("aa:00:00:00:f6:11")), attr("model", "known device", 50)), // updates still pass
	)
	if res.Accepted != 4 || res.Rejected != 2 || !strings.Contains(res.Errors[0], "at most 3 new devices per hour") {
		t.Fatalf("budget: %+v", res)
	}
	if e.count("devices where zone_id = $1", e.zones["servers"]) != 3 || e.count("attributes where key = 'model'") != 1 {
		t.Fatal("exactly the budgeted devices should exist, and known devices keep being updated")
	}
	if e.count("audit_log where action = 'ingest.device_budget_exceeded' and target = $1", e.cols["servers"].ID) != 1 {
		t.Fatal("exceeding the budget must leave one audit line")
	}
	if res := e.pushRes("dmz", dev(arp, mac("aa:00:00:00:f6:21"), ip("172.16.50.21"))); res.Accepted != 1 {
		t.Fatal("the budget is per collector")
	}
}
