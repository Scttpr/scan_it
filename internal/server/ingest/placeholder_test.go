package ingest

import (
	"context"
	"crypto/rand"
	"testing"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// F-49: a core switch polled site-wide names a neighbour by MAC only (link and
// a bare neighbour sighting, as LLDP and MAC tables do) in its own zone; the
// neighbour's own zone then reports it with an address there. The sighting is
// applied (no review), the device moves, nothing is deleted and the move is
// recorded.
func TestF49LinkEndpointPlaceholderTakenOver(t *testing.T) {
	const target = "aa:00:00:00:49:11"
	for name, first := range map[string][]*scanitv1.Observation{
		"mac table": {
			inZone(link(ep(mac("aa:00:00:00:49:10"), ip("10.10.49.10")), ep(mac(target)), scanitv1.LinkKind_LINK_KIND_MAC_TABLE), "office"),
		},
		"lldp neighbour without facts": {
			inZone(link(ep(mac("aa:00:00:00:49:10"), ip("10.10.49.10")), ep(mac(target)), scanitv1.LinkKind_LINK_KIND_LLDP), "office"),
			inZone(dev(scanitv1.Source_SOURCE_LLDP, mac(target)), "office"),
		},
	} {
		for _, by := range []string{"servers", "site"} {
			t.Run(name+" then "+by, func(t *testing.T) {
				e := newEnv(t)
				e.push("site", first...)
				d := e.device("mac", target)
				if d == "" {
					t.Fatal("the endpoint must exist")
				}
				r := e.pushRes(by, withAttrs(dev(snmp, mac(target), ip("10.20.0.149")), attr("vendor", "Real", 90)))
				if r.Quarantined != 0 || r.Rejected != 0 {
					t.Fatalf("the rightful zone's sighting must be applied: %+v", r)
				}
				if e.device("mac", target) != d || e.device("ip", "10.20.0.149") != d ||
					e.count("devices where id = $1 and zone_id = $2 and zone_authoritative and not conflict_pending and claimed_by = $3",
						d, e.zones["servers"], e.cols[by].ID) != 1 {
					t.Fatalf("the device must move to its own zone: %s", e.devState(target))
				}
				if e.count("physical_links where a_device = $1 or b_device = $1", d) != 1 || e.count("quarantined_sightings") != 0 {
					t.Fatal("the link is kept and nothing is queued")
				}
				if e.count(`merge_decisions where action = 'move' and device_a = $1 and detail->>'kind' = 'zone'
				and detail->>'from_zone_id' = $2 and detail->>'zone_id' = $3`, d, e.zones["office"], e.zones["servers"]) != 1 ||
					e.count(`change_events where kind = 'identity.moved' and device_id = $1 and field = 'zone' and new_value = 'servers'
					and zone_id = $2 and detail->>'from_zone_id' = $3`, d, e.zones["servers"], e.zones["office"]) != 1 {
					t.Fatal("the move must be recorded (merge_decisions and identity.moved)")
				}
			})
		}
	}
}

// F-49 limits: a device that holds an address or facts in its zone is a
// placement, not a link-endpoint placeholder: the other zone's claim stays a
// conflicting-authority review.
func TestF49NoTakeOverOfADescribedDevice(t *testing.T) {
	const target = "aa:00:00:00:49:21"
	for name, first := range map[string]*scanitv1.Observation{
		"facts":   inZone(withAttrs(dev(scanitv1.Source_SOURCE_LLDP, mac(target)), attr("sys_name", "core-neighbour", 80)), "office"),
		"address": inZone(dev(arp, mac(target), ip("10.10.49.21")), "office"),
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.push("site", first)
			r := e.pushRes("servers", dev(snmp, mac(target), ip("10.20.0.150")))
			if r.Quarantined == 0 || e.count("merge_decisions where action = 'move'") != 0 {
				t.Fatalf("a described device is not taken over: %+v", r)
			}
		})
	}
}

// addZone adds a zone (CIDRs may be empty) with its own zone-bound collector.
func (e *env) addZone(name string, cidrs []string) {
	e.t.Helper()
	ctx := context.Background()
	var id string
	if err := e.pool.QueryRow(ctx, "insert into zones (site_id, name, cidrs) values ($1, $2, $3::cidr[]) returning id",
		e.site, name, cidrs).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	e.zones[name] = id
	fp := make([]byte, 32)
	_, _ = rand.Read(fp)
	c := Collector{SiteID: e.site, ZoneID: id}
	if err := e.pool.QueryRow(ctx, `insert into collectors (name, site_id, zone_id, cert_fingerprint)
		values ($1, $2, $3, $4) returning id`, "col-"+name, e.site, id, fp).Scan(&c.ID); err != nil {
		e.t.Fatal(err)
	}
	e.cols[name] = c
}

// F-50: a collector bound to the office zone does not pull a device out of an
// OT or passive_only zone, whether it names the device with an address of its
// own zone or one outside every CIDR. A device known only from the OT
// switch's MAC table goes to conflicting-authority review (own-zone address)
// or is quarantined (address outside every CIDR); it is never placed in the
// office zone without review.
func TestF50NoTakeoverOutOfAnOTZone(t *testing.T) {
	const plc = "aa:00:00:00:77:01"
	for _, guard := range []string{"kind = 'ot'", "passive_only = true"} {
		for name, addr := range map[string]string{"own-zone address": "10.10.77.1", "address outside every CIDR": "198.51.100.77"} {
			t.Run(guard+" "+name, func(t *testing.T) {
				e := newEnv(t)
				e.exec("update zones set "+guard+" where id = $1", e.zones["cell-a"])
				// the OT switch (cell-a collector) reports its MAC table: the PLC is unplaced
				e.push("cell-a", link(ep(mac("aa:00:00:00:77:00"), ip("192.168.10.2")), ep(mac(plc)), scanitv1.LinkKind_LINK_KIND_MAC_TABLE))
				d := e.device("mac", plc)
				r := e.pushRes("office", withAttrs(dev(snmp, mac(plc), ip(addr)), attr("vendor", "Fake", 90)))
				// under review the device may show the suggested zone, never as a placement
				if e.count("devices where id = $1 and ((zone_id = $2 and not conflict_pending) or claimed_by = $3 or zone_authoritative)",
					d, e.zones["office"], e.cols["office"].ID) != 0 {
					t.Fatalf("the OT device must not be placed in the office zone: %s", e.devState(plc))
				}
				if r.Quarantined == 0 && e.count("devices where id = $1 and conflict_pending", d) != 1 {
					t.Fatalf("the claim must be quarantined or reviewed: %+v %s", r, e.devState(plc))
				}
				if e.count("merge_decisions where action = 'move'") != 0 {
					t.Fatal("no automatic move")
				}
			})
		}
	}
}

// F-50: a link-endpoint placeholder of an OT zone (created by a site-wide
// switch, or a bare LLDP neighbour sighting) is not taken over by another
// zone's collector either: the claim goes to conflicting-authority review.
func TestF50NoTakeoverOfAnOTPlaceholder(t *testing.T) {
	const x = "aa:00:00:00:77:11"
	for name, first := range map[string][]*scanitv1.Observation{
		"mac table":           {inZone(link(ep(mac("aa:00:00:00:77:10"), ip("192.168.10.10")), ep(mac(x)), scanitv1.LinkKind_LINK_KIND_MAC_TABLE), "cell-a")},
		"bare lldp neighbour": {inZone(dev(scanitv1.Source_SOURCE_LLDP, mac(x)), "cell-a")},
	} {
		for _, by := range []string{"office", "site"} {
			t.Run(name+" then "+by, func(t *testing.T) {
				e := newEnv(t)
				e.exec("update zones set kind = 'ot' where id = $1", e.zones["cell-a"])
				e.push("site", first...)
				d := e.device("mac", x)
				if e.count("devices where id = $1 and zone_id = $2 and not zone_authoritative and claimed_by is null", d, e.zones["cell-a"]) != 1 {
					t.Fatalf("a MAC-only neighbour is a placeholder in the switch's zone, not a placement: %s", e.devState(x))
				}
				r := e.pushRes(by, dev(snmp, mac(x), ip("10.10.77.11")))
				if e.count("devices where id = $1 and zone_id = $2 and not conflict_pending", d, e.zones["office"]) != 0 {
					t.Fatalf("placement out of the OT zone without review: %+v %s", r, e.devState(x))
				}
				if e.count("merge_decisions where action = 'move'") != 0 {
					t.Fatal("no automatic move")
				}
			})
		}
	}
}

// F-50: a device placed with authority (a site-wide sighting of it, MAC only,
// no fact) is not taken over by another zone's collector: the second claim
// goes to conflicting-authority review (F-19).
func TestF50NoTakeoverOfAnAuthoritativeDevice(t *testing.T) {
	const x = "aa:00:00:00:77:21"
	e := newEnv(t)
	e.push("site", inZone(dev(snmp, mac(x)), "servers"))
	d := e.device("mac", x)
	if e.count("devices where id = $1 and zone_authoritative and claimed_by = $2", d, e.cols["site"].ID) != 1 {
		t.Fatalf("setup: the device must be authoritative: %s", e.devState(x))
	}
	r := e.pushRes("office", dev(snmp, mac(x), ip("10.10.77.21")))
	if e.count("devices where id = $1 and zone_id = $2 and not conflict_pending", d, e.zones["office"]) != 0 ||
		e.count("merge_decisions where action = 'move'") != 0 {
		t.Fatalf("authoritative placement overridden without review: %+v %s", r, e.devState(x))
	}
	if r.Quarantined == 0 && e.count("devices where id = $1 and conflict_pending", d) != 1 {
		t.Fatalf("the claim must be reviewed: %+v %s", r, e.devState(x))
	}
}

// F-50: an address outside every zone CIDR does not count as an address of
// the collector's zone for a takeover: the placeholder stays where it is.
func TestF50NoTakeoverByAnAddressOutsideEveryCIDR(t *testing.T) {
	const target = "aa:00:00:00:77:31"
	e := newEnv(t)
	e.push("site", inZone(link(ep(mac("aa:00:00:00:77:30"), ip("10.10.77.30")), ep(mac(target)), scanitv1.LinkKind_LINK_KIND_MAC_TABLE), "office"))
	d := e.device("mac", target)
	r := e.pushRes("servers", dev(snmp, mac(target), ip("198.51.100.31")))
	if r.Quarantined == 0 || e.count("devices where id = $1 and zone_id = $2", d, e.zones["office"]) != 1 ||
		e.count("merge_decisions where action = 'move'") != 0 {
		t.Fatalf("an address outside every CIDR must not take the placeholder over: %+v %s", r, e.devState(target))
	}
}

// F-51: an address outside every zone CIDR alone does not give a zone-bound
// collector authority over an existing unplaced device learned in another
// zone; it still does over one learned only in the collector's own zone (its
// switch's MAC table), and it still lets the collector of a zone without
// CIDRs discover new devices.
func TestF51OutsideAddressDoesNotPlaceAnUnplacedDevice(t *testing.T) {
	const x = "aa:00:00:00:51:01"
	e := newEnv(t)
	// learned from the servers switch only (zone-bound, MAC only): unplaced
	e.push("servers", link(ep(mac("aa:00:00:00:51:00"), ip("10.20.0.51")), ep(mac(x)), scanitv1.LinkKind_LINK_KIND_MAC_TABLE))
	d := e.device("mac", x)
	if e.count("devices where id = $1 and unplaced", d) != 1 {
		t.Fatalf("setup: unplaced: %s", e.devState(x))
	}
	r := e.pushRes("office", dev(snmp, mac(x), ip("198.51.100.51")))
	if r.Quarantined == 0 || e.count("devices where id = $1 and unplaced and claimed_by is null", d) != 1 {
		t.Fatalf("an address outside every CIDR must not place the device: %+v %s", r, e.devState(x))
	}
	// the zone that learned it may place it by such an address
	r = e.pushRes("servers", dev(snmp, mac(x), ip("198.51.100.52")))
	if r.Quarantined != 0 || e.count("devices where id = $1 and zone_id = $2 and claimed_by = $3", d, e.zones["servers"], e.cols["servers"].ID) != 1 {
		t.Fatalf("the device's own zone places it: %+v %s", r, e.devState(x))
	}

	// a zone without CIDRs: its collector still discovers devices
	e.addZone("lab", []string{})
	const y = "aa:00:00:00:51:11"
	r = e.pushRes("lab", dev(snmp, mac(y), ip("198.51.100.61")))
	if r.Quarantined != 0 || e.count("devices where id = $1 and zone_id = $2 and zone_authoritative", e.device("mac", y), e.zones["lab"]) != 1 {
		t.Fatalf("a zone without CIDRs discovers its devices: %+v %s", r, e.devState(y))
	}
	// and places a device its own switch learned
	const w = "aa:00:00:00:51:21"
	e.push("lab", link(ep(mac(y), ip("198.51.100.61")), ep(mac(w)), scanitv1.LinkKind_LINK_KIND_MAC_TABLE))
	r = e.pushRes("lab", dev(snmp, mac(w), ip("198.51.100.62")))
	if r.Quarantined != 0 || e.count("devices where id = $1 and zone_id = $2 and zone_authoritative", e.device("mac", w), e.zones["lab"]) != 1 {
		t.Fatalf("a zone without CIDRs places what its switch learned: %+v %s", r, e.devState(w))
	}
}
