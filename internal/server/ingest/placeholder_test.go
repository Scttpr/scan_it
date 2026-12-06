package ingest

import (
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
					e.count("change_events where kind = 'identity.moved' and device_id = $1 and field = 'zone' and new_value = 'servers'", d) != 1 {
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
