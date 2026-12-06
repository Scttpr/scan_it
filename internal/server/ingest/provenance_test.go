package ingest

import (
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// Conversations and physical links record which collectors reported them
// (migration 0015), so a purge can remove the edges only one collector
// reported.
func TestEdgeProvenance(t *testing.T) {
	e := newEnv(t)
	bucket := e.now.Add(-time.Hour)
	e.push("office", dev(nmap, mac("aa:00:00:00:0a:01"), ip("10.10.1.1")), dev(nmap, mac("aa:00:00:00:0a:02"), ip("10.10.1.2")))
	e.push("office", e.conv("10.10.1.1", "10.10.1.2", 443, "https", bucket, 10),
		link(ep(mac("aa:00:00:00:0a:01")), ep(mac("aa:00:00:00:0a:02")), scanitv1.LinkKind_LINK_KIND_LLDP))
	office, site := e.cols["office"].ID, e.cols["site"].ID
	if got := e.str("select collectors::text from conversations"); got != "{"+office+"}" {
		t.Fatalf("conversation provenance %s", got)
	}
	if got := e.str("select collectors::text from physical_links"); got != "{"+office+"}" {
		t.Fatalf("link provenance %s", got)
	}
	// a second collector reporting the same edges joins; a repeat changes nothing
	e.push("site", e.conv("10.10.1.1", "10.10.1.2", 443, "https", bucket, 10),
		link(ep(mac("aa:00:00:00:0a:01")), ep(mac("aa:00:00:00:0a:02")), scanitv1.LinkKind_LINK_KIND_LLDP))
	e.push("office", e.conv("10.10.1.1", "10.10.1.2", 443, "https", bucket.Add(time.Minute), 10))
	for _, table := range []string{"conversations", "physical_links"} {
		if n := e.count(table+" where collectors @> array[$1, $2]::uuid[] and cardinality(collectors) = 2", office, site); n != 1 {
			t.Errorf("%s: both collectors expected once, got %d rows", table, n)
		}
	}
}
