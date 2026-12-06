package api

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// zone: on the Changes page refuses a zone that does not exist, like the
// other filters, and still takes names, ids and kinds.
func TestChangeFilterUnknownZone(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	list := func(filter string) error {
		_, err := h.as("viewer").Changes.ListChanges(ctx, connect.NewRequest(&scanitv1.ListChangesRequest{SiteId: site.id, Filter: filter}))
		return err
	}
	if err := list("zone:nope"); code(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), `unknown zone "nope"`) {
		t.Fatalf("zone:nope: %v", err)
	}
	for _, f := range []string{"zone:office", "zone:OFFICE", "zone:ot", "zone:" + site.cell, "severity:notice zone:dmz"} {
		if err := list(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// Counts that stop at the cap say so, and each severity is counted on its
// own (QA: "Unseen only 10,000", severities summing to 10,000).
func TestChangeCountsAtCap(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	viewer := h.as("viewer")
	h.exec(`insert into change_events (occurred_at, site_id, zone_id, kind, severity, field, new_value)
		select now(), $1, $2, 'device.appeared', 0, '', '' from generate_series(1, 10001)`, site.id, site.office)
	h.exec(`insert into change_events (occurred_at, site_id, zone_id, kind, severity, field, new_value)
		select now(), $1, $2, 'device.appeared', 3, '', '' from generate_series(1, 3)`, site.id, site.cell)
	c, err := viewer.Changes.CountChanges(ctx, connect.NewRequest(&scanitv1.CountChangesRequest{SiteId: site.id}))
	if err != nil {
		t.Fatal(err)
	}
	if m := c.Msg; m.GetUnseen() != 10000 || !m.GetUnseenCapped() || m.GetUnseenCritical() != 3 || m.GetUnseenCriticalCapped() ||
		m.GetOpenTriage() != 3 || m.GetOpenTriageCapped() {
		t.Fatalf("counts: %+v", m)
	}
	for filter, want := range map[string]struct {
		total  uint32
		capped bool
	}{"": {10000, true}, "severity:critical": {3, false}} {
		l, err := viewer.Changes.ListChanges(ctx, connect.NewRequest(&scanitv1.ListChangesRequest{SiteId: site.id, PageSize: 1, Filter: filter}))
		if err != nil {
			t.Fatal(err)
		}
		if l.Msg.GetTotal() != want.total || l.Msg.GetTotalCapped() != want.capped {
			t.Errorf("%q: total %d capped %v", filter, l.Msg.GetTotal(), l.Msg.GetTotalCapped())
		}
	}
}
