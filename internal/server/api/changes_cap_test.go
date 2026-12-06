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

// The change filter refuses boolean syntax with the devices filter's advice
// instead of reading it as something else (QA: "NOT kind:plc" listed PLCs),
// and takes the comma alternatives and quotes that advice points to.
func TestChangeFilterRefusesBooleanSyntax(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	list := func(filter string) error {
		_, err := h.as("viewer").Changes.ListChanges(ctx, connect.NewRequest(&scanitv1.ListChangesRequest{SiteId: site.id, Filter: filter}))
		return err
	}
	for f, want := range map[string]string{
		"NOT kind:plc":            "NOT is not supported: exclude with a minus",
		"zone:office OR zone:ot":  "OR is not supported",
		"kind:plc AND zone:ot":    "AND is not needed",
		"(((":                     "parentheses are not supported",
		"(kind:plc)":              "parentheses are not supported",
		"kind:(plc":               "parentheses are not supported",
		"zone:\"office":           "unterminated quote",
		"severity:warning,notice": "one severity",
	} {
		err := list(f)
		if code(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want %q, got %v", f, want, err)
		}
	}
	for _, f := range []string{"zone:office,ot", `zone:"office"`, "kind:device,identity", `kind:"device"`, "-kind:device", "!zone:ot severity:notice"} {
		if err := list(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// A minus excludes, and a comma lists alternatives, in the change filter too.
func TestChangeFilterExcludeAndAlternatives(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	h.exec(`insert into change_events (occurred_at, site_id, zone_id, kind, severity, field, new_value)
		values (now(), $1, $2, 'device.appeared', 1, '', ''), (now(), $1, $3, 'identity.merged', 2, '', ''),
		       (now(), $1, null, 'external.appeared', 2, '', '')`, site.id, site.office, site.cell)
	kinds := func(filter string) string {
		l, err := h.as("viewer").Changes.ListChanges(ctx, connect.NewRequest(&scanitv1.ListChangesRequest{SiteId: site.id, Filter: filter}))
		if err != nil {
			t.Fatalf("%q: %v", filter, err)
		}
		var out []string
		for _, c := range l.Msg.GetChanges() {
			out = append(out, c.GetKind())
		}
		return strings.Join(out, " ")
	}
	for filter, want := range map[string]string{
		"-kind:device":                  "external.appeared identity.merged",
		"!zone:office":                  "external.appeared identity.merged",
		"zone:office,cell-a":            "identity.merged device.appeared",
		"kind:device,external":          "external.appeared device.appeared",
		"-severity:warning":             "device.appeared",
		"severity:warning -zone:cell-a": "external.appeared",
	} {
		if got := kinds(filter); got != want {
			t.Errorf("%q: got %q, want %q", filter, got, want)
		}
	}
}
