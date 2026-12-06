package api

import (
	"context"
	"crypto/rand"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/ingest"
)

// pushAs ingests observations as a collector bound to a zone of the site.
func (h *harness) pushAs(site, zone string, obs ...*scanitv1.Observation) {
	h.t.Helper()
	fp := make([]byte, 32)
	_, _ = rand.Read(fp)
	var id string
	if err := h.pool.QueryRow(context.Background(), `insert into collectors (name, site_id, zone_id, cert_fingerprint)
		values ($1, $2, $3, $4) returning id`, "c-"+uuid.NewString()[:8], site, zone, fp).Scan(&id); err != nil {
		h.t.Fatal(err)
	}
	res, err := h.api.ing.IngestBatch(context.Background(), ingest.Collector{ID: id, SiteID: site, ZoneID: zone}, uuid.NewString(), "", obs)
	if err != nil || res.Rejected > 0 {
		h.t.Fatalf("ingest: %v %+v", err, res)
	}
}

func snmpDevice(mac, ip, kind, name string) *scanitv1.Observation {
	d := &scanitv1.DeviceSighting{Identifiers: []*scanitv1.Identifier{
		{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: mac},
		{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: ip},
	}}
	if kind != "" {
		d.Attributes = append(d.Attributes, &scanitv1.Attribute{Key: "device_kind", Value: kind, Confidence: 90})
	}
	if name != "" {
		d.Identifiers = append(d.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME, Value: name})
	}
	return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_SNMP, Kind: &scanitv1.Observation_Device{Device: d}}
}

func TestChangeFeed(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	viewer, operator := h.as("viewer"), h.as("operator")

	h.pushAs(site.id, site.cell, snmpDevice("00:1b:1b:00:00:01", "192.168.10.5", "plc", "plc-1"))
	h.pushAs(site.id, site.office, snmpDevice("aa:00:00:00:00:01", "10.10.0.5", "workstation", "alice-pc"))

	list := func(c *userClient, req *scanitv1.ListChangesRequest) *scanitv1.ListChangesResponse {
		t.Helper()
		if req.SiteId == "" {
			req.SiteId = site.id
		}
		resp, err := c.Changes.ListChanges(ctx, connect.NewRequest(req))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	count := func(c *userClient) *scanitv1.CountChangesResponse {
		t.Helper()
		resp, err := c.Changes.CountChanges(ctx, connect.NewRequest(&scanitv1.CountChangesRequest{SiteId: site.id}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}

	// No cursor yet: the last seven days are unseen.
	all := list(viewer, &scanitv1.ListChangesRequest{})
	if all.GetTotal() != 2 || len(all.GetChanges()) != 2 || all.GetSeenThrough() != "0" {
		t.Fatalf("feed: %d of %d, cursor %s", len(all.GetChanges()), all.GetTotal(), all.GetSeenThrough())
	}
	newest := all.GetChanges()[0]
	if newest.GetKind() != "device.appeared" || newest.GetDevice().GetDisplayName() != "alice-pc" || !newest.GetUnseen() ||
		newest.GetSeverity() != scanitv1.ChangeSeverity_CHANGE_SEVERITY_INFO || newest.GetExplain() == "" {
		t.Fatalf("newest change: %v", newest)
	}
	plcChange := all.GetChanges()[1]
	if plcChange.GetSeverity() != scanitv1.ChangeSeverity_CHANGE_SEVERITY_WARNING || plcChange.GetZoneId() != site.cell {
		t.Fatalf("PLC change: %v", plcChange)
	}
	if c := count(viewer); c.GetUnseen() != 2 || c.GetUnseenWarning() != 1 || c.GetOpenTriage() != 1 || c.GetLatestId() != newest.GetId() {
		t.Fatalf("count before any visit: %v", c)
	}

	// Filters and paging.
	if f := list(viewer, &scanitv1.ListChangesRequest{Filter: "severity:warning zone:ot"}); len(f.GetChanges()) != 1 || f.GetChanges()[0].GetId() != plcChange.GetId() {
		t.Fatalf("filtered: %v", f.GetChanges())
	}
	if _, err := viewer.Changes.ListChanges(ctx, connect.NewRequest(&scanitv1.ListChangesRequest{SiteId: site.id, Filter: "colour:red"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("unknown filter key: %v", err)
	}
	p1 := list(viewer, &scanitv1.ListChangesRequest{PageSize: 1})
	p2 := list(viewer, &scanitv1.ListChangesRequest{PageSize: 1, PageToken: p1.GetNextPageToken()})
	if len(p1.GetChanges()) != 1 || len(p2.GetChanges()) != 1 || p2.GetChanges()[0].GetId() != plcChange.GetId() || p2.GetNextPageToken() != "" {
		t.Fatal("keyset paging")
	}
	if _, err := viewer.Changes.ListChanges(ctx, connect.NewRequest(&scanitv1.ListChangesRequest{
		SiteId: site.id, PageSize: 1,
		PageToken: p1.GetNextPageToken(), Filter: "kind:device",
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatal("a page token belongs to its query")
	}

	// Cursor: seen through the newest; never backwards; clamped.
	seen, err := viewer.Changes.MarkChangesSeen(ctx, connect.NewRequest(&scanitv1.MarkChangesSeenRequest{SiteId: site.id}))
	if err != nil || seen.Msg.GetSeenThrough() != newest.GetId() {
		t.Fatalf("mark seen: %v %v", seen, err)
	}
	back, err := viewer.Changes.MarkChangesSeen(ctx, connect.NewRequest(&scanitv1.MarkChangesSeenRequest{SiteId: site.id, ThroughId: plcChange.GetId()}))
	if err != nil || back.Msg.GetSeenThrough() != newest.GetId() {
		t.Fatal("the cursor never moves backwards")
	}
	far, err := viewer.Changes.MarkChangesSeen(ctx, connect.NewRequest(&scanitv1.MarkChangesSeenRequest{SiteId: site.id, ThroughId: "999999999"}))
	if err != nil || far.Msg.GetSeenThrough() != newest.GetId() {
		t.Fatal("the cursor is clamped to the newest event")
	}
	if c := count(viewer); c.GetUnseen() != 0 || c.GetSeenThrough() != newest.GetId() {
		t.Fatalf("after the visit: %v", c)
	}
	if c := count(operator); c.GetUnseen() != 2 {
		t.Fatal("cursors are per user")
	}
	h.pushAs(site.id, site.cell, snmpDevice("00:1b:1b:00:00:02", "192.168.10.6", "hmi", ""))
	if c := count(viewer); c.GetUnseen() != 1 || c.GetUnseenWarning() != 1 {
		t.Fatalf("a new event is unseen: %v", c)
	}
	unseen := list(viewer, &scanitv1.ListChangesRequest{UnseenOnly: true})
	if len(unseen.GetChanges()) != 1 || !unseen.GetChanges()[0].GetUnseen() {
		t.Fatal("unseen_only")
	}

	// Triage: operators only, audited, expected is hidden by default.
	if _, err := viewer.Changes.TriageChanges(ctx, connect.NewRequest(&scanitv1.TriageChangesRequest{Ids: []string{plcChange.GetId()}, State: "expected"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("viewer triage: %v", err)
	}
	tr, err := operator.Changes.TriageChanges(ctx, connect.NewRequest(&scanitv1.TriageChangesRequest{Ids: []string{plcChange.GetId()}, State: "expected", Reason: "commissioning"}))
	if err != nil || tr.Msg.GetUpdated() != 1 {
		t.Fatalf("triage: %v %v", tr, err)
	}
	if h.count("audit_log where action = 'TriageChanges' and actor = 'local:test-operator'") != 1 {
		t.Fatal("triage is audited")
	}
	if inbox := list(viewer, &scanitv1.ListChangesRequest{}); len(inbox.GetChanges()) != 2 {
		t.Fatal("expected events leave the inbox")
	}
	withExpected := list(viewer, &scanitv1.ListChangesRequest{IncludeExpected: true})
	found := false
	for _, c := range withExpected.GetChanges() {
		if c.GetId() == plcChange.GetId() {
			found = c.GetTriageState() == "expected" && c.GetTriageBy() == "local:test-operator" && c.GetTriageReason() == "commissioning"
		}
	}
	if !found {
		t.Fatal("the triage state is visible to everyone")
	}

	// Device history of a person's machine leaves a trace.
	laptop := newest.GetDevice().GetId()
	hist := list(viewer, &scanitv1.ListChangesRequest{DeviceId: laptop})
	if len(hist.GetChanges()) != 1 || h.count("audit_log where action = 'read.device' and target = $1", laptop) != 1 {
		t.Fatal("device history of a workstation writes read.device")
	}

	// Phase 4 RPCs answer Unimplemented.
	if _, err := viewer.Changes.ListChangeExpectations(ctx, connect.NewRequest(&scanitv1.ListChangeExpectationsRequest{SiteId: site.id})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("expectations: %v", err)
	}
	// Without the CSRF header ChangeService refuses (the cursor is a write).
	if resp := viewer.post("/scanit.v1.ChangeService/MarkChangesSeen", map[string]string{"siteId": site.id}, nil); resp.StatusCode != 403 {
		t.Fatalf("no CSRF header: %s", resp.Status)
	}
	if _, err := strconv.ParseInt(newest.GetId(), 10, 64); err != nil {
		t.Fatal("ids are decimal")
	}
}

func TestExternalFirstSeen(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	h.pushAs(site.id, site.office, &scanitv1.Observation{Source: scanitv1.Source_SOURCE_FLOW, Kind: &scanitv1.Observation_Conversation{
		Conversation: &scanitv1.ConversationSighting{
			Src:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: "10.10.0.7"}}},
			Dst:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: "8.8.8.8"}}},
			Transport: scanitv1.Transport_TRANSPORT_TCP, DstPort: 443, BytesOut: 10, Packets: 1, Flows: 1,
			BucketStart: timestamppb.New(time.Now().Add(-2 * time.Minute).Truncate(time.Minute)), BucketSeconds: 60,
		},
	}})
	resp, err := admin.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: site.id, Filter: "new:<1h"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.GetConversations()) != 1 || len(resp.Msg.GetExternals()) != 1 || resp.Msg.GetExternals()[0].GetFirstSeen() == nil {
		t.Fatalf("new conversation with its endpoint's first sighting: %v", resp.Msg)
	}
	old, err := admin.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: site.id, Filter: "new:>1d"}))
	if err != nil || len(old.Msg.GetConversations()) != 0 {
		t.Fatalf("new:>1d: %v %v", old, err)
	}
	devs, err := admin.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: site.id, Filter: "new:<1h"}))
	if err != nil || len(devs.Msg.GetDevices()) != 1 {
		t.Fatalf("new: on devices: %v %v", devs, err)
	}
}

// F-50: a zone move (identity.moved, field zone) is recorded in the zone the
// device moved to; the zone it left still finds it with a zone filter.
func TestChangeFeedZoneMoveInSourceZone(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	viewer := h.as("viewer")
	h.exec(`insert into change_events (occurred_at, site_id, zone_id, kind, severity, field, new_value, detail)
		values (now(), $1, $2, 'identity.moved', 2, 'zone', 'office', jsonb_build_object('from_zone_id', $3::text))`,
		site.id, site.office, site.cell)
	list := func(filter string) int {
		t.Helper()
		resp, err := viewer.Changes.ListChanges(ctx, connect.NewRequest(&scanitv1.ListChangesRequest{SiteId: site.id, Filter: filter}))
		if err != nil {
			t.Fatal(err)
		}
		return len(resp.Msg.GetChanges())
	}
	for _, filter := range []string{"zone:office", "zone:cell-a", "zone:ot", "zone:" + site.cell} {
		if n := list(filter); n != 1 {
			t.Fatalf("%s: %d changes", filter, n)
		}
	}
	if n := list("zone:servers"); n != 0 {
		t.Fatalf("another zone: %d changes", n)
	}
}
