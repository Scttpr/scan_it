package api

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/auth"
)

func TestGetGraphSummary(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, viewer, operator := h.as("admin"), h.as("viewer"), h.as("operator")
	d := r2seed(t, h, admin)
	// cabling: a switch in the office wired to both servers
	r, err := d.col.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: []*scanitv1.Observation{
		{Source: scanitv1.Source_SOURCE_NMAP, Zone: "office", Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
			Identifiers: []*scanitv1.Identifier{idf(idIP, "10.10.0.2"), idf(idMAC, "58:97:1e:00:00:02")},
		}}},
		lldpObs("58:97:1e:00:00:02", "f8:bc:12:00:00:99"), lldpObs("58:97:1e:00:00:02", "f8:bc:12:00:00:98"),
	}}))
	if err != nil || r.Msg.GetRejected() != 0 {
		t.Fatalf("push: %v %v", r, err)
	}
	summary := func(c *userClient, filter string) *scanitv1.GetGraphSummaryResponse {
		t.Helper()
		resp, err := c.Query.GetGraphSummary(ctx, connect.NewRequest(&scanitv1.GetGraphSummaryRequest{SiteId: d.site.id, Filter: filter}))
		if err != nil {
			t.Fatalf("GetGraphSummary(%q): %v", filter, err)
		}
		return resp.Msg
	}
	describe := func(s *scanitv1.GetGraphSummaryResponse) string {
		zone := map[string]string{"": "-"}
		for _, z := range s.GetZones() {
			zone[z.GetId()] = z.GetName()
		}
		var out []string
		for _, f := range s.GetFlows() {
			dst := zone[f.GetDstZoneId()]
			if f.GetDstZoneId() == "" {
				dst = f.GetDstAsOrg() + "/" + f.GetDstCountry()
			}
			dir := ""
			if f.GetInbound() {
				dir = "<"
			}
			out = append(out, zone[f.GetSrcZoneId()]+">"+dst+dir+":"+strings.ToLower(strings.TrimPrefix(f.GetFlowClass().String(), "FLOW_CLASS_"))+
				":"+itoa(f.GetConversations())+"c"+itoa(f.GetSrcDevices())+"s"+itoa(f.GetDstEndpoints())+"d:"+strings.Join(f.GetTopAppProtos(), "+"))
		}
		return strings.Join(out, " ")
	}
	all := summary(viewer, "")
	// bytes desc: servers>servers (postgres 9000*2 + nfs 100), office>servers (smb 14000), office>GitHub (600)
	want := "servers>servers:internal:2c1s1d:postgres+nfs office>servers:internal:1c1s1d:smb office>GitHub, Inc./US:internet:1c1s1d:tls"
	if got := describe(all); got != want {
		t.Fatalf("summary\n got %s\nwant %s", got, want)
	}
	if len(all.GetZones()) != 3 || all.GetTruncated() {
		t.Fatalf("zones / truncated: %d %v", len(all.GetZones()), all.GetTruncated())
	}
	// third-party access stays visible one by one, with its ends
	if len(all.GetThirdParty()) != 1 || !all.GetThirdParty()[0].GetInbound() || len(all.GetThirdPartyDevices()) != 1 ||
		all.GetThirdPartyDevices()[0].GetId() != d.web || len(all.GetThirdPartyExternals()) != 1 ||
		all.GetThirdPartyExternals()[0].GetIp() != "203.0.113.9" {
		t.Fatalf("third party: %v / %v / %v", all.GetThirdParty(), all.GetThirdPartyDevices(), all.GetThirdPartyExternals())
	}
	if len(all.GetLinks()) != 1 || all.GetLinks()[0].GetLinks() != 2 ||
		!slices.Contains([]string{all.GetLinks()[0].GetAZoneId(), all.GetLinks()[0].GetBZoneId()}, d.site.servers) {
		t.Fatalf("cabling between zones: %v", all.GetLinks())
	}

	// The same answer from the database as from the ranking: a filter that
	// matches every conversation but is not class:/zone: forces flowSQL.
	if got := describe(summary(viewer, "port:0-65535")); got != want {
		t.Fatalf("flowSQL disagrees with the ranking\n got %s\nwant %s", got, want)
	}
	if s := summary(viewer, "port:0-65535"); len(s.GetLinks()) != 0 {
		t.Fatal("links are left out when flows are filtered")
	}
	for filter, want := range map[string]string{
		"zone:office":                 "office>servers:internal:1c1s1d:smb office>GitHub, Inc./US:internet:1c1s1d:tls",
		"class:internet":              "office>GitHub, Inc./US:internet:1c1s1d:tls",
		"!class:internet zone:office": "office>servers:internal:1c1s1d:smb",
		"proto:nfs":                   "servers>servers:internal:1c1s1d:nfs",
		"zone:office country:us":      "office>GitHub, Inc./US:internet:1c1s1d:tls",
		"zone:ot":                     "",
	} {
		if got := describe(summary(viewer, filter)); got != want {
			t.Errorf("summary %q\n got %s\nwant %s", filter, got, want)
		}
	}
	if s := summary(viewer, "zone:ot"); len(s.GetThirdParty()) != 0 || len(s.GetLinks()) != 0 {
		t.Error("zone terms apply to third-party paths and links too")
	}
	for _, bad := range []string{"kind:plc", "plc-01", "speaks:modbus", "port:x", "zone:nope", "zone:office OR zone:ot"} {
		if _, err := viewer.Query.GetGraphSummary(ctx, connect.NewRequest(&scanitv1.GetGraphSummaryRequest{SiteId: d.site.id, Filter: bad})); code(err) != connect.CodeInvalidArgument {
			t.Errorf("filter %q: %v", bad, err)
		}
	}
	// A zone name is resolved against the site: a typo is an error, not an empty answer.
	_, err = viewer.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: d.site.id, Filter: "zone:offfice"}))
	if code(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), `unknown zone "offfice" (zones: `) {
		t.Errorf("unknown zone in a device list: %v", err)
	}
	for _, ok := range []string{"zone:OFFICE", "zone:ot", "zone:off*"} {
		if _, err := viewer.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: d.site.id, Filter: ok})); err != nil {
			t.Errorf("filter %q: %v", ok, err)
		}
	}
	if _, err := viewer.Query.GetGraphSummary(ctx, connect.NewRequest(&scanitv1.GetGraphSummaryRequest{SiteId: d.site.id, Filter: "domain:github.com"})); code(err) != connect.CodePermissionDenied {
		t.Errorf("domain filter for a viewer: %v", err)
	}
	if got := describe(summary(operator, "domain:github.com")); got != "office>GitHub, Inc./US:internet:1c1s1d:tls" {
		t.Errorf("domain filter for an operator: %s", got)
	}
	one, err := viewer.Query.GetGraphSummary(ctx, connect.NewRequest(&scanitv1.GetGraphSummaryRequest{SiteId: d.site.id, MaxRows: 1}))
	if err != nil || len(one.Msg.GetFlows()) != 1 || !one.Msg.GetTruncated() {
		t.Fatalf("max_rows: %v %v", one, err)
	}
	// a window in the past is summed from the database, not the ranking
	old, err := viewer.Query.GetGraphSummary(ctx, connect.NewRequest(&scanitv1.GetGraphSummaryRequest{SiteId: d.site.id, Window: &scanitv1.TimeRange{
		From: timestamppb.New(d.now.Add(-48 * time.Hour)), To: timestamppb.New(d.now.Add(-24 * time.Hour)),
	}}))
	if err != nil || len(old.Msg.GetFlows()) != 0 || len(old.Msg.GetThirdParty()) != 0 {
		t.Fatalf("past window: %v %v", old, err)
	}

	// zone:none: the devices without a zone (the map's "No zone" node opens with it)
	var unzoned string
	if err := h.pool.QueryRow(ctx, `update devices set zone_id = null where id = (select id from devices
		where site_id = $1 and merged_into is null order by id limit 1) returning id::text`, d.site.id).Scan(&unzoned); err != nil {
		t.Fatal(err)
	}
	devs := func(filter string) []string {
		t.Helper()
		r, err := viewer.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: d.site.id, Filter: filter}))
		if err != nil {
			t.Fatalf("ListDevices(%q): %v", filter, err)
		}
		var ids []string
		for _, x := range r.Msg.GetDevices() {
			ids = append(ids, x.GetId())
		}
		return ids
	}
	if got := devs("zone:none"); len(got) != 1 || got[0] != unzoned {
		t.Errorf("zone:none = %v, want [%s]", got, unzoned)
	}
	if got := devs("zone:NONE,office"); !slices.Contains(got, unzoned) || len(got) < 2 {
		t.Errorf("zone:none,office = %v", got)
	}
	if got := devs("!zone:none"); slices.Contains(got, unzoned) || len(got) == 0 {
		t.Errorf("!zone:none = %v", got)
	}
	g, err := viewer.Query.GetGraph(ctx, connect.NewRequest(&scanitv1.GetGraphRequest{SiteId: d.site.id, Filter: "zone:none"}))
	if err != nil || len(g.Msg.GetDevices()) == 0 {
		t.Fatalf("GetGraph zone:none: %v %v", g, err)
	}
	for _, x := range g.Msg.GetDevices() {
		if x.GetId() == unzoned {
			continue
		}
		// other devices only as the far end of the unzoned device's edges
		if x.GetZoneId() == "" {
			t.Errorf("unexpected unzoned device %s", x.GetId())
		}
	}
	if _, err := viewer.Query.GetGraphSummary(ctx, connect.NewRequest(&scanitv1.GetGraphSummaryRequest{SiteId: d.site.id, Filter: "zone:none"})); err != nil {
		t.Errorf("summary zone:none: %v", err)
	}
}

func lldpObs(a, b string) *scanitv1.Observation {
	return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_LLDP, Kind: &scanitv1.Observation_Link{Link: &scanitv1.LinkSighting{
		A: &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idf(idMAC, a)}, InterfaceName: "p1"},
		B: &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idf(idMAC, b)}, InterfaceName: "p2"},
	}}}
}

func itoa(n uint32) string { return strconv.FormatUint(uint64(n), 10) }

func uintString(n uint32) string { return itoa(n) }

// The ranked list (unfiltered, live window) and the query give the same
// pages, in the same order, with the same totals.
func TestListConversationsRankedEqualsQuery(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, viewer := h.as("admin"), h.as("viewer")
	d := r2seed(t, h, admin)
	page := func(filter, order, token string) *scanitv1.ListConversationsResponse {
		t.Helper()
		r, err := viewer.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{
			SiteId: d.site.id, Filter: filter, OrderBy: order, PageSize: 2, PageToken: token,
		}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	walk := func(filter, order string) (ids []string, total uint32) {
		token := ""
		for {
			p := page(filter, order, token)
			for _, c := range p.GetConversations() {
				ids = append(ids, c.GetId()+"/"+uintString(uint32(c.GetBytesOut()))+"/"+uintString(uint32(c.GetFlows())))
			}
			total = p.GetTotal()
			if token = p.GetNextPageToken(); token == "" {
				return ids, total
			}
		}
	}
	for _, order := range []string{"", "bytes asc", "flows desc", "bytes_in", "packets desc"} {
		for _, filter := range [][2]string{{"", "port:0-65535"}, {"class:internal", "class:internal port:0-65535"}, {"!class:internal", "!class:internal port:0-65535"}} {
			ranked, rt := walk(filter[0], order)
			queried, qt := walk(filter[1], order)
			if strings.Join(ranked, ",") != strings.Join(queried, ",") || rt != qt || len(ranked) != int(rt) {
				t.Errorf("order %q filter %q:\n ranked %v (%d)\nqueried %v (%d)", order, filter[0], ranked, rt, queried, qt)
			}
		}
	}
	if len(h.api.ranks.entries) == 0 {
		t.Fatal("the unfiltered list should have used a ranking")
	}
}

// Decoded flags, collector provenance of facts, seen_from_outside.
func TestRoundThreeFields(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, viewer := h.as("admin"), h.as("viewer")
	site := h.site(admin)
	office := h.enrol(admin, site.id, site.office, "office-flow", scanitv1.CollectorMode_COLLECTOR_MODE_FLOW, scanitv1.CollectorMode_COLLECTOR_MODE_SCAN)
	cell := h.enrol(admin, site.id, site.cell, "cell-sensor", scanitv1.CollectorMode_COLLECTOR_MODE_SENSOR)
	now := time.Now().UTC().Truncate(time.Minute)
	conv := func(src, dst string, port uint32, app string, decoded, sampled bool) *scanitv1.Observation {
		source := scanitv1.Source_SOURCE_FLOW
		if decoded {
			source = scanitv1.Source_SOURCE_ZEEK
		}
		return &scanitv1.Observation{Source: source, Kind: &scanitv1.Observation_Conversation{Conversation: &scanitv1.ConversationSighting{
			Src: &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idf(idIP, src)}}, Dst: &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idf(idIP, dst)}},
			Transport: scanitv1.Transport_TRANSPORT_TCP, DstPort: port, AppProto: app, AppProtoDecoded: decoded, Sampled: sampled,
			BucketStart: timestamppb.New(now.Add(-5 * time.Minute)), BucketSeconds: 60, BytesOut: 10, BytesIn: 10, Packets: 1, Flows: 1,
		}}}
	}
	push := func(c *collectorClient, obs ...*scanitv1.Observation) *scanitv1.PushObservationsResponse {
		t.Helper()
		r, err := c.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: obs}))
		if err != nil || r.Msg.GetRejected() != 0 {
			t.Fatalf("push: %v %v", r, err)
		}
		return r.Msg
	}
	push(cell, &scanitv1.Observation{Source: scanitv1.Source_SOURCE_ZEEK, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
		Identifiers: []*scanitv1.Identifier{idf(idIP, "192.168.10.10"), idf(idMAC, "00:1b:1b:00:00:10")},
		Attributes: []*scanitv1.Attribute{
			{Key: "vendor", Value: "Siemens", Confidence: 80},
			{Key: "ot.protocols", Value: "s7comm"},
			{Key: "device_kind", Value: "plc"},
		},
	}}}, conv("192.168.10.20", "192.168.10.10", 102, "s7comm", true, false))
	push(office, deviceObs("10.10.1.5", "f8:bc:12:00:00:05"), conv("10.10.1.5", "10.20.0.9", 443, "https", false, true))

	plc := h.str("select device_id::text from identifiers where value = '00:1b:1b:00:00:10'")
	dev, err := viewer.Query.GetDevice(ctx, connect.NewRequest(&scanitv1.GetDeviceRequest{Id: plc}))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range dev.Msg.GetDevice().GetFacts() {
		if f.GetCollectorId() != cell.id || f.GetCollectorName() != "cell-sensor" {
			t.Errorf("fact without its collector: %v", f)
		}
	}
	if len(dev.Msg.GetDevice().GetRedacted()) != 0 {
		t.Error("nothing is withheld for a PLC")
	}
	// the far end the office collector saw in the server zone
	remote := h.str("select device_id::text from identifiers where value = '10.20.0.9'")
	list, err := viewer.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: site.id, Filter: "ip:10.20.0.9"}))
	if err != nil || len(list.Msg.GetDevices()) != 1 || list.Msg.GetDevices()[0].GetId() != remote || !list.Msg.GetDevices()[0].GetSeenFromOutside() {
		t.Fatalf("seen_from_outside: %v %v", list, err)
	}
	convs, err := viewer.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: site.id}))
	if err != nil {
		t.Fatal(err)
	}
	flags := map[string]string{}
	for _, c := range convs.Msg.GetConversations() {
		flags[c.GetAppProto()] = map[bool]string{true: "decoded", false: "guessed"}[c.GetAppProtoDecoded()] + "/" +
			map[bool]string{true: "sampled", false: "exact"}[c.GetSampled()]
	}
	if flags["s7comm"] != "decoded/exact" || flags["https"] != "guessed/sampled" {
		t.Fatalf("conversation flags: %v", flags)
	}
	// speaks: matches by conversation and by ot.protocols
	for filter, want := range map[string]int{"speaks:s7comm": 2, "speaks:https": 2, "speaks:modbus": 0, "speaks:s7comm kind:plc": 1} {
		r, err := viewer.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: site.id, Filter: filter}))
		if err != nil || len(r.Msg.GetDevices()) != want {
			t.Errorf("%s: %v %v", filter, r, err)
		}
	}
	h.exec("delete from conversations where app_proto = 's7comm'")
	r2, err := viewer.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: site.id, Filter: "speaks:s7comm"}))
	if err != nil || len(r2.Msg.GetDevices()) != 1 || r2.Msg.GetDevices()[0].GetId() != plc {
		t.Fatalf("speaks: through ot.protocols: %v %v", r2, err)
	}
}

// Item 4: a domain an operator sees is withheld from viewers wherever the
// endpoint is returned, when a person's machine talks to it.
func TestExternalDomainWithheldFromViewers(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, viewer, operator := h.as("admin"), h.as("viewer"), h.as("operator")
	d := r2seed(t, h, admin)
	// a server also talks to github: the domain stays withheld (it is a
	// property of the endpoint, and a second query would give it away)
	r, err := d.col.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: []*scanitv1.Observation{
		{Source: scanitv1.Source_SOURCE_FLOW, Zone: "servers", Kind: &scanitv1.Observation_Conversation{Conversation: &scanitv1.ConversationSighting{
			Src: &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idf(idIP, "10.20.0.6")}}, Dst: &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idf(idIP, "140.82.112.3")}},
			Transport: scanitv1.Transport_TRANSPORT_TCP, DstPort: 22, AppProto: "ssh", DstDomain: "github.com",
			BucketStart: timestamppb.New(d.now.Add(-3 * time.Minute)), BucketSeconds: 60, BytesOut: 5, BytesIn: 5, Packets: 1, Flows: 1,
		}}},
	}}))
	if err != nil || r.Msg.GetRejected() != 0 {
		t.Fatalf("push: %v %v", r, err)
	}
	github := h.str("select id::text from external_endpoints where host(ip) = '140.82.112.3'")
	vendor := h.str("select id::text from external_endpoints where host(ip) = '203.0.113.9'")
	h.exec("update external_endpoints set domain = 'support.vendor.example' where id = $1", vendor)
	sshConv := h.str("select id::text from conversations where app_proto = 'ssh'")

	domains := func(exts []*scanitv1.ExternalEndpoint) map[string]string {
		out := map[string]string{}
		for _, e := range exts {
			out[e.GetIp()] = e.GetDomain() + "|" + e.GetAsOrg() + "|" + e.GetCountry()
		}
		return out
	}
	for _, tc := range []struct {
		c          *userClient
		github     string
		redactConv []string
	}{
		{viewer, "|GitHub, Inc.|US", []string{redactedExternalDomain, redactedDstDomains}},
		{operator, "github.com|GitHub, Inc.|US", nil},
	} {
		lc, err := tc.c.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: d.site.id}))
		if err != nil {
			t.Fatal(err)
		}
		lq, err := tc.c.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: d.site.id, Filter: "endpoint:" + github}))
		if err != nil {
			t.Fatal(err)
		}
		gg, err := tc.c.Query.GetGraph(ctx, connect.NewRequest(&scanitv1.GetGraphRequest{
			SiteId: d.site.id,
			Layers: []scanitv1.GraphLayer{scanitv1.GraphLayer_GRAPH_LAYER_EXTERNAL_FLOWS},
		}))
		if err != nil {
			t.Fatal(err)
		}
		for name, got := range map[string]map[string]string{
			"list": domains(lc.Msg.GetExternals()), "list endpoint:": domains(lq.Msg.GetExternals()), "graph": domains(gg.Msg.GetExternals()),
		} {
			if got["140.82.112.3"] != tc.github || got["203.0.113.9"] != "support.vendor.example||" && name != "list endpoint:" {
				t.Errorf("%s: %v", name, got)
			}
		}
		if len(lq.Msg.GetConversations()) != 2 {
			t.Errorf("endpoint: filter: %v", lq.Msg.GetConversations())
		}
		// GetConversation of the server's ssh conversation: the external's
		// domain and the conversation's domains are withheld from viewers
		gc, err := tc.c.Query.GetConversation(ctx, connect.NewRequest(&scanitv1.GetConversationRequest{Id: sshConv}))
		if err != nil {
			t.Fatal(err)
		}
		if gc.Msg.GetDstExternal().GetDomain()+"|"+gc.Msg.GetDstExternal().GetAsOrg()+"|"+gc.Msg.GetDstExternal().GetCountry() != tc.github ||
			!slices.Equal(gc.Msg.GetRedacted(), tc.redactConv) || (tc.c == viewer) != (len(gc.Msg.GetDstDomains()) == 0) {
			t.Errorf("GetConversation: %v redacted %v", gc.Msg.GetDstExternal(), gc.Msg.GetRedacted())
		}
	}
	// counts and order do not depend on the role (nothing is sorted or counted by domain)
	totals := map[string]string{}
	for name, c := range map[string]*userClient{"viewer": viewer, "operator": operator} {
		for _, order := range []string{"", "app_proto", "last_seen desc"} {
			r, err := c.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: d.site.id, OrderBy: order, Filter: "external:true"}))
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, cv := range r.Msg.GetConversations() {
				ids = append(ids, cv.GetId())
			}
			totals[name] += order + ":" + itoa(r.Msg.GetTotal()) + strings.Join(ids, ",") + ";"
		}
	}
	if totals["viewer"] != totals["operator"] {
		t.Fatalf("order or counts differ by role: %v", totals)
	}
	// the vendor's domain is not withheld (no person's machine talks to it)
	gc, err := viewer.Query.GetConversation(ctx, connect.NewRequest(&scanitv1.GetConversationRequest{Id: d.conv["rdp"]}))
	if err != nil || gc.Msg.GetDstExternal().GetDomain() != "support.vendor.example" || !slices.Equal(gc.Msg.GetRedacted(), []string{redactedAccount}) {
		t.Fatalf("vendor endpoint: %v %v", gc, err)
	}
	// the workstation's own conversation: everything named
	tls := h.str("select id::text from conversations where app_proto = 'tls'")
	gc, err = viewer.Query.GetConversation(ctx, connect.NewRequest(&scanitv1.GetConversationRequest{Id: tls}))
	if err != nil || !slices.Equal(gc.Msg.GetRedacted(), []string{redactedSrcProcesses, redactedDstProcesses, redactedDstDomains, redactedExternalDomain}) ||
		gc.Msg.GetDstExternal().GetDomain() != "" {
		t.Fatalf("workstation conversation: %v %v", gc, err)
	}
	dev, err := viewer.Query.GetDevice(ctx, connect.NewRequest(&scanitv1.GetDeviceRequest{Id: d.ws}))
	if err != nil || !slices.Equal(dev.Msg.GetDevice().GetRedacted(), []string{redactedProcesses}) || len(dev.Msg.GetDevice().GetProcesses()) != 0 {
		t.Fatalf("workstation device: %v %v", dev, err)
	}
	// the overview: third-party externals are redacted by the same rule
	h.exec("update conversations set flow_class = 'third_party' where app_proto = 'tls'")
	s, err := viewer.Query.GetGraphSummary(ctx, connect.NewRequest(&scanitv1.GetGraphSummaryRequest{SiteId: d.site.id}))
	if err != nil {
		t.Fatal(err)
	}
	if got := domains(s.Msg.GetThirdPartyExternals()); got["140.82.112.3"] != "|GitHub, Inc.|US" || got["203.0.113.9"] != "support.vendor.example||" {
		t.Fatalf("summary third-party externals: %v", got)
	}
	// search: no match by a withheld domain, no domain in the hit
	sr, err := viewer.Query.Search(ctx, connect.NewRequest(&scanitv1.SearchRequest{SiteId: d.site.id, Query: "github.com"}))
	if err != nil || len(sr.Msg.GetHits()) != 0 {
		t.Fatalf("search by a withheld domain: %v %v", sr, err)
	}
	sr, err = viewer.Query.Search(ctx, connect.NewRequest(&scanitv1.SearchRequest{SiteId: d.site.id, Query: "140.82"}))
	if err != nil || len(sr.Msg.GetHits()) != 1 || sr.Msg.GetHits()[0].GetExternal().GetDomain() != "" || sr.Msg.GetHits()[0].GetMatched() != "140.82.112.3" {
		t.Fatalf("search by address: %v %v", sr, err)
	}
}

func TestUndoMergeRPC(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator, viewer := h.as("admin"), h.as("operator"), h.as("viewer")
	d := r2seed(t, h, admin)
	if _, err := operator.Admin.MergeDevices(ctx, connect.NewRequest(&scanitv1.MergeDevicesRequest{KeepId: d.fs, MergeId: d.web, Reason: "same box"})); err != nil {
		t.Fatal(err)
	}
	if _, err := viewer.Admin.UndoMerge(ctx, connect.NewRequest(&scanitv1.UndoMergeRequest{DeviceId: d.fs})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("viewer undid a merge: %v", err)
	}
	for _, bad := range []*scanitv1.UndoMergeRequest{{}, {DecisionId: "x"}, {DecisionId: "-1"}, {DeviceId: "nope"}} {
		if _, err := operator.Admin.UndoMerge(ctx, connect.NewRequest(bad)); code(err) != connect.CodeInvalidArgument {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := operator.Admin.UndoMerge(ctx, connect.NewRequest(&scanitv1.UndoMergeRequest{DeviceId: d.ws})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("a device without a merge: %v", err)
	}
	decision := h.str("select id::text from merge_decisions where action = 'merge'")
	if _, err := operator.Admin.UndoMerge(ctx, connect.NewRequest(&scanitv1.UndoMergeRequest{DecisionId: decision, DeviceId: d.ws})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("decision and device that do not match: %v", err)
	}
	resp, err := operator.Admin.UndoMerge(ctx, connect.NewRequest(&scanitv1.UndoMergeRequest{DeviceId: d.fs, Reason: "two machines"}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetSurvivor().GetSummary().GetId() != d.fs || resp.Msg.GetRestored().GetSummary().GetId() != d.web ||
		len(resp.Msg.GetRestored().GetIdentifiers()) == 0 {
		t.Fatalf("undo: %v", resp.Msg)
	}
	if h.count("audit_log where action = 'UndoMerge' and actor = 'local:test-operator' and target = $1 and detail->>'restored' = $2", d.fs, d.web) != 1 {
		t.Fatal("undo must be audited with the actor")
	}
	// done once: neither the decision nor the device can be undone again
	if _, err := operator.Admin.UndoMerge(ctx, connect.NewRequest(&scanitv1.UndoMergeRequest{DecisionId: decision})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("second undo of the decision: %v", err)
	}
	if _, err := operator.Admin.UndoMerge(ctx, connect.NewRequest(&scanitv1.UndoMergeRequest{DeviceId: d.fs})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("second undo by device: %v", err)
	}
	if _, err := operator.Admin.UndoMerge(ctx, connect.NewRequest(&scanitv1.UndoMergeRequest{DecisionId: "999999"})); code(err) != connect.CodeNotFound {
		t.Fatalf("unknown decision: %v", err)
	}
}

func TestQuarantineReview(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator, viewer := h.as("admin"), h.as("operator"), h.as("viewer")
	site := h.site(admin)
	office := h.enrol(admin, site.id, site.office, "office-1", scanitv1.CollectorMode_COLLECTOR_MODE_SCAN)
	servers := h.enrol(admin, site.id, site.servers, "servers-1", scanitv1.CollectorMode_COLLECTOR_MODE_SCAN)
	push := func(c *collectorClient, obs ...*scanitv1.Observation) *scanitv1.PushObservationsResponse {
		t.Helper()
		r, err := c.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: obs}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	withVendor := func(o *scanitv1.Observation, v string) *scanitv1.Observation {
		o.GetDevice().Attributes = append(o.GetDevice().Attributes, &scanitv1.Attribute{Key: "vendor", Value: v, Confidence: 60})
		return o
	}
	push(servers, deviceObs("10.20.0.5", "f8:bc:12:00:00:99"))
	// the office collector describes the server (a foreign device) and a new
	// device at a server-zone address
	batch := uuid.NewString()
	r, err := office.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: batch, Observations: []*scanitv1.Observation{
		withVendor(deviceObs("10.20.0.5", "f8:bc:12:00:00:99"), "EVIL"),
		withVendor(deviceObs("10.20.0.77", "aa:00:00:00:77:01"), "Acme"),
	}}))
	if err != nil || r.Msg.GetQuarantined() != 2 || r.Msg.GetAccepted() != 2 {
		t.Fatalf("push: %v %v", r, err)
	}
	// a resent batch reports the same counts
	again, err := office.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: batch}))
	if err != nil || again.Msg.GetQuarantined() != 2 {
		t.Fatalf("resent batch: %v %v", again, err)
	}
	push(office, withVendor(deviceObs("10.20.0.77", "aa:00:00:00:77:01"), "Acme")) // a repeat folds

	list := func() []*scanitv1.QuarantinedSighting {
		t.Helper()
		resp, err := operator.Admin.ListQuarantinedSightings(ctx, connect.NewRequest(&scanitv1.ListQuarantinedSightingsRequest{SiteId: site.id}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg.GetSightings()
	}
	if _, err := viewer.Admin.ListQuarantinedSightings(ctx, connect.NewRequest(&scanitv1.ListQuarantinedSightingsRequest{})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("viewer listed the queue: %v", err)
	}
	q := list()
	if len(q) != 2 {
		t.Fatalf("queue: %v", q)
	}
	var foreign, fresh *scanitv1.QuarantinedSighting
	for _, s := range q {
		if s.GetTargetDevice() != nil {
			foreign = s
		} else {
			fresh = s
		}
	}
	if foreign == nil || fresh == nil || foreign.GetCollectorId() != office.id || foreign.GetCollectorName() != "office-1" ||
		foreign.GetCollectorZoneId() != site.office || foreign.GetTargetZoneId() != site.servers || foreign.GetReason() == "" ||
		fresh.GetOccurrences() != 2 || fresh.GetTargetZoneId() != site.servers || len(fresh.GetIdentifiers()) != 2 ||
		len(fresh.GetFacts()) != 1 || fresh.GetFacts()[0].GetValue() != "Acme" || fresh.GetFacts()[0].GetCollectorId() != office.id {
		t.Fatalf("queue entries:\n%v\n%v", foreign, fresh)
	}

	resolve := func(c *userClient, id string, apply bool) error {
		_, err := c.Admin.ResolveQuarantinedSighting(ctx, connect.NewRequest(&scanitv1.ResolveQuarantinedSightingRequest{Id: id, Apply: apply, Reason: "reviewed"}))
		return err
	}
	if err := resolve(viewer, fresh.GetId(), true); code(err) != connect.CodePermissionDenied {
		t.Fatalf("viewer resolved: %v", err)
	}
	for _, bad := range []string{"", "x", "1", "1-zz", "-1-0", "1-00112233445566"} {
		if err := resolve(operator, bad, true); code(err) != connect.CodeInvalidArgument {
			t.Errorf("id %q: %v", bad, err)
		}
	}
	if err := resolve(operator, "999999-0", true); code(err) != connect.CodeNotFound {
		t.Fatalf("unknown id: %v", err)
	}
	// the collector changes the content after the review was listed: the
	// reviewed id no longer applies
	push(office, withVendor(deviceObs("10.20.0.77", "aa:00:00:00:77:02"), "Swapped"))
	if err := resolve(operator, fresh.GetId(), true); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("stale review: %v", err)
	}
	for _, s := range list() {
		if s.GetTargetDevice() == nil {
			fresh = s
		}
	}
	if fresh.GetFacts()[0].GetValue() != "Swapped" || fresh.GetOccurrences() != 3 {
		t.Fatalf("relisted entry: %v", fresh)
	}
	if err := resolve(operator, fresh.GetId(), true); err != nil {
		t.Fatal(err)
	}
	dev := h.str("select device_id::text from identifiers where value = 'aa:00:00:00:77:02'")
	if dev == "" || h.str("select zone_id::text from devices where id = $1", dev) != site.servers ||
		h.count("attributes where device_id = $1 and value = 'Swapped' and collector_id = $2", dev, office.id) != 1 {
		t.Fatal("the applied sighting creates the device, with the facts of its collector")
	}
	if h.count("audit_log where action = 'ResolveQuarantinedSighting' and actor = 'local:test-operator' and target = $1 and (detail->>'apply')::boolean", fresh.GetId()) != 1 {
		t.Fatal("applying is audited with the actor")
	}
	if err := resolve(operator, fresh.GetId(), true); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("resolved twice: %v", err)
	}
	// discard the claim about the server: nothing changes on the server
	if err := resolve(operator, foreign.GetId(), false); err != nil {
		t.Fatal(err)
	}
	if h.count("attributes where value = 'EVIL'") != 0 || len(list()) != 0 {
		t.Fatal("discarding changes nothing and empties the queue")
	}
	// a revoked collector's sighting can only be discarded
	push(office, deviceObs("10.20.0.78", "aa:00:00:00:78:01"))
	last := list()[0]
	if _, err := admin.Admin.RevokeCollector(ctx, connect.NewRequest(&scanitv1.RevokeCollectorRequest{Id: office.id})); err != nil {
		t.Fatal(err)
	}
	if err := resolve(operator, last.GetId(), true); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("applied a revoked collector's sighting: %v", err)
	}
	if err := resolve(operator, last.GetId(), false); err != nil {
		t.Fatal(err)
	}
}

// F-25: guesses spread over many addresses slow the account down (never a
// lockout), and an IPv6 client is one client per /64.
func TestF25LoginThrottlePerAccountAndPrefix(t *testing.T) {
	h := newHarness(t, Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}})
	h.as("admin")
	h.api.loginBackoff = &auth.Backoff{Free: 1000, Base: time.Minute, Max: time.Minute}
	h.api.loginIPBackoff = &auth.Backoff{Free: 3, Base: time.Minute, Max: time.Minute}
	h.api.loginAccountBackoff = &auth.Backoff{Free: 5, Base: 300 * time.Millisecond, Max: 300 * time.Millisecond}
	login := func(user, password, from string) int {
		return h.anonymous().post("/auth/login", map[string]string{"username": user, "password": password},
			map[string]string{CSRFHeader: "1", "X-Forwarded-For": from}).StatusCode
	}
	// 40 guesses from one /64, each from another address: the /64 is one client
	limited := 0
	for i := 0; i < 40; i++ {
		if login("nobody-"+strconv.Itoa(i), "wrong password 123", "2001:db8:1:2::"+strconv.FormatInt(int64(i+1), 16)) == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited < 30 {
		t.Fatalf("an IPv6 /64 must be throttled as one client: only %d of 40 refused", limited)
	}
	// guesses against one account from many IPv4 addresses
	for i := 0; i < 8; i++ {
		login("test-admin", "wrong password 123", "198.51.100."+strconv.Itoa(i+1))
	}
	if got := login("test-admin", testPassword, "203.0.113.200"); got != http.StatusTooManyRequests {
		t.Fatalf("the account should be slowed down: %d", got)
	}
	time.Sleep(350 * time.Millisecond) // the delay is bounded: no lockout
	if got := login("test-admin", testPassword, "203.0.113.200"); got != http.StatusNoContent {
		t.Fatalf("after the delay the right password works: %d", got)
	}
}

// Jobs go only to collectors enrolled for them: nmap scan, SNMP walk
// netgear, host inventory agent.
func TestJobKindNeedsMode(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator := h.as("admin"), h.as("operator")
	site := h.site(admin)
	col := h.enrol(admin, site.id, site.office, "office-netgear", scanitv1.CollectorMode_COLLECTOR_MODE_NETGEAR)
	create := func(job *scanitv1.Job) error {
		_, err := operator.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: col.id, Job: job}))
		return err
	}
	if err := create(nmapJob("10.10.1.0/24")); code(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "scan mode") {
		t.Fatalf("nmap job for a netgear collector: %v", err)
	}
	if err := create(&scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY, Spec: &scanitv1.Job_HostInventory{}}); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("host inventory for a non-agent collector: %v", err)
	}
	if err := create(&scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK, Spec: &scanitv1.Job_SnmpWalk{
		SnmpWalk: &scanitv1.SnmpWalkSpec{Targets: []string{"10.10.1.1"}, CredentialRef: "ro"},
	}}); err != nil {
		t.Fatalf("SNMP walk for a netgear collector: %v", err)
	}
}
