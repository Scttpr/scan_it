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

// Collector health and certificate expiry, the duplicate flag of a resent
// batch.
func TestCollectorComponentsAndDuplicate(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, viewer := h.as("admin"), h.as("viewer")
	site := h.site(admin)
	col := h.enrol(admin, site.id, site.office, "office-flow", scanitv1.CollectorMode_COLLECTOR_MODE_FLOW, scanitv1.CollectorMode_COLLECTOR_MODE_SCAN)
	since := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	if _, err := col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{Components: []*scanitv1.ComponentStatus{
		{Name: "flow", Healthy: true, Detail: "listening on :2055", Since: timestamppb.New(since), Observations: 42},
		{Name: "sensor\x00<script>", Healthy: false, Detail: strings.Repeat("x", 1000)},
	}})); err != nil {
		t.Fatal(err)
	}
	list, err := viewer.Admin.ListCollectors(ctx, connect.NewRequest(&scanitv1.ListCollectorsRequest{SiteId: site.id}))
	if err != nil || len(list.Msg.GetCollectors()) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	c := list.Msg.GetCollectors()[0]
	if len(c.GetComponents()) != 2 || c.GetComponents()[0].GetObservations() != 42 || !c.GetComponents()[0].GetSince().AsTime().Equal(since) ||
		strings.ContainsRune(c.GetComponents()[1].GetName(), 0) || len(c.GetComponents()[1].GetDetail()) > 256 {
		t.Fatalf("components: %v", c.GetComponents())
	}
	if exp := c.GetCertificateExpires().AsTime(); exp.Before(time.Now().Add(29*24*time.Hour)) || exp.After(time.Now().Add(31*24*time.Hour)) {
		t.Fatalf("certificate expiry: %v", exp)
	}
	// a renewal is pending until used; its expiry shows once it is current
	key, csr := newCSR(t)
	r, err := col.rpc.RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: csr}))
	if err != nil {
		t.Fatal(err)
	}
	pair := keyPair(t, r.Msg.GetCertificatePem(), key)
	if _, err := h.rpcClient(&pair).PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatal(err)
	}
	if h.count("collectors where id = $1 and cert_not_after is not null and pending_cert_not_after is null", col.id) != 1 {
		t.Fatal("the renewed certificate's expiry must become the current one")
	}
	batch := uuid.NewString()
	req := &scanitv1.PushObservationsRequest{BatchId: batch, Observations: []*scanitv1.Observation{deviceObs("10.10.1.1", "aa:00:00:00:00:01")}}
	first, err := col.rpc.PushObservations(ctx, connect.NewRequest(req))
	if err != nil || first.Msg.GetDuplicate() {
		t.Fatalf("first push: %v %v", first, err)
	}
	again, err := col.rpc.PushObservations(ctx, connect.NewRequest(req))
	if err != nil || !again.Msg.GetDuplicate() || again.Msg.GetAccepted() != 1 {
		t.Fatalf("resent batch: %v %v", again, err)
	}
	// the zone's domain switch reaches the collector
	h.exec("update zones set collect_domains = true where id = $1", site.office)
	poll, err := h.rpcClient(&pair).PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if err != nil || !poll.Msg.GetPolicy().GetCollectDomains() {
		t.Fatalf("policy: %v %v", poll, err)
	}
}

func TestMergeHistoryForOperatorsOnly(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator, viewer := h.as("admin"), h.as("operator"), h.as("viewer")
	d := r2seed(t, h, admin)
	before, err := admin.Query.GetDevice(ctx, connect.NewRequest(&scanitv1.GetDeviceRequest{Id: d.fs}))
	if err != nil {
		t.Fatal(err)
	}
	keptName := before.Msg.GetDevice().GetSummary().GetDisplayName()
	m, err := operator.Admin.MergeDevices(ctx, connect.NewRequest(&scanitv1.MergeDevicesRequest{KeepId: d.fs, MergeId: d.web, Reason: "same box"}))
	if err != nil || len(m.Msg.GetDevice().GetMergeHistory()) != 1 {
		t.Fatalf("merge: %v %v", m, err)
	}
	get := func(c *userClient) []*scanitv1.MergeRecord {
		t.Helper()
		r, err := c.Query.GetDevice(ctx, connect.NewRequest(&scanitv1.GetDeviceRequest{Id: d.fs}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetDevice().GetMergeHistory()
	}
	hist := get(operator)
	if len(hist) != 1 || hist[0].GetMergedDeviceName() != "web-01" || hist[0].GetDecidedBy() != "local:test-operator" ||
		hist[0].GetReason() != "same box" || !hist[0].GetUndoable() || hist[0].GetAt() == nil {
		t.Fatalf("merge history: %v", hist)
	}
	// Both names as the merge recorded them, whatever the records are called
	// now (QA: the survivor took the hostname, the undo said "nas-01" twice).
	h.exec("update devices set display_name = 'renamed' where id = any($1::uuid[])", []string{d.fs, d.web})
	if hist := get(operator); hist[0].GetMergedDeviceName() != "web-01" || hist[0].GetKeptDeviceName() != keptName || keptName == "" {
		t.Fatalf("recorded names: %v (kept was %q)", hist, keptName)
	}
	if len(get(viewer)) != 0 {
		t.Fatal("viewers do not receive the merge history")
	}
	if _, err := operator.Admin.UndoMerge(ctx, connect.NewRequest(&scanitv1.UndoMergeRequest{DecisionId: hist[0].GetDecisionId()})); err != nil {
		t.Fatal(err)
	}
	if hist := get(admin); len(hist) != 1 || hist[0].GetUndoable() {
		t.Fatalf("an undone merge is listed but no longer undoable: %v", hist)
	}
}

// Phase 4 and 5 through the API: process and software filters, tool and
// account, the viewer rules.
func TestProcessToolAccountThroughTheAPI(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator, viewer := h.as("admin"), h.as("operator"), h.as("viewer")
	d := r2seed(t, h, admin)
	h.exec("update conversations set remote_access_tool = 'rdp-gateway', remote_access_account = 'acme-jdoe' where app_proto = 'rdp'")
	h.exec(`insert into software (device_id, vendor, product, version, source) values ($1, 'f5', 'nginx', '1.24', 'agent')`, d.web)
	list := func(c *userClient, filter string) ([]*scanitv1.Conversation, error) {
		r, err := c.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: d.site.id, Filter: filter}))
		if err != nil {
			return nil, err
		}
		return r.Msg.GetConversations(), nil
	}
	apps := func(cs []*scanitv1.Conversation) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.GetAppProto())
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	// process: a server's process for everyone; a workstation's only for operators
	for _, tc := range []struct {
		c      *userClient
		filter string
		want   string
	}{
		{viewer, "process:nginx", "nfs"},
		{operator, "process:nginx", "nfs"},
		{viewer, "process:firefox", ""},
		{operator, "process:firefox", "tls"},
		{operator, "process:fire*", "tls"},
		{operator, "!process:firefox port:443", ""},
	} {
		got, err := list(tc.c, tc.filter)
		if err != nil || apps(got) != tc.want {
			t.Errorf("%s (privileged=%v): %q %v, want %q", tc.filter, tc.c == operator, apps(got), err, tc.want)
		}
	}
	// tool: and account: are for operators and above
	for _, f := range []string{"tool:rdp-gateway", "account:acme-jdoe"} {
		if _, err := list(viewer, f); code(err) != connect.CodePermissionDenied {
			t.Errorf("viewer %s: %v", f, err)
		}
		if got, err := list(operator, f); err != nil || apps(got) != "rdp" {
			t.Errorf("operator %s: %v %v", f, got, err)
		}
	}
	// the account is withheld from viewers everywhere, the tool is not
	vc, _ := list(viewer, "class:third_party")
	oc, _ := list(operator, "class:third_party")
	if len(vc) != 1 || vc[0].GetRemoteAccessAccount() != "" || vc[0].GetRemoteAccessTool() != "rdp-gateway" ||
		len(oc) != 1 || oc[0].GetRemoteAccessAccount() != "acme-jdoe" {
		t.Fatalf("account in lists: viewer %v operator %v", vc, oc)
	}
	gc, err := viewer.Query.GetConversation(ctx, connect.NewRequest(&scanitv1.GetConversationRequest{Id: d.conv["rdp"]}))
	if err != nil || gc.Msg.GetConversation().GetRemoteAccessAccount() != "" || !slices.Contains(gc.Msg.GetRedacted(), redactedAccount) {
		t.Fatalf("GetConversation: %v %v", gc, err)
	}
	s, err := viewer.Query.GetGraphSummary(ctx, connect.NewRequest(&scanitv1.GetGraphSummaryRequest{SiteId: d.site.id}))
	if err != nil || len(s.Msg.GetThirdParty()) != 1 || s.Msg.GetThirdParty()[0].GetRemoteAccessAccount() != "" ||
		s.Msg.GetThirdParty()[0].GetRemoteAccessTool() != "rdp-gateway" {
		t.Fatalf("summary third party: %v %v", s, err)
	}
	g, err := viewer.Query.GetGraph(ctx, connect.NewRequest(&scanitv1.GetGraphRequest{SiteId: d.site.id, Layers: []scanitv1.GraphLayer{scanitv1.GraphLayer_GRAPH_LAYER_EXTERNAL_FLOWS}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range g.Msg.GetConversations() {
		if c.GetRemoteAccessAccount() != "" {
			t.Fatal("GetGraph leaked an account to a viewer")
		}
	}
	// the withheld external domain is flagged as such
	for _, e := range g.Msg.GetExternals() {
		if e.GetIp() == "140.82.112.3" && (!e.GetDomainRedacted() || e.GetDomain() != "") {
			t.Fatalf("domain_redacted: %v", e)
		}
	}
	// software: on devices
	dl, err := viewer.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: d.site.id, Filter: "software:nginx"}))
	if err != nil || len(dl.Msg.GetDevices()) != 1 || dl.Msg.GetDevices()[0].GetId() != d.web {
		t.Fatalf("software: %v %v", dl, err)
	}
	dl, err = viewer.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: d.site.id, Filter: `software:"f5 nginx"`}))
	if err != nil || len(dl.Msg.GetDevices()) != 1 {
		t.Fatalf("software by vendor and product: %v %v", dl, err)
	}
}

// The summary's round-4 fields and zone kinds; every list order from the
// ranking equals the query.
func TestSummaryFieldsAndRankedColumnOrders(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, viewer := h.as("admin"), h.as("viewer")
	d := r2seed(t, h, admin)
	h.exec("update conversations set writes_observed = true, app_proto_decoded = true where app_proto = 'postgres'")
	h.exec("update flow_stats set sampled = true where conversation_id = (select id from conversations where app_proto = 'smb')")
	for _, filter := range []string{"", "port:0-65535"} { // ranking, then flowSQL
		s, err := viewer.Query.GetGraphSummary(ctx, connect.NewRequest(&scanitv1.GetGraphSummaryRequest{SiteId: d.site.id, Filter: filter}))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range s.Msg.GetFlows() {
			got[strings.Join(f.GetTopAppProtos(), "+")] = strings.Trim(strings.Join(strings.Fields(strings.Trim(
				func() string {
					var b []string
					for _, x := range f.GetTopAppProtosDecoded() {
						b = append(b, map[bool]string{true: "D", false: "g"}[x])
					}
					return strings.Join(b, " ")
				}(), " ")), ""), " ") + map[bool]string{true: "/sampled", false: ""}[f.GetSampled()] + map[bool]string{true: "/writes", false: ""}[f.GetWritesObserved()]
		}
		if got["postgres+nfs"] != "Dg/writes" || got["smb"] != "g/sampled" || got["tls"] != "g" {
			t.Errorf("filter %q: %v", filter, got)
		}
		if len(s.Msg.GetZoneKinds()) == 0 {
			t.Errorf("zone kinds missing")
		}
		kinds := map[string]uint32{}
		for _, z := range s.Msg.GetZoneKinds() {
			for _, k := range z.GetKinds() {
				if z.GetZoneId() == d.site.servers {
					kinds[k.GetKind().String()] = k.GetCount()
				}
			}
		}
		if kinds["DEVICE_KIND_SERVER"] != 2 {
			t.Errorf("zone kinds of the server zone: %v", kinds)
		}
	}
	walk := func(filter, order string) string {
		var ids []string
		token := ""
		for {
			r, err := viewer.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{
				SiteId: d.site.id, Filter: filter, OrderBy: order, PageSize: 2, PageToken: token,
			}))
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range r.Msg.GetConversations() {
				ids = append(ids, c.GetId()+map[bool]string{true: "/s", false: ""}[c.GetSampled()])
			}
			if token = r.Msg.GetNextPageToken(); token == "" {
				return strings.Join(ids, ",") + "#" + itoa(r.Msg.GetTotal())
			}
		}
	}
	for _, order := range []string{"last_seen desc", "last_seen", "first_seen desc", "dst_port", "dst_port desc", "app_proto", "flow_class desc"} {
		if ranked, queried := walk("", order), walk("port:0-65535", order); ranked != queried {
			t.Errorf("order %q:\n ranked %s\nqueried %s", order, ranked, queried)
		}
	}
}

// F-25 residual: a browser that signed in before is not slowed down by
// guesses against the account from elsewhere; the attack is audited once.
func TestF25KnownDeviceAndAttackEvent(t *testing.T) {
	h := newHarness(t, Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}})
	h.as("admin")
	h.api.loginBackoff = &auth.Backoff{Free: 1000, Base: time.Minute, Max: time.Minute}
	h.api.loginIPBackoff = &auth.Backoff{Free: 1000, Base: time.Minute, Max: time.Minute}
	h.api.loginAccountBackoff = &auth.Backoff{Free: 3, Base: time.Minute, Max: time.Minute}
	login := func(c *userClient, password, from string) int {
		return c.post("/auth/login", map[string]string{"username": "test-admin", "password": password},
			map[string]string{CSRFHeader: "1", "X-Forwarded-For": from}).StatusCode
	}
	mine := h.anonymous()
	if got := login(mine, testPassword, "198.51.100.1"); got != http.StatusNoContent {
		t.Fatalf("first login: %d", got)
	}
	for i := 0; i < 6; i++ {
		login(h.anonymous(), "wrong password 123", "203.0.113."+strconv.Itoa(i+1))
	}
	if got := login(h.anonymous(), testPassword, "192.0.2.9"); got != http.StatusTooManyRequests {
		t.Fatalf("an unknown browser is slowed down during the attack: %d", got)
	}
	if got := login(mine, testPassword, "198.51.100.1"); got != http.StatusNoContent {
		t.Fatalf("the known browser must get in: %d", got)
	}
	if h.count("audit_log where action = 'login.account_under_attack' and target = 'local:test-admin'") != 1 {
		t.Fatal("the attack must be audited once")
	}
	// the cookie of another account does not help
	h.as("viewer")
	if h.count("known_devices") < 2 {
		t.Fatal("each successful login remembers its browser")
	}
}

// F-37: a review decision is bound to 16 bytes of the content hash.
func TestQuarantineIDBindsSixteenBytes(t *testing.T) {
	hash := make([]byte, 32)
	for i := range hash {
		hash[i] = byte(i)
	}
	id := quarantineID(7, hash)
	if id != "7-000102030405060708090a0b0c0d0e0f" {
		t.Fatalf("id %s", id)
	}
	n, tag, err := parseQuarantineID(id)
	if err != nil || n != 7 || len(tag) != 16 {
		t.Fatalf("%d %x %v", n, tag, err)
	}
	for _, bad := range []string{"7-000102030405", "7-000102030405060708090a0b0c0d0e0f00", "7-zz0102030405060708090a0b0c0d0e0f"} {
		if _, _, err := parseQuarantineID(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
