package api

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// A hop that starts at a VPN-assigned address is attributed to the vendor by
// its account, for every role: the viewer does not see the account, but sees
// the same attribution (QA: 7 paths for the viewer, 6 for the admin).
func TestAccessAttributionSameForEveryRole(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	h.exec("update zones set collect_access_accounts = true where site_id = $1", site.id)
	// as a VPN gateway's log reports them: third-party access
	vendor, inner := accountConv("10.10.0.43", "integrator-ops", 1194), accountConv("10.10.0.99", "integrator-ops", 502)
	inner.GetConversation().Dst.Identifiers[0].Value = "10.20.0.5"
	for _, o := range []*scanitv1.Observation{vendor, inner} {
		o.GetConversation().ClassHint = scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY
	}
	h.pushAs(site.id, site.office, vendor, inner)
	var ext string
	if err := h.pool.QueryRow(ctx, "select dst_external::text from conversations where dst_external is not null").Scan(&ext); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"viewer", "operator"} {
		resp, err := h.as(role).Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: site.id}))
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, c := range resp.Msg.GetConversations() {
			if c.GetDstExternalId() != "" {
				continue
			}
			found = true
			if c.GetRemoteAccessViaExternalId() != ext {
				t.Errorf("%s: internal hop attributed to %q, want %q", role, c.GetRemoteAccessViaExternalId(), ext)
			}
			if (role == "viewer") != (c.GetRemoteAccessAccount() == "") {
				t.Errorf("%s: account %q", role, c.GetRemoteAccessAccount())
			}
		}
		if !found {
			t.Fatalf("%s: the internal hop is missing", role)
		}
	}
}
