package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/filter"
	"scanit.local/scanit/internal/server/auth"
)

// Privacy gating (docs/privacy.md, PRIV-7 and PRIV-8).
//
// A device of kind workstation or mobile is a person's machine. Accounts
// with the viewer role do not receive:
//   - GetDevice: the process list (names, paths, user names);
//   - GetConversation: dst_domains, src_processes and dst_processes when
//     either end is such a device;
//   - the domain of an external endpoint that any such device talks to,
//     wherever the endpoint is returned (GetGraph, ListConversations,
//     GetGraphSummary, GetConversation, Search). Its address, AS
//     organisation, AS number, country and category stay. The domain is a
//     property of the endpoint, so it is withheld in every response, not
//     only next to the person's conversation: otherwise a second query
//     (the same endpoint seen from a server) would give it away. For the
//     same reason dst_domains of any conversation to such an endpoint is
//     withheld, and Search does not match such endpoints by domain;
//   - GetGraph, ListConversations and GetGraphSummary: the `domain:` filter
//     key is refused, because filtering by domain would reveal who
//     contacted it.
//
// Device.redacted and GetConversationResponse.redacted name what was
// withheld whenever the rule applies, whether or not there was anything to
// withhold (an empty list would otherwise tell that there was nothing).
// The external endpoint lists have no such field in the contract: there a
// withheld domain is an empty domain.
//
// Operators and admins receive everything. For every role, opening the
// detail of such a device (GetDevice), one of its conversations
// (GetConversation) or its conversation list (ListConversations with
// `device:<id>`) writes an audit row (read.device, read.conversation,
// read.conversations) with the actor and the device.
//
// Not gated: device summaries (name, addresses, vendor), services, software,
// conversation edges and volumes.

// Names used in the redacted lists.
const (
	redactedProcesses      = "processes"
	redactedSrcProcesses   = "src_processes"
	redactedDstProcesses   = "dst_processes"
	redactedDstDomains     = "dst_domains"
	redactedExternalDomain = "dst_external.domain"
	redactedAccount        = "remote_access_account"
	redactedAgentID        = "identifiers.agent_id"
)

// personalKinds are the device kinds (devices.kind) of a person's machine.
const personalKindsSQL = "('workstation', 'mobile')"

func personalKind(k scanitv1.DeviceKind) bool {
	return k == scanitv1.DeviceKind_DEVICE_KIND_WORKSTATION || k == scanitv1.DeviceKind_DEVICE_KIND_MOBILE
}

// privileged reports whether the caller is at least an operator.
func privileged(ctx context.Context) bool {
	u := userFrom(ctx)
	return u != nil && auth.RoleAtLeast(u.Role, auth.RoleOperator)
}

// auditRead records that the caller opened personal data.
func (a *API) auditRead(ctx context.Context, action, target string) error {
	u := userFrom(ctx)
	if u == nil {
		return errors.New("audit: no user in context")
	}
	remote, _ := ctx.Value(peerKey{}).(string)
	_, err := a.pool.Exec(ctx, "insert into audit_log (actor, action, target, detail) values ($1, $2, $3, $4)",
		u.Subject, action, target, map[string]any{"role": u.Role, "remote": remote})
	return err
}

// gateFilter refuses filter keys a viewer may not use.
func gateFilter(ctx context.Context, q *filter.Query) error {
	if privileged(ctx) {
		return nil
	}
	for _, t := range q.Terms {
		switch t.Key {
		case "tool", "account":
			return connect.NewError(connect.CodePermissionDenied,
				errors.New("filtering by remote-access tool or account needs the operator role"))
		case "domain":
			return connect.NewError(connect.CodePermissionDenied,
				errors.New("filtering by destination domain needs the operator role"))
		}
	}
	return nil
}

// contactedByPersonSQL is true for the external endpoint e when a person's
// machine has a conversation with it.
const contactedByPersonSQL = `exists (select 1 from conversations pc join devices pd on pd.id = pc.src_device
	where pc.dst_external = e.id and pd.kind in ` + personalKindsSQL + `)`

// withheldExternals returns which of the external endpoints have their
// domain withheld from the caller: none for operators and admins.
func withheldExternals(ctx context.Context, q querier, ids []string) (map[string]bool, error) {
	if privileged(ctx) || len(ids) == 0 {
		return nil, nil
	}
	rows, err := q.Query(ctx, `select e.id::text from external_endpoints e where e.id = any($1::uuid[]) and `+contactedByPersonSQL, ids)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(list))
	for _, id := range list {
		out[id] = true
	}
	return out, nil
}

// redactExternals clears the domain of the endpoints withheld from the
// caller. It returns whether anything was withheld.
func redactExternals(ctx context.Context, q querier, exts []*scanitv1.ExternalEndpoint) (bool, error) {
	if privileged(ctx) || len(exts) == 0 {
		return false, nil
	}
	ids := make([]string, 0, len(exts))
	for _, e := range exts {
		ids = append(ids, e.GetId())
	}
	withheld, err := withheldExternals(ctx, q, ids)
	if err != nil {
		return false, err
	}
	for _, e := range exts {
		if withheld[e.GetId()] {
			e.Domain, e.DomainRedacted = "", true
		}
	}
	return len(withheld) > 0, nil
}

// accountApplies reports whether the account rule concerns a conversation:
// third-party access, or one whose remote-access tool is known.
func accountApplies(c *scanitv1.Conversation) bool {
	return c.GetFlowClass() == scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY || c.GetRemoteAccessTool() != ""
}

// redactAccounts withholds the remote-access account (the name of a person
// or of a vendor's staff member, from access logs) from viewers. It returns
// whether the rule applied to any of the conversations.
func redactAccounts(ctx context.Context, convs []*scanitv1.Conversation) bool {
	if privileged(ctx) {
		return false
	}
	applied := false
	for _, c := range convs {
		c.RemoteAccessAccount = ""
		applied = applied || accountApplies(c)
	}
	return applied
}

// attributeByAccount sets remote_access_via_external_id on the internal
// conversations that carry a remote-access account: the external endpoint
// of the most recent third-party conversation of the same site with that
// account. A VPN hands out its own addresses, so the session's inner hops
// start at an internal address; the account is what ties them to the
// vendor, and the tie is shown to every role while the account is not.
func (a *API) attributeByAccount(ctx context.Context, convs []*scanitv1.Conversation) error {
	byID := map[string]*scanitv1.Conversation{}
	for _, c := range convs {
		if c.GetRemoteAccessAccount() != "" && c.GetDstExternalId() == "" {
			byID[c.GetId()] = c
		}
	}
	if len(byID) == 0 {
		return nil
	}
	rows, err := a.pool.Query(ctx, `select c.id::text, v.dst_external::text from conversations c
		join devices d on d.id = c.src_device
		cross join lateral (select v.dst_external from conversations v join devices vd on vd.id = v.src_device
			where v.remote_access_account = c.remote_access_account and v.dst_external is not null
				and v.flow_class = 'third_party' and vd.site_id = d.site_id
			order by v.last_seen desc, v.id limit 1) v
		where c.id = any($1::uuid[])`, slices.Collect(maps.Keys(byID)))
	if err != nil {
		return fmt.Errorf("attribute access sessions: %w", err)
	}
	var id, ext string
	_, err = pgx.ForEachRow(rows, []any{&id, &ext}, func() error {
		byID[id].RemoteAccessViaExternalId = ext
		return nil
	})
	if err != nil {
		return fmt.Errorf("attribute access sessions: %w", err)
	}
	return nil
}

// finishConversations completes conversations about to be returned in a
// list (ListConversations, GetGraph, GetGraphSummary): presence_only from
// the totals, and, for viewers, the account (redactAccounts) and the
// processes of conversations with a person's machine at either end (the
// rule GetConversation applies to its src_processes/dst_processes).
func (a *API) finishConversations(ctx context.Context, convs []*scanitv1.Conversation) error {
	for _, c := range convs {
		c.PresenceOnly = c.GetBytesOut() == 0 && c.GetBytesIn() == 0 && c.GetPackets() == 0 && c.GetFlows() > 0
	}
	// Attribution first, from the account, before it is withheld: every
	// role then sees the same paths.
	if err := a.attributeByAccount(ctx, convs); err != nil {
		return err
	}
	redactAccounts(ctx, convs)
	if privileged(ctx) {
		return nil
	}
	ids := map[string]bool{}
	for _, c := range convs {
		if len(c.GetSrcProcesses())+len(c.GetDstProcesses()) == 0 {
			continue
		}
		ids[c.GetSrcDeviceId()] = true
		if c.GetDstDeviceId() != "" {
			ids[c.GetDstDeviceId()] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := a.pool.Query(ctx, "select id::text from devices where id = any($1::uuid[]) and kind in "+personalKindsSQL, setKeys(ids))
	if err != nil {
		return err
	}
	personal, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	set := make(map[string]bool, len(personal))
	for _, p := range personal {
		set[p] = true
	}
	for _, c := range convs {
		if set[c.GetSrcDeviceId()] || set[c.GetDstDeviceId()] {
			c.SrcProcesses, c.DstProcesses = nil, nil
		}
	}
	return nil
}
