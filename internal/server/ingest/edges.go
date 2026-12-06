package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/ident"
	"scanit.local/scanit/internal/server/model"
)

// convKey is the natural key of a conversation edge. The application
// protocol is not part of it: a port-based guess (flow export) and a decoded
// name (passive sensor) describe the same edge, and the decoded name wins.
type convKey struct {
	src, dstDevice, dstExternal string
	transport                   string
	port                        uint32
}

type convAgg struct {
	first, last                          time.Time
	sources, srcProcs, dstProcs, domains map[string]struct{}
	thirdParty, inbound, sampled         bool
	decoded, guessed                     string // application protocol names seen in this batch
	writes                               bool
	tool, account                        string // third-party access context (latest in the batch)
	evidence                             int16  // strongest remote-access evidence (evidence*)
}

type flowKey struct {
	conv   string
	bucket int64 // unix seconds, start of the minute
	class  int16 // volume class (volumes.go)
}

type flowAgg struct{ bytesOut, bytesIn, packets, flows int64 }

func (b *batch) linkSighting(ctx context.Context, l *scanitv1.LinkSighting, obsZone *zoneInfo,
	at time.Time, source string,
) error {
	aIDs, err := b.canonicalIDs(ctx, l.GetA().GetIdentifiers())
	if err != nil {
		return err
	}
	bIDs, err := b.canonicalIDs(ctx, l.GetB().GetIdentifiers())
	if err != nil {
		return err
	}
	if len(aIDs) == 0 || len(bIDs) == 0 {
		return rejectf("link endpoint without a usable identifier")
	}
	kind := model.LinkKindName(l.GetKind())
	if kind == "" {
		switch source {
		case "lldp", "cdp", "mac_table", "manual":
			kind = source
		default:
			kind = "inferred"
		}
	}
	// F-20: a zone-bound collector records cabling only where one end is in
	// its zone, and refreshes only the devices of its zone.
	ownA, err := b.ownEnd(ctx, aIDs, obsZone)
	if err != nil {
		return err
	}
	ownB, err := b.ownEnd(ctx, bIDs, obsZone)
	if err != nil {
		return err
	}
	if !ownA && !ownB {
		return rejectf("neither end of the link is in this collector's zone")
	}
	devA, err := b.resolve(ctx, aIDs, obsZone, at, endpointSighting)
	if err != nil {
		return err
	}
	devB, err := b.resolve(ctx, bIDs, obsZone, at, endpointSighting)
	if err != nil {
		return err
	}
	devA = b.survivor(devA) // resolving b may have merged a away
	if devA == devB {
		return rejectf("both link endpoints resolve to the same device")
	}
	if ownA {
		b.touchDevice(devA, at, source)
	}
	if ownB {
		b.touchDevice(devB, at, source)
	}
	ifA, ifB := l.GetA().GetInterfaceName(), l.GetB().GetInterfaceName()
	if devB < devA { // one canonical row per link
		devA, devB, ifA, ifB = devB, devA, ifB, ifA
	}
	var vlan *int32
	if v := l.GetVlan(); v > 0 && v <= 4094 {
		x := int32(v) //nolint:gosec // bounded above
		vlan = &x
	}
	var linkID string
	var created bool
	if err := b.tx.QueryRow(ctx, upsertLinkSQL+" returning id, old.id is null", b.site.id, devA, ifA, devB, ifB, kind, vlan, source, at, at,
		[]string{b.col.ID}).Scan(&linkID, &created); err != nil {
		return fmt.Errorf("store link: %w", err)
	}
	if created {
		b.newLinks[linkID] = struct{}{}
	}
	return nil
}

// A directly observed neighbour relation (LLDP, CDP, manual) is not
// downgraded by a later MAC-table or inferred sighting of the same pair.
// $11 adds the collectors that reported it (provenance, for a purge).
const upsertLinkSQL = `insert into physical_links
	(site_id, a_device, a_interface, b_device, b_interface, kind, vlan, source, first_seen, last_seen, collectors)
	values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, coalesce($11::uuid[], '{}'))
	on conflict (a_device, a_interface, b_device, b_interface) do update set
		kind = case when physical_links.kind in ('lldp', 'cdp', 'manual') and excluded.kind in ('mac_table', 'inferred')
			then physical_links.kind else excluded.kind end,
		vlan = coalesce(excluded.vlan, physical_links.vlan),
		source = excluded.source,
		first_seen = least(physical_links.first_seen, excluded.first_seen),
		last_seen = greatest(physical_links.last_seen, excluded.last_seen),
		collectors = array(select distinct x from unnest(physical_links.collectors || excluded.collectors) as u(x) order by x)`

// isExternal reports whether an address is outside the site: not inside any
// zone CIDR, not a private address (an unconfigured internal range is still
// internal) and not an address a known device holds.
func (b *batch) isExternal(ctx context.Context, addr netip.Addr, obsZone *zoneInfo) (bool, error) {
	if _, inside := b.site.zoneForIP(addr, obsZone); inside {
		return false, nil
	}
	if _, ok := b.extCache[addr]; ok {
		return true, nil
	}
	if _, ok := b.ipScope[addr]; ok {
		return false, nil
	}
	var scope string
	err := b.tx.QueryRow(ctx, `select coalesce(zone_id::text, '') from identifiers
		where site_id = $1 and kind = 'ip' and value = $2 order by last_seen desc limit 1`,
		b.site.id, addr.String()).Scan(&scope)
	if errors.Is(err, pgx.ErrNoRows) {
		// unknown: a private address is an internal range nobody configured
		return !addr.IsPrivate(), nil
	}
	if err != nil {
		return false, fmt.Errorf("look up address: %w", err)
	}
	b.ipScope[addr] = scope
	return false, nil
}

// externalAddr returns the address when the endpoint is identified by IP
// addresses only and the first one is external.
func (b *batch) externalAddr(ctx context.Context, ids []ident.ID, obsZone *zoneInfo) (netip.Addr, bool, error) {
	for _, id := range ids {
		if id.Kind != ident.IP {
			return netip.Addr{}, false, nil
		}
	}
	addr, err := netip.ParseAddr(ids[0].Value)
	if err != nil {
		return netip.Addr{}, false, nil
	}
	ext, err := b.isExternal(ctx, addr, obsZone)
	return addr, ext, err
}

// externalEndpoint returns this site's endpoint for an external address
// (F-21: endpoints are per site), creating it when needed. A destination
// domain the observer saw is recorded as a fact of the reporting collector;
// the shown domain is chosen at flush (refreshExternals).
func (b *batch) externalEndpoint(ctx context.Context, addr netip.Addr, domain, source string, at time.Time) (string, error) {
	id, ok := b.extCache[addr]
	if !ok || id == "" {
		if err := b.tx.QueryRow(ctx, `insert into external_endpoints (site_id, ip, first_seen, last_seen)
			values ($1, $2::inet, $3, $3)
			on conflict (site_id, ip) do update set
				last_seen = greatest(external_endpoints.last_seen, excluded.last_seen),
				first_seen = least(external_endpoints.first_seen, excluded.first_seen)
			returning id`, b.site.id, addr.String(), at).Scan(&id); err != nil {
			return "", fmt.Errorf("store external endpoint: %w", err)
		}
		b.extCache[addr] = id
	} else if cur, ok := b.extTouch[id]; !ok || at.After(cur) {
		b.extTouch[id] = at
	}
	if domain != "" {
		k := extFactKey{id: id, source: source, domain: domain}
		if _, done := b.extFacts[k]; !done {
			b.extFacts[k] = struct{}{}
			if _, err := b.tx.Exec(ctx, `insert into external_facts (external_id, collector_id, source, domain, observed_at, trust)
				values ($1, $2, $3, $4, $5, $6)
				on conflict (external_id, collector_id, source) do update set
					domain = excluded.domain, observed_at = greatest(external_facts.observed_at, excluded.observed_at), trust = excluded.trust`,
				id, b.col.ID, source, domain, at, b.col.trust(source)); err != nil {
				return "", fmt.Errorf("store external domain: %w", err)
			}
			b.extDirty[id] = struct{}{}
		}
	}
	return id, nil
}

type extFactKey struct{ id, source, domain string }

// externalRankSQL orders the facts f (collectors c, left join) about one
// external endpoint, best first: by trust class (assigned from the
// collector's modes, F-34: what the passive sensor decoded above file
// imports above guesses, migrated values last), then site-wide collectors
// before zone-bound ones, then recency.
const externalRankSQL = `f.trust,
	(c.id is not null and c.zone_id is null) desc, f.observed_at desc, f.collector_id`

// refreshExternals recomputes the shown values of external endpoints from
// the facts of every collector.
func (b *batch) refreshExternals(ctx context.Context) error {
	if len(b.extDirty) == 0 {
		return nil
	}
	ids := keys(b.extDirty)
	field := func(col, cond string) string {
		return `(select f.` + col + ` from external_facts f left join collectors c on c.id = f.collector_id
			where f.external_id = e.id and ` + cond + ` order by ` + externalRankSQL + ` limit 1)`
	}
	if _, err := b.tx.Exec(ctx, `update external_endpoints e set
			domain = coalesce(`+field("domain", "f.domain <> ''")+`, e.domain),
			asn = coalesce(`+field("asn", "f.asn is not null")+`, e.asn),
			as_org = coalesce(`+field("as_org", "f.as_org <> ''")+`, e.as_org),
			country = coalesce(`+field("country", "f.country <> ''")+`, e.country),
			category = coalesce(`+field("category", "f.category <> ''")+`, e.category)
		where e.id = any($1::uuid[])`, ids); err != nil {
		return fmt.Errorf("refresh external endpoints: %w", err)
	}
	b.extDirty = map[string]struct{}{}
	return nil
}

func (b *batch) conversationSighting(ctx context.Context, c *scanitv1.ConversationSighting, obsZone *zoneInfo,
	at time.Time, source string,
) (string, error) {
	srcIDs, err := b.canonicalIDs(ctx, c.GetSrc().GetIdentifiers())
	if err != nil {
		return "", err
	}
	dstIDs, err := b.canonicalIDs(ctx, c.GetDst().GetIdentifiers())
	if err != nil {
		return "", err
	}
	if len(srcIDs) == 0 || len(dstIDs) == 0 {
		return "", rejectf("conversation endpoint without a usable identifier")
	}
	if source == "agent" && b.col.Agent {
		if err := b.checkAgentConversation(ctx, srcIDs, dstIDs, obsZone); err != nil {
			return "", err
		}
	}
	srcAddr, srcExt, err := b.externalAddr(ctx, srcIDs, obsZone)
	if err != nil {
		return "", err
	}
	dstAddr, dstExt, err := b.externalAddr(ctx, dstIDs, obsZone)
	if err != nil {
		return "", err
	}
	if srcExt && dstExt {
		return "", rejectf("neither endpoint is inside the site")
	}
	bytesOut, bytesIn := c.GetBytesOut(), c.GetBytesIn()
	inbound := false
	if srcExt {
		// The schema wants a device as source: store the edge from the
		// internal device's point of view and remember who initiated.
		srcIDs, dstAddr, dstExt, inbound = dstIDs, srcAddr, true, true
		bytesOut, bytesIn = bytesIn, bytesOut
	}
	domain := ""
	if c.GetDstDomain() != "" && !inbound {
		if h, err := ident.CanonicalHost(c.GetDstDomain()); err == nil {
			domain = h
		}
	}

	// F-20: a zone-bound collector refreshes only the devices of its own
	// zone; traffic between two other zones is accepted from transit
	// observers only (flow export, a passive sensor), and queued otherwise.
	srcOwn, err := b.ownEnd(ctx, srcIDs, obsZone)
	if err != nil {
		return "", err
	}
	dstOwn := false
	if !dstExt {
		if dstOwn, err = b.ownEnd(ctx, dstIDs, obsZone); err != nil {
			return "", err
		}
	}
	if !srcOwn && !dstOwn {
		if !b.col.seesTransit() {
			return "", b.quarantine(ctx, append(append([]ident.ID{}, srcIDs...), dstIDs...), quarantined{}, at, "conversation")
		}
		b.transit = true
		defer func() { b.transit = false }()
	}
	key := convKey{transport: model.TransportName(c.GetTransport()), port: c.GetDstPort()}
	appProto, decoded := c.GetAppProto(), c.GetAppProtoDecoded() && c.GetAppProto() != ""
	if key.src, err = b.resolve(ctx, srcIDs, obsZone, at, endpointSighting); err != nil {
		return "", err
	}
	// The host agent reports a connection an external peer opened to the
	// host with the host as source and the host's listening port as the
	// port: when the host listens on that port, the external end initiated.
	// A collector that sets inbound says so; the listening-port check stays
	// only for agents that do not.
	if c.GetInbound() && !srcExt && dstExt {
		inbound = true
	}
	if source == "agent" && dstExt && !inbound && !c.GetInbound() && c.GetDstPort() > 0 {
		if err := b.tx.QueryRow(ctx, `select exists (select 1 from services where device_id = $1 and port = $2)
			or exists (select 1 from processes where device_id = $1 and listening @> jsonb_build_array(jsonb_build_object('port', $2::int)))`,
			key.src, int32(c.GetDstPort())).Scan(&inbound); err != nil { //nolint:gosec // port validated <= 65535
			return "", fmt.Errorf("check listening port: %w", err)
		}
	}
	class := "internal"
	if dstExt {
		class = "internet"
		if key.dstExternal, err = b.externalEndpoint(ctx, dstAddr, domain, source, at); err != nil {
			return "", err
		}
	} else {
		if key.dstDevice, err = b.resolve(ctx, dstIDs, obsZone, at, endpointSighting); err != nil {
			return "", err
		}
		key.src = b.survivor(key.src)
		if key.src == key.dstDevice {
			return "", rejectf("source and destination resolve to the same device")
		}
		if dstOwn {
			b.touchDevice(key.dstDevice, at, source)
		}
	}
	// Third-party access: a hint from an access log or gateway, a remote-
	// access tool seen in a log or as a process (LOG or PROCESS evidence; a
	// tool named from a domain or a port only sets the tool: the class
	// follows the other rules), a known vendor endpoint (its category) or
	// one already seen as a third-party peer.
	evidence := toolEvidence(c, source)
	thirdParty := c.GetClassHint() == scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY || evidence >= evidenceProcess
	if dstExt && !thirdParty {
		if thirdParty, err = b.thirdPartyPeer(ctx, key.dstExternal); err != nil {
			return "", err
		}
	}
	if thirdParty {
		class = "third_party"
		if dstExt {
			if err := b.markThirdPartyPeer(ctx, key.dstExternal); err != nil {
				return "", err
			}
		}
	}
	if srcOwn {
		b.touchDevice(key.src, at, source)
	}

	// A conversation was seen when its traffic happened (the bucket), not
	// when the report arrived.
	bucket := c.GetBucketStart().AsTime().Truncate(time.Minute)
	end := bucket.Add(time.Duration(max(c.GetBucketSeconds(), 60)) * time.Second)
	if end.After(b.now) {
		end = b.now
	}
	convID, ok := b.convCache[key]
	if !ok {
		var created bool
		// The protocol name, its decoded flag and sampling of an existing edge
		// are settled when the batch is flushed (flushEdges).
		if err := b.tx.QueryRow(ctx, `insert into conversations
			(site_id, src_device, dst_device, dst_external, flow_class, transport, dst_port, app_proto, app_proto_decoded, sampled,
				first_seen, last_seen)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			on conflict (src_device, dst_device, dst_external, transport, dst_port) do update set
				last_seen = greatest(conversations.last_seen, excluded.last_seen)
			returning id, old.id is null`, b.site.id, key.src, nullable(key.dstDevice), nullable(key.dstExternal), class,
			key.transport, int32(key.port), appProto, decoded, c.GetSampled(), bucket, end).Scan(&convID, &created); err != nil { //nolint:gosec // port validated <= 65535
			return "", fmt.Errorf("store conversation: %w", err)
		}
		b.convCache[key] = convID
		if created {
			b.newConvs[convID] = struct{}{}
		}
	}
	agg := b.convAgg[convID]
	if agg == nil {
		agg = &convAgg{
			first: bucket, last: end, sources: map[string]struct{}{}, srcProcs: map[string]struct{}{},
			dstProcs: map[string]struct{}{}, domains: map[string]struct{}{},
		}
		b.convAgg[convID] = agg
	}
	if bucket.Before(agg.first) {
		agg.first = bucket
	}
	if end.After(agg.last) {
		agg.last = end
	}
	agg.sources[source] = struct{}{}
	agg.thirdParty = agg.thirdParty || thirdParty
	agg.sampled = agg.sampled || c.GetSampled()
	switch {
	case decoded && agg.decoded == "":
		agg.decoded = appProto
	case !decoded && appProto != "" && agg.guessed == "":
		agg.guessed = appProto
	}
	agg.inbound = agg.inbound || inbound
	addBounded(agg.domains, domain)
	srcProc, dstProc := c.GetSrcProcess(), c.GetDstProcess()
	if srcExt { // the sighting was turned round (external initiator as source)
		srcProc, dstProc = dstProc, srcProc
	}
	agg.writes = agg.writes || c.GetWritesObserved()
	if t := c.GetRemoteAccessTool(); t != "" && evidence >= agg.evidence {
		agg.tool, agg.evidence = t, evidence // the strongest evidence names the tool
	}
	if a := c.GetRemoteAccessAccount(); a != "" {
		agg.account = a
	}
	addBounded(agg.srcProcs, srcProc)
	addBounded(agg.dstProcs, dstProc)

	// A sighting without counters (an agent's "seen at least once") is the
	// lowest class: it never replaces a measured volume.
	presence := c.GetPresenceOnly() || (c.GetBytesOut() == 0 && c.GetBytesIn() == 0 && c.GetPackets() == 0)
	fk := flowKey{conv: convID, bucket: bucket.Unix(), class: b.col.volumeClass(source, c.GetSampled(), presence)}
	f := b.flows[fk]
	if f == nil {
		f = &flowAgg{}
		b.flows[fk] = f
	}
	// Counters were validated <= maxCounter (2^50) each.
	f.bytesOut += int64(bytesOut)          //nolint:gosec // bounded by maxCounter
	f.bytesIn += int64(bytesIn)            //nolint:gosec // bounded by maxCounter
	f.packets += int64(c.GetPackets())     //nolint:gosec // bounded by maxCounter
	f.flows += int64(max(c.GetFlows(), 1)) //nolint:gosec // bounded by maxCounter
	return key.src, nil
}

func addBounded(set map[string]struct{}, v string) {
	if v != "" && len(set) < maxContext {
		set[v] = struct{}{}
	}
}

// thirdPartyPeer reports whether an external endpoint is a known vendor or
// was already seen as a third-party peer (cached for the batch).
func (b *batch) thirdPartyPeer(ctx context.Context, ext string) (bool, error) {
	if v, ok := b.extPeer[ext]; ok {
		return v, nil
	}
	var peer bool
	if err := b.tx.QueryRow(ctx, "select category = 'vendor' or third_party_peer from external_endpoints where id = $1", ext).Scan(&peer); err != nil {
		return false, fmt.Errorf("check third-party peer: %w", err)
	}
	b.extPeer[ext] = peer
	return peer, nil
}

// markThirdPartyPeer records that an external endpoint took part in
// third-party access, so later conversations with it are third-party too.
func (b *batch) markThirdPartyPeer(ctx context.Context, ext string) error {
	if b.extPeer[ext] {
		return nil
	}
	if _, err := b.tx.Exec(ctx, "update external_endpoints set third_party_peer = true where id = $1 and not third_party_peer", ext); err != nil {
		return fmt.Errorf("mark third-party peer: %w", err)
	}
	b.extPeer[ext] = true
	return nil
}

// Remote-access evidence strength, as stored in
// conversations.remote_access_evidence: LOG > PROCESS > DOMAIN > PORT.
const (
	evidenceNone int16 = iota
	evidencePort
	evidenceDomain
	evidenceProcess
	evidenceLog
)

// EvidenceStrength maps the contract's evidence to its stored strength.
func EvidenceStrength(e scanitv1.RemoteAccessEvidence) int16 {
	switch e {
	case scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_LOG:
		return evidenceLog
	case scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PROCESS:
		return evidenceProcess
	case scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_DOMAIN:
		return evidenceDomain
	case scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PORT:
		return evidencePort
	}
	return evidenceNone
}

// EvidenceOf maps a stored strength back to the contract's evidence.
func EvidenceOf(strength int16) scanitv1.RemoteAccessEvidence {
	switch strength {
	case evidenceLog:
		return scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_LOG
	case evidenceProcess:
		return scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PROCESS
	case evidenceDomain:
		return scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_DOMAIN
	case evidencePort:
		return scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PORT
	}
	return scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_UNSPECIFIED
}

// toolEvidence is the strength of the evidence behind the sighting's
// remote-access tool: remote_access_evidence when the collector sets it.
// Only LOG and PROCESS class a conversation third-party on their own;
// DOMAIN and PORT name the tool as a hint. For a collector that does not
// set it, the source stands in: access and firewall logs and imports count
// as LOG, the host agent as PROCESS, anything else (flow export, the
// sensor) as PORT.
func toolEvidence(c *scanitv1.ConversationSighting, source string) int16 {
	if c.GetRemoteAccessTool() == "" {
		return evidenceNone
	}
	if e := EvidenceStrength(c.GetRemoteAccessEvidence()); e != evidenceNone {
		return e
	}
	switch source {
	case "vpn_log", "firewall_log", "import":
		return evidenceLog
	case "agent":
		return evidenceProcess
	}
	return evidencePort
}
