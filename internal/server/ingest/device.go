package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/changes"
	"scanit.local/scanit/internal/server/ident"
	"scanit.local/scanit/internal/server/model"
)

// Attribute keys with a meaning beyond "stored and displayed as-is".
//
// The passive OT sensor (source zeek) reports what industrial protocols
// reveal: vendor, model, firmware, device_kind (display columns, see
// RefreshDevices), order_number (the vendor's article number, shown as the
// model when none is known), serial, ot.protocols (the industrial protocols
// the device speaks, comma separated) and per-protocol details named
// <protocol>.<key> such as s7.module, enip.product_code or modbus.unit_ids,
// which are stored as they are.
const (
	// AttrSerial is a serial number learnt from the device itself. It is
	// turned into a serial identifier (strong) and also kept as a fact.
	AttrSerial = "serial"
	// AttrOTProtocols lists the industrial protocols a device speaks; the
	// value is normalised to lower case, de-duplicated and sorted. The
	// `speaks:` filter matches it.
	AttrOTProtocols = "ot.protocols"
	// removedExternalPrefix was the round-one convention for describing an
	// external address with a device sighting. It was removed in round
	// three; ExternalSighting replaces it.
	removedExternalPrefix = "external."
)

// normaliseProtocols cleans an ot.protocols value: lower case, trimmed,
// de-duplicated, sorted, at most 32 names of at most 32 bytes.
func normaliseProtocols(v string) string {
	seen := map[string]bool{}
	var out []string
	for _, p := range strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if p == "" || len(p) > 32 || seen[p] || len(out) >= 32 {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// Interfaces that exist identically on many hosts; their addresses must not
// identify a device.
var virtualIfacePrefixes = []string{
	"lo", "docker", "veth", "br-", "virbr", "cni", "flannel", "cali", "tun", "tap", "vmnet", "vethernet", "utun",
	"wg", "tailscale", "zt", "kube", "dummy", "ifb", "podman",
}

func virtualInterface(name string) bool {
	n := strings.ToLower(name)
	if n == "lo" || strings.HasPrefix(n, "lo0") || strings.HasPrefix(n, "loopback") {
		return true
	}
	for _, p := range virtualIfacePrefixes[1:] {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// bareNeighbour reports a neighbour-table sighting (LLDP, CDP) that carries
// MAC addresses and nothing else.
func bareNeighbour(d *scanitv1.DeviceSighting, ids []ident.ID, source string) bool {
	if source != "lldp" && source != "cdp" || len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if id.Kind != ident.MAC {
			return false
		}
	}
	rest := proto.CloneOf(d)
	rest.Identifiers = nil
	return proto.Size(rest) == 0
}

type ifaceRow struct {
	name string
	mac  *string
	ips  []string
	in   *scanitv1.InterfaceSighting
}

func (b *batch) deviceSighting(ctx context.Context, d *scanitv1.DeviceSighting, obsZone *zoneInfo,
	at time.Time, source string,
) (string, error) {
	ids, err := b.canonicalIDs(ctx, d.GetIdentifiers())
	if err != nil {
		return "", err
	}
	// A serial the passive sensor decoded from traffic can be forged: it is
	// a good identifier like a MAC (passive_serial), never a strong one that
	// could block or override an agent- or SNMP-reported serial (F-40).
	serialKind := ident.Serial
	if source == "zeek" {
		serialKind = ident.PassiveSerial
		for n := range ids {
			if ids[n].Kind == ident.Serial {
				ids[n].Kind = ident.PassiveSerial
			}
		}
	}
	seen := map[ident.ID]bool{}
	for _, id := range ids {
		seen[id] = true
	}
	for _, a := range d.GetAttributes() {
		if strings.HasPrefix(a.GetKey(), removedExternalPrefix) {
			return "", rejectf("the external.* attribute convention was removed; describe external addresses with an ExternalSighting")
		}
		// A serial number the device gave away (SNMP, a passive decoder) is
		// a strong identifier, exactly as if it had been sent as one.
		// <protocol>.serial (enip.serial, modbus.serial...) is a serial decoded
		// from traffic: a good matching hint like a MAC (passive_serial), never
		// a strong identifier nor, alone, a reason to merge two devices.
		kind, isSerial := serialKind, a.GetKey() == AttrSerial
		if strings.HasSuffix(a.GetKey(), ".serial") && strings.Count(a.GetKey(), ".") == 1 {
			kind, isSerial = ident.PassiveSerial, true
		}
		if isSerial && a.GetValue() != "" {
			id, err := ident.Canonical(kind, a.GetValue())
			if err == nil && !seen[id] && len(ids) < 4*maxIdentifiers {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}

	// Interfaces: validate first (no writes before the sighting is known to
	// be good), and learn identifiers from real NICs.
	ifaces := make([]ifaceRow, 0, len(d.GetInterfaces()))
	for _, in := range d.GetInterfaces() {
		row := ifaceRow{name: in.GetName(), in: in, ips: []string{}}
		virtual := virtualInterface(in.GetName())
		if in.GetMac() != "" {
			mac, err := ident.CanonicalMAC(in.GetMac())
			if err != nil {
				return "", rejectf("interface %.64q: invalid MAC", in.GetName())
			}
			if mac != "00:00:00:00:00:00" {
				row.mac = &mac
			}
			if id := (ident.ID{Kind: ident.MAC, Value: mac}); ident.UsableMAC(mac) && !virtual && !seen[id] && len(ids) < 4*maxIdentifiers {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		for _, raw := range in.GetIps() {
			addr, err := ident.ParseIP(raw)
			if err != nil {
				return "", rejectf("interface %.64q: invalid address", in.GetName())
			}
			text := addr.String()
			if i := strings.IndexByte(raw, '/'); i >= 0 {
				if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
					text = netip.PrefixFrom(addr, p.Bits()).String()
				}
			}
			row.ips = append(row.ips, text)
			if id := (ident.ID{Kind: ident.IP, Value: addr.String()}); ident.UsableIP(addr) && !virtual && !seen[id] && len(ids) < 4*maxIdentifiers {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		ifaces = append(ifaces, row)
	}
	type svcRow struct {
		ip *string
		s  *scanitv1.ServiceSighting
	}
	services := make([]svcRow, 0, len(d.GetServices()))
	for _, s := range d.GetServices() {
		row := svcRow{s: s}
		if s.GetIp() != "" {
			addr, err := ident.ParseIP(s.GetIp())
			if err != nil {
				return "", rejectf("service on port %d: invalid address", s.GetPort())
			}
			text := addr.String()
			row.ip = &text
		}
		services = append(services, row)
	}

	if source == "agent" && b.col.Agent {
		if err := b.checkAgentDevice(ctx, ids, obsZone); err != nil {
			var q *quarantined
			if errors.As(err, &q) {
				return "", b.quarantine(ctx, ids, *q, at, "device")
			}
			return "", err
		}
	}
	// A site-wide switch's bare neighbour sighting (LLDP or CDP, MAC only,
	// nothing else) names the end of a link: it is a placeholder, not a
	// placement or a claim (F-49, F-50), like the link sighting it comes with.
	mode := identitySighting
	if b.col.ZoneID == "" && bareNeighbour(d, ids, source) {
		mode = endpointSighting
	}
	dev, err := b.resolve(ctx, ids, obsZone, at, mode)
	var q *quarantined
	if errors.As(err, &q) {
		// Not applied: the raw observation is kept and the case is queued.
		return "", b.quarantine(ctx, ids, *q, at, "device")
	}
	if err != nil {
		return "", err
	}
	b.touchDevice(dev, at, source)
	b.dirty[dev] = struct{}{}

	pb := &pgx.Batch{}
	if mode == identitySighting {
		pb.Queue("update devices set seen_from_outside = false, placeholder = false where id = $1 and (seen_from_outside or placeholder)", dev)
	}
	for _, a := range d.GetAttributes() {
		if a.GetKey() == "" || a.GetValue() == "" {
			continue
		}
		// privacy: SNMP sysContact names a person; kept only when the zone opted in
		if a.GetKey() == "contact" && source == "snmp" && (obsZone == nil || !obsZone.collectSNMPContact) {
			continue
		}
		value := a.GetValue()
		trust := b.col.trust(source)
		if a.GetKey() == "device_kind" {
			kind := model.ParseDeviceKind(value)
			if kind == scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED {
				continue
			}
			value = model.DeviceKindName(kind)
		}
		conf := a.GetConfidence()
		if conf == 0 {
			conf = 50
		}
		pb.Queue(`insert into attributes (device_id, key, source, collector_id, value, confidence, observed_at, trust)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			on conflict (device_id, key, source, collector_id) do update set
				value = excluded.value, confidence = excluded.confidence, observed_at = excluded.observed_at, trust = excluded.trust
			where attributes.observed_at <= excluded.observed_at`, dev, a.GetKey(), source, b.col.ID, value, conf, at, trust)
	}
	for _, r := range ifaces {
		var vlan *int32
		if v := r.in.GetVlan(); v > 0 && v <= 4094 {
			x := int32(v) //nolint:gosec // bounded above
			vlan = &x
		}
		var speed *int64
		if s := r.in.GetSpeedBps(); s > 0 && s <= math.MaxInt64 {
			x := int64(s) //nolint:gosec // bounded above
			speed = &x
		}
		pb.Queue(`insert into interfaces (device_id, name, mac, ips, vlan, description, speed_bps, up, source, first_seen, last_seen, collector_id)
			values ($1, $2, $3::macaddr, $4::inet[], $5, $6, $7, $8, $9, $10, $10, $11)
			on conflict (device_id, name, mac) do update set
				ips = excluded.ips, vlan = excluded.vlan, description = excluded.description,
				speed_bps = excluded.speed_bps, up = excluded.up, source = excluded.source, collector_id = excluded.collector_id,
				last_seen = greatest(interfaces.last_seen, excluded.last_seen)`,
			dev, r.name, r.mac, r.ips, vlan, r.in.GetDescription(), speed, r.in.GetUp(), source, at, b.col.ID)
	}
	for _, r := range services {
		pb.Queue(`insert into services (device_id, ip, transport, port, name, product, version, banner, source, first_seen, last_seen, tls, collector_id)
			values ($1, $2::inet, $3, $4, $5, $6, $7, $8, $9, $10, $10, $11, $12)
			on conflict (device_id, ip, transport, port) do update set
				name = coalesce(nullif(excluded.name, ''), services.name),
				product = coalesce(nullif(excluded.product, ''), services.product),
				version = coalesce(nullif(excluded.version, ''), services.version),
				banner = coalesce(nullif(excluded.banner, ''), services.banner),
				tls = services.tls or excluded.tls,
				source = excluded.source, collector_id = excluded.collector_id, last_seen = greatest(services.last_seen, excluded.last_seen)`,
			dev, r.ip, model.TransportName(r.s.GetTransport()), int32(r.s.GetPort()), //nolint:gosec // port validated <= 65535
			r.s.GetName(), r.s.GetProduct(), r.s.GetVersion(), r.s.GetBanner(), source, at, r.s.GetTls(), b.col.ID)
	}
	for _, s := range d.GetSoftware() {
		if s.GetProduct() == "" {
			continue
		}
		pb.Queue(`insert into software (device_id, vendor, product, version, cpe, purl, source, first_seen, last_seen, collector_id)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $8, $9)
			on conflict (device_id, vendor, product, version) do update set
				cpe = coalesce(excluded.cpe, software.cpe), purl = coalesce(excluded.purl, software.purl),
				source = excluded.source, collector_id = excluded.collector_id, last_seen = greatest(software.last_seen, excluded.last_seen)`,
			dev, s.GetVendor(), s.GetProduct(), s.GetVersion(), nullable(s.GetCpe()), nullable(s.GetPurl()), source, at, b.col.ID)
	}
	keepUsers := obsZone != nil && obsZone.collectUsernames
	for _, p := range d.GetProcesses() {
		if p.GetName() == "" {
			continue
		}
		user := ""
		if keepUsers { // privacy: account names are dropped unless the zone opted in
			user = p.GetUser()
		}
		type sock struct {
			IP        string `json:"ip,omitempty"`
			Transport string `json:"transport"`
			Port      uint32 `json:"port"`
		}
		socks := make([]sock, 0, len(p.GetListening()))
		for _, l := range p.GetListening() {
			ip := ""
			if addr, err := ident.ParseIP(l.GetIp()); err == nil {
				ip = addr.String()
			}
			socks = append(socks, sock{IP: ip, Transport: model.TransportName(l.GetTransport()), Port: l.GetPort()})
		}
		listening, err := json.Marshal(socks)
		if err != nil {
			return "", fmt.Errorf("encode listening sockets: %w", err)
		}
		pb.Queue(`insert into processes (device_id, name, path, username, listening, first_seen, last_seen, collector_id)
			values ($1, $2, $3, $4, $5::jsonb, $6, $6, $7)
			on conflict (device_id, name, path, username) do update set
				listening = excluded.listening, collector_id = excluded.collector_id, last_seen = greatest(processes.last_seen, excluded.last_seen)`,
			dev, p.GetName(), p.GetPath(), user, string(listening), at, b.col.ID)
	}
	// Per-device caps (F-06): whatever a collector sends over time, a device
	// keeps a bounded number of rows, per collector (F-23: a collector only
	// ever evicts its own rows). Attributes that identify the device
	// (identityAttrSQL) are kept before any other; then the most trusted,
	// then the shortest (bulky lists such as modbus.writes_from go first),
	// then the newest.
	writes := pb.Len()
	// The cap is per collector (F-23): a collector can only evict its own rows.
	pb.Queue(`delete from attributes where device_id = $1 and collector_id = $3 and (key, source) in (
		select key, source from attributes where device_id = $1 and collector_id = $3
		order by (`+identityAttrSQL+`) desc, confidence desc, length(value), observed_at desc offset $2)`, dev, MaxAttributesPerDevice, b.col.ID)
	pb.Queue(`delete from interfaces where id in (select id from interfaces where device_id = $1 and collector_id is not distinct from $3::uuid
		order by last_seen desc, id offset $2)`,
		dev, MaxInterfacesPerDevice, b.col.ID)
	pb.Queue(`delete from services where id in (select id from services where device_id = $1 and collector_id is not distinct from $3::uuid
		order by last_seen desc, id offset $2)`,
		dev, MaxServicesPerDevice, b.col.ID)
	pb.Queue(`delete from software where id in (select id from software where device_id = $1 and collector_id is not distinct from $3::uuid
		order by last_seen desc, id offset $2)`,
		dev, MaxSoftwarePerDevice, b.col.ID)
	pb.Queue(`delete from processes where id in (select id from processes where device_id = $1 and collector_id is not distinct from $3::uuid
		order by last_seen desc, id offset $2)`,
		dev, MaxProcessesPerDevice, b.col.ID)
	br := b.tx.SendBatch(ctx, pb)
	for n := 0; n < pb.Len(); n++ {
		tag, err := br.Exec()
		if err != nil {
			_ = br.Close()
			return "", fmt.Errorf("store device facts: %w", err)
		}
		if n >= writes {
			b.evicted += tag.RowsAffected()
		}
	}
	if err := br.Close(); err != nil {
		return "", fmt.Errorf("store device facts: %w", err)
	}
	return dev, nil
}

// externalSighting stores what is known about an address outside the site.
// It never creates a device, and refuses addresses that are internal.
func (b *batch) externalSighting(ctx context.Context, e *scanitv1.ExternalSighting, obsZone *zoneInfo, at time.Time, source string) error {
	addr, err := ident.ParseIP(e.GetIp())
	if err != nil || !ident.UsableIP(addr) {
		return rejectf("external sighting needs a valid address")
	}
	country := strings.ToUpper(e.GetCountry())
	if country != "" && (len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z') {
		return rejectf("country must be an ISO 3166-1 alpha-2 code")
	}
	domain := ""
	if e.GetDomain() != "" {
		if h, err := ident.CanonicalHost(e.GetDomain()); err == nil {
			domain = h
		}
	}
	var asn *int64
	if e.GetAsn() != 0 {
		n := int64(e.GetAsn())
		asn = &n
	}
	external, err := b.isExternal(ctx, addr, obsZone)
	if err != nil {
		return err
	}
	if !external {
		return rejectf("%s is not an external address", addr)
	}
	category := strings.ToLower(clean(e.GetCategory(), 32))
	// The endpoint of this site; what this collector says about it is kept
	// as its own fact, and the shown values are chosen by trust (F-21).
	var id string
	if err := b.tx.QueryRow(ctx, `insert into external_endpoints (site_id, ip, first_seen, last_seen)
		values ($1, $2::inet, $3, $3)
		on conflict (site_id, ip) do update set first_seen = least(external_endpoints.first_seen, excluded.first_seen)
		returning id`, b.site.id, addr.String(), at).Scan(&id); err != nil {
		return fmt.Errorf("store external sighting: %w", err)
	}
	if _, err := b.tx.Exec(ctx, `insert into external_facts (external_id, collector_id, source, domain, asn, as_org, country, category, observed_at, trust)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		on conflict (external_id, collector_id, source) do update set
			domain = coalesce(nullif(excluded.domain, ''), external_facts.domain),
			asn = coalesce(excluded.asn, external_facts.asn),
			as_org = coalesce(nullif(excluded.as_org, ''), external_facts.as_org),
			country = coalesce(nullif(excluded.country, ''), external_facts.country),
			category = coalesce(nullif(excluded.category, ''), external_facts.category),
			observed_at = greatest(external_facts.observed_at, excluded.observed_at), trust = excluded.trust`,
		id, b.col.ID, source, domain, asn, clean(e.GetAsOrg(), 128), country, category, at, b.col.trust(source)); err != nil {
		return fmt.Errorf("store external sighting: %w", err)
	}
	b.extCache[addr] = id
	b.extDirty[id] = struct{}{}
	return nil
}

// deviceKinds is the allow-list for devices.kind.
func deviceKinds() []string {
	out := make([]string, 0, len(scanitv1.DeviceKind_name))
	for n := range scanitv1.DeviceKind_name {
		if n != 0 {
			out = append(out, model.DeviceKindName(scanitv1.DeviceKind(n)))
		}
	}
	return out
}

// RefreshDevices recomputes the display columns of devices (vendor, model,
// os, firmware, kind, display_name, primary_ip, primary_mac, zone,
// provisional, search) from the best-confidence, most recent facts.
func RefreshDevices(ctx context.Context, tx pgx.Tx, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
with best as (
	select device_id, key, value from (
		select a.device_id, a.key, a.value,
			row_number() over (partition by a.device_id, a.key order by `+FactRankSQL+`) as rn
		from attributes a join devices d on d.id = a.device_id left join collectors c on c.id = a.collector_id
		where a.device_id = any($1::uuid[])
			and (a.key in ('vendor','model','os','os_family','os_version','firmware','device_kind','name','order_number')
				or a.key ~ '^[a-z0-9_-]+[.](vendor|model|product_name|revision|firmware)$')
	) ranked where rn = 1
), facts as (
	select x.id,
		coalesce(max(b.value) filter (where b.key = 'vendor'), max(b.value) filter (where b.key like '%.vendor'), '') as vendor,
		coalesce(max(b.value) filter (where b.key = 'model'), max(b.value) filter (where b.key like '%.model' or b.key like '%.product_name'),
			max(b.value) filter (where b.key = 'order_number'), '') as model,
		coalesce(max(b.value) filter (where b.key = 'order_number'), '') as order_number,
		coalesce(max(b.value) filter (where b.key = 'os'),
			nullif(concat_ws(' ', max(b.value) filter (where b.key = 'os_family'),
				max(b.value) filter (where b.key = 'os_version')), ''), '') as os,
		coalesce(max(b.value) filter (where b.key = 'firmware'), max(b.value) filter (where b.key like '%.firmware' or b.key like '%.revision'), '') as firmware,
		coalesce(max(b.value) filter (where b.key = 'device_kind' and b.value = any($2::text[])), 'unspecified') as kind,
		coalesce(max(b.value) filter (where b.key = 'name'), '') as name
	from unnest($1::uuid[]) as x(id)
	left join best b on b.device_id = x.id
	group by x.id
)
update devices d set
	vendor = f.vendor, model = f.model, os = f.os, firmware = f.firmware, kind = f.kind,
	primary_ip = ip.value::inet,
	primary_mac = mac.value::macaddr,
	-- under conflicting-authority review the zone is the suggested one (F-19)
	zone_id = case when d.conflict_pending then d.zone_id else coalesce(ip.zone_id, d.zone_id) end,
	-- a device whose zone is only claimed (no address in the zone of the collector
	-- that placed it) stays provisional until an authoritative sighting (F-19)
	provisional = not ids.anchored or d.unplaced or d.conflict_pending or (d.claimed_by is not null and not d.zone_authoritative),
	display_name = left(coalesce(nullif(f.name, ''), host.value, ip.value, mac.value, ids.strongest, ''), 255),
	search = to_tsvector('simple', left(concat_ws(' ', nullif(f.name, ''), f.vendor, f.model, nullif(f.order_number, f.model), f.os, f.firmware,
		nullif(f.kind, 'unspecified'), ids.every), 200000))
from facts f
left join lateral (
	select value, zone_id from identifiers i where i.device_id = f.id and i.kind = 'ip'
	order by case when (select conflict_pending from devices where id = f.id) then null else last_seen end desc nulls last, value limit 1) ip on true
left join lateral (
	select value from identifiers i where i.device_id = f.id and i.kind = 'mac'
	order by first_seen, value limit 1) mac on true
left join lateral (
	select value from identifiers i where i.device_id = f.id and i.kind in ('hostname', 'fqdn')
	order by (kind = 'hostname') desc, last_seen desc, value limit 1) host on true
left join lateral (
	select coalesce(bool_or(kind in ('agent_id', 'serial', 'mac')), false) as anchored,
		string_agg(value, ' ' order by kind, value) as every,
		min(value) filter (where kind in ('serial', 'agent_id')) as strongest
	from identifiers i where i.device_id = f.id) ids on true
where d.id = f.id`, ids, deviceKinds())
	if err != nil {
		return fmt.Errorf("refresh devices: %w", err)
	}
	// Every path that changes what a device looks like ends here: keep its
	// state record current (and record new devices).
	return changes.SyncDeviceHistory(ctx, tx, ids)
}

// identityAttrSQL is true for the attributes that say what a device is:
// the display keys, serial, order number, the protocols it speaks, and the
// identity fields of each industrial protocol (vendor, model, product name
// and code, revision, firmware, serial). The per-device cap evicts them last.
const identityAttrSQL = `key in ('vendor', 'model', 'os', 'os_family', 'os_version', 'firmware', 'device_kind', 'name',
	'serial', 'order_number', 'ot.protocols', 'location', 'description')
	or key ~ '^[a-z0-9_-]+[.](vendor|model|product_name|product_code|revision|firmware|serial|device_type)$'`

// FactRankSQL orders the values of one attribute key of a device, best
// first (F-23, F-34, F-40), over attributes a, devices d and collectors c
// (left join):
//  1. the trust class, assigned on ingest from the collector's enrolled
//     modes and the kind of evidence (Collector.trust): host agent, live
//     SNMP/LLDP/CDP, decoded sensor identity, live scan, file imports,
//     guesses, migrated values;
//  2. whether the reporting collector has authority over the device's zone
//     (bound to it, or site-wide; facts stored before facts were kept per
//     collector count as authoritative);
//  3. the collector's confidence, clamped to the maximum of its class, so a
//     low-trust source cannot win by claiming 100;
//  4. recency.
const FactRankSQL = `a.trust,
		(a.collector_id = '00000000-0000-0000-0000-000000000000'
			or (c.id is not null and (c.zone_id is null or c.zone_id is not distinct from d.zone_id))) desc,
		least(a.confidence, case a.trust when 1 then 100 when 2 then 90 when 3 then 80 when 4 then 60 when 5 then 50 else 40 end) desc,
		-- under conflicting-authority review recency does not decide (F-19:
		-- the result must not depend on which claim came last)
		case when d.conflict_pending then null else a.observed_at end desc nulls last, a.source, a.value, a.collector_id`
