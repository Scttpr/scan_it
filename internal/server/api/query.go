package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/filter"
	"scanit.local/scanit/internal/server/model"
)

type queryService struct{ a *API }

// ------------------------------------------------------------ row helpers

const deviceColumns = `d.id, d.site_id, coalesce(d.zone_id::text, ''), d.display_name, d.kind, d.vendor, d.model, d.os,
	coalesce(host(d.primary_ip), ''), coalesce(d.primary_mac::text, ''), d.provisional, d.first_seen, d.last_seen, d.sources,
	d.seen_from_outside`

func scanDevice(r pgx.CollectableRow) (*scanitv1.DeviceSummary, error) {
	d := &scanitv1.DeviceSummary{}
	var kind string
	var first, last time.Time
	var sources []string
	if err := r.Scan(&d.Id, &d.SiteId, &d.ZoneId, &d.DisplayName, &kind, &d.Vendor, &d.Model, &d.Os,
		&d.PrimaryIp, &d.PrimaryMac, &d.Provisional, &first, &last, &sources, &d.SeenFromOutside); err != nil {
		return nil, err
	}
	d.Kind = model.ParseDeviceKind(kind)
	d.FirstSeen, d.LastSeen = ts(first), ts(last)
	d.Sources = model.ParseSources(sources)
	return d, nil
}

const zoneColumns = `z.id, z.site_id, z.name, z.kind, coalesce(z.purdue_level, -1), z.cidrs::text[], z.passive_only,
	z.allowed_cidrs::text[], z.denied_cidrs::text[], z.max_packets_per_second, z.max_nmap_timing,
	z.collect_process_args, z.collect_usernames, z.collect_snmp_contact, z.allow_service_detection, z.allow_os_detection, z.collect_domains, z.collect_access_accounts,
	(select count(*) from devices d where d.zone_id = z.id and d.merged_into is null)`

func scanZone(r pgx.CollectableRow) (*scanitv1.Zone, error) {
	z := &scanitv1.Zone{}
	var kind string
	var count int64
	var pps, timing int32
	p := &scanitv1.ZonePolicy{}
	if err := r.Scan(&z.Id, &z.SiteId, &z.Name, &kind, &z.PurdueLevel, &z.Cidrs, &z.PassiveOnly,
		&p.AllowedCidrs, &p.DeniedCidrs, &pps, &timing, &p.CollectProcessArgs, &p.CollectUsernames, &p.CollectSnmpContact,
		&p.AllowServiceDetection, &p.AllowOsDetection, &p.CollectDomains, &p.CollectAccessAccounts, &count); err != nil {
		return nil, err
	}
	p.MaxPacketsPerSecond, p.MaxNmapTiming = uint32(max(pps, 0)), uint32(max(timing, 0)) //nolint:gosec // non-negative by column checks
	z.Policy = p
	z.Kind = model.ParseZoneKind(kind)
	z.DeviceCount = uint32(min(count, 1<<31)) //nolint:gosec // bounded by the min
	return z, nil
}

const externalColumns = `e.id, host(e.ip), e.domain, coalesce(e.asn, 0), e.as_org, e.country, e.category, e.first_seen, e.last_seen`

func scanExternal(r pgx.CollectableRow) (*scanitv1.ExternalEndpoint, error) {
	e := &scanitv1.ExternalEndpoint{}
	var asn int64
	var first, last time.Time
	if err := r.Scan(&e.Id, &e.Ip, &e.Domain, &asn, &e.AsOrg, &e.Country, &e.Category, &first, &last); err != nil {
		return nil, err
	}
	e.FirstSeen, e.LastSeen = ts(first), ts(last)
	e.Asn = uint32(max(min(asn, 1<<32-1), 0)) //nolint:gosec // clamped
	return e, nil
}

func filterError(err error) error {
	var fe *filter.Error
	if errors.As(err, &fe) {
		return connect.NewError(connect.CodeInvalidArgument, fe)
	}
	return connect.NewError(connect.CodeInvalidArgument, errors.New("invalid filter"))
}

// ------------------------------------------------------------------ sites

func (s queryService) ListSites(ctx context.Context, _ *connect.Request[scanitv1.ListSitesRequest]) (*connect.Response[scanitv1.ListSitesResponse], error) {
	rows, err := s.a.pool.Query(ctx, "select id, name from sites order by name limit 1000")
	if err != nil {
		return nil, s.a.internal(ctx, "list sites", err)
	}
	sites, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.Site, error) {
		site := &scanitv1.Site{}
		return site, r.Scan(&site.Id, &site.Name)
	})
	if err != nil {
		return nil, s.a.internal(ctx, "list sites", err)
	}
	return connect.NewResponse(&scanitv1.ListSitesResponse{Sites: sites}), nil
}

func listZones(ctx context.Context, q querier, siteID string) ([]*scanitv1.Zone, error) {
	rows, err := q.Query(ctx, "select "+zoneColumns+` from zones z
		where ($1 = '' or z.site_id = nullif($1, '')::uuid) order by z.name limit 5000`, siteID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanZone)
}

func (s queryService) ListZones(ctx context.Context, req *connect.Request[scanitv1.ListZonesRequest]) (*connect.Response[scanitv1.ListZonesResponse], error) {
	site, err := optionalID("site_id", req.Msg.GetSiteId())
	if err != nil {
		return nil, err
	}
	zones, err := listZones(ctx, s.a.pool, site)
	if err != nil {
		return nil, s.a.internal(ctx, "list zones", err)
	}
	return connect.NewResponse(&scanitv1.ListZonesResponse{Zones: zones}), nil
}

// ---------------------------------------------------------------- devices

// deviceOrder is the allow-list for ListDevices.order_by: request text never
// reaches the ORDER BY clause, only these constants do.
var deviceOrder = map[string]string{
	"display_name": "lower(d.display_name)",
	"name":         "lower(d.display_name)",
	"last_seen":    "d.last_seen",
	"first_seen":   "d.first_seen",
	"kind":         "d.kind",
	"vendor":       "lower(d.vendor)",
	"model":        "lower(d.model)",
	"os":           "lower(d.os)",
	"primary_ip":   "d.primary_ip",
	"ip":           "d.primary_ip",
	"primary_mac":  "d.primary_mac",
	"zone":         "(select z.name from zones z where z.id = d.zone_id)",
	"provisional":  "d.provisional",
}

func orderClause(orderBy string) (string, error) {
	fields := strings.Fields(strings.ToLower(orderBy))
	if len(fields) == 0 {
		return "lower(d.display_name) asc nulls last, d.id", nil
	}
	expr, ok := deviceOrder[fields[0]]
	if !ok || len(fields) > 2 {
		return "", invalidArg("order_by: unknown field %q", orderBy)
	}
	dir := "asc"
	if len(fields) == 2 {
		switch fields[1] {
		case "asc":
		case "desc":
			dir = "desc"
		default:
			return "", invalidArg("order_by: direction must be asc or desc")
		}
	}
	return expr + " " + dir + " nulls last, lower(d.display_name), d.id", nil
}

// pageToken is the opaque pagination cursor: an offset bound to the query
// it was issued for.
type pageToken struct {
	Offset int    `json:"o"`
	Query  string `json:"q"`
}

func queryHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return base64.RawURLEncoding.EncodeToString(sum[:9])
}

func decodePageToken(token, hash string) (int, error) {
	if token == "" {
		return 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	var t pageToken
	if err != nil || len(token) > 256 || json.Unmarshal(raw, &t) != nil || t.Query != hash || t.Offset < 0 || t.Offset > 10_000_000 {
		return 0, invalidArg("page_token is not valid for this query")
	}
	return t.Offset, nil
}

func encodePageToken(offset int, hash string) string {
	raw, _ := json.Marshal(pageToken{Offset: offset, Query: hash})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (s queryService) ListDevices(ctx context.Context, req *connect.Request[scanitv1.ListDevicesRequest]) (*connect.Response[scanitv1.ListDevicesResponse], error) {
	m := req.Msg
	site, err := optionalID("site_id", m.GetSiteId())
	if err != nil {
		return nil, err
	}
	q, err := filter.Parse(m.GetFilter())
	if err != nil {
		return nil, filterError(err)
	}
	if err := s.a.checkFilterZones(ctx, site, q); err != nil {
		return nil, err
	}
	compiled, err := filter.Compile(q, filter.ScopeDevices, filter.Options{ArgOffset: 1})
	if err != nil {
		return nil, filterError(err)
	}
	order, err := orderClause(m.GetOrderBy())
	if err != nil {
		return nil, err
	}
	size := int(m.GetPageSize())
	switch {
	case size == 0:
		size = 100
	case size > 1000:
		size = 1000
	}
	hash := queryHash(site, m.GetFilter(), order)
	offset, err := decodePageToken(m.GetPageToken(), hash)
	if err != nil {
		return nil, err
	}
	where := "d.merged_into is null and ($1 = '' or d.site_id = nullif($1, '')::uuid)"
	if compiled.Device != "" {
		where += " and " + compiled.Device
	}
	args := append([]any{site}, compiled.Args...)
	resp := &scanitv1.ListDevicesResponse{}
	var total int64
	if err := s.a.pool.QueryRow(ctx, "select count(*) from devices d where "+where, args...).Scan(&total); err != nil {
		return nil, s.a.internal(ctx, "count devices", err)
	}
	resp.Total = uint32(min(total, 1<<31)) //nolint:gosec // bounded by the min
	n := len(args)
	rows, err := s.a.pool.Query(ctx, fmt.Sprintf("select %s from devices d where %s order by %s limit $%d offset $%d",
		deviceColumns, where, order, n+1, n+2), append(args, size+1, offset)...)
	if err != nil {
		return nil, s.a.internal(ctx, "list devices", err)
	}
	if resp.Devices, err = pgx.CollectRows(rows, scanDevice); err != nil {
		return nil, s.a.internal(ctx, "list devices", err)
	}
	if len(resp.Devices) > size {
		resp.Devices = resp.Devices[:size]
		resp.NextPageToken = encodePageToken(offset+size, hash)
	}
	return connect.NewResponse(resp), nil
}

const maxDetailRows = 5000

// loadDevice returns everything known about a device, following merges.
func loadDevice(ctx context.Context, q querier, id string) (*scanitv1.Device, error) {
	// A link to a device that was merged away leads to the survivor.
	for hop := 0; hop < 8; hop++ {
		var next *string
		err := q.QueryRow(ctx, "select merged_into::text from devices where id = $1", id).Scan(&next)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, notFound("device")
		}
		if err != nil {
			return nil, err
		}
		if next == nil {
			break
		}
		id = *next
	}
	rows, err := q.Query(ctx, "select "+deviceColumns+" from devices d where d.id = $1", id)
	if err != nil {
		return nil, err
	}
	summary, err := pgx.CollectExactlyOneRow(rows, scanDevice)
	if err != nil {
		return nil, err
	}
	dev := &scanitv1.Device{Summary: summary}

	// A serial decoded from traffic (passive_serial) that the device also
	// reported itself is the same serial to the reader: listed once.
	rows, err = q.Query(ctx, `select kind, value, coalesce(zone_id::text, ''), first_seen, last_seen from identifiers i
		where device_id = $1 and not (kind = 'passive_serial' and exists (
			select 1 from identifiers s where s.device_id = $1 and s.kind = 'serial' and s.value = i.value))
		order by array_position(array['agent_id','serial','passive_serial','mac','fqdn','hostname','ip'], kind), value limit $2`,
		id, maxDetailRows)
	if err != nil {
		return nil, err
	}
	if dev.Identifiers, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.DeviceIdentifier, error) {
		i := &scanitv1.DeviceIdentifier{}
		var kind string
		var first, last time.Time
		err := r.Scan(&kind, &i.Value, &i.ZoneId, &first, &last)
		i.Kind, i.FirstSeen, i.LastSeen = model.ParseIdentKind(kind), ts(first), ts(last)
		return i, err
	}); err != nil {
		return nil, err
	}
	// An agent_id is the credential-like name a host agent is bound by
	// (F-48): operators and admins only.
	if !privileged(ctx) {
		kept := dev.Identifiers[:0]
		for _, i := range dev.Identifiers {
			if i.GetKind() != scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID {
				kept = append(kept, i)
			}
		}
		if len(kept) < len(dev.Identifiers) {
			dev.Redacted = append(dev.Redacted, redactedAgentID)
		}
		dev.Identifiers = kept
	}

	// Facts written before facts were kept per collector belong to the nil
	// collector: they are shown without one.
	rows, err = q.Query(ctx, `select a.key, a.value, a.source, a.confidence, a.observed_at,
			case when a.collector_id = '00000000-0000-0000-0000-000000000000' then '' else a.collector_id::text end,
			coalesce(c.name, '')
		from attributes a left join collectors c on c.id = a.collector_id
		where a.device_id = $1 order by a.key, a.confidence desc, a.observed_at desc, c.name limit $2`, id, maxDetailRows)
	if err != nil {
		return nil, err
	}
	if dev.Facts, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.Fact, error) {
		f := &scanitv1.Fact{}
		var source string
		var conf int32
		var at time.Time
		err := r.Scan(&f.Key, &f.Value, &source, &conf, &at, &f.CollectorId, &f.CollectorName)
		f.Source, f.Confidence, f.ObservedAt = model.ParseSource(source), uint32(max(conf, 0)), ts(at) //nolint:gosec // 0..100
		return f, err
	}); err != nil {
		return nil, err
	}

	rows, err = q.Query(ctx, `select name, coalesce(mac::text, ''), array(select host(x) from unnest(ips) x), coalesce(vlan, 0),
		description, coalesce(up, false) from interfaces where device_id = $1 order by name limit $2`, id, maxDetailRows)
	if err != nil {
		return nil, err
	}
	if dev.Interfaces, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.DeviceInterface, error) {
		i := &scanitv1.DeviceInterface{}
		var vlan int32
		err := r.Scan(&i.Name, &i.Mac, &i.Ips, &vlan, &i.Description, &i.Up)
		i.Vlan = uint32(max(vlan, 0)) //nolint:gosec // non-negative
		return i, err
	}); err != nil {
		return nil, err
	}

	rows, err = q.Query(ctx, `select coalesce(host(ip), ''), transport, port, name, product, version, source, last_seen
		from services where device_id = $1 order by port, transport limit $2`, id, maxDetailRows)
	if err != nil {
		return nil, err
	}
	if dev.Services, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.DeviceService, error) {
		v := &scanitv1.DeviceService{}
		var transport, source string
		var port int32
		var last time.Time
		err := r.Scan(&v.Ip, &transport, &port, &v.Name, &v.Product, &v.Version, &source, &last)
		v.Transport, v.Port, v.Source, v.LastSeen = model.ParseTransport(transport), uint32(max(port, 0)), model.ParseSource(source), ts(last) //nolint:gosec // 0..65535
		return v, err
	}); err != nil {
		return nil, err
	}

	rows, err = q.Query(ctx, `select vendor, product, version, source, last_seen from software
		where device_id = $1 order by product, version limit $2`, id, maxDetailRows)
	if err != nil {
		return nil, err
	}
	if dev.Software, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.DeviceSoftware, error) {
		v := &scanitv1.DeviceSoftware{}
		var source string
		var last time.Time
		err := r.Scan(&v.Vendor, &v.Product, &v.Version, &source, &last)
		v.Source, v.LastSeen = model.ParseSource(source), ts(last)
		return v, err
	}); err != nil {
		return nil, err
	}

	rows, err = q.Query(ctx, `select name, path, username, listening, last_seen from processes
		where device_id = $1 order by name, path limit $2`, id, maxDetailRows)
	if err != nil {
		return nil, err
	}
	if dev.Processes, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.DeviceProcess, error) {
		p := &scanitv1.DeviceProcess{}
		var listening []byte
		var last time.Time
		if err := r.Scan(&p.Name, &p.Path, &p.User, &listening, &last); err != nil {
			return nil, err
		}
		var socks []struct {
			IP        string `json:"ip"`
			Transport string `json:"transport"`
			Port      uint32 `json:"port"`
		}
		_ = json.Unmarshal(listening, &socks)
		for _, k := range socks {
			p.Listening = append(p.Listening, &scanitv1.ListeningSocket{Ip: k.IP, Transport: model.ParseTransport(k.Transport), Port: k.Port})
		}
		p.LastSeen = ts(last)
		return p, nil
	}); err != nil {
		return nil, err
	}
	return dev, nil
}

func (s queryService) GetDevice(ctx context.Context, req *connect.Request[scanitv1.GetDeviceRequest]) (*connect.Response[scanitv1.GetDeviceResponse], error) {
	id, err := parseID("id", req.Msg.GetId())
	if err != nil {
		return nil, err
	}
	dev, err := loadDevice(ctx, s.a.pool, id)
	if err != nil {
		return nil, s.a.internal(ctx, "get device", err)
	}
	// The merge history is for those who may undo merges (operators, admins).
	if privileged(ctx) {
		if dev.MergeHistory, err = mergeHistory(ctx, s.a.pool, dev.GetSummary().GetId()); err != nil {
			return nil, s.a.internal(ctx, "get device", err)
		}
	}
	if personalKind(dev.GetSummary().GetKind()) {
		// Privacy: what runs on a person's machine is not for every account,
		// and opening the detail of such a device leaves a trace.
		if !privileged(ctx) {
			dev.Processes = nil
			dev.Redacted = append(dev.Redacted, redactedProcesses)
		}
		if err := s.a.auditRead(ctx, "read.device", dev.GetSummary().GetId()); err != nil {
			return nil, s.a.internal(ctx, "get device", err)
		}
	}
	return connect.NewResponse(&scanitv1.GetDeviceResponse{Device: dev}), nil
}

// ----------------------------------------------------------------- search

func (s queryService) Search(ctx context.Context, req *connect.Request[scanitv1.SearchRequest]) (*connect.Response[scanitv1.SearchResponse], error) {
	m := req.Msg
	site, err := optionalID("site_id", m.GetSiteId())
	if err != nil {
		return nil, err
	}
	text := strings.ToLower(cleanText(m.GetQuery(), 200))
	limit := int(m.GetLimit())
	if limit == 0 {
		limit = 20
	}
	limit = min(limit, 100)
	resp := &scanitv1.SearchResponse{}
	words := strings.Fields(text)
	if len(words) == 0 {
		return connect.NewResponse(resp), nil
	}
	if len(words) > 8 {
		words = words[:8]
	}
	// Every word must match as a prefix of a name, vendor, model or
	// identifier (the free-text term of the filter language), or as a whole
	// word of the full-text index.
	q := &filter.Query{}
	for _, w := range words {
		q.Terms = append(q.Terms, filter.Term{Values: []filter.Value{{Text: w, Prefix: true}, {Text: w}}})
	}
	compiled, err := filter.Compile(q, filter.ScopeDevices, filter.Options{ArgOffset: 2})
	if err != nil {
		return nil, filterError(err)
	}
	like := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(words[0])
	args := append([]any{site, like + "%"}, compiled.Args...)
	n := len(args)
	rows, err := s.a.pool.Query(ctx, fmt.Sprintf(`select %s,
			coalesce((select i.value from identifiers i where i.device_id = d.id and i.value like $2 order by i.kind limit 1), d.display_name)
		from devices d
		where d.merged_into is null and ($1 = '' or d.site_id = nullif($1, '')::uuid) and %s
		order by (lower(d.display_name) like $2) desc, d.provisional, d.last_seen desc, d.id limit $%d`,
		deviceColumns, compiled.Device, n+1), append(args, limit)...)
	if err != nil {
		return nil, s.a.internal(ctx, "search devices", err)
	}
	type devHit struct {
		d       *scanitv1.DeviceSummary
		matched string
	}
	devs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (devHit, error) {
		var h devHit
		d := &scanitv1.DeviceSummary{}
		var kind string
		var first, last time.Time
		var sources []string
		if err := r.Scan(&d.Id, &d.SiteId, &d.ZoneId, &d.DisplayName, &kind, &d.Vendor, &d.Model, &d.Os,
			&d.PrimaryIp, &d.PrimaryMac, &d.Provisional, &first, &last, &sources, &d.SeenFromOutside, &h.matched); err != nil {
			return h, err
		}
		d.Kind, d.FirstSeen, d.LastSeen, d.Sources = model.ParseDeviceKind(kind), ts(first), ts(last), model.ParseSources(sources)
		h.d = d
		return h, nil
	})
	if err != nil {
		return nil, s.a.internal(ctx, "search devices", err)
	}
	contains := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(text) + "%"
	rows, err = s.a.pool.Query(ctx, "select "+zoneColumns+` from zones z
		where ($1 = '' or z.site_id = nullif($1, '')::uuid) and lower(z.name) like $2 order by z.name limit 5`, site, contains)
	if err != nil {
		return nil, s.a.internal(ctx, "search zones", err)
	}
	zones, err := pgx.CollectRows(rows, scanZone)
	if err != nil {
		return nil, s.a.internal(ctx, "search zones", err)
	}
	for _, z := range zones {
		resp.Hits = append(resp.Hits, &scanitv1.SearchHit{Target: &scanitv1.SearchHit_Zone{Zone: z}, Matched: z.GetName()})
	}
	for _, h := range devs {
		resp.Hits = append(resp.Hits, &scanitv1.SearchHit{Target: &scanitv1.SearchHit_Device{Device: h.d}, Matched: h.matched})
	}
	// External endpoints are shared rows: only those this site talks to. A
	// domain withheld from the caller (privacy.go) is not searchable either.
	rows, err = s.a.pool.Query(ctx, "select "+externalColumns+` from external_endpoints e
		where (host(e.ip) like $2 or lower(e.as_org) like $3
				or (lower(e.domain) like $3 and ($5 or not `+contactedByPersonSQL+`)))
			and exists (select 1 from conversations c where c.dst_external = e.id and ($1 = '' or c.site_id = nullif($1, '')::uuid))
		order by e.last_seen desc limit $4`, site, like+"%", contains, max(limit/2, 5), privileged(ctx))
	if err != nil {
		return nil, s.a.internal(ctx, "search externals", err)
	}
	exts, err := pgx.CollectRows(rows, scanExternal)
	if err != nil {
		return nil, s.a.internal(ctx, "search externals", err)
	}
	if _, err := redactExternals(ctx, s.a.pool, exts); err != nil {
		return nil, s.a.internal(ctx, "search externals", err)
	}
	for _, e := range exts {
		matched := e.GetDomain()
		if matched == "" || strings.HasPrefix(e.GetIp(), words[0]) {
			matched = e.GetIp()
		}
		resp.Hits = append(resp.Hits, &scanitv1.SearchHit{Target: &scanitv1.SearchHit_External{External: e}, Matched: matched})
	}
	if len(resp.Hits) > limit {
		resp.Hits = resp.Hits[:limit]
	}
	return connect.NewResponse(resp), nil
}
