package sensor

import (
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/flow"
	"scanit.local/scanit/internal/collector/hygiene"
)

// Config configures the mapping of Zeek logs to observations.
type Config struct {
	Zone string
	// CollectDomains reads dns.log and ssl.log to name responders. Off by
	// default: privacy.
	CollectDomains bool
	// DomainsAllowed is the server half of the domain switch
	// (Policy.collect_domains), read for every line; nil means the server
	// is not consulted (offline imports). Domains need both halves.
	DomainsAllowed func() bool
	// Annotate is passed to the aggregator (remote-access detection).
	Annotate func(*scanitv1.ConversationSighting)
	// LocalSubnets are the subnets on the capture segment: link-layer
	// addresses are attached only to addresses inside them.
	LocalSubnets     []netip.Prefix
	MaxConversations int
	MaxDevices       int
	// MaxDeviceBytes bounds the estimated memory of device facts; zero means
	// DefaultMaxDeviceBytes.
	MaxDeviceBytes int
	KeepMulticast  bool
	// UseRecordTime buckets by the time in the logs (capture files, finished
	// logs). Live, records are bucketed by their own time when it lies
	// within RecordTimeSkew of now, else by now.
	UseRecordTime  bool
	RecordTimeSkew time.Duration
	// TimeShift is added to every time read from the logs (to replay an old
	// capture as if it ended now).
	TimeShift time.Duration
	// DeviceInterval is the minimum time between two emissions of device
	// facts live; zero means one minute.
	DeviceInterval time.Duration
	Log            *slog.Logger
	Now            func() time.Time
}

// Stats counts what the mapper did.
type Stats struct {
	Lines     map[string]uint64
	BadLines  uint64 // lines that are not valid JSON for their log, or carry unusable values
	Devices   int
	Externals int
	Agg       flow.AggStats
	// DevicesDropped counts facts refused because the device table is full.
	DevicesDropped uint64
	DevicesEmitted uint64
}

// Mapper turns Zeek log lines into observations. It is not safe for
// concurrent use.
type Mapper struct {
	cfg Config
	log *slog.Logger
	agg *flow.Aggregator
	dev *deviceTable

	// writers holds the (client, server) pairs seen writing to an industrial
	// protocol, for writes_observed. Bounded; cleared when full.
	writers   map[writerKey]struct{}
	uidDomain map[string]string
	ipDomain  map[netip.Addr]string
	externals map[netip.Addr]extState

	lines      map[string]uint64
	bad        uint64
	lastDevice time.Time
}

type extState struct {
	domain string
	sent   bool
}

const maxDomainEntries = 1 << 16

// NewMapper returns a Mapper.
func NewMapper(cfg Config) *Mapper {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.DeviceInterval <= 0 {
		cfg.DeviceInterval = time.Minute
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Mapper{
		cfg: cfg, log: log,
		agg: flow.NewAggregator(flow.AggConfig{
			MaxConversations: cfg.MaxConversations, KeepMulticast: cfg.KeepMulticast, LocalSubnets: cfg.LocalSubnets,
			UseRecordTime: cfg.UseRecordTime, RecordTimeSkew: cfg.RecordTimeSkew,
			Source: scanitv1.Source_SOURCE_ZEEK, Zone: cfg.Zone, Log: log, Annotate: cfg.Annotate,
		}),
		dev:     newDeviceTable(cfg.MaxDevices, cfg.MaxDeviceBytes),
		writers: map[writerKey]struct{}{}, uidDomain: map[string]string{}, ipDomain: map[netip.Addr]string{}, externals: map[netip.Addr]extState{},
		lines: map[string]uint64{},
	}
}

// Stats returns the counters.
func (m *Mapper) Stats() Stats {
	lines := make(map[string]uint64, len(m.lines))
	for k, v := range m.lines {
		lines[k] = v
	}
	return Stats{
		Lines: lines, BadLines: m.bad, Devices: len(m.dev.m), Externals: len(m.externals), Agg: m.agg.Stats(),
		DevicesDropped: m.dev.dropped, DevicesEmitted: m.dev.emitted,
	}
}

// mappedLogs lists the logs read, with their handlers.
var mappedLogs = map[string]func(*Mapper, []byte) bool{
	"conn":                              (*Mapper).conn,
	"scanit_conn_interim":               (*Mapper).interim,
	"dns":                               (*Mapper).dns,
	"ssl":                               (*Mapper).ssl,
	"dhcp":                              (*Mapper).dhcp,
	"known_hosts":                       (*Mapper).knownHost,
	"known_services":                    (*Mapper).knownService,
	"software":                          (*Mapper).software,
	"modbus":                            (*Mapper).modbus,
	"known_modbus":                      (*Mapper).knownModbus,
	"scanit_modbus_ident":               (*Mapper).modbusIdent,
	"modbus_read_device_identification": (*Mapper).icsnppModbusIdent,
	"dnp3":                              (*Mapper).dnp3,
	"s7comm":                            (*Mapper).s7comm,
	"s7comm_plus":                       (*Mapper).s7commPlus,
	"s7comm_upload_download":            (*Mapper).s7Transfer,
	"enip":                              (*Mapper).enip,
	"cip":                               (*Mapper).cip,
	"cip_identity":                      (*Mapper).cipIdentity,
	"bacnet":                            (*Mapper).bacnet,
	"bacnet_discovery":                  (*Mapper).bacnetDiscovery,
	"bacnet_property":                   (*Mapper).bacnetProperty,
	"profinet_io_cm":                    (*Mapper).profinet,
}

// Line maps one log line of the given kind.
func (m *Mapper) Line(kind string, line []byte) {
	h, ok := mappedLogs[kind]
	if !ok {
		return
	}
	if !m.domains() && (kind == "dns" || kind == "ssl") {
		return
	}
	m.lines[kind]++
	if !h(m, line) {
		m.bad++
	}
}

// Flush emits closed conversation buckets (all of them with force), and the
// device and external facts that changed (at most once per DeviceInterval
// unless force).
func (m *Mapper) Flush(ctx context.Context, force bool, sink adapter.Sink) error {
	now := m.cfg.Now()
	if err := m.agg.Flush(ctx, now, force, sink); err != nil {
		return err
	}
	if !force && now.Sub(m.lastDevice) < m.cfg.DeviceInterval {
		return nil
	}
	m.lastDevice = now
	if err := m.dev.flush(ctx, m.cfg.Zone, sink); err != nil {
		return err
	}
	for ip, e := range m.externals {
		if e.sent {
			continue
		}
		o := &scanitv1.Observation{
			Source: scanitv1.Source_SOURCE_ZEEK, ObservedAt: timestamppb.New(now), Zone: m.cfg.Zone,
			Kind: &scanitv1.Observation_External{External: &scanitv1.ExternalSighting{Ip: ip.String(), Domain: e.domain}},
		}
		if err := sink.Emit(ctx, o); err != nil {
			return err
		}
		m.externals[ip] = extState{domain: e.domain, sent: true}
	}
	return nil
}

// --- shared field types -------------------------------------------------------

type connID struct {
	TS    float64 `json:"ts"`
	UID   string  `json:"uid"`
	OrigH string  `json:"id.orig_h"`
	OrigP uint64  `json:"id.orig_p"`
	RespH string  `json:"id.resp_h"`
	RespP uint64  `json:"id.resp_p"`
}

// ends parses the connection's addresses; ok is false when either is not
// an address.
func (c *connID) ends() (orig, resp netip.Addr, ok bool) {
	o, ok1 := hygiene.ParseAddr(c.OrigH)
	r, ok2 := hygiene.ParseAddr(c.RespH)
	return o, r, ok1 && ok2 && c.OrigP <= 65535 && c.RespP <= 65535
}

// icsnppID adds the "true source and destination" fields of ICSNPP logs.
type icsnppID struct {
	connID
	IsOrig  *bool  `json:"is_orig"`
	SourceH string `json:"source_h"`
	DestH   string `json:"destination_h"`
}

// srcDst returns the sender and receiver of the message: the ICSNPP fields
// when present, else the connection ends oriented by is_orig.
func (c *icsnppID) srcDst() (src, dst netip.Addr, ok bool) {
	if s, ok1 := hygiene.ParseAddr(c.SourceH); ok1 {
		if d, ok2 := hygiene.ParseAddr(c.DestH); ok2 {
			return s, d, true
		}
	}
	o, r, ok := c.ends()
	if !ok {
		return o, r, false
	}
	if c.IsOrig != nil && !*c.IsOrig {
		return r, o, true
	}
	return o, r, true
}

func (m *Mapper) at(ts float64) time.Time {
	if math.IsNaN(ts) || math.IsInf(ts, 0) || ts <= 0 || ts > 1e11 {
		return m.cfg.Now()
	}
	sec, frac := math.Modf(ts)
	return time.Unix(int64(sec), int64(frac*1e9)).Add(m.cfg.TimeShift)
}

func decode(line []byte, v any) bool {
	return json.Unmarshal(line, v) == nil
}

// norm lower-cases s and keeps letters and digits only ("Write Var" ->
// "writevar"), for comparing names whose spelling varies.
func norm(s string) string {
	if len(s) > 128 {
		s = s[:128]
	}
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// --- conversations ------------------------------------------------------------

type connLine struct {
	connID
	Proto       string  `json:"proto"`
	Service     string  `json:"service"`
	Duration    float64 `json:"duration"`
	OrigPkts    uint64  `json:"orig_pkts"`
	OrigIPBytes uint64  `json:"orig_ip_bytes"`
	RespPkts    uint64  `json:"resp_pkts"`
	RespIPBytes uint64  `json:"resp_ip_bytes"`
	IPProto     *uint64 `json:"ip_proto"`
	OrigL2      string  `json:"orig_l2_addr"`
	RespL2      string  `json:"resp_l2_addr"`
	RepOB       uint64  `json:"scanit_rep_orig_ip_bytes"`
	RepRB       uint64  `json:"scanit_rep_resp_ip_bytes"`
	RepOP       uint64  `json:"scanit_rep_orig_pkts"`
	RepRP       uint64  `json:"scanit_rep_resp_pkts"`
}

func satSub(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

func (m *Mapper) conn(line []byte) bool {
	var l connLine
	if !decode(line, &l) {
		return false
	}
	dur := l.Duration
	if math.IsNaN(dur) || dur < 0 || dur > 400*86400 {
		dur = 0
	}
	end := m.at(l.TS).Add(time.Duration(dur * float64(time.Second)))
	r, ok := m.record(&l.connID, l.Proto, l.IPProto, l.Service, end)
	if !ok {
		return false
	}
	r.Bytes, r.Packets = satSub(l.OrigIPBytes, l.RepOB), satSub(l.OrigPkts, l.RepOP)
	r.RevBytes, r.RevPackets = satSub(l.RespIPBytes, l.RepRB), satSub(l.RespPkts, l.RepRP)
	if len(m.cfg.LocalSubnets) > 0 {
		so, ok1 := hygiene.CanonMAC(l.OrigL2)
		sr, ok2 := hygiene.CanonMAC(l.RespL2)
		if ok1 && ok2 {
			r.SrcMAC, r.DstMAC, r.HasMAC = macBytes(so), macBytes(sr), true
		}
	}
	if m.domains() {
		if d, ok := m.uidDomain[l.UID]; ok {
			r.Domain = d
			delete(m.uidDomain, l.UID)
		}
	}
	m.add(&r)
	return true
}

type interimLine struct {
	connID
	Proto       string `json:"proto"`
	Service     string `json:"service"`
	OrigIPBytes uint64 `json:"orig_ip_bytes"`
	RespIPBytes uint64 `json:"resp_ip_bytes"`
	OrigPkts    uint64 `json:"orig_pkts"`
	RespPkts    uint64 `json:"resp_pkts"`
}

func (m *Mapper) interim(line []byte) bool {
	var l interimLine
	if !decode(line, &l) {
		return false
	}
	r, ok := m.record(&l.connID, l.Proto, nil, l.Service, m.at(l.TS))
	if !ok {
		return false
	}
	r.Bytes, r.Packets, r.RevBytes, r.RevPackets = l.OrigIPBytes, l.OrigPkts, l.RespIPBytes, l.RespPkts
	r.Continuation = true
	if m.domains() {
		if d, ok := m.uidDomain[l.UID]; ok {
			r.Domain = d // kept for the final conn.log record too
		}
	}
	m.add(&r)
	return true
}

func (m *Mapper) add(r *flow.Record) {
	if r.Domain == "" && m.domains() {
		r.Domain = m.ipDomain[r.Dst]
	}
	if r.Domain != "" && isPublic(r.Dst) {
		if e, ok := m.externals[r.Dst]; !ok || e.domain != r.Domain {
			if !ok && len(m.externals) >= maxDomainEntries {
				// Full: forget the entries already sent (they only
				// deduplicate), so that new names are still reported.
				for ip, x := range m.externals {
					if x.sent {
						delete(m.externals, ip)
					}
				}
			}
			if ok || len(m.externals) < maxDomainEntries {
				m.externals[r.Dst] = extState{domain: r.Domain}
			}
		}
	}
	if _, w := m.writers[writerKey{r.Src, r.Dst, r.DstPort}]; w {
		r.WritesObserved = true
	}
	m.agg.Add(r, m.cfg.Now())
	if r.AppDecoded {
		m.protocolRoles(r.AppProto, r.Src, r.Dst, r.End)
	}
}

func isPublic(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}

func macBytes(canon string) [6]byte {
	var b [6]byte
	for i := 0; i < 6 && i*3+2 <= len(canon); i++ {
		v, _ := strconv.ParseUint(canon[i*3:i*3+2], 16, 8)
		b[i] = byte(v)
	}
	return b
}

// record builds the common part of a conversation record.
func (m *Mapper) record(id *connID, proto string, ipProto *uint64, service string, end time.Time) (flow.Record, bool) {
	var r flow.Record
	o, rs, ok := id.ends()
	if !ok {
		return r, false
	}
	r.Src, r.Dst, r.Oriented, r.End = o, rs, true, end
	switch strings.ToLower(proto) {
	case "tcp":
		r.Proto = 6
	case "udp":
		r.Proto = 17
	case "icmp":
		r.Proto = 1
		if o.Is6() {
			r.Proto = 58
		}
		// Zeek puts the ICMP type in orig_p and the code in resp_p.
		r.ICMPType, r.ICMPCode, r.HasICMP = uint8(id.OrigP&0xff), uint8(id.RespP&0xff), true
	default:
		if ipProto == nil || *ipProto > 255 {
			return r, false
		}
		r.Proto = uint8(*ipProto)
	}
	if r.Proto == 6 || r.Proto == 17 {
		r.SrcPort, r.DstPort = uint16(id.OrigP), uint16(id.RespP) //nolint:gosec // G115: ends() checked both are at most 65535
	}
	if app, ok := ServiceName(service); ok {
		r.AppProto, r.AppDecoded = app, true
	}
	return r, true
}

// serviceAliases maps Zeek analyzer names to the app_proto vocabulary of
// the flow port table, so that a decoded protocol and a port guess for the
// same thing carry the same name.
var serviceAliases = map[string]string{
	"ssl": "tls", "enip": "ethernet-ip", "cip": "ethernet-ip", "enip_tcp": "ethernet-ip", "enip_udp": "ethernet-ip",
	"s7comm_plus": "s7comm-plus", "s7comm-plus": "s7comm-plus", "cotp": "s7comm",
	"opcua_binary": "opc-ua", "opcua-binary": "opc-ua", "opcua": "opc-ua",
	"profinet_io_cm": "profinet", "profinet_dce_rpc": "profinet",
	"dnp3_tcp": "dnp3", "dnp3_udp": "dnp3", "modbus_tcp": "modbus",
	"krb": "kerberos", "krb_tcp": "kerberos", "dce_rpc": "msrpc", "spicy_quic": "quic",
}

// helper analyzers that ride on top of another protocol and never name the
// conversation when something else was identified.
var helperServices = map[string]bool{"gssapi": true, "ntlm": true, "x509": true, "spnego": true, "cotp": true}

// otPriority: industrial names win when Zeek reports several analyzers.
var otServices = map[string]bool{
	"modbus": true, "dnp3": true, "s7comm": true, "s7comm-plus": true, "ethernet-ip": true,
	"bacnet": true, "profinet": true, "opc-ua": true,
}

// ServiceName picks the application protocol out of Zeek's service field
// ("ssl,http", "-", "MODBUS"). ok is false when nothing usable is there.
func ServiceName(s string) (string, bool) {
	if s == "" || s == "-" || len(s) > 256 {
		return "", false
	}
	var best string
	bestRank := -1
	for _, part := range strings.Split(s, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p == "" || strings.HasPrefix(p, "-") || len(p) > 32 {
			continue
		}
		valid := true
		for _, c := range p {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		helper := helperServices[p]
		if a, ok := serviceAliases[p]; ok {
			p = a
		}
		rank := 1
		switch {
		case otServices[p]:
			rank = 3
		case helper:
			rank = 0
		}
		if rank > bestRank || rank == bestRank && p < best {
			best, bestRank = p, rank
		}
	}
	return best, bestRank >= 0
}

// --- domains ------------------------------------------------------------------

type dnsLine struct {
	connID
	Query   string   `json:"query"`
	Answers []string `json:"answers"`
}

func (m *Mapper) dns(line []byte) bool {
	var l dnsLine
	if !decode(line, &l) {
		return false
	}
	q, ok := hygiene.CanonHostname(l.Query)
	if !ok || strings.HasSuffix(q, ".arpa") {
		return true
	}
	for i, a := range l.Answers {
		if i >= 32 {
			break
		}
		if ip, ok := hygiene.ParseAddr(a); ok && hygiene.Usable(ip) {
			if len(m.ipDomain) >= maxDomainEntries {
				clear(m.ipDomain)
			}
			m.ipDomain[ip] = q
		}
	}
	return true
}

type sslLine struct {
	connID
	ServerName string `json:"server_name"`
}

func (m *Mapper) ssl(line []byte) bool {
	var l sslLine
	if !decode(line, &l) {
		return false
	}
	name, ok := hygiene.CanonHostname(l.ServerName)
	if !ok {
		return true
	}
	if len(m.uidDomain) >= maxDomainEntries {
		clear(m.uidDomain)
	}
	if l.UID != "" && len(l.UID) <= 64 {
		m.uidDomain[l.UID] = name
	}
	if _, r, ok := l.ends(); ok && hygiene.Usable(r) {
		if len(m.ipDomain) >= maxDomainEntries {
			clear(m.ipDomain)
		}
		m.ipDomain[r] = name
	}
	return true
}

// --- devices: IT ------------------------------------------------------------

type dhcpLine struct {
	TS           float64 `json:"ts"`
	ClientAddr   string  `json:"client_addr"`
	AssignedAddr string  `json:"assigned_addr"`
	MAC          string  `json:"mac"`
	HostName     string  `json:"host_name"`
	ClientFQDN   string  `json:"client_fqdn"`
}

func (m *Mapper) dhcp(line []byte) bool {
	var l dhcpLine
	if !decode(line, &l) {
		return false
	}
	ip, ok := hygiene.ParseAddr(l.AssignedAddr)
	if !ok {
		ip, ok = hygiene.ParseAddr(l.ClientAddr)
	}
	if !ok {
		return true // a DHCP exchange without a lease: nothing to attach to
	}
	d := m.dev.get(ip, m.at(l.TS))
	if d == nil {
		return true
	}
	// The client hardware address comes from the DHCP message itself, so it
	// is the client's own even when a relay forwarded the exchange.
	d.setMAC(l.MAC)
	if l.ClientFQDN != "" {
		d.setHostname(l.ClientFQDN)
	} else {
		d.setHostname(l.HostName)
	}
	return true
}

type hostLine struct {
	TS   float64 `json:"ts"`
	Host string  `json:"host"`
}

func (m *Mapper) knownHost(line []byte) bool {
	var l hostLine
	if !decode(line, &l) {
		return false
	}
	ip, ok := hygiene.ParseAddr(l.Host)
	if !ok {
		return false
	}
	m.dev.get(ip, m.at(l.TS))
	return true
}

type serviceLine struct {
	TS        float64  `json:"ts"`
	Host      string   `json:"host"`
	PortNum   uint64   `json:"port_num"`
	PortProto string   `json:"port_proto"`
	Service   []string `json:"service"`
}

func transportOf(s string) scanitv1.Transport {
	switch strings.ToLower(s) {
	case "tcp":
		return scanitv1.Transport_TRANSPORT_TCP
	case "udp":
		return scanitv1.Transport_TRANSPORT_UDP
	}
	return scanitv1.Transport_TRANSPORT_UNSPECIFIED
}

func (m *Mapper) knownService(line []byte) bool {
	var l serviceLine
	if !decode(line, &l) {
		return false
	}
	ip, ok := hygiene.ParseAddr(l.Host)
	t := transportOf(l.PortProto)
	if !ok || l.PortNum == 0 || l.PortNum > 65535 || t == scanitv1.Transport_TRANSPORT_UNSPECIFIED {
		return false
	}
	name, _ := ServiceName(strings.Join(l.Service[:min(len(l.Service), 8)], ","))
	m.dev.get(ip, m.at(l.TS)).addService(t, uint32(l.PortNum), name)
	return true
}

type softwareLine struct {
	TS           float64 `json:"ts"`
	Host         string  `json:"host"`
	SoftwareType string  `json:"software_type"`
	Name         string  `json:"name"`
	Major        *uint64 `json:"version.major"`
	Minor        *uint64 `json:"version.minor"`
	Minor2       *uint64 `json:"version.minor2"`
	Minor3       *uint64 `json:"version.minor3"`
	Addl         string  `json:"version.addl"`
	Unparsed     string  `json:"unparsed_version"`
}

func (m *Mapper) software(line []byte) bool {
	var l softwareLine
	if !decode(line, &l) {
		return false
	}
	// Browser user agents describe a person's machine and change with every
	// update; they are not inventory.
	if strings.Contains(strings.ToUpper(l.SoftwareType), "BROWSER") {
		return true
	}
	ip, ok := hygiene.ParseAddr(l.Host)
	if !ok {
		return false
	}
	var parts []string
	for _, p := range []*uint64{l.Major, l.Minor, l.Minor2, l.Minor3} {
		if p == nil {
			break
		}
		parts = append(parts, strconv.FormatUint(*p, 10))
	}
	version := strings.Join(parts, ".")
	if version != "" && l.Addl != "" {
		version += "-" + l.Addl
	}
	m.dev.get(ip, m.at(l.TS)).addSoftware(l.Name, version)
	return true
}

// --- devices: industrial --------------------------------------------------

// Role confidences (see the package documentation).
const (
	confServerKind   = 40
	confClientKind   = 20
	confEngineering  = 35
	confIdentityKind = 80
	confIdentity     = 80
)

type protoRole struct {
	ns                     string // attribute namespace
	server, client         string
	serverKind             scanitv1.DeviceKind
	clientKind             scanitv1.DeviceKind
	serverConf, clientConf uint32
}

var protoRoles = map[string]protoRole{
	"modbus":      {"modbus", "server", "client", scanitv1.DeviceKind_DEVICE_KIND_PLC, scanitv1.DeviceKind_DEVICE_KIND_HMI, confServerKind, confClientKind},
	"dnp3":        {"dnp3", "outstation", "master", scanitv1.DeviceKind_DEVICE_KIND_RTU, scanitv1.DeviceKind_DEVICE_KIND_HMI, confServerKind, confClientKind},
	"s7comm":      {"s7comm", "server", "client", scanitv1.DeviceKind_DEVICE_KIND_PLC, scanitv1.DeviceKind_DEVICE_KIND_HMI, confServerKind, confClientKind},
	"s7comm-plus": {"s7comm", "server", "client", scanitv1.DeviceKind_DEVICE_KIND_PLC, scanitv1.DeviceKind_DEVICE_KIND_HMI, confServerKind, confClientKind},
	"ethernet-ip": {"enip", "server", "client", scanitv1.DeviceKind_DEVICE_KIND_PLC, scanitv1.DeviceKind_DEVICE_KIND_HMI, confServerKind, confClientKind},
	"bacnet":      {"bacnet", "server", "client", 0, 0, 0, 0},
	"profinet":    {"profinet", "device", "controller", 0, scanitv1.DeviceKind_DEVICE_KIND_PLC, 0, 30},
	"opc-ua":      {"opcua", "server", "client", 0, 0, 0, 0},
}

// protocolRoles records that client talked proto to server.
func (m *Mapper) protocolRoles(proto string, client, server netip.Addr, at time.Time) {
	pr, ok := protoRoles[proto]
	if !ok {
		return
	}
	if s := m.dev.get(server, at); s != nil {
		s.addToSet("ot.protocols", proto)
		s.addToSet("ot.roles", pr.ns+"."+pr.server)
		if pr.serverKind != 0 {
			s.setKind(pr.serverKind, pr.serverConf)
		}
	}
	if c := m.dev.get(client, at); c != nil {
		c.addToSet("ot.protocols", proto)
		c.addToSet("ot.roles", pr.ns+"."+pr.client)
		if pr.clientKind != 0 {
			c.setKind(pr.clientKind, pr.clientConf)
		}
	}
}

// writes records a writing request from client to server.
// It feeds writes_observed on the pair's conversations.
func (m *Mapper) writes(client, server netip.Addr, port uint64) {
	if !hygiene.Usable(client) || !hygiene.Usable(server) {
		return
	}
	if len(m.writers) >= maxDomainEntries {
		clear(m.writers)
	}
	m.writers[writerKey{client, server, uint16(min(port, 65535))}] = struct{}{}
}

var modbusWrites = map[string]bool{
	"WRITE_SINGLE_COIL": true, "WRITE_SINGLE_REGISTER": true, "WRITE_MULTIPLE_COILS": true,
	"WRITE_MULTIPLE_REGISTERS": true, "WRITE_FILE_RECORD": true, "MASK_WRITE_REGISTER": true,
	"READ_WRITE_MULTIPLE_REGISTERS": true,
}

type modbusLine struct {
	connID
	Unit    *uint64 `json:"unit"`
	Func    string  `json:"func"`
	PDUType string  `json:"pdu_type"`
}

func (m *Mapper) modbus(line []byte) bool {
	var l modbusLine
	if !decode(line, &l) {
		return false
	}
	client, server, ok := l.ends()
	if !ok {
		return false
	}
	at := m.at(l.TS)
	m.protocolRoles("modbus", client, server, at)
	if l.Unit != nil && *l.Unit <= 255 {
		m.dev.get(server, at).addToSet("modbus.unit_ids", strconv.FormatUint(*l.Unit, 10))
	}
	if l.PDUType != "RESP" && modbusWrites[strings.ToUpper(strings.TrimSuffix(l.Func, "_EXCEPTION"))] {
		m.writes(client, server, l.RespP)
	}
	return true
}

type knownModbusLine struct {
	TS         float64 `json:"ts"`
	Host       string  `json:"host"`
	DeviceType string  `json:"device_type"`
}

func (m *Mapper) knownModbus(line []byte) bool {
	var l knownModbusLine
	if !decode(line, &l) {
		return false
	}
	ip, ok := hygiene.ParseAddr(l.Host)
	if !ok {
		return false
	}
	d := m.dev.get(ip, m.at(l.TS))
	d.addToSet("ot.protocols", "modbus")
	switch {
	case strings.HasSuffix(l.DeviceType, "SLAVE"), strings.HasSuffix(l.DeviceType, "SERVER"):
		d.addToSet("ot.roles", "modbus.server")
	case strings.HasSuffix(l.DeviceType, "MASTER"), strings.HasSuffix(l.DeviceType, "CLIENT"):
		d.addToSet("ot.roles", "modbus.client")
	}
	return true
}

// Modbus Read Device Identification object ids.
var modbusObjects = map[uint64]string{
	0: "modbus.vendor", 1: "modbus.product_code", 2: "modbus.revision",
	4: "modbus.product_name", 5: "modbus.model_name", 6: "modbus.application_name",
}

var modbusObjectNames = map[string]uint64{
	"vendorname": 0, "productcode": 1, "majorminorrevision": 2, "productname": 4, "modelname": 5, "userapplicationname": 6,
}

func (m *Mapper) modbusObject(d *device, oid uint64, value string) {
	key, ok := modbusObjects[oid]
	if !ok || d == nil {
		return
	}
	d.addToSet("ot.protocols", "modbus")
	d.setAttr(key, value, confIdentity)
	switch oid {
	case 0:
		d.setAttr("vendor", value, 70)
	case 2:
		d.setAttr("firmware", value, 60)
	case 4:
		d.setAttr("model", value, 60)
	case 5:
		d.setAttr("model", value, 70)
	}
}

type modbusIdentLine struct {
	connID
	ObjectID    uint64 `json:"object_id"`
	ObjectValue string `json:"object_value"`
}

func (m *Mapper) modbusIdent(line []byte) bool {
	var l modbusIdentLine
	if !decode(line, &l) {
		return false
	}
	_, server, ok := l.ends()
	if !ok {
		return false
	}
	m.modbusObject(m.dev.get(server, m.at(l.TS)), l.ObjectID, l.ObjectValue)
	return true
}

type icsnppModbusIdentLine struct {
	icsnppID
	RequestResponse string `json:"request_response"`
	ObjectID        string `json:"object_id"`
	ObjectValue     string `json:"object_value"`
}

func (m *Mapper) icsnppModbusIdent(line []byte) bool {
	var l icsnppModbusIdentLine
	if !decode(line, &l) {
		return false
	}
	if !strings.EqualFold(l.RequestResponse, "RESPONSE") {
		return true
	}
	src, _, ok := l.srcDst()
	if !ok {
		return false
	}
	oid, known := modbusObjectNames[norm(l.ObjectID)]
	if !known {
		if n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(l.ObjectID), "0x"), 16, 8); err == nil {
			oid, known = n, true
		}
	}
	if known {
		m.modbusObject(m.dev.get(src, m.at(l.TS)), oid, l.ObjectValue)
	}
	return true
}

var dnp3Writes = map[string]bool{
	"WRITE": true, "SELECT": true, "OPERATE": true, "DIRECT_OPERATE": true, "DIRECT_OPERATE_NR": true,
	"COLD_RESTART": true, "WARM_RESTART": true, "INITIALIZE_DATA": true, "START_APPL": true, "STOP_APPL": true,
}

type dnp3Line struct {
	connID
	FCRequest string `json:"fc_request"`
}

func (m *Mapper) dnp3(line []byte) bool {
	var l dnp3Line
	if !decode(line, &l) {
		return false
	}
	client, server, ok := l.ends()
	if !ok {
		return false
	}
	at := m.at(l.TS)
	m.protocolRoles("dnp3", client, server, at)
	if dnp3Writes[strings.ToUpper(l.FCRequest)] {
		m.writes(client, server, l.RespP)
	}
	return true
}

var s7Writes = map[string]bool{
	"writevar": true, "plccontrol": true, "plcstop": true, "requestdownload": true, "downloadblock": true,
}

type s7Line struct {
	icsnppID
	RosctrName   string `json:"rosctr_name"`
	FunctionName string `json:"function_name"`
}

func (m *Mapper) s7comm(line []byte) bool {
	var l s7Line
	if !decode(line, &l) {
		return false
	}
	client, server, ok := l.ends()
	if !ok {
		return false
	}
	at := m.at(l.TS)
	m.protocolRoles("s7comm", client, server, at)
	request := l.IsOrig == nil || *l.IsOrig
	if request && !strings.Contains(norm(l.RosctrName), "ack") && s7Writes[norm(l.FunctionName)] {
		m.writes(client, server, l.RespP)
	}
	return true
}

type s7PlusLine struct {
	icsnppID
	OpcodeName   string `json:"opcode_name"`
	FunctionName string `json:"function_name"`
}

func (m *Mapper) s7commPlus(line []byte) bool {
	var l s7PlusLine
	if !decode(line, &l) {
		return false
	}
	client, server, ok := l.ends()
	if !ok {
		return false
	}
	at := m.at(l.TS)
	m.protocolRoles("s7comm-plus", client, server, at)
	request := l.IsOrig == nil || *l.IsOrig
	if f := norm(l.FunctionName); request && !strings.Contains(norm(l.OpcodeName), "response") &&
		(f == "setvariable" || f == "setmultivariables" || f == "deleteobject" || f == "createobject") {
		m.writes(client, server, l.RespP)
	}
	return true
}

func (m *Mapper) s7Transfer(line []byte) bool {
	var l icsnppID
	if !decode(line, &l) {
		return false
	}
	client, server, ok := l.ends()
	if !ok || !hygiene.Usable(client) || !hygiene.Usable(server) {
		return false
	}
	at := m.at(l.TS)
	m.protocolRoles("s7comm", client, server, at)
	m.dev.get(server, at).addToSet("s7comm.program_transfer_from", client.String())
	c := m.dev.get(client, at)
	c.addToSet("s7comm.program_transfer_to", server.String())
	c.setKind(scanitv1.DeviceKind_DEVICE_KIND_ENGINEERING_STATION, confEngineering)
	return true
}

func (m *Mapper) enip(line []byte) bool {
	var l icsnppID
	if !decode(line, &l) {
		return false
	}
	client, server, ok := l.ends()
	if !ok {
		return false
	}
	m.protocolRoles("ethernet-ip", client, server, m.at(l.TS))
	return true
}

var cipWrites = map[string]bool{
	"setattributesall": true, "setattributesingle": true, "setattributelist": true, "setmember": true,
	"insertmember": true, "removemember": true, "create": true, "delete": true, "restore": true, "applyattributes": true,
}

type cipLine struct {
	icsnppID
	Direction  string `json:"direction"`
	CIPService string `json:"cip_service"`
}

func (m *Mapper) cip(line []byte) bool {
	var l cipLine
	if !decode(line, &l) {
		return false
	}
	src, dst, ok := l.srcDst()
	if !ok {
		return false
	}
	if strings.EqualFold(l.Direction, "request") && cipWrites[norm(l.CIPService)] {
		m.writes(src, dst, l.RespP)
	}
	return true
}

type cipIdentityLine struct {
	icsnppID
	VendorID       *uint64 `json:"vendor_id"`
	VendorName     string  `json:"vendor_name"`
	DeviceTypeName string  `json:"device_type_name"`
	ProductCode    *uint64 `json:"product_code"`
	Revision       string  `json:"revision"`
	SerialNumber   string  `json:"serial_number"`
	ProductName    string  `json:"product_name"`
}

func (m *Mapper) cipIdentity(line []byte) bool {
	var l cipIdentityLine
	if !decode(line, &l) {
		return false
	}
	// The identity is in the reply, sent by the device itself.
	src, _, ok := l.srcDst()
	if !ok {
		return false
	}
	d := m.dev.get(src, m.at(l.TS))
	if d == nil {
		return true
	}
	d.addToSet("ot.protocols", "ethernet-ip")
	if l.VendorID != nil && *l.VendorID <= 0xffff {
		d.setAttr("enip.vendor_id", strconv.FormatUint(*l.VendorID, 10), confIdentity)
	}
	d.setAttr("enip.vendor", l.VendorName, confIdentity)
	d.setAttr("vendor", l.VendorName, confIdentity)
	d.setAttr("enip.device_type", l.DeviceTypeName, confIdentity)
	if l.ProductCode != nil && *l.ProductCode <= 0xffff {
		d.setAttr("enip.product_code", strconv.FormatUint(*l.ProductCode, 10), confIdentity)
	}
	d.setAttr("enip.product_name", l.ProductName, confIdentity)
	d.setAttr("model", l.ProductName, confIdentity)
	d.setAttr("enip.revision", l.Revision, confIdentity)
	d.setAttr("firmware", l.Revision, 70)
	// A serial read off the wire can be forged by anything on the segment:
	// it is an attribute, never an identifier (only SNMP, the host agent and
	// operator files send IDENTIFIER_KIND_SERIAL), so the server can treat it
	// as good but not strong.
	if serial := hygiene.CleanString(l.SerialNumber, 32); serial != "" && serialPlausible(serial) {
		d.setAttr("enip.serial", serial, confIdentity)
	}
	if k := cipKind(l.DeviceTypeName); k != scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED {
		d.setKind(k, confIdentityKind)
	}
	return true
}

func serialPlausible(s string) bool {
	n := norm(s)
	return len(n) >= 4 && strings.Trim(n, "0") != "" && strings.Trim(n, "f") != ""
}

// cipKind maps a CIP device type name to a device kind when it is clear.
func cipKind(name string) scanitv1.DeviceKind {
	n := norm(name)
	switch {
	case strings.Contains(n, "programmablelogiccontroller"):
		return scanitv1.DeviceKind_DEVICE_KIND_PLC
	case strings.Contains(n, "humanmachineinterface") || strings.Contains(n, "operatorinterface"):
		return scanitv1.DeviceKind_DEVICE_KIND_HMI
	}
	return scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED
}

var bacnetWrites = map[string]bool{
	"writeproperty": true, "writepropertymultiple": true, "devicecommunicationcontrol": true, "reinitializedevice": true,
}

type bacnetLine struct {
	icsnppID
	PDUType    string `json:"pdu_type"`
	PDUService string `json:"pdu_service"`
}

func notRequest(pduType string) bool {
	t := norm(pduType)
	return strings.Contains(t, "ack") || strings.Contains(t, "error") || strings.Contains(t, "reject") || strings.Contains(t, "abort")
}

func (m *Mapper) bacnet(line []byte) bool {
	var l bacnetLine
	if !decode(line, &l) {
		return false
	}
	src, dst, ok := l.srcDst()
	if !ok {
		return false
	}
	at := m.at(l.TS)
	if !notRequest(l.PDUType) && bacnetWrites[norm(l.PDUService)] {
		m.writes(src, dst, l.RespP)
	}
	if strings.Contains(norm(l.PDUType), "confirmedreq") {
		m.protocolRoles("bacnet", src, dst, at)
	}
	return true
}

type bacnetDiscoveryLine struct {
	icsnppID
	PDUService     string  `json:"pdu_service"`
	DeviceIDNumber *uint64 `json:"device_id_number"`
	Vendor         string  `json:"vendor"`
}

func (m *Mapper) bacnetDiscovery(line []byte) bool {
	var l bacnetDiscoveryLine
	if !decode(line, &l) {
		return false
	}
	if norm(l.PDUService) != "iam" {
		return true
	}
	src, _, ok := l.srcDst()
	if !ok {
		return false
	}
	d := m.dev.get(src, m.at(l.TS))
	d.addToSet("ot.protocols", "bacnet")
	d.addToSet("ot.roles", "bacnet.server")
	if l.DeviceIDNumber != nil && *l.DeviceIDNumber < 1<<22 {
		d.setAttr("bacnet.device_instance", strconv.FormatUint(*l.DeviceIDNumber, 10), confIdentity)
	}
	d.setAttr("bacnet.vendor", l.Vendor, confIdentity)
	d.setAttr("vendor", l.Vendor, 60)
	return true
}

// bacnetDeviceProps are the device object properties read from replies:
// identity, never a process value.
var bacnetDeviceProps = map[string]string{
	"vendorname": "bacnet.vendor", "modelname": "bacnet.model_name", "firmwarerevision": "bacnet.firmware_revision",
	"applicationsoftwareversion": "bacnet.application_software_version",
}

type bacnetPropertyLine struct {
	icsnppID
	PDUService string `json:"pdu_service"`
	ObjectType string `json:"object_type"`
	Property   string `json:"property"`
	Value      string `json:"value"`
}

func (m *Mapper) bacnetProperty(line []byte) bool {
	var l bacnetPropertyLine
	if !decode(line, &l) {
		return false
	}
	key, ok := bacnetDeviceProps[norm(l.Property)]
	if !ok || !strings.Contains(norm(l.ObjectType), "device") {
		return true
	}
	// Only a reply carries the device's own value; a write request carries
	// what someone wants to set.
	reply := strings.Contains(norm(l.PDUService), "ack") || (l.IsOrig != nil && !*l.IsOrig)
	if !reply || strings.Contains(norm(l.PDUService), "write") {
		return true
	}
	src, _, ok := l.srcDst()
	if !ok {
		return false
	}
	d := m.dev.get(src, m.at(l.TS))
	d.addToSet("ot.protocols", "bacnet")
	d.setAttr(key, l.Value, confIdentity)
	switch key {
	case "bacnet.vendor":
		d.setAttr("vendor", l.Value, 70)
	case "bacnet.model_name":
		d.setAttr("model", l.Value, 70)
	case "bacnet.firmware_revision":
		d.setAttr("firmware", l.Value, 70)
	}
	return true
}

type profinetLine struct {
	icsnppID
	PacketType   string `json:"packet_type"`
	OperationNum string `json:"operation_num"`
}

func (m *Mapper) profinet(line []byte) bool {
	var l profinetLine
	if !decode(line, &l) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(l.PacketType), "request") {
		return true
	}
	src, dst, ok := l.srcDst()
	if !ok {
		return false
	}
	at := m.at(l.TS)
	// A CM request goes from the IO controller to the IO device.
	m.protocolRoles("profinet", src, dst, at)
	if strings.Contains(norm(l.OperationNum), "write") {
		m.writes(src, dst, l.RespP)
	}
	return true
}

// domains reports whether domains may be collected now: the local flag and,
// when a server policy is consulted, its collect_domains switch.
func (m *Mapper) domains() bool {
	return m.cfg.CollectDomains && (m.cfg.DomainsAllowed == nil || m.cfg.DomainsAllowed())
}

// writerKey is a writing pair and the server port it wrote to: only the
// conversations on that service carry writes_observed, not every
// conversation between the two hosts.
type writerKey struct {
	client, server netip.Addr
	port           uint16
}
