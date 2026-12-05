package flow

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
)

// BucketSeconds is the width of an aggregation bucket.
const BucketSeconds = 60

const (
	// DefaultMaxConversations is the default cap on conversations per bucket.
	DefaultMaxConversations = 50000
	maxBuckets              = 64 // open buckets held at once (file replay)
	maxHints                = 1 << 18
	maxListeners            = 1 << 16
	recordTimeHorizon       = 10 * time.Minute
)

// AggConfig configures an Aggregator.
type AggConfig struct {
	// MaxConversations caps the conversations kept per one-minute bucket.
	// When the cap is reached the smaller half (by bytes) is folded into an
	// overflow counter, so memory stays bounded and the heavy talkers stay.
	MaxConversations int
	// KeepMulticast keeps conversations to multicast and broadcast
	// addresses, which are dropped as noise by default.
	KeepMulticast bool
	// LocalSubnets are the subnets directly attached to the exporters'
	// monitored interfaces. A MAC address from a flow record is attached to
	// an IP address only when the address is inside one of them: elsewhere
	// the MAC is the router's, not the host's.
	LocalSubnets []netip.Prefix
	// ExporterSubnets overrides LocalSubnets per exporter address: the
	// subnets attached to that exporter's monitored interfaces. A record
	// from an exporter listed here is judged by its own list only.
	ExporterSubnets map[netip.Addr][]netip.Prefix
	// UseRecordTime buckets by the time in the record instead of the time
	// of arrival. For file replay.
	UseRecordTime bool
	// RecordTimeSkew, when positive, buckets a live record by its own end
	// time if that time lies within RecordTimeSkew before the time of
	// arrival (or at most a few seconds after it); otherwise, or when the
	// record carries no time, by the time of arrival. Buckets are then held
	// open RecordTimeSkew longer so that a late record still finds its
	// bucket. Ignored with UseRecordTime.
	RecordTimeSkew time.Duration
	// Annotate, when set, may add context to each conversation before it is
	// emitted (remote-access tool detection). It must not block.
	Annotate func(*scanitv1.ConversationSighting)
	// SelfAddrs are this host's own addresses (host agent): an endpoint on
	// one of them also carries SelfIDs (the agent_id).
	SelfAddrs map[netip.Addr]bool
	SelfIDs   []*scanitv1.Identifier
	// Source stamps the emitted observations; zero means SOURCE_FLOW.
	Source scanitv1.Source
	Zone   string
	Log    *slog.Logger
}

// MaxRecordTimeSkew bounds AggConfig.RecordTimeSkew.
const MaxRecordTimeSkew = 10 * time.Minute

// futureSlack is how far ahead of the local clock a record time may be and
// still be trusted (clocks of exporters drift a little).
const futureSlack = 5 * time.Second

type convKey struct {
	src, dst netip.Addr // initiator, responder
	proto    uint8
	port     uint16 // responder port; 0 when the protocol has none
}

type conv struct {
	bytesOut, bytesIn uint64
	packets, flows    uint64
	srcMAC, dstMAC    [6]byte
	hasSrcMAC         bool
	hasDstMAC         bool
	sampled           bool
	appDecoded        bool
	app               string // decoded application protocol, when appDecoded
	domain            string
	srcProc, dstProc  string
	writes            bool
	tool, account     string
	evidence          scanitv1.RemoteAccessEvidence
	presence          bool
	classHint         scanitv1.FlowClass
}

// Bounds on the strings a conversation keeps (they are cleaned again by
// hygiene before sending).
const (
	maxAppProto = 64
	maxDomain   = 253
	maxProcess  = 255
)

type bucket struct {
	convs map[convKey]*conv
	// Overflow: conversations folded away by the cap.
	otherConvs, otherBytes, otherPackets uint64
}

// tupleKey is a 5-tuple with its two ends in canonical order.
type tupleKey struct {
	a, b   netip.Addr
	pa, pb uint16
	proto  uint8
}

type listenerKey struct {
	addr  netip.Addr
	proto uint8
	port  uint16
}

// AggStats counts what the aggregator did.
type AggStats struct {
	Records               uint64 // records aggregated
	DroppedNoise          uint64 // multicast and broadcast, dropped by default
	DroppedInvalid        uint64 // unusable addresses
	Emitted               uint64 // conversation sightings emitted
	OverflowConversations uint64 // conversations folded into the overflow counter
	OverflowBytes         uint64
	DroppedOld            uint64 // records too old for any open bucket (file replay)
	ClockBack             uint64 // buckets re-stamped because the wall clock went back
}

// Aggregator turns unidirectional flow records into bidirectional
// conversations per one-minute bucket. It is safe for concurrent use.
type Aggregator struct {
	cfg AggConfig
	log *slog.Logger

	mu      sync.Mutex
	buckets map[int64]*bucket // key: bucket start, Unix seconds
	// hints remembers, for a 5-tuple, which end opened the connection when
	// a packet proved it (a SYN without ACK). Bounded; cleared when full.
	hints map[tupleKey]bool // true: end "a" is the initiator
	// listeners are (address, protocol, port) triples proven to be
	// services by such evidence.
	listeners   map[listenerKey]struct{}
	newest      int64
	clockWarned bool
	stats       AggStats
	// self holds this host's addresses and identifiers (host agent); it can
	// change while buckets are open.
	self atomic.Pointer[selfInfo]
}

// selfInfo is the identity attached to endpoints on this host's addresses.
type selfInfo struct {
	addrs map[netip.Addr]bool
	ids   []*scanitv1.Identifier
}

// SetSelf replaces this host's addresses and identifiers; safe while
// records are being added and buckets flushed.
func (a *Aggregator) SetSelf(addrs map[netip.Addr]bool, ids []*scanitv1.Identifier) {
	a.self.Store(&selfInfo{addrs: addrs, ids: ids})
}

// NewAggregator returns an Aggregator.
func NewAggregator(cfg AggConfig) *Aggregator {
	if cfg.MaxConversations <= 0 {
		cfg.MaxConversations = DefaultMaxConversations
	}
	if cfg.MaxConversations < 2 {
		cfg.MaxConversations = 2
	}
	cfg.RecordTimeSkew = min(max(cfg.RecordTimeSkew, 0), MaxRecordTimeSkew)
	if cfg.Source == scanitv1.Source_SOURCE_UNSPECIFIED {
		cfg.Source = scanitv1.Source_SOURCE_FLOW
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ag := &Aggregator{
		cfg: cfg, log: log,
		buckets: map[int64]*bucket{}, hints: map[tupleKey]bool{}, listeners: map[listenerKey]struct{}{},
	}
	ag.SetSelf(cfg.SelfAddrs, cfg.SelfIDs)
	return ag
}

// Stats returns a snapshot of the counters.
func (a *Aggregator) Stats() AggStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats
}

// Live returns the number of conversations currently held.
func (a *Aggregator) Live() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, b := range a.buckets {
		n += len(b.convs)
	}
	return n
}

var broadcast4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

func isNoise(ip netip.Addr) bool {
	return ip.IsMulticast() || ip == broadcast4
}

func makeTuple(r *Record) (k tupleKey, srcIsA bool) {
	c := r.Src.Compare(r.Dst)
	if c < 0 || c == 0 && r.SrcPort <= r.DstPort {
		return tupleKey{a: r.Src, b: r.Dst, pa: r.SrcPort, pb: r.DstPort, proto: r.Proto}, true
	}
	return tupleKey{a: r.Dst, b: r.Src, pa: r.DstPort, pb: r.SrcPort, proto: r.Proto}, false
}

// orient decides which end of a record opened the conversation. It returns
// whether the record's source is the initiator and the service port.
//
// In order of trust:
//  1. A SYN without ACK comes from the initiator. A SYN with ACK on a single
//     sampled packet comes from the responder (on a whole-flow record the
//     flags of all packets are OR-ed together, so SYN+ACK says nothing).
//  2. What such evidence established earlier for the same 5-tuple.
//  3. An end already proven to be a listening service.
//  4. Ports: a known service port beats a system port, which beats a
//     registered port, which beats an ephemeral one; on a tie the lower
//     port is the service.
//  5. Equal ports (NTP, IKE, BACnet): the lower address is the initiator,
//     so both directions agree.
func (a *Aggregator) orient(r *Record) (srcInitiates bool, port uint16) {
	switch r.Proto {
	case protoTCP, protoUDP:
	case protoICMP:
		switch {
		case r.HasICMP && r.ICMPType == 8:
			return true, 0
		case r.HasICMP && r.ICMPType == 0:
			return false, 0
		}
		return r.Src.Compare(r.Dst) <= 0, 0
	case protoICMPv6:
		switch {
		case r.HasICMP && r.ICMPType == 128:
			return true, 0
		case r.HasICMP && r.ICMPType == 129:
			return false, 0
		}
		return r.Src.Compare(r.Dst) <= 0, 0
	default:
		return r.Src.Compare(r.Dst) <= 0, 0
	}

	tk, srcIsA := makeTuple(r)
	if r.Proto == protoTCP && r.HasFlags && r.TCPFlags&tcpSYN != 0 {
		ack := r.TCPFlags&tcpACK != 0
		switch {
		case !ack:
			a.remember(tk, srcIsA, listenerKey{r.Dst, r.Proto, r.DstPort})
			return true, r.DstPort
		case r.PerPacket:
			a.remember(tk, !srcIsA, listenerKey{r.Src, r.Proto, r.SrcPort})
			return false, r.SrcPort
		}
	}
	if aInit, ok := a.hints[tk]; ok {
		if aInit == srcIsA {
			return true, r.DstPort
		}
		return false, r.SrcPort
	}
	_, dstListens := a.listeners[listenerKey{r.Dst, r.Proto, r.DstPort}]
	_, srcListens := a.listeners[listenerKey{r.Src, r.Proto, r.SrcPort}]
	if dstListens != srcListens {
		if dstListens {
			return true, r.DstPort
		}
		return false, r.SrcPort
	}
	ss, ds := portScore(r.Proto, r.SrcPort), portScore(r.Proto, r.DstPort)
	switch {
	case ds > ss:
		return true, r.DstPort
	case ss > ds:
		return false, r.SrcPort
	case r.DstPort < r.SrcPort:
		return true, r.DstPort
	case r.SrcPort < r.DstPort:
		return false, r.SrcPort
	}
	return r.Src.Compare(r.Dst) <= 0, r.DstPort
}

func (a *Aggregator) remember(tk tupleKey, aInitiates bool, l listenerKey) {
	if len(a.hints) >= maxHints {
		clear(a.hints)
	}
	a.hints[tk] = aInitiates
	if len(a.listeners) >= maxListeners {
		clear(a.listeners)
	}
	a.listeners[l] = struct{}{}
}

// Add aggregates one record received at time now.
func (a *Aggregator) Add(r *Record, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !r.Src.IsValid() || !r.Dst.IsValid() || r.Src.IsUnspecified() || r.Dst.IsUnspecified() ||
		r.Src.IsLoopback() || r.Dst.IsLoopback() || r.Src.Is4() != r.Dst.Is4() {
		a.stats.DroppedInvalid++
		return
	}
	if isNoise(r.Src) {
		a.stats.DroppedInvalid++ // a multicast source is not a real sender
		return
	}
	if isNoise(r.Dst) && !a.cfg.KeepMulticast {
		a.stats.DroppedNoise++
		return
	}

	at := now
	switch {
	case a.cfg.UseRecordTime && !r.End.IsZero():
		at = r.End
	case a.cfg.RecordTimeSkew > 0 && !r.End.IsZero() &&
		!r.End.Before(now.Add(-a.cfg.RecordTimeSkew)) && !r.End.After(now.Add(futureSlack)):
		// The exporter's own time, when it is sane. A record slightly in
		// the future is clamped to now: its bucket must still be open.
		if r.End.Before(now) {
			at = r.End
		}
	}
	start := at.Unix() - at.Unix()%BucketSeconds
	if start > a.newest {
		a.newest = start
	}
	b, ok := a.buckets[start]
	if !ok {
		if a.cfg.UseRecordTime && start < a.newest-int64(recordTimeHorizon/time.Second) || len(a.buckets) >= maxBuckets {
			a.stats.DroppedOld++
			return
		}
		b = &bucket{convs: map[convKey]*conv{}}
		a.buckets[start] = b
	}

	var srcInitiates bool
	var port uint16
	if r.Oriented {
		srcInitiates = true
		if r.Proto == protoTCP || r.Proto == protoUDP {
			port = r.DstPort
		}
	} else {
		srcInitiates, port = a.orient(r)
	}
	key := convKey{src: r.Src, dst: r.Dst, proto: r.Proto, port: port}
	if !srcInitiates {
		key.src, key.dst = r.Dst, r.Src
	}
	c, ok := b.convs[key]
	if !ok {
		if len(b.convs) >= a.cfg.MaxConversations {
			a.prune(b)
		}
		c = &conv{}
		b.convs[key] = c
	}
	if srcInitiates {
		c.bytesOut = satAdd(c.bytesOut, r.Bytes)
		c.bytesIn = satAdd(c.bytesIn, r.RevBytes)
	} else {
		c.bytesIn = satAdd(c.bytesIn, r.Bytes)
		c.bytesOut = satAdd(c.bytesOut, r.RevBytes)
	}
	c.packets = satAdd(c.packets, satAdd(r.Packets, r.RevPackets))
	if !r.Continuation {
		c.flows++
	}
	c.sampled = c.sampled || r.Sampled
	// A protocol decoded from the traffic wins over none; the first one
	// seen in the bucket is kept (a port serves one protocol in practice).
	if r.AppDecoded && r.AppProto != "" && !c.appDecoded {
		c.app, c.appDecoded = hygiene.Truncate(r.AppProto, maxAppProto), true
	}
	if r.Domain != "" && c.domain == "" {
		c.domain = hygiene.Truncate(r.Domain, maxDomain)
	}
	if r.SrcProcess != "" && c.srcProc == "" {
		c.srcProc = hygiene.Truncate(r.SrcProcess, maxProcess)
	}
	if r.DstProcess != "" && c.dstProc == "" {
		c.dstProc = hygiene.Truncate(r.DstProcess, maxProcess)
	}
	c.writes = c.writes || r.WritesObserved
	if r.RemoteTool != "" && (c.tool == "" || strongerEvidence(r.RemoteEvidence, c.evidence)) {
		c.tool, c.evidence = hygiene.Truncate(r.RemoteTool, maxAppProto), r.RemoteEvidence
	}
	c.presence = c.presence || r.PresenceOnly
	if r.RemoteAccount != "" && c.account == "" {
		c.account = hygiene.Truncate(r.RemoteAccount, maxProcess)
	}
	if r.ClassHint > c.classHint {
		c.classHint = r.ClassHint
	}
	a.stats.Records++

	if r.HasMAC && (len(a.cfg.LocalSubnets) > 0 || len(a.cfg.ExporterSubnets) > 0) {
		subnets := a.cfg.LocalSubnets
		if s, ok := a.cfg.ExporterSubnets[r.Exporter]; ok && r.Exporter.IsValid() {
			subnets = s
		}
		srcMAC, dstMAC := r.SrcMAC, r.DstMAC
		srcIP, dstIP := r.Src, r.Dst
		if !srcInitiates {
			srcMAC, dstMAC, srcIP, dstIP = dstMAC, srcMAC, dstIP, srcIP
		}
		if !c.hasSrcMAC && inPrefixes(subnets, srcIP) {
			c.srcMAC, c.hasSrcMAC = srcMAC, true
		}
		if !c.hasDstMAC && inPrefixes(subnets, dstIP) {
			c.dstMAC, c.hasDstMAC = dstMAC, true
		}
	}
}

func inPrefixes(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// satAdd adds without wrapping.
func satAdd(a, b uint64) uint64 {
	if s := a + b; s >= a {
		return s
	}
	return ^uint64(0)
}

// prune keeps the larger half of a full bucket and folds the rest into the
// overflow counters.
func (a *Aggregator) prune(b *bucket) {
	sizes := make([]uint64, 0, len(b.convs))
	for _, c := range b.convs {
		sizes = append(sizes, satAdd(c.bytesOut, c.bytesIn))
	}
	slices.Sort(sizes)
	keep := a.cfg.MaxConversations / 2
	threshold := sizes[len(sizes)-keep] // conversations below it go
	remove := len(b.convs) - keep
	for k, c := range b.convs {
		if remove == 0 {
			break
		}
		// Entries equal to the threshold are removed only as far as needed.
		if total := satAdd(c.bytesOut, c.bytesIn); total < threshold {
			b.otherConvs++
			b.otherBytes = satAdd(b.otherBytes, total)
			b.otherPackets = satAdd(b.otherPackets, c.packets)
			delete(b.convs, k)
			remove--
		}
	}
	for k, c := range b.convs {
		if remove == 0 {
			break
		}
		if total := satAdd(c.bytesOut, c.bytesIn); total == threshold {
			b.otherConvs++
			b.otherBytes = satAdd(b.otherBytes, total)
			b.otherPackets = satAdd(b.otherPackets, c.packets)
			delete(b.convs, k)
			remove--
		}
	}
}

// Flush emits every bucket that is closed at time now (all of them when
// force is set) to sink, oldest first, heaviest conversation first.
func (a *Aggregator) Flush(ctx context.Context, now time.Time, force bool, sink adapter.Sink) error {
	type closed struct {
		start int64
		b     *bucket
	}
	a.mu.Lock()
	var done []closed
	nowStart := now.Unix() - now.Unix()%BucketSeconds
	for start, b := range a.buckets {
		ready := start+BucketSeconds+int64(a.cfg.RecordTimeSkew/time.Second) <= now.Unix()
		if a.cfg.UseRecordTime {
			ready = start < a.newest-int64(recordTimeHorizon/time.Second)
		}
		if !a.cfg.UseRecordTime && start > nowStart {
			// The wall clock went back: this bucket lies ahead of now and
			// would wait for the clock to catch up, then be refused as
			// "future". Emit it now, stamped with the last closed minute.
			delete(a.buckets, start)
			a.stats.ClockBack++
			done = append(done, closed{nowStart - BucketSeconds, b})
			continue
		}
		if force || ready {
			done = append(done, closed{start, b})
			delete(a.buckets, start)
		}
	}
	if a.stats.ClockBack > 0 && !a.clockWarned {
		a.clockWarned = true
		a.log.Warn("the system clock went back: conversations of the minutes ahead of the new time were stamped with the last closed minute")
	}
	if a.newest > nowStart && !a.cfg.UseRecordTime {
		a.newest = nowStart
	}
	a.mu.Unlock()
	slices.SortFunc(done, func(x, y closed) int { return int(x.start - y.start) })

	for _, d := range done {
		keys := make([]convKey, 0, len(d.b.convs))
		for k := range d.b.convs {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(x, y convKey) int {
			cx, cy := d.b.convs[x], d.b.convs[y]
			if tx, ty := satAdd(cx.bytesOut, cx.bytesIn), satAdd(cy.bytesOut, cy.bytesIn); tx != ty {
				if tx > ty {
					return -1
				}
				return 1
			}
			if c := x.src.Compare(y.src); c != 0 {
				return c
			}
			if c := x.dst.Compare(y.dst); c != 0 {
				return c
			}
			if x.proto != y.proto {
				return int(x.proto) - int(y.proto)
			}
			return int(x.port) - int(y.port)
		})
		start := time.Unix(d.start, 0).UTC()
		for _, k := range keys {
			if err := sink.Emit(ctx, a.observation(start, k, d.b.convs[k])); err != nil {
				return err
			}
		}
		a.mu.Lock()
		a.stats.Emitted += uint64(len(keys))
		a.stats.OverflowConversations += d.b.otherConvs
		a.stats.OverflowBytes = satAdd(a.stats.OverflowBytes, d.b.otherBytes)
		a.mu.Unlock()
		if d.b.otherConvs > 0 {
			a.log.Warn("flow bucket over its cap: the smallest conversations were not reported individually",
				"bucket_start", start.Format(time.RFC3339), "reported", len(keys), "folded_conversations", d.b.otherConvs,
				"folded_bytes", d.b.otherBytes, "folded_packets", d.b.otherPackets, "cap", a.cfg.MaxConversations)
		}
	}
	return nil
}

func endpoint(ip netip.Addr, mac [6]byte, hasMAC bool) *scanitv1.Endpoint {
	e := &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: ip.String()}}}
	if hasMAC {
		if m, ok := hygiene.MACFromBytes(mac[:]); ok {
			e.Identifiers = append(e.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: m})
		}
	}
	return e
}

func (a *Aggregator) observation(start time.Time, k convKey, c *conv) *scanitv1.Observation {
	transport := scanitv1.Transport_TRANSPORT_OTHER
	switch k.proto {
	case protoTCP:
		transport = scanitv1.Transport_TRANSPORT_TCP
	case protoUDP:
		transport = scanitv1.Transport_TRANSPORT_UDP
	case protoICMP, protoICMPv6:
		transport = scanitv1.Transport_TRANSPORT_ICMP
	}
	app := AppProto(k.proto, k.port)
	if c.appDecoded {
		app = c.app
	}
	switch {
	case app == "" && k.proto == 0 && c.tool != "":
		app = c.tool // an access-log session of unknown transport
	case app == "" && transport == scanitv1.Transport_TRANSPORT_OTHER:
		app = "ip-proto-" + strconv.Itoa(int(k.proto))
	}
	cs := &scanitv1.ConversationSighting{
		Src:                  a.selfIDs(k.src, endpoint(k.src, c.srcMAC, c.hasSrcMAC)),
		Dst:                  a.selfIDs(k.dst, endpoint(k.dst, c.dstMAC, c.hasDstMAC)),
		Transport:            transport,
		DstPort:              uint32(k.port),
		AppProto:             app,
		BucketStart:          timestamppb.New(start),
		BucketSeconds:        BucketSeconds,
		BytesOut:             c.bytesOut,
		BytesIn:              c.bytesIn,
		Packets:              c.packets,
		Flows:                c.flows,
		DstDomain:            c.domain,
		AppProtoDecoded:      c.appDecoded,
		Sampled:              c.sampled,
		SrcProcess:           c.srcProc,
		DstProcess:           c.dstProc,
		WritesObserved:       c.writes,
		RemoteAccessTool:     c.tool,
		RemoteAccessAccount:  c.account,
		ClassHint:            c.classHint,
		RemoteAccessEvidence: c.evidence,
		PresenceOnly:         c.presence,
	}
	if a.cfg.Annotate != nil {
		a.cfg.Annotate(cs)
	}
	internalSrc(cs, k.src, k.dst)
	return &scanitv1.Observation{
		Source:     a.cfg.Source,
		ObservedAt: timestamppb.New(start.Add(BucketSeconds * time.Second)),
		Zone:       a.cfg.Zone,
		Kind:       &scanitv1.Observation_Conversation{Conversation: cs},
	}
}

// selfIDs adds this host's identifiers to an endpoint on one of its own
// addresses.
func (a *Aggregator) selfIDs(ip netip.Addr, e *scanitv1.Endpoint) *scanitv1.Endpoint {
	if s := a.self.Load(); s != nil && s.addrs[ip] {
		for _, id := range s.ids {
			e.Identifiers = append(e.Identifiers, &scanitv1.Identifier{Kind: id.GetKind(), Value: id.GetValue()})
		}
	}
	return e
}

// OpenBuckets returns the number of buckets not yet flushed.
func (a *Aggregator) OpenBuckets() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.buckets)
}

// strongerEvidence reports whether evidence a beats b (LOG, then PROCESS,
// DOMAIN, PORT; anything beats none).
func strongerEvidence(a, b scanitv1.RemoteAccessEvidence) bool {
	return a != scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_UNSPECIFIED &&
		(b == scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_UNSPECIFIED || a < b)
}

func public(ip netip.Addr) bool { return ip.IsGlobalUnicast() && !ip.IsPrivate() }

// internalSrc applies the reporting convention: when an external (public)
// end initiated a conversation with an internal one, the internal host is
// put in src, the ends' counters and processes are swapped with it, and
// inbound is set. dst_port stays the responder's service port. A domain
// named the original responder (the internal host) and is dropped.
func internalSrc(cs *scanitv1.ConversationSighting, initiator, responder netip.Addr) {
	if !public(initiator) || public(responder) {
		return
	}
	cs.Src, cs.Dst = cs.Dst, cs.Src
	cs.BytesOut, cs.BytesIn = cs.BytesIn, cs.BytesOut
	cs.SrcProcess, cs.DstProcess = cs.DstProcess, cs.SrcProcess
	cs.DstDomain = ""
	cs.Inbound = true
}
