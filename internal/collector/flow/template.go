package flow

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
)

// Information elements read from NetFlow v9 and IPFIX records. The numbers
// are shared by both (IANA IPFIX registry; v9 uses the same for these).
const (
	ieOctets          = 1
	iePackets         = 2
	ieProtocol        = 4
	ieTCPFlags        = 6
	ieSrcPort         = 7
	ieSrcIPv4         = 8
	ieDstPort         = 11
	ieDstIPv4         = 12
	ieLastSwitched    = 21
	ieOutOctets       = 23
	ieOutPackets      = 24
	ieSrcIPv6         = 27
	ieDstIPv6         = 28
	ieICMPTypeCode    = 32
	ieSamplingIntvl   = 34
	ieSamplerID       = 48
	ieSamplerInterval = 50
	ieSrcMAC          = 56
	ieDstMAC          = 80
	ieOctetsTotal     = 85
	iePacketsTotal    = 86
	ieICMPv6TypeCode  = 139
	ieFlowEndSeconds  = 151
	ieFlowEndMillis   = 153
	ieICMPTypeV4      = 176
	ieICMPCodeV4      = 177
	ieICMPTypeV6      = 178
	ieICMPCodeV6      = 179
	ieSelectorID      = 302
	ieSamplingPktInt  = 305
	ieSamplingPktSpc  = 306
	ieSamplingSize    = 309
	ieSamplingPop     = 310
)

// Bounds on template state. Templates come from the network and are kept
// between datagrams, so every dimension is capped.
const (
	maxTemplateFields    = 256
	maxRecordLen         = 4096
	maxTemplatesPerScope = 256
	maxScopes            = 1024
	// maxScopesPerExporter bounds the observation domains (source ids) of
	// one exporter address: a forged address cannot take every scope.
	maxScopesPerExporter = 16
	// maxTemplateBytes bounds the estimated memory of all template caches
	// together; beyond it the least recently used scopes are evicted.
	maxTemplateBytes    = 16 << 20
	scopeOverhead       = 512 // estimated bytes of an empty scope
	templateOverhead    = 96  // estimated bytes of a template without its fields
	samplerBytes        = 48
	maxSamplersPerScope = 64
	templateIdleTimeout = 2 * time.Hour
	varLen              = 0xffff
	maxSamplingRate     = 1 << 24
)

type tField struct {
	id         uint16
	length     uint16 // varLen for IPFIX variable-length fields
	enterprise bool
}

type template struct {
	fields     []tField
	fixedLen   int  // sum of fixed field lengths
	variable   bool // has variable-length fields
	options    bool
	scopeCount int
}

// scopeKey identifies where templates are valid: one exporter address and
// one observation domain (IPFIX) or source id (NetFlow v9).
type scopeKey struct {
	exporter netip.Addr
	domain   uint32
	ipfix    bool
}

type scope struct {
	templates map[uint16]*template
	// samplers maps a sampler (selector) id to its rate; id 0 holds the
	// rate that applies when records name no sampler.
	samplers map[uint64]uint64
	lastSeen time.Time
	bytes    int // estimated memory of this scope
}

// TemplateStats counts what happened to template-based datagrams.
type TemplateStats struct {
	Templates       uint64 // template records accepted (new or refreshed)
	NoTemplate      uint64 // data sets dropped: template not (yet) known
	TemplateRefused uint64 // template records refused by a bound
	ScopesEvicted   uint64 // scopes dropped to make room (least recently used first)
	Scopes          int
	Bytes           int // estimated memory held by the caches
}

// Templates holds the template caches of every exporter. It is not safe for
// concurrent use; the receiver serialises access.
type Templates struct {
	scopes map[scopeKey]*scope
	stats  TemplateStats
	// perExporter counts the scopes of each exporter address.
	perExporter map[netip.Addr]int
	bytes       int
	// DefaultSampling scales records of exporters that announce no
	// sampling rate. Zero or one means unsampled.
	DefaultSampling uint64
}

// NewTemplates returns an empty cache.
func NewTemplates() *Templates {
	return &Templates{scopes: map[scopeKey]*scope{}, perExporter: map[netip.Addr]int{}}
}

// Stats returns a snapshot of the counters.
func (t *Templates) Stats() TemplateStats {
	s := t.stats
	s.Scopes = len(t.scopes)
	s.Bytes = t.bytes
	return s
}

func (t *Templates) scope(k scopeKey, now time.Time) *scope {
	if s, ok := t.scopes[k]; ok {
		s.lastSeen = now
		return s
	}
	t.expire(now)
	// A new scope never fails: the exporter's own least recently used scope
	// makes room when it has too many, else the oldest scope of all. A
	// flood from one (forged) address only ever recycles its own scopes.
	if t.perExporter[k.exporter] >= maxScopesPerExporter {
		t.evictLRU(func(o scopeKey) bool { return o.exporter == k.exporter }, nil)
	} else if len(t.scopes) >= maxScopes {
		t.evictLRU(nil, nil)
	}
	s := &scope{templates: map[uint16]*template{}, samplers: map[uint64]uint64{}, lastSeen: now, bytes: scopeOverhead}
	t.scopes[k] = s
	t.perExporter[k.exporter]++
	t.bytes += s.bytes
	t.fit(s)
	return s
}

// evictLRU drops the least recently seen scope among those match accepts
// (all when nil), never keep. It reports whether one was dropped.
func (t *Templates) evictLRU(match func(scopeKey) bool, keep *scope) bool {
	var oldK scopeKey
	var old *scope
	for k, s := range t.scopes {
		if s == keep || match != nil && !match(k) {
			continue
		}
		if old == nil || s.lastSeen.Before(old.lastSeen) {
			oldK, old = k, s
		}
	}
	if old == nil {
		return false
	}
	t.drop(oldK)
	t.stats.ScopesEvicted++
	return true
}

func (t *Templates) drop(k scopeKey) {
	s, ok := t.scopes[k]
	if !ok {
		return
	}
	t.bytes -= s.bytes
	delete(t.scopes, k)
	if t.perExporter[k.exporter]--; t.perExporter[k.exporter] <= 0 {
		delete(t.perExporter, k.exporter)
	}
}

// fit evicts other scopes, least recently used first, until the caches are
// within maxTemplateBytes.
func (t *Templates) fit(keep *scope) {
	for t.bytes > maxTemplateBytes && t.evictLRU(nil, keep) {
	}
}

func templateBytes(tpl *template) int {
	return templateOverhead + 8*len(tpl.fields)
}

// addSampler records a sampler rate in a scope, within its bounds.
func (t *Templates) addSampler(s *scope, id, rate uint64) {
	if _, known := s.samplers[id]; known {
		s.samplers[id] = rate
		return
	}
	if len(s.samplers) >= maxSamplersPerScope {
		return
	}
	s.samplers[id] = rate
	s.bytes += samplerBytes
	t.bytes += samplerBytes
	t.fit(s)
}

// expire forgets scopes that have been silent for a long time.
func (t *Templates) expire(now time.Time) {
	for k, s := range t.scopes {
		if now.Sub(s.lastSeen) > templateIdleTimeout {
			t.drop(k)
		}
	}
}

func (t *Templates) store(s *scope, id uint16, tpl *template) {
	old, exists := s.templates[id]
	if !exists && len(s.templates) >= maxTemplatesPerScope {
		t.stats.TemplateRefused++
		return
	}
	delta := templateBytes(tpl)
	if exists {
		delta -= templateBytes(old)
	}
	s.templates[id] = tpl // a refresh replaces the old definition
	s.bytes += delta
	t.bytes += delta
	t.stats.Templates++
	t.fit(s)
}

func buildTemplate(fields []tField, options bool, scopeCount int) (*template, bool) {
	tpl := &template{fields: fields, options: options, scopeCount: scopeCount}
	for _, f := range fields {
		if f.length == varLen {
			tpl.variable = true
			continue
		}
		tpl.fixedLen += int(f.length)
	}
	// A template describing empty or absurdly long records is refused: a
	// zero-length record would make the data loop spin.
	if tpl.fixedLen == 0 && !tpl.variable || tpl.fixedLen > maxRecordLen {
		return nil, false
	}
	return tpl, true
}

// DecodeNetFlow9 decodes one NetFlow version 9 datagram.
func (t *Templates) DecodeNetFlow9(exporter netip.Addr, b []byte, now time.Time, out []Record) ([]Record, error) {
	const headerLen = 20
	if len(b) < headerLen {
		return out, ErrTruncated
	}
	if binary.BigEndian.Uint16(b) != 9 {
		return out, ErrUnsupported
	}
	sysUptime := binary.BigEndian.Uint32(b[4:])
	exportTime := time.Unix(int64(binary.BigEndian.Uint32(b[8:])), 0)
	sc := t.scope(scopeKey{exporter: exporter, domain: binary.BigEndian.Uint32(b[16:])}, now)
	if sc == nil {
		return out, fmt.Errorf("%w: too many exporters", ErrMalformed)
	}
	ctx := decodeCtx{exportTime: exportTime, sysUptime: sysUptime, hasUptime: true}

	rest := b[headerLen:]
	for len(rest) >= 4 {
		setID := binary.BigEndian.Uint16(rest)
		setLen := int(binary.BigEndian.Uint16(rest[2:]))
		if setLen < 4 {
			return out, fmt.Errorf("%w: flowset length %d", ErrMalformed, setLen)
		}
		if setLen > len(rest) {
			return out, ErrTruncated
		}
		body := rest[4:setLen]
		rest = rest[setLen:]
		switch {
		case setID == 0:
			t.v9Templates(sc, body)
		case setID == 1:
			t.v9OptionTemplates(sc, body)
		case setID >= 256:
			out = t.data(sc, setID, body, &ctx, out)
		}
	}
	return out, nil
}

func (t *Templates) v9Templates(sc *scope, b []byte) {
	for len(b) >= 4 {
		id := binary.BigEndian.Uint16(b)
		count := int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if count == 0 || count > maxTemplateFields || count*4 > len(b) || id < 256 {
			t.stats.TemplateRefused++
			return
		}
		fields := make([]tField, count)
		for i := range fields {
			fields[i] = tField{id: binary.BigEndian.Uint16(b[i*4:]), length: binary.BigEndian.Uint16(b[i*4+2:])}
			if fields[i].length == varLen {
				// NetFlow v9 has no variable-length encoding.
				t.stats.TemplateRefused++
				return
			}
		}
		b = b[count*4:]
		if tpl, ok := buildTemplate(fields, false, 0); ok {
			t.store(sc, id, tpl)
		} else {
			t.stats.TemplateRefused++
		}
	}
}

func (t *Templates) v9OptionTemplates(sc *scope, b []byte) {
	for len(b) >= 6 {
		id := binary.BigEndian.Uint16(b)
		scopeLen := int(binary.BigEndian.Uint16(b[2:]))
		optLen := int(binary.BigEndian.Uint16(b[4:]))
		b = b[6:]
		total := scopeLen + optLen
		if total == 0 || scopeLen%4 != 0 || optLen%4 != 0 || total > len(b) || total/4 > maxTemplateFields || id < 256 {
			t.stats.TemplateRefused++
			return
		}
		fields := make([]tField, total/4)
		for i := range fields {
			fields[i] = tField{id: binary.BigEndian.Uint16(b[i*4:]), length: binary.BigEndian.Uint16(b[i*4+2:])}
			if i < scopeLen/4 {
				// Scope field types (system, interface, ...) live in their
				// own number space; they are skipped, never interpreted.
				fields[i].enterprise = true
			}
		}
		b = b[total:]
		if tpl, ok := buildTemplate(fields, true, scopeLen/4); ok {
			t.store(sc, id, tpl)
		} else {
			t.stats.TemplateRefused++
		}
		// Padding to a 4-byte boundary may follow; less than a header.
		if len(b) < 6 {
			return
		}
	}
}

// DecodeIPFIX decodes one IPFIX message (RFC 7011).
func (t *Templates) DecodeIPFIX(exporter netip.Addr, b []byte, now time.Time, out []Record) ([]Record, error) {
	const headerLen = 16
	if len(b) < headerLen {
		return out, ErrTruncated
	}
	if binary.BigEndian.Uint16(b) != 10 {
		return out, ErrUnsupported
	}
	msgLen := int(binary.BigEndian.Uint16(b[2:]))
	if msgLen < headerLen {
		return out, fmt.Errorf("%w: message length %d", ErrMalformed, msgLen)
	}
	if msgLen > len(b) {
		return out, ErrTruncated
	}
	exportTime := time.Unix(int64(binary.BigEndian.Uint32(b[4:])), 0)
	sc := t.scope(scopeKey{exporter: exporter, domain: binary.BigEndian.Uint32(b[12:]), ipfix: true}, now)
	if sc == nil {
		return out, fmt.Errorf("%w: too many exporters", ErrMalformed)
	}
	ctx := decodeCtx{exportTime: exportTime}

	rest := b[headerLen:msgLen]
	for len(rest) >= 4 {
		setID := binary.BigEndian.Uint16(rest)
		setLen := int(binary.BigEndian.Uint16(rest[2:]))
		if setLen < 4 {
			return out, fmt.Errorf("%w: set length %d", ErrMalformed, setLen)
		}
		if setLen > len(rest) {
			return out, ErrTruncated
		}
		body := rest[4:setLen]
		rest = rest[setLen:]
		switch {
		case setID == 2:
			t.ipfixTemplates(sc, body, false)
		case setID == 3:
			t.ipfixTemplates(sc, body, true)
		case setID >= 256:
			out = t.data(sc, setID, body, &ctx, out)
		}
	}
	return out, nil
}

func (t *Templates) ipfixTemplates(sc *scope, b []byte, options bool) {
	for len(b) >= 4 {
		id := binary.BigEndian.Uint16(b)
		count := int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if id < 256 {
			t.stats.TemplateRefused++
			return
		}
		if count == 0 {
			// Template withdrawal.
			delete(sc.templates, id)
			continue
		}
		scopeCount := 0
		if options {
			if len(b) < 2 {
				return
			}
			scopeCount = int(binary.BigEndian.Uint16(b))
			b = b[2:]
			if scopeCount == 0 || scopeCount > count {
				t.stats.TemplateRefused++
				return
			}
		}
		if count > maxTemplateFields {
			t.stats.TemplateRefused++
			return
		}
		fields := make([]tField, 0, count)
		for i := 0; i < count; i++ {
			if len(b) < 4 {
				t.stats.TemplateRefused++
				return
			}
			f := tField{id: binary.BigEndian.Uint16(b) & 0x7fff, length: binary.BigEndian.Uint16(b[2:])}
			enterprise := b[0]&0x80 != 0
			b = b[4:]
			if enterprise {
				if len(b) < 4 {
					t.stats.TemplateRefused++
					return
				}
				b = b[4:] // private enterprise number: the field is skipped
				f.enterprise = true
			}
			fields = append(fields, f)
		}
		if tpl, ok := buildTemplate(fields, options, scopeCount); ok {
			t.store(sc, id, tpl)
		} else {
			t.stats.TemplateRefused++
		}
	}
}

type decodeCtx struct {
	exportTime time.Time
	sysUptime  uint32
	hasUptime  bool
}

// data decodes one data set with the template it names. Without the
// template the set is counted and dropped: exporters resend templates
// periodically, so the loss is limited to the first moments.
func (t *Templates) data(sc *scope, id uint16, b []byte, ctx *decodeCtx, out []Record) []Record {
	tpl, ok := sc.templates[id]
	if !ok {
		t.stats.NoTemplate++
		return out
	}
	for len(b) >= tpl.fixedLen && len(b) > 0 {
		if !tpl.variable && tpl.fixedLen > len(b) {
			break
		}
		var rec Record
		var samplerID, optRate, pktInterval, pktSpace, size, population uint64
		var hasSampler bool
		var icmpSet bool
		start := len(b)
		bad := false
		for _, f := range tpl.fields {
			n := int(f.length)
			if f.length == varLen {
				// RFC 7011 section 7: one length octet, or 255 then two.
				if len(b) < 1 {
					bad = true
					break
				}
				n = int(b[0])
				b = b[1:]
				if n == 255 {
					if len(b) < 2 {
						bad = true
						break
					}
					n = int(binary.BigEndian.Uint16(b))
					b = b[2:]
				}
			}
			if n > len(b) {
				bad = true
				break
			}
			v := b[:n]
			b = b[n:]
			if f.enterprise || n == 0 {
				continue
			}
			switch f.id {
			case ieSrcIPv4:
				if n == 4 {
					rec.Src = addr4(v)
				}
			case ieDstIPv4:
				if n == 4 {
					rec.Dst = addr4(v)
				}
			case ieSrcIPv6:
				if n == 16 {
					rec.Src = addr16(v)
				}
			case ieDstIPv6:
				if n == 16 {
					rec.Dst = addr16(v)
				}
			case ieSrcPort:
				if n <= 2 {
					rec.SrcPort = uint16(beUint(v) & 0xffff)
				}
			case ieDstPort:
				if n <= 2 {
					rec.DstPort = uint16(beUint(v) & 0xffff)
				}
			case ieProtocol:
				if n == 1 {
					rec.Proto = v[0]
				}
			case ieTCPFlags:
				if n <= 2 {
					rec.TCPFlags, rec.HasFlags = v[n-1], true
				}
			case ieOctets, ieOctetsTotal:
				if n <= 8 {
					rec.Bytes = satAdd(rec.Bytes, beUint(v))
				}
			case iePackets, iePacketsTotal:
				if n <= 8 {
					rec.Packets = satAdd(rec.Packets, beUint(v))
				}
			case ieOutOctets, ieOutPackets:
				// Counters of the same flow after forwarding: counting
				// them as well would double the traffic.
			case ieICMPTypeCode, ieICMPv6TypeCode:
				if n == 2 {
					rec.ICMPType, rec.ICMPCode, icmpSet = v[0], v[1], true
				}
			case ieICMPTypeV4, ieICMPTypeV6:
				if n == 1 {
					rec.ICMPType, icmpSet = v[0], true
				}
			case ieICMPCodeV4, ieICMPCodeV6:
				if n == 1 {
					rec.ICMPCode = v[0]
				}
			case ieSrcMAC:
				if n == 6 {
					copy(rec.SrcMAC[:], v)
					rec.HasMAC = true
				}
			case ieDstMAC:
				if n == 6 {
					copy(rec.DstMAC[:], v)
					rec.HasMAC = true
				}
			case ieLastSwitched:
				if n == 4 && ctx.hasUptime {
					if last := binary.BigEndian.Uint32(v); last <= ctx.sysUptime {
						rec.End = ctx.exportTime.Add(-time.Duration(ctx.sysUptime-last) * time.Millisecond)
					}
				}
			case ieFlowEndSeconds:
				if n == 4 {
					rec.End = time.Unix(int64(binary.BigEndian.Uint32(v)), 0)
				}
			case ieFlowEndMillis:
				if n == 8 {
					if ms := binary.BigEndian.Uint64(v); ms < 1<<53 {
						rec.End = time.UnixMilli(int64(ms))
					}
				}
			case ieSamplerID, ieSelectorID:
				if n <= 8 {
					samplerID, hasSampler = beUint(v), true
				}
			case ieSamplingIntvl, ieSamplerInterval:
				if n <= 8 {
					optRate = beUint(v)
				}
			case ieSamplingPktInt:
				if n <= 8 {
					pktInterval = beUint(v)
				}
			case ieSamplingPktSpc:
				if n <= 8 {
					pktSpace = beUint(v)
				}
			case ieSamplingSize:
				if n <= 8 {
					size = beUint(v)
				}
			case ieSamplingPop:
				if n <= 8 {
					population = beUint(v)
				}
			}
		}
		if bad || len(b) == start {
			break
		}

		if tpl.options {
			// An options record may announce a sampling rate: directly,
			// as "interval packets sampled then space skipped", or as
			// "size out of population".
			rate := optRate
			switch {
			case rate > 0:
			case pktInterval > 0:
				rate = (pktInterval + pktSpace) / pktInterval
			case size > 0 && population >= size:
				rate = population / size
			}
			if rate >= 1 && rate <= maxSamplingRate {
				t.addSampler(sc, samplerID, rate)
				if !hasSampler {
					t.addSampler(sc, 0, rate)
				}
			}
			continue
		}

		if !rec.Src.IsValid() || !rec.Dst.IsValid() {
			continue // not an IP flow record (or a template we cannot use)
		}
		// Sampling: a rate carried in the record itself, else the rate
		// announced for the record's sampler, else the domain-wide rate.
		rate := optRate
		if rate == 0 {
			if r, ok := sc.samplers[samplerID]; ok && hasSampler {
				rate = r
			} else if r, ok := sc.samplers[0]; ok {
				rate = r
			} else if len(sc.samplers) == 1 {
				for _, r := range sc.samplers {
					rate = r
				}
			} else {
				rate = t.DefaultSampling
			}
		}
		if rate > 1 && rate <= maxSamplingRate {
			rec.Bytes, rec.Packets = satMul(rec.Bytes, rate), satMul(rec.Packets, rate)
			rec.Sampled = true
		}
		if rec.Proto != protoTCP {
			rec.HasFlags = false
		}
		if rec.Proto == protoICMP || rec.Proto == protoICMPv6 {
			if !icmpSet && rec.DstPort != 0 {
				rec.ICMPType, rec.ICMPCode, icmpSet = byte(rec.DstPort>>8), byte(rec.DstPort&0xff), true
			}
			rec.HasICMP = icmpSet
			rec.SrcPort, rec.DstPort = 0, 0
		}
		out = append(out, rec)
	}
	return out
}
