package flow

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var (
	exporterA = netip.MustParseAddr("10.0.0.1")
	exporterB = netip.MustParseAddr("10.0.0.2")
	t0        = time.Date(2026, 12, 4, 12, 0, 30, 0, time.UTC)
)

// show renders a record compactly for comparisons.
func show(r Record) string {
	s := fmt.Sprintf("%s:%d>%s:%d p%d b%d k%d", r.Src, r.SrcPort, r.Dst, r.DstPort, r.Proto, r.Bytes, r.Packets)
	if r.HasFlags {
		s += fmt.Sprintf(" f%02x", r.TCPFlags)
	}
	if r.HasICMP {
		s += fmt.Sprintf(" icmp%d.%d", r.ICMPType, r.ICMPCode)
	}
	if r.HasMAC {
		s += fmt.Sprintf(" mac%x>%x", r.SrcMAC, r.DstMAC)
	}
	if r.PerPacket {
		s += " pkt"
	}
	return s
}

func showAll(recs []Record) string {
	parts := make([]string, len(recs))
	for i, r := range recs {
		parts[i] = show(r)
	}
	return strings.Join(parts, "\n")
}

func want(t *testing.T, got []Record, lines ...string) {
	t.Helper()
	if g, w := showAll(got), strings.Join(lines, "\n"); g != w {
		t.Errorf("records:\n%s\nwant:\n%s", g, w)
	}
}

func TestDetect(t *testing.T) {
	cases := map[Format][]byte{
		FormatNetFlow5: buildV5(1000, 1700000000, 0, v5rec{src: "10.1.1.1", dst: "10.1.1.2"}),
		FormatNetFlow9: v9Packet(1, 2, 3),
		FormatIPFIX:    ipfixMessage(1, 2),
		FormatSFlow5:   sflowDatagram("10.0.0.1"),
		FormatUnknown:  []byte("GET / HTTP/1.1"),
	}
	for wantFormat, b := range cases {
		if got := Detect(b); got != wantFormat {
			t.Errorf("Detect = %v, want %v", got, wantFormat)
		}
	}
	for _, b := range [][]byte{nil, {0}, {0, 5}, {0, 5, 0}, {0, 0, 0, 4}, {0, 7, 0, 0}} {
		if got := Detect(b); got != FormatUnknown && len(b) < 4 {
			t.Errorf("Detect(%v) = %v", b, got)
		}
	}
}

func TestNetFlow5(t *testing.T) {
	pkt := buildV5(600_000, 1796385600, 0,
		v5rec{src: "10.20.1.50", dst: "10.20.1.10", sport: 51000, dport: 502, proto: 6, flags: 0x1b, packets: 12, bytes: 1440, last: 590_000},
		v5rec{src: "10.20.1.10", dst: "10.20.1.50", sport: 502, dport: 51000, proto: 6, flags: 0x1a, packets: 10, bytes: 900, last: 590_000},
		v5rec{src: "10.20.1.50", dst: "10.20.1.1", sport: 0, dport: 0x0800, proto: 1, packets: 4, bytes: 336, last: 600_000},
		v5rec{src: "10.20.1.50", dst: "10.20.1.1", sport: 40000, dport: 53, proto: 17, packets: 1, bytes: 70, last: 600_000},
	)
	recs, err := DecodeNetFlow5(pkt, nil)
	if err != nil {
		t.Fatal(err)
	}
	want(t, recs,
		"10.20.1.50:51000>10.20.1.10:502 p6 b1440 k12 f1b",
		"10.20.1.10:502>10.20.1.50:51000 p6 b900 k10 f1a",
		"10.20.1.50:0>10.20.1.1:0 p1 b336 k4 icmp8.0",
		"10.20.1.50:40000>10.20.1.1:53 p17 b70 k1",
	)
	// "last" is 10 s before the export time.
	if got := recs[0].End.Unix(); got != 1796385600-10 {
		t.Errorf("end = %d", got)
	}

	// Sampling 1 in 100 (mode bits set): counters are scaled.
	sampled := buildV5(1000, 1796385600, 0x4000|100, v5rec{src: "10.1.1.1", dst: "10.1.1.2", sport: 1, dport: 2, proto: 17, packets: 3, bytes: 300, last: 1000})
	recs, _ = DecodeNetFlow5(sampled, nil)
	want(t, recs, "10.1.1.1:1>10.1.1.2:2 p17 b30000 k300")

	// Count says 4 but only 2 records are present: the two are kept.
	recs, err = DecodeNetFlow5(pkt[:24+2*48+10], nil)
	if !errors.Is(err, ErrTruncated) || len(recs) != 2 {
		t.Errorf("truncated: %d records, %v", len(recs), err)
	}
	bad := append([]byte{}, pkt...)
	bad[2], bad[3] = 0, 31
	if _, err := DecodeNetFlow5(bad, nil); !errors.Is(err, ErrMalformed) {
		t.Errorf("count 31: %v", err)
	}
	bad[3] = 0
	if _, err := DecodeNetFlow5(bad, nil); !errors.Is(err, ErrMalformed) {
		t.Errorf("count 0: %v", err)
	}
}

// v9 fields used by the tests.
var (
	v9IPv4Template = []field{{id: 8, length: 4}, {id: 12, length: 4}, {id: 7, length: 2}, {id: 11, length: 2}, {id: 4, length: 1}, {id: 6, length: 1}, {id: 1, length: 4}, {id: 2, length: 4}, {id: 21, length: 4}}
	v9IPv6Template = []field{{id: 27, length: 16}, {id: 28, length: 16}, {id: 7, length: 2}, {id: 11, length: 2}, {id: 4, length: 1}, {id: 1, length: 8}, {id: 2, length: 8}}
)

func v9IPv4Record(src, dst string, sport, dport uint16, proto, flags uint8, bytes, packets, last uint32) []byte {
	w := &wbuf{}
	w.ip(src)
	w.ip(dst)
	w.u16(sport)
	w.u16(dport)
	w.u8(proto)
	w.u8(flags)
	w.u32(bytes)
	w.u32(packets)
	w.u32(last)
	return w.b
}

func TestNetFlow9DataBeforeTemplate(t *testing.T) {
	ts := NewTemplates()
	rec := v9IPv4Record("10.20.1.50", "10.20.1.10", 51000, 502, 6, 0x02, 1440, 12, 5000)
	data := v9Packet(6000, 1796385600, 1, flowset(260, rec))

	// The exporter's data arrives before its template: nothing can be
	// decoded, and it is counted.
	recs, err := ts.DecodeNetFlow9(exporterA, data, t0, nil)
	if err != nil || len(recs) != 0 {
		t.Fatalf("before template: %d records, %v", len(recs), err)
	}
	if s := ts.Stats(); s.NoTemplate != 1 || s.Templates != 0 {
		t.Fatalf("stats = %+v", s)
	}

	// The template arrives (alone), then the same data decodes.
	if _, err := ts.DecodeNetFlow9(exporterA, v9Packet(6000, 1796385600, 1, v9Template(260, v9IPv4Template...)), t0, nil); err != nil {
		t.Fatal(err)
	}
	recs, err = ts.DecodeNetFlow9(exporterA, data, t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want(t, recs, "10.20.1.50:51000>10.20.1.10:502 p6 b1440 k12 f02")
	if got := recs[0].End.Unix(); got != 1796385600-1 {
		t.Errorf("end = %d", got)
	}

	// Templates are per exporter and per source id: the same template id
	// from another exporter, or another source id, is unknown.
	if recs, _ := ts.DecodeNetFlow9(exporterB, data, t0, nil); len(recs) != 0 {
		t.Error("exporter B decoded with exporter A's template")
	}
	other := v9Packet(6000, 1796385600, 2, flowset(260, rec))
	if recs, _ := ts.DecodeNetFlow9(exporterA, other, t0, nil); len(recs) != 0 {
		t.Error("source id 2 decoded with source id 1's template")
	}
	if s := ts.Stats(); s.NoTemplate != 3 || s.Scopes != 3 {
		t.Errorf("stats = %+v", s)
	}
}

func TestNetFlow9TemplateRefreshAndMixedPacket(t *testing.T) {
	ts := NewTemplates()
	// Template and two data records in one packet, with flowset padding.
	body := append(v9IPv4Record("10.1.1.1", "10.1.1.2", 40000, 443, 6, 0x1b, 5000, 20, 100),
		v9IPv4Record("10.1.1.2", "10.1.1.1", 443, 40000, 6, 0x1b, 90000, 70, 100)...)
	pkt := v9Packet(200, 1796385600, 1, v9Template(256, v9IPv4Template...), flowset(256, body))
	recs, err := ts.DecodeNetFlow9(exporterA, pkt, t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want(t, recs,
		"10.1.1.1:40000>10.1.1.2:443 p6 b5000 k20 f1b",
		"10.1.1.2:443>10.1.1.1:40000 p6 b90000 k70 f1b")

	// The exporter redefines template 256 with another layout (after a
	// reconfiguration): the new definition replaces the old one.
	refreshed := []field{{id: 4, length: 1}, {id: 12, length: 4}, {id: 8, length: 4}, {id: 11, length: 2}, {id: 7, length: 2}, {id: 1, length: 2}, {id: 2, length: 2}, {id: 61, length: 1}}
	w := &wbuf{}
	w.u8(17)
	w.ip("10.1.1.9") // destination first now
	w.ip("10.1.1.8")
	w.u16(161)
	w.u16(50123)
	w.u16(300)
	w.u16(2)
	w.u8(0) // direction: ignored
	pkt = v9Packet(300, 1796385600, 1, v9Template(256, refreshed...), flowset(256, w.b))
	recs, err = ts.DecodeNetFlow9(exporterA, pkt, t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want(t, recs, "10.1.1.8:50123>10.1.1.9:161 p17 b300 k2")
	if s := ts.Stats(); s.Templates != 2 {
		t.Errorf("templates accepted = %d, want 2 (one refresh)", s.Templates)
	}
}

func TestNetFlow9IPv6AndSamplingOptions(t *testing.T) {
	ts := NewTemplates()
	w := &wbuf{}
	w.ip("2001:db8:10::50")
	w.ip("2001:db8:10::1")
	w.u16(51000)
	w.u16(4840)
	w.u8(6)
	w.u64(4000)
	w.u64(10)
	// First without any announced sampling.
	pkt := v9Packet(1, 1796385600, 5, v9Template(300, v9IPv6Template...), flowset(300, w.b))
	recs, _ := ts.DecodeNetFlow9(exporterA, pkt, t0, nil)
	want(t, recs, "2001:db8:10::50:51000>2001:db8:10::1:4840 p6 b4000 k10")

	// An options template (scope: system) announcing a sampling interval
	// of 1 in 64 (field 34) and the algorithm (35).
	optTpl := v9OptionsTemplate(301, []field{{id: 1, length: 4}}, []field{{id: 34, length: 4}, {id: 35, length: 1}})
	o := &wbuf{}
	o.u32(0)  // scope: system
	o.u32(64) // sampling interval
	o.u8(1)   // deterministic
	pkt = v9Packet(1, 1796385600, 5, optTpl, flowset(301, o.b), flowset(300, w.b))
	recs, err := ts.DecodeNetFlow9(exporterA, pkt, t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want(t, recs, "2001:db8:10::50:51000>2001:db8:10::1:4840 p6 b256000 k640")

	// The rate is remembered for later packets of that source id only.
	recs, _ = ts.DecodeNetFlow9(exporterA, v9Packet(1, 1796385600, 5, flowset(300, w.b)), t0, nil)
	want(t, recs, "2001:db8:10::50:51000>2001:db8:10::1:4840 p6 b256000 k640")

	// Per-sampler rates: sampler 2 is 1 in 10, sampler 3 is 1 in 1000.
	ts = NewTemplates()
	samplerTpl := v9OptionsTemplate(302, []field{{id: 1, length: 4}}, []field{{id: 48, length: 1}, {id: 49, length: 1}, {id: 50, length: 4}})
	o = &wbuf{}
	o.u32(0)
	o.u8(2)
	o.u8(2)
	o.u32(10)
	o.u32(0)
	o.u8(3)
	o.u8(2)
	o.u32(1000)
	dataTpl := v9Template(303, field{id: 8, length: 4}, field{id: 12, length: 4}, field{id: 4, length: 1}, field{id: 1, length: 4}, field{id: 2, length: 4}, field{id: 48, length: 1})
	d := &wbuf{}
	for _, sampler := range []uint8{2, 3} {
		d.ip("10.1.1.1")
		d.ip("10.1.1.2")
		d.u8(47)
		d.u32(100)
		d.u32(1)
		d.u8(sampler)
	}
	recs, err = ts.DecodeNetFlow9(exporterA, v9Packet(1, 1796385600, 5, samplerTpl, flowset(302, o.b), dataTpl, flowset(303, d.b)), t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want(t, recs, "10.1.1.1:0>10.1.1.2:0 p47 b1000 k10", "10.1.1.1:0>10.1.1.2:0 p47 b100000 k1000")

	// A configured default applies to exporters that announce nothing.
	ts = NewTemplates()
	ts.DefaultSampling = 8
	recs, _ = ts.DecodeNetFlow9(exporterA, v9Packet(1, 1796385600, 5, v9Template(300, v9IPv6Template...), flowset(300, w.b)), t0, nil)
	want(t, recs, "2001:db8:10::50:51000>2001:db8:10::1:4840 p6 b32000 k80")
}

func TestIPFIX(t *testing.T) {
	ts := NewTemplates()
	tpl := ipfixTemplate(400,
		field{id: 8, length: 4}, field{id: 12, length: 4}, field{id: 7, length: 2}, field{id: 11, length: 2},
		field{id: 4, length: 1}, field{id: 6, length: 2}, // 16-bit TCP flags
		field{id: 85, length: 8}, field{id: 86, length: 8},
		field{id: 56, length: 6}, field{id: 80, length: 6},
		field{id: 153, length: 8},
		field{id: 100, length: 4, enterprise: 29305}, // vendor field: skipped
		field{id: 82, length: 0xffff},                // interfaceName, variable length: skipped
	)
	rec := func(src, dst string, sport, dport uint16, flags uint16, bytes, pkts uint64, ifName string) []byte {
		w := &wbuf{}
		w.ip(src)
		w.ip(dst)
		w.u16(sport)
		w.u16(dport)
		w.u8(6)
		w.u16(flags)
		w.u64(bytes)
		w.u64(pkts)
		w.raw(mustMAC("00:0e:8c:aa:01:01"))
		w.raw(mustMAC("a0:36:9f:12:ab:cd"))
		w.u64(1796385590_500)
		w.u32(0xdeadbeef)
		if len(ifName) < 255 {
			w.u8(uint8(len(ifName)))
		} else {
			w.u8(255)
			w.u16(uint16(len(ifName)))
		}
		w.raw([]byte(ifName))
		return w.b
	}
	body := append(rec("10.20.1.50", "192.0.2.10", 49152, 44818, 0x0012, 700, 5, "Gi1/0/1"),
		rec("192.0.2.10", "10.20.1.50", 44818, 49152, 0x0010, 9000, 9, strings.Repeat("x", 300))...)
	recs, err := ts.DecodeIPFIX(exporterA, ipfixMessage(1796385600, 7, tpl, flowset(400, body)), t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want(t, recs,
		"10.20.1.50:49152>192.0.2.10:44818 p6 b700 k5 f12 mac000e8caa0101>a0369f12abcd",
		"192.0.2.10:44818>10.20.1.50:49152 p6 b9000 k9 f10 mac000e8caa0101>a0369f12abcd")
	if got := recs[0].End.UnixMilli(); got != 1796385590_500 {
		t.Errorf("end = %d", got)
	}

	// Options: 1 packet sampled out of every 50 (interval 1, space 49).
	opt := ipfixOptionsTemplate(401, 1, field{id: 302, length: 4}, field{id: 305, length: 4}, field{id: 306, length: 4})
	o := &wbuf{}
	o.u32(1)
	o.u32(1)
	o.u32(49)
	recs, err = ts.DecodeIPFIX(exporterA, ipfixMessage(1796385600, 7, opt, flowset(401, o.b),
		flowset(400, rec("10.20.1.50", "192.0.2.10", 49152, 44818, 0, 100, 1, ""))), t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	want(t, recs, "10.20.1.50:49152>192.0.2.10:44818 p6 b5000 k50 f00 mac000e8caa0101>a0369f12abcd")

	// Another observation domain does not share templates, nor does a
	// NetFlow v9 source with the same number.
	if recs, _ := ts.DecodeIPFIX(exporterA, ipfixMessage(1796385600, 8, flowset(400, body)), t0, nil); len(recs) != 0 {
		t.Error("domain 8 used domain 7's template")
	}

	// Withdrawal: the template is forgotten.
	withdraw := ipfixTemplate(400)
	if _, err := ts.DecodeIPFIX(exporterA, ipfixMessage(1796385600, 7, withdraw), t0, nil); err != nil {
		t.Fatal(err)
	}
	if recs, _ := ts.DecodeIPFIX(exporterA, ipfixMessage(1796385600, 7, flowset(400, body)), t0, nil); len(recs) != 0 {
		t.Error("withdrawn template still used")
	}

	// IPv6 with ICMPv6 type and code.
	tpl6 := ipfixTemplate(410, field{id: 27, length: 16}, field{id: 28, length: 16}, field{id: 4, length: 1}, field{id: 139, length: 2}, field{id: 1, length: 4}, field{id: 2, length: 4})
	w := &wbuf{}
	w.ip("2001:db8::1")
	w.ip("2001:db8::2")
	w.u8(58)
	w.u16(128 << 8)
	w.u32(104)
	w.u32(1)
	recs, _ = ts.DecodeIPFIX(exporterA, ipfixMessage(1796385600, 7, tpl6, flowset(410, w.b)), t0, nil)
	// Domain 7 announced 1-in-50 sampling above; it applies here too.
	want(t, recs, "2001:db8::1:0>2001:db8::2:0 p58 b5200 k50 icmp128.0")
}

func TestTemplateBounds(t *testing.T) {
	ts := NewTemplates()
	// More templates than one scope may hold.
	for id := 256; id < 256+maxTemplatesPerScope+50; id++ {
		_, _ = ts.DecodeNetFlow9(exporterA, v9Packet(1, 1, 1, v9Template(uint16(id), v9IPv4Template...)), t0, nil)
	}
	if s := ts.Stats(); s.Templates != maxTemplatesPerScope || s.TemplateRefused != 50 {
		t.Errorf("stats = %+v", s)
	}
	// More scopes than one exporter may hold: its own oldest scopes are
	// recycled, nothing is refused; idle scopes expire.
	ts = NewTemplates()
	for i := 0; i < maxScopes+10; i++ {
		if _, err := ts.DecodeNetFlow9(exporterA, v9Packet(1, 1, uint32(i), v9Template(256, v9IPv4Template...)), t0.Add(time.Duration(i)*time.Millisecond), nil); err != nil {
			t.Fatalf("scope %d: err = %v", i, err)
		}
	}
	if s := ts.Stats(); s.Scopes != maxScopesPerExporter {
		t.Errorf("scopes = %d", s.Scopes)
	}
	if _, err := ts.DecodeNetFlow9(exporterB, v9Packet(1, 1, 1, v9Template(256, v9IPv4Template...)), t0.Add(3*time.Hour), nil); err != nil {
		t.Errorf("after expiry: %v", err)
	}
	if s := ts.Stats(); s.Scopes != 1 {
		t.Errorf("scopes after expiry = %d", s.Scopes)
	}

	// Templates that would break the decoder are refused.
	ts = NewTemplates()
	refused := [][]byte{
		v9Template(256),                                                         // no fields
		v9Template(100, v9IPv4Template...),                                      // reserved id
		v9Template(256, field{id: 1, length: 0}),                                // zero-length records
		v9Template(256, field{id: 1, length: 65535}),                            // variable length does not exist in v9
		v9Template(256, field{id: 1, length: 3000}, field{id: 2, length: 3000}), // absurd record length
	}
	for i, tpl := range refused {
		_, _ = ts.DecodeNetFlow9(exporterA, v9Packet(1, 1, 1, tpl, flowset(256, make([]byte, 64))), t0, nil)
		if s := ts.Stats(); s.Templates != 0 {
			t.Errorf("template %d was accepted", i)
		}
	}
}

func TestSFlow(t *testing.T) {
	// A sampled Modbus request: Ethernet, one VLAN tag, IPv4, TCP SYN.
	// The payload must never show up anywhere.
	syn := ethFrame("a0:36:9f:12:ab:cd", "00:0e:8c:aa:01:01", []uint16{10}, 0x0800,
		ipv4Packet("10.20.1.50", "10.20.1.10", 6, 0, tcpHeader(51000, 502, 0x02, "SECRET-PAYLOAD")))
	// The answer: SYN+ACK, no VLAN.
	synAck := ethFrame("00:0e:8c:aa:01:01", "a0:36:9f:12:ab:cd", nil, 0x0800,
		ipv4Packet("10.20.1.10", "10.20.1.50", 6, 0, tcpHeader(502, 51000, 0x12, "")))
	// IPv6 UDP behind two VLAN tags (QinQ), in an expanded sample.
	v6 := ethFrame("33:33:00:00:00:fb", "02:00:00:00:00:01", []uint16{100, 20}, 0x86dd,
		ipv6Packet("2001:db8::5", "2001:db8::53", 17, udpHeader(40000, 53, "dns query")))
	// A non-first IPv4 fragment: no ports.
	frag := ethFrame("00:00:00:00:00:02", "00:00:00:00:00:01", nil, 0x0800,
		ipv4Packet("10.1.1.1", "10.1.1.2", 17, 185, []byte{1, 2, 3, 4, 5, 6, 7, 8}))
	// ARP: not IP, ignored.
	arp := ethFrame("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:01", nil, 0x0806, make([]byte, 28))

	counter := sflowSampleSpec{2, make([]byte, 88)} // a counter sample: skipped
	pkt := sflowDatagram("10.0.0.1",
		sflowSampleSpec{1, sflowFlowSampleBody(256, false, sflowRawRecord(1, 1518, syn))},
		counter,
		sflowSampleSpec{1, sflowFlowSampleBody(256, false, sflowRawRecord(1, 64, synAck))},
		sflowSampleSpec{3, sflowFlowSampleBody(1000, true, sflowRawRecord(1, 120, v6))},
		sflowSampleSpec{1, sflowFlowSampleBody(10, false, sflowRawRecord(1, 1500, frag))},
		sflowSampleSpec{1, sflowFlowSampleBody(10, false, sflowRawRecord(1, 60, arp))},
	)
	recs, err := DecodeSFlow5(pkt, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Bytes are the frame length times the sampling rate; packets are the rate.
	want(t, recs,
		"10.20.1.50:51000>10.20.1.10:502 p6 b388608 k256 f02 mac000e8caa0101>a0369f12abcd pkt",
		"10.20.1.10:502>10.20.1.50:51000 p6 b16384 k256 f12 maca0369f12abcd>000e8caa0101 pkt",
		"2001:db8::5:40000>2001:db8::53:53 p17 b120000 k1000 mac020000000001>3333000000fb pkt",
		"10.1.1.1:0>10.1.1.2:0 p17 b15000 k10 mac000000000001>000000000002 pkt",
	)
	if s := fmt.Sprintf("%+v", recs); strings.Contains(s, "SECRET") {
		t.Error("payload leaked into a record")
	}

	// Pre-parsed IPv4 and IPv6 records (types 3 and 4), and a raw IPv4
	// header without Ethernet (header protocol 11).
	ip4 := &wbuf{}
	ip4.u32(1400)
	ip4.u32(6)
	ip4.ip("10.1.1.1")
	ip4.ip("10.1.1.2")
	ip4.u32(40000)
	ip4.u32(102)
	ip4.u32(0x18)
	ip4.u32(0)
	ip6 := &wbuf{}
	ip6.u32(90)
	ip6.u32(17)
	ip6.ip("2001:db8::1")
	ip6.ip("2001:db8::2")
	ip6.u32(47808)
	ip6.u32(47808)
	ip6.u32(0)
	ip6.u32(0)
	rawIP := ipv4Packet("10.9.9.1", "10.9.9.2", 1, 0, []byte{8, 0, 0, 0})
	pkt = sflowDatagram("2001:db8::a",
		sflowSampleSpec{1, sflowFlowSampleBody(4, false, sflowRecord(3, ip4.b))},
		sflowSampleSpec{1, sflowFlowSampleBody(4, false, sflowRecord(4, ip6.b))},
		sflowSampleSpec{1, sflowFlowSampleBody(2, false, sflowRawRecord(11, 84, rawIP))},
		// Both forms present: the raw header wins, once.
		sflowSampleSpec{1, sflowFlowSampleBody(4, false, sflowRecord(3, ip4.b), sflowRawRecord(1, 64, synAck))},
	)
	recs, err = DecodeSFlow5(pkt, nil)
	if err != nil {
		t.Fatal(err)
	}
	want(t, recs,
		"10.1.1.1:40000>10.1.1.2:102 p6 b5600 k4 f18 pkt",
		"2001:db8::1:47808>2001:db8::2:47808 p17 b360 k4 pkt",
		"10.9.9.1:0>10.9.9.2:0 p1 b168 k2 icmp8.0 pkt",
		"10.20.1.10:502>10.20.1.50:51000 p6 b256 k4 f12 maca0369f12abcd>000e8caa0101 pkt",
	)

	// IPv6 extension headers are walked; a later fragment has no ports.
	hop := append([]byte{6, 0, 0, 0, 0, 0, 0, 0}, tcpHeader(1234, 80, 0x10, "")...)
	extended := ethFrame("00:00:00:00:00:02", "00:00:00:00:00:01", nil, 0x86dd, ipv6Packet("2001:db8::1", "2001:db8::2", 0, hop))
	laterFrag := ethFrame("00:00:00:00:00:02", "00:00:00:00:00:01", nil, 0x86dd,
		ipv6Packet("2001:db8::1", "2001:db8::2", 44, append([]byte{17, 0, 0x05, 0xa8, 0, 0, 0, 1}, 1, 2, 3, 4)))
	recs, _ = DecodeSFlow5(sflowDatagram("10.0.0.1",
		sflowSampleSpec{1, sflowFlowSampleBody(1, false, sflowRawRecord(1, 100, extended))},
		sflowSampleSpec{1, sflowFlowSampleBody(1, false, sflowRawRecord(1, 100, laterFrag))}), nil)
	want(t, recs,
		"2001:db8::1:1234>2001:db8::2:80 p6 b100 k1 f10 mac000000000001>000000000002 pkt",
		"2001:db8::1:0>2001:db8::2:0 p17 b100 k1 mac000000000001>000000000002 pkt")
}

// samples returns one valid datagram per format, for the robustness tests.
func samples() map[string][]byte {
	ts := &wbuf{}
	ts.ip("10.1.1.1")
	ts.ip("10.1.1.2")
	ts.u16(1)
	ts.u16(2)
	ts.u8(6)
	ts.u8(2)
	ts.u32(100)
	ts.u32(1)
	ts.u32(1)
	syn := ethFrame("a0:36:9f:12:ab:cd", "00:0e:8c:aa:01:01", []uint16{10}, 0x0800,
		ipv4Packet("10.20.1.50", "10.20.1.10", 6, 0, tcpHeader(51000, 502, 0x02, "payload")))
	opt := v9OptionsTemplate(301, []field{{id: 1, length: 4}}, []field{{id: 34, length: 4}, {id: 35, length: 1}})
	return map[string][]byte{
		"netflow5": buildV5(600_000, 1796385600, 0, v5rec{src: "10.20.1.50", dst: "10.20.1.10", sport: 51000, dport: 502, proto: 6, packets: 12, bytes: 1440, last: 590_000}),
		"netflow9": v9Packet(1, 1796385600, 1, v9Template(256, v9IPv4Template...), opt, flowset(301, []byte{0, 0, 0, 0, 0, 0, 0, 64, 1}), flowset(256, ts.b)),
		"ipfix": ipfixMessage(1796385600, 7,
			ipfixTemplate(400, field{id: 8, length: 4}, field{id: 12, length: 4}, field{id: 4, length: 1}, field{id: 1, length: 4}, field{id: 82, length: 0xffff}, field{id: 9, length: 2, enterprise: 9}),
			ipfixOptionsTemplate(401, 1, field{id: 302, length: 4}, field{id: 305, length: 4}, field{id: 306, length: 4}),
			flowset(400, []byte{10, 1, 1, 1, 10, 1, 1, 2, 6, 0, 0, 0, 9, 3, 'e', 't', 'h', 0, 1})),
		"sflow5": sflowDatagram("10.0.0.1",
			sflowSampleSpec{1, sflowFlowSampleBody(256, false, sflowRawRecord(1, 1518, syn))},
			sflowSampleSpec{3, sflowFlowSampleBody(256, true, sflowRawRecord(1, 1518, syn))}),
	}
}

func decodeAny(ts *Templates, b []byte) ([]Record, error) {
	switch Detect(b) {
	case FormatNetFlow5:
		return DecodeNetFlow5(b, nil)
	case FormatNetFlow9:
		return ts.DecodeNetFlow9(exporterA, b, t0, nil)
	case FormatIPFIX:
		return ts.DecodeIPFIX(exporterA, b, t0, nil)
	case FormatSFlow5:
		return DecodeSFlow5(b, nil)
	}
	return nil, ErrUnsupported
}

func TestSamplesDecode(t *testing.T) {
	for name, b := range samples() {
		recs, err := decodeAny(NewTemplates(), b)
		if err != nil || len(recs) == 0 {
			t.Errorf("%s: %d records, %v", name, len(recs), err)
		}
	}
}

func TestTruncatedAndCorruptedDatagrams(t *testing.T) {
	for name, good := range samples() {
		// Every possible truncation.
		for n := 0; n < len(good); n++ {
			ts := NewTemplates()
			recs, _ := decodeAny(ts, good[:n])
			for _, r := range recs {
				if !r.Src.IsValid() || !r.Dst.IsValid() {
					t.Fatalf("%s truncated to %d bytes produced a record without addresses", name, n)
				}
			}
		}
		// Every byte set to 0x00 and to 0xff, one at a time; and every
		// 16-bit length-like field made huge.
		for i := range good {
			for _, v := range []byte{0x00, 0xff, 0x7f, 0x80} {
				b := append([]byte{}, good...)
				b[i] = v
				_, _ = decodeAny(NewTemplates(), b)
				// The same corrupted packet after a good one (templates known).
				ts := NewTemplates()
				_, _ = decodeAny(ts, good)
				_, _ = decodeAny(ts, b)
			}
		}
	}
	// Datagrams that are pure noise of every small size.
	for n := 0; n < 200; n++ {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i*31 + n)
		}
		for _, version := range [][]byte{{0, 5}, {0, 9}, {0, 10}, {0, 0, 0, 5}} {
			copy(b, version)
			_, _ = decodeAny(NewTemplates(), b)
		}
	}
}

func FuzzNetFlow5(f *testing.F) {
	f.Add(samples()["netflow5"])
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = DecodeNetFlow5(b, nil)
	})
}

func FuzzNetFlow9(f *testing.F) {
	f.Add(samples()["netflow9"], samples()["netflow9"])
	f.Fuzz(func(t *testing.T, first, second []byte) {
		ts := NewTemplates()
		_, _ = ts.DecodeNetFlow9(exporterA, first, t0, nil)
		recs, _ := ts.DecodeNetFlow9(exporterA, second, t0, nil)
		checkFuzzRecords(t, ts, recs)
	})
}

func FuzzIPFIX(f *testing.F) {
	f.Add(samples()["ipfix"], samples()["ipfix"])
	f.Fuzz(func(t *testing.T, first, second []byte) {
		ts := NewTemplates()
		_, _ = ts.DecodeIPFIX(exporterA, first, t0, nil)
		recs, _ := ts.DecodeIPFIX(exporterA, second, t0, nil)
		checkFuzzRecords(t, ts, recs)
	})
}

func FuzzSFlow5(f *testing.F) {
	f.Add(samples()["sflow5"])
	f.Fuzz(func(t *testing.T, b []byte) {
		recs, _ := DecodeSFlow5(b, nil)
		checkFuzzRecords(t, NewTemplates(), recs)
	})
}

// checkFuzzRecords asserts what must hold for any input: bounded output,
// usable records, bounded template state, and an aggregator that copes.
func checkFuzzRecords(t *testing.T, ts *Templates, recs []Record) {
	t.Helper()
	if len(recs) > 70000 {
		t.Fatalf("%d records from one datagram", len(recs))
	}
	agg := NewAggregator(AggConfig{MaxConversations: 8})
	for i := range recs {
		if !recs[i].Src.IsValid() || !recs[i].Dst.IsValid() {
			t.Fatal("record without addresses")
		}
		agg.Add(&recs[i], t0)
	}
	if s := ts.Stats(); s.Scopes > maxScopes {
		t.Fatalf("scopes = %d", s.Scopes)
	}
	for _, sc := range ts.scopes {
		if len(sc.templates) > maxTemplatesPerScope || len(sc.samplers) > maxSamplersPerScope+1 {
			t.Fatal("template state exceeded its bounds")
		}
	}
	if agg.Live() > 8 {
		t.Fatalf("aggregator holds %d conversations, cap 8", agg.Live())
	}
}
