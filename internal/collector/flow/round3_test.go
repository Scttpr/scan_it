package flow

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
)

func drain(t *testing.T, a *Aggregator, now time.Time, force bool) []*scanitv1.Observation {
	t.Helper()
	var out []*scanitv1.Observation
	err := a.Flush(context.Background(), now, force, adapter.SinkFunc(func(_ context.Context, o *scanitv1.Observation) error {
		out = append(out, o)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func tcpRec(src, dst string, sp, dp uint16) Record {
	return Record{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), SrcPort: sp, DstPort: dp, Proto: protoTCP, Bytes: 100, Packets: 1}
}

func TestPortGuessIsNotDecodedAndSamplingIsFlagged(t *testing.T) {
	a := NewAggregator(AggConfig{})
	now := time.Unix(1793606400, 0)
	r := tcpRec("10.0.0.1", "10.0.0.2", 50000, 502)
	a.Add(&r, now)
	s := tcpRec("10.0.0.3", "10.0.0.2", 50001, 502)
	s.Sampled = true
	a.Add(&s, now)
	obs := drain(t, a, now, true)
	if len(obs) != 2 {
		t.Fatalf("observations = %d", len(obs))
	}
	for _, o := range obs {
		c := o.GetConversation()
		if o.GetSource() != scanitv1.Source_SOURCE_FLOW || c.GetAppProto() != "modbus" || c.GetAppProtoDecoded() {
			t.Errorf("a port-table guess must not be marked decoded: %v", o)
		}
		if want := c.GetSrc().GetIdentifiers()[0].GetValue() == "10.0.0.3"; c.GetSampled() != want {
			t.Errorf("sampled = %v for %v", c.GetSampled(), c.GetSrc())
		}
	}
}

func TestDecodersFlagSampling(t *testing.T) {
	// NetFlow v5 with a sampling interval of 100 in the header.
	b := make([]byte, nf5HeaderLen+nf5RecordLen)
	b[1] = 5
	b[3] = 1
	b[22], b[23] = 0x40, 100 // mode 1, interval 100
	copy(b[nf5HeaderLen:], []byte{10, 0, 0, 1, 10, 0, 0, 2})
	b[nf5HeaderLen+19] = 1  // packets
	b[nf5HeaderLen+23] = 60 // bytes
	b[nf5HeaderLen+38] = protoUDP
	recs, err := DecodeNetFlow5(b, nil)
	if err != nil || len(recs) != 1 || !recs[0].Sampled || recs[0].Bytes != 6000 {
		t.Fatalf("netflow5: %v %+v", err, recs)
	}
	b[22], b[23] = 0, 0
	recs, _ = DecodeNetFlow5(b, nil)
	if recs[0].Sampled {
		t.Error("unsampled export flagged as sampled")
	}
}

func TestOrientedRecordKeepsDirectionAndProtocol(t *testing.T) {
	a := NewAggregator(AggConfig{Source: scanitv1.Source_SOURCE_ZEEK})
	now := time.Unix(1793606400, 0)
	// High ports both ways would fool the heuristics; a sensor knows.
	r := tcpRec("10.0.0.9", "10.0.0.8", 1024, 40000)
	r.Oriented, r.RevBytes, r.RevPackets, r.AppProto, r.AppDecoded, r.Domain = true, 900, 3, "s7comm", true, "plc.example"
	a.Add(&r, now)
	c := drain(t, a, now, true)[0]
	cv := c.GetConversation()
	if c.GetSource() != scanitv1.Source_SOURCE_ZEEK || cv.GetSrc().GetIdentifiers()[0].GetValue() != "10.0.0.9" || cv.GetDstPort() != 40000 {
		t.Errorf("orientation lost: %v", c)
	}
	if cv.GetBytesOut() != 100 || cv.GetBytesIn() != 900 || cv.GetPackets() != 4 || !cv.GetAppProtoDecoded() ||
		cv.GetAppProto() != "s7comm" || cv.GetDstDomain() != "plc.example" {
		t.Errorf("conversation = %v", cv)
	}
}

func TestRecordTimeSkew(t *testing.T) {
	now := time.Unix(1793606400+30, 0) // 30 s into a minute
	a := NewAggregator(AggConfig{RecordTimeSkew: 2 * time.Minute})
	inWindow := tcpRec("10.0.0.1", "10.0.0.2", 50000, 80)
	inWindow.End = now.Add(-90 * time.Second) // the previous minute
	tooOld := tcpRec("10.0.0.1", "10.0.0.3", 50000, 80)
	tooOld.End = now.Add(-10 * time.Minute)
	future := tcpRec("10.0.0.1", "10.0.0.4", 50000, 80)
	future.End = now.Add(time.Hour)
	for _, r := range []*Record{&inWindow, &tooOld, &future} {
		a.Add(r, now)
	}
	// The minute of the in-window record is held open for the skew.
	if got := drain(t, a, now.Add(30*time.Second), false); len(got) != 0 {
		t.Errorf("flushed %d conversations before the skew elapsed", len(got))
	}
	obs := drain(t, a, now, true)
	starts := map[string]int64{}
	for _, o := range obs {
		c := o.GetConversation()
		starts[c.GetDst().GetIdentifiers()[0].GetValue()] = c.GetBucketStart().AsTime().Unix()
	}
	if starts["10.0.0.2"] != 1793606400-60 {
		t.Errorf("in-window record bucket = %d, want its own minute", starts["10.0.0.2"])
	}
	if starts["10.0.0.3"] != 1793606400 || starts["10.0.0.4"] != 1793606400 {
		t.Errorf("insane times must fall back to arrival: %v", starts)
	}
}

func TestExporterSubnets(t *testing.T) {
	e1, e2 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	a := NewAggregator(AggConfig{
		LocalSubnets:    []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		ExporterSubnets: map[netip.Addr][]netip.Prefix{e1: {netip.MustParsePrefix("10.1.0.0/24")}},
	})
	now := time.Unix(1793606400, 0)
	mk := func(src string, exp netip.Addr) Record {
		r := tcpRec(src, "198.51.100.7", 50000, 443)
		r.Exporter, r.HasMAC = exp, true
		r.SrcMAC = [6]byte{0x02, 0, 0, 0, 0, 1}
		r.DstMAC = [6]byte{0x02, 0, 0, 0, 0, 2}
		return r
	}
	r1 := mk("10.1.0.5", e1) // inside exporter 1's own subnet
	r2 := mk("10.2.0.5", e1) // in the global list but not exporter 1's
	r3 := mk("10.2.0.6", e2) // exporter 2 uses the global list
	for _, r := range []*Record{&r1, &r2, &r3} {
		a.Add(r, now)
	}
	macs := map[string]bool{}
	for _, o := range drain(t, a, now, true) {
		src := o.GetConversation().GetSrc()
		macs[src.GetIdentifiers()[0].GetValue()] = len(src.GetIdentifiers()) == 2
		if len(o.GetConversation().GetDst().GetIdentifiers()) != 1 {
			t.Error("a MAC attached to a remote address")
		}
	}
	if !macs["10.1.0.5"] || macs["10.2.0.5"] || !macs["10.2.0.6"] {
		t.Errorf("MAC attached = %v", macs)
	}
}

// F-24: a flood of scopes and templates from one forgeable exporter address
// recycles that address's own scopes; another exporter keeps working and the
// caches stay within their byte bound, even when many addresses are forged.
func TestTemplateFloodIsBounded(t *testing.T) {
	ts := NewTemplates()
	big := make([]field, 0, maxTemplateFields)
	for i := 0; i < maxTemplateFields; i++ {
		big = append(big, field{id: uint16(100 + i), length: 1})
	}
	flood := func(exp netip.Addr, domain uint32, at time.Time) {
		sets := make([][]byte, 0, 50)
		for id := 0; id < 50; id++ {
			sets = append(sets, v9Template(uint16(256+id+int(domain%200)), big...))
		}
		_, _ = ts.DecodeNetFlow9(exp, v9Packet(1, 1, domain, sets...), at, nil)
	}
	// A legitimate exporter first.
	b := netip.MustParseAddr("10.9.9.9")
	if _, err := ts.DecodeNetFlow9(b, v9Packet(1, 1, 1, v9Template(256, v9IPv4Template...)), t0, nil); err != nil {
		t.Fatal(err)
	}
	// 5,120 datagrams from one address in one second, each a new domain.
	for i := 0; i < 5120; i++ {
		flood(exporterA, uint32(i), t0.Add(time.Duration(i)*time.Microsecond))
	}
	s := ts.Stats()
	if ts.perExporter[exporterA] > maxScopesPerExporter || s.Scopes > maxScopesPerExporter+1 || s.Bytes > maxTemplateBytes {
		t.Fatalf("after a one-address flood: scopes %d (A: %d), bytes %d", s.Scopes, ts.perExporter[exporterA], s.Bytes)
	}
	// The legitimate exporter's template survived and its data decodes.
	data := v9Packet(2, 1796385600, 1, flowset(256, v9IPv4Record("10.1.1.1", "10.2.2.2", 1000, 80, 6, 0x18, 100, 1, 1)))
	recs, err := ts.DecodeNetFlow9(b, data, t0.Add(time.Second), nil)
	if err != nil || len(recs) != 1 {
		t.Fatalf("legitimate exporter after the flood: %v %d records", err, len(recs))
	}
	// Forged addresses by the thousand: still bounded, and a new exporter
	// is accepted (least recently used scopes are evicted, never refused).
	for i := 0; i < 2048; i++ {
		exp := netip.AddrFrom4([4]byte{10, 50, byte(i >> 8), byte(i)})
		flood(exp, 1, t0.Add(2*time.Second+time.Duration(i)*time.Microsecond))
		if got := ts.Stats().Bytes; got > maxTemplateBytes {
			t.Fatalf("bytes %d over the cap after %d forged exporters", got, i)
		}
	}
	c := netip.MustParseAddr("10.8.8.8")
	if _, err := ts.DecodeNetFlow9(c, v9Packet(1, 1, 1, v9Template(256, v9IPv4Template...)), t0.Add(3*time.Second), nil); err != nil {
		t.Fatalf("new exporter refused: %v", err)
	}
	recs, err = ts.DecodeNetFlow9(c, data, t0.Add(3*time.Second), nil)
	if err != nil || len(recs) != 1 {
		t.Errorf("new exporter after the flood: %v %d records", err, len(recs))
	}
	if s := ts.Stats(); s.Scopes > maxScopes || s.ScopesEvicted == 0 {
		t.Errorf("stats %+v", s)
	}
	// The byte accounting matches a recount.
	n := 0
	for _, sc := range ts.scopes {
		m := scopeOverhead + samplerBytes*len(sc.samplers)
		for _, tpl := range sc.templates {
			m += templateBytes(tpl)
		}
		if m != sc.bytes {
			t.Fatalf("scope bytes %d, recount %d", sc.bytes, m)
		}
		n += m
	}
	if n != ts.Stats().Bytes {
		t.Errorf("total bytes %d, recount %d", ts.Stats().Bytes, n)
	}
	// And the real heap agrees with the estimate (before the fix: 405 MiB).
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("template caches: estimated %.1f MiB, heap in use %.1f MiB", float64(n)/(1<<20), float64(ms.HeapInuse)/(1<<20))
	if ms.HeapInuse > 64<<20 {
		t.Errorf("heap in use %d MiB", ms.HeapInuse>>20)
	}
	runtime.KeepAlive(ts)
}

// Counters saturate instead of wrapping: when scaled by a sampling rate,
// when a record repeats a counter, and when conversations are summed.
func TestCountersSaturate(t *testing.T) {
	if satMul(1<<40, 1<<30) != ^uint64(0) || satAdd(^uint64(0)-1, 5) != ^uint64(0) || satMul(3, 5) != 15 {
		t.Fatal("satMul/satAdd")
	}
	// NetFlow v9: an 8-byte octet counter near the maximum, given twice
	// (octets and total octets), with a sampling rate of 1000.
	ts := NewTemplates()
	ts.DefaultSampling = 1000
	tpl := v9Template(256, field{id: 8, length: 4}, field{id: 12, length: 4}, field{id: 4, length: 1},
		field{id: 1, length: 8}, field{id: 85, length: 8}, field{id: 2, length: 8})
	w := &wbuf{}
	w.ip("10.0.0.1")
	w.ip("10.0.0.2")
	w.u8(17)
	w.u64(^uint64(0) / 2)
	w.u64(^uint64(0) / 2)
	w.u64(1 << 62)
	recs, err := ts.DecodeNetFlow9(exporterA, v9Packet(1, 1796385600, 1, tpl, flowset(256, w.b)), t0, nil)
	if err != nil || len(recs) != 1 {
		t.Fatalf("%v %d", err, len(recs))
	}
	if recs[0].Bytes != ^uint64(0) || recs[0].Packets != ^uint64(0) || !recs[0].Sampled {
		t.Errorf("bytes %d packets %d sampled %v: must saturate", recs[0].Bytes, recs[0].Packets, recs[0].Sampled)
	}
	// Summed in a conversation: still saturated, never wrapped.
	a := NewAggregator(AggConfig{})
	r := recs[0]
	a.Add(&r, t0)
	a.Add(&r, t0)
	c := drain(t, a, t0, true)[0].GetConversation()
	if c.GetBytesOut()+c.GetBytesIn() < c.GetBytesOut() && c.GetBytesOut() != ^uint64(0) {
		t.Errorf("wrapped: %d %d", c.GetBytesOut(), c.GetBytesIn())
	}
	if c.GetBytesOut() != ^uint64(0) && c.GetBytesIn() != ^uint64(0) || c.GetPackets() != ^uint64(0) {
		t.Errorf("conversation counters %d/%d/%d must saturate", c.GetBytesOut(), c.GetBytesIn(), c.GetPackets())
	}
}

// A flows CSV is bounded: a line longer than allowed stops the import with
// an error instead of being buffered whole, and rows read before it are
// still delivered.
func TestFlowsCSVLineBound(t *testing.T) {
	doc := "sa,da,pr,sp,dp,ibyt,ipkt,te\n10.0.0.1,10.0.0.2,tcp,40000,80,100,1,2026-12-04 12:00:00\n" +
		"10.0.0.3,10.0.0.4,tcp,40001," + strings.Repeat("9", maxFlowLine+10) + "\n"
	var got int
	_, err := ImportCSV(context.Background(), strings.NewReader(doc), AggConfig{}, t0.Add(time.Hour), adapter.SinkFunc(func(context.Context, *scanitv1.Observation) error {
		got++
		return nil
	}))
	if !errors.Is(err, adapter.ErrLineTooLong) || got != 1 {
		t.Errorf("err %v, %d conversations delivered", err, got)
	}
}

// Round 5: the internal end is reported in src, with inbound set when the
// external end initiated; evidence strength; presence-only edges.
func TestInboundEvidencePresence(t *testing.T) {
	a := NewAggregator(AggConfig{})
	now := time.Unix(1793606400, 0)
	in := tcpRec("198.51.100.7", "10.0.0.5", 50000, 3389)
	in.Oriented, in.RevBytes, in.SrcProcess, in.DstProcess, in.Domain = true, 900, "", "TermService", "host.example"
	in.RemoteTool, in.RemoteEvidence = "anydesk", scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PORT
	a.Add(&in, now)
	in2 := in
	in2.RemoteTool, in2.RemoteEvidence, in2.Continuation = "openvpn", scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_LOG, true
	a.Add(&in2, now)
	out := tcpRec("10.0.0.5", "203.0.113.9", 40000, 443)
	out.Oriented, out.PresenceOnly, out.Bytes = true, true, 0
	a.Add(&out, now)
	both := tcpRec("192.0.2.1", "198.51.100.8", 40001, 22) // two public ends: unchanged
	both.Oriented = true
	a.Add(&both, now)
	got := map[uint32]*scanitv1.ConversationSighting{}
	for _, o := range drain(t, a, now, true) {
		got[o.GetConversation().GetDstPort()] = o.GetConversation()
	}
	c := got[3389]
	if !c.GetInbound() || c.GetSrc().GetIdentifiers()[0].GetValue() != "10.0.0.5" || c.GetDst().GetIdentifiers()[0].GetValue() != "198.51.100.7" ||
		c.GetBytesOut() != 1800 || c.GetBytesIn() != 200 || c.GetSrcProcess() != "TermService" || c.GetDstDomain() != "" {
		t.Errorf("inbound = %v", c)
	}
	if c.GetRemoteAccessTool() != "openvpn" || c.GetRemoteAccessEvidence() != scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_LOG {
		t.Errorf("the stronger evidence must win: %v", c)
	}
	if o := got[443]; o.GetInbound() || !o.GetPresenceOnly() || o.GetSampled() {
		t.Errorf("outbound presence-only = %v", o)
	}
	if b := got[22]; b.GetInbound() || b.GetSrc().GetIdentifiers()[0].GetValue() != "192.0.2.1" {
		t.Errorf("two public ends must keep their order: %v", b)
	}
}

// Clock jumps with an injected clock: back an hour, the open buckets are
// emitted at once and never in the future of the new clock; forward an
// hour, buckets close normally and new records land at the new time.
func TestClockJumps(t *testing.T) {
	a := NewAggregator(AggConfig{})
	t0 := time.Date(2026, 12, 5, 12, 0, 30, 0, time.UTC)
	r := tcpRec("10.0.0.1", "10.0.0.2", 40000, 80)
	a.Add(&r, t0)
	back := t0.Add(-time.Hour)
	r2 := tcpRec("10.0.0.1", "10.0.0.3", 40000, 80)
	a.Add(&r2, back)
	obs := drain(t, a, back.Add(5*time.Second), false)
	if len(obs) != 1 {
		t.Fatalf("after the clock went back: %d conversations emitted, want the one of the minute ahead", len(obs))
	}
	if b := obs[0].GetConversation().GetBucketStart().AsTime(); b.After(back) {
		t.Errorf("bucket %v lies in the future of the clock %v", b, back)
	}
	if a.Stats().ClockBack != 1 {
		t.Errorf("clock-back count %d", a.Stats().ClockBack)
	}
	// The bucket of the record made after the jump closes normally.
	obs = drain(t, a, back.Add(2*time.Minute), false)
	if len(obs) != 1 || obs[0].GetConversation().GetBucketStart().AsTime().After(back) {
		t.Errorf("after the jump: %v", obs)
	}
	// Forward an hour.
	a2 := NewAggregator(AggConfig{})
	a2.Add(&r, t0)
	fwd := t0.Add(time.Hour)
	a2.Add(&r2, fwd)
	obs = drain(t, a2, fwd, false)
	if len(obs) != 1 || !obs[0].GetConversation().GetBucketStart().AsTime().Before(fwd) {
		t.Errorf("forward jump: %v", obs)
	}
}
