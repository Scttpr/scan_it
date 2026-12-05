package flow

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
)

type convSink struct {
	t   testing.TB
	now time.Time
	obs []*scanitv1.Observation
}

// Emit applies the same hygiene as the push path, so the tests see what the
// server would receive.
func (s *convSink) Emit(_ context.Context, o *scanitv1.Observation) error {
	if !hygiene.Sanitize(o, s.now) {
		s.t.Errorf("hygiene refused %v", o)
		return nil
	}
	if _, err := proto.Marshal(o); err != nil {
		s.t.Error(err)
	}
	s.obs = append(s.obs, o)
	return nil
}

func ids(e *scanitv1.Endpoint) string {
	var parts []string
	for _, i := range e.GetIdentifiers() {
		parts = append(parts, i.GetValue())
	}
	return strings.Join(parts, "/")
}

// line renders a conversation: "src -> dst tcp/502 modbus out=.. in=.. pkts=.. flows=.. @bucket".
func line(o *scanitv1.Observation) string {
	c := o.GetConversation()
	tr := strings.ToLower(strings.TrimPrefix(c.GetTransport().String(), "TRANSPORT_"))
	return fmt.Sprintf("%s -> %s %s/%d %s out=%d in=%d pkts=%d flows=%d @%s",
		ids(c.GetSrc()), ids(c.GetDst()), tr, c.GetDstPort(), c.GetAppProto(),
		c.GetBytesOut(), c.GetBytesIn(), c.GetPackets(), c.GetFlows(), c.GetBucketStart().AsTime().UTC().Format("15:04:05"))
}

func lines(obs []*scanitv1.Observation) string {
	out := make([]string, len(obs))
	for i, o := range obs {
		out[i] = line(o)
	}
	return strings.Join(out, "\n")
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func rec(src string, sport uint16, dst string, dport uint16, proto uint8, bytes, packets uint64) Record {
	return Record{Src: ip(src), Dst: ip(dst), SrcPort: sport, DstPort: dport, Proto: proto, Bytes: bytes, Packets: packets}
}

func flushAll(t testing.TB, a *Aggregator, now time.Time) []*scanitv1.Observation {
	t.Helper()
	s := &convSink{t: t, now: now.Add(2 * time.Minute)}
	if err := a.Flush(context.Background(), now, true, s); err != nil {
		t.Fatal(err)
	}
	return s.obs
}

func TestBidirectionalPairBecomesOneConversation(t *testing.T) {
	a := NewAggregator(AggConfig{})
	// The two unidirectional records of one Modbus conversation, plus a
	// second connection from another ephemeral port, in the same minute.
	for _, r := range []Record{
		rec("10.20.1.50", 51000, "10.20.1.10", 502, 6, 7200, 120),
		rec("10.20.1.10", 502, "10.20.1.50", 51000, 6, 9440, 118),
		rec("10.20.1.50", 51001, "10.20.1.10", 502, 6, 600, 10),
	} {
		a.Add(&r, t0)
	}
	obs := flushAll(t, a, t0)
	if got, want := lines(obs), "10.20.1.50 -> 10.20.1.10 tcp/502 modbus out=7800 in=9440 pkts=248 flows=3 @12:00:00"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	o := obs[0]
	c := o.GetConversation()
	if o.GetSource() != scanitv1.Source_SOURCE_FLOW || c.GetBucketSeconds() != 60 || !o.GetObservedAt().AsTime().Equal(c.GetBucketStart().AsTime().Add(time.Minute)) {
		t.Errorf("observation = %v", o)
	}
}

func TestOrientation(t *testing.T) {
	const syn, synAck, ack = 0x02, 0x12, 0x10
	flagged := func(r Record, flags uint8, perPacket bool) Record {
		r.TCPFlags, r.HasFlags, r.PerPacket = flags, true, perPacket
		return r
	}
	icmp := func(src, dst string, proto, typ uint8) Record {
		r := rec(src, 0, dst, 0, proto, 84, 1)
		r.ICMPType, r.HasICMP = typ, true
		return r
	}
	tests := []struct {
		name string
		recs []Record
		want string // "initiator -> responder transport/port app"
	}{
		{"known OT port beats ephemeral", []Record{rec("10.1.1.5", 49999, "10.1.1.9", 44818, 6, 1, 1)}, "10.1.1.5 -> 10.1.1.9 tcp/44818 ethernet-ip"},
		{"reply seen first", []Record{rec("10.1.1.9", 44818, "10.1.1.5", 49999, 6, 1, 1)}, "10.1.1.5 -> 10.1.1.9 tcp/44818 ethernet-ip"},
		{"system port beats registered", []Record{rec("10.1.1.9", 999, "10.1.1.5", 8000, 6, 1, 1)}, "10.1.1.5 -> 10.1.1.9 tcp/999 "},
		{"registered beats ephemeral", []Record{rec("10.1.1.5", 50000, "10.1.1.9", 8000, 6, 1, 1)}, "10.1.1.5 -> 10.1.1.9 tcp/8000 "},
		{"known high port beats unknown system port", []Record{rec("10.1.1.5", 900, "10.1.1.9", 20000, 6, 1, 1)}, "10.1.1.5 -> 10.1.1.9 tcp/20000 dnp3"},
		{"same class: lower port is the service", []Record{rec("10.1.1.5", 40002, "10.1.1.9", 40001, 6, 1, 1)}, "10.1.1.5 -> 10.1.1.9 tcp/40001 "},
		{"same class, reply first", []Record{rec("10.1.1.9", 40001, "10.1.1.5", 40002, 6, 1, 1)}, "10.1.1.5 -> 10.1.1.9 tcp/40001 "},
		{"equal ports: lower address initiates", []Record{rec("10.1.1.9", 123, "10.1.1.5", 123, 17, 1, 1)}, "10.1.1.5 -> 10.1.1.9 udp/123 ntp"},
		{"equal ports, other direction, same key", []Record{rec("10.1.1.5", 123, "10.1.1.9", 123, 17, 1, 1)}, "10.1.1.5 -> 10.1.1.9 udp/123 ntp"},
		{"udp service", []Record{rec("10.1.1.9", 161, "10.1.1.5", 51234, 17, 1, 1)}, "10.1.1.5 -> 10.1.1.9 udp/161 snmp"},
		{"bacnet on both sides", []Record{rec("10.1.1.9", 47808, "10.1.1.5", 47808, 17, 1, 1)}, "10.1.1.5 -> 10.1.1.9 udp/47808 bacnet"},

		// TCP flags.
		{
			"SYN without ACK marks the initiator, even against the port heuristic",
			[]Record{flagged(rec("10.1.1.9", 502, "10.1.1.5", 51000, 6, 1, 1), syn, false)},
			"10.1.1.9 -> 10.1.1.5 tcp/51000 ",
		},
		{"later records of that 5-tuple keep the proven orientation", []Record{
			flagged(rec("10.1.1.9", 502, "10.1.1.5", 51000, 6, 1, 1), syn, false),
			flagged(rec("10.1.1.5", 51000, "10.1.1.9", 502, 6, 1, 1), ack, false),
			rec("10.1.1.9", 502, "10.1.1.5", 51000, 6, 1, 1),
		}, "10.1.1.9 -> 10.1.1.5 tcp/51000 "},
		{
			"cumulative SYN+ACK on a flow record proves nothing: ports decide",
			[]Record{flagged(rec("10.1.1.5", 51000, "10.1.1.9", 502, 6, 1, 1), synAck|0x09, false)},
			"10.1.1.5 -> 10.1.1.9 tcp/502 modbus",
		},
		{
			"SYN+ACK on a single sampled packet comes from the responder",
			[]Record{flagged(rec("10.1.1.9", 40001, "10.1.1.5", 40002, 6, 1, 1), synAck, true)},
			"10.1.1.5 -> 10.1.1.9 tcp/40001 ",
		},
		{
			"sampled SYN+ACK overrides the port heuristic",
			[]Record{flagged(rec("10.1.1.9", 51000, "10.1.1.5", 502, 6, 1, 1), synAck, true)},
			"10.1.1.5 -> 10.1.1.9 tcp/51000 ",
		},
		{"a proven listener orients other clients", []Record{
			flagged(rec("10.1.1.5", 40002, "10.1.1.9", 45000, 6, 1, 1), syn, false),
			rec("10.1.1.9", 45000, "10.1.1.5", 41000, 6, 1, 1), // another connection, reply side, no flags
		}, "10.1.1.5 -> 10.1.1.9 tcp/45000 "},

		// ICMP and other protocols.
		{"echo request", []Record{icmp("10.1.1.9", "10.1.1.5", 1, 8)}, "10.1.1.9 -> 10.1.1.5 icmp/0 icmp"},
		{"echo reply", []Record{icmp("10.1.1.5", "10.1.1.9", 1, 0)}, "10.1.1.9 -> 10.1.1.5 icmp/0 icmp"},
		{"request and reply merge", []Record{icmp("10.1.1.9", "10.1.1.5", 1, 8), icmp("10.1.1.5", "10.1.1.9", 1, 0)}, "10.1.1.9 -> 10.1.1.5 icmp/0 icmp"},
		{"icmpv6 echo", []Record{icmp("2001:db8::9", "2001:db8::5", 58, 128), icmp("2001:db8::5", "2001:db8::9", 58, 129)}, "2001:db8::9 -> 2001:db8::5 icmp/0 icmpv6"},
		{"other icmp: address order", []Record{icmp("10.1.1.9", "10.1.1.5", 1, 3)}, "10.1.1.5 -> 10.1.1.9 icmp/0 icmp"},
		{"icmp without type", []Record{rec("10.1.1.9", 0, "10.1.1.5", 0, 1, 1, 1)}, "10.1.1.5 -> 10.1.1.9 icmp/0 icmp"},
		{"gre both ways is one conversation", []Record{rec("10.1.1.9", 0, "10.1.1.5", 0, 47, 1, 1), rec("10.1.1.5", 0, "10.1.1.9", 0, 47, 1, 1)}, "10.1.1.5 -> 10.1.1.9 other/0 gre"},
		{"unknown protocol is named by number", []Record{rec("10.1.1.5", 0, "10.1.1.9", 0, 200, 1, 1)}, "10.1.1.5 -> 10.1.1.9 other/0 ip-proto-200"},
		{"ipv6 tcp", []Record{rec("2001:db8::1", 4840, "2001:db8::2", 50000, 6, 1, 1)}, "2001:db8::2 -> 2001:db8::1 tcp/4840 opc-ua"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := NewAggregator(AggConfig{})
			for i := range tt.recs {
				a.Add(&tt.recs[i], t0)
			}
			obs := flushAll(t, a, t0)
			if len(obs) != 1 {
				t.Fatalf("%d conversations:\n%s", len(obs), lines(obs))
			}
			c := obs[0].GetConversation()
			tr := strings.ToLower(strings.TrimPrefix(c.GetTransport().String(), "TRANSPORT_"))
			got := fmt.Sprintf("%s -> %s %s/%d %s", ids(c.GetSrc()), ids(c.GetDst()), tr, c.GetDstPort(), c.GetAppProto())
			if got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
			if c.GetFlows() != uint64(len(tt.recs)) {
				t.Errorf("flows = %d, want %d", c.GetFlows(), len(tt.recs))
			}
		})
	}
}

func TestEphemeralPortsNeverInKey(t *testing.T) {
	a := NewAggregator(AggConfig{})
	// 500 connections from 500 ephemeral ports to one service.
	for p := uint16(0); p < 500; p++ {
		out := rec("10.1.1.5", 49152+p, "10.1.1.9", 502, 6, 100, 1)
		in := rec("10.1.1.9", 502, "10.1.1.5", 49152+p, 6, 50, 1)
		a.Add(&out, t0)
		a.Add(&in, t0)
	}
	if a.Live() != 1 {
		t.Fatalf("live conversations = %d, want 1", a.Live())
	}
	if got, want := lines(flushAll(t, a, t0)), "10.1.1.5 -> 10.1.1.9 tcp/502 modbus out=50000 in=25000 pkts=1000 flows=1000 @12:00:00"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestBuckets(t *testing.T) {
	a := NewAggregator(AggConfig{})
	at := func(s string) time.Time {
		tm, _ := time.Parse("15:04:05", s)
		return time.Date(2026, 12, 4, tm.Hour(), tm.Minute(), tm.Second(), 0, time.UTC)
	}
	for _, x := range []struct {
		when  string
		bytes uint64
	}{{"12:00:00", 1}, {"12:00:59", 2}, {"12:01:00", 4}, {"12:02:30", 8}} {
		r := rec("10.1.1.5", 50000, "10.1.1.9", 502, 6, x.bytes, 1)
		a.Add(&r, at(x.when))
	}
	// At 12:02:10 the first two minutes are closed, the third is not.
	s := &convSink{t: t, now: at("12:05:00")}
	if err := a.Flush(context.Background(), at("12:02:10"), false, s); err != nil {
		t.Fatal(err)
	}
	want := "10.1.1.5 -> 10.1.1.9 tcp/502 modbus out=3 in=0 pkts=2 flows=2 @12:00:00\n" +
		"10.1.1.5 -> 10.1.1.9 tcp/502 modbus out=4 in=0 pkts=1 flows=1 @12:01:00"
	if got := lines(s.obs); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	// Flushing again emits nothing twice.
	if err := a.Flush(context.Background(), at("12:02:20"), false, s); err != nil || len(s.obs) != 2 {
		t.Errorf("second flush: %d observations", len(s.obs))
	}
	if err := a.Flush(context.Background(), at("12:03:00"), false, s); err != nil || len(s.obs) != 3 {
		t.Errorf("third flush: %d observations", len(s.obs))
	}
	if a.Live() != 0 {
		t.Errorf("live = %d", a.Live())
	}
	if st := a.Stats(); st.Records != 4 || st.Emitted != 3 {
		t.Errorf("stats = %+v", st)
	}
}

func TestNoiseAndInvalid(t *testing.T) {
	noise := []Record{
		rec("10.1.1.5", 5353, "224.0.0.251", 5353, 17, 100, 1), // mDNS
		rec("10.1.1.5", 68, "255.255.255.255", 67, 17, 300, 1), // DHCP broadcast
		rec("fe80::1", 5353, "ff02::fb", 5353, 17, 100, 1),     // IPv6 multicast
	}
	invalid := []Record{
		rec("0.0.0.0", 68, "10.1.1.1", 67, 17, 300, 1),
		rec("127.0.0.1", 1, "127.0.0.1", 2, 6, 1, 1),
		rec("224.0.0.5", 0, "10.1.1.1", 0, 89, 1, 1), // multicast source
		{Src: ip("10.1.1.1"), Dst: ip("2001:db8::1"), Proto: 6},
		{Proto: 6},
	}
	a := NewAggregator(AggConfig{})
	for i := range noise {
		a.Add(&noise[i], t0)
	}
	for i := range invalid {
		a.Add(&invalid[i], t0)
	}
	if st := a.Stats(); st.DroppedNoise != 3 || st.DroppedInvalid != 5 || st.Records != 0 || a.Live() != 0 {
		t.Errorf("stats = %+v live = %d", st, a.Live())
	}

	// With the switch, multicast and broadcast conversations are kept and
	// survive hygiene; the invalid ones still go.
	a = NewAggregator(AggConfig{KeepMulticast: true})
	for i := range noise {
		a.Add(&noise[i], t0)
	}
	for i := range invalid {
		a.Add(&invalid[i], t0)
	}
	want := "10.1.1.5 -> 255.255.255.255 udp/67 dhcp out=300 in=0 pkts=1 flows=1 @12:00:00\n" +
		"10.1.1.5 -> 224.0.0.251 udp/5353 mdns out=100 in=0 pkts=1 flows=1 @12:00:00\n" +
		"fe80::1 -> ff02::fb udp/5353 mdns out=100 in=0 pkts=1 flows=1 @12:00:00"
	if got := lines(flushAll(t, a, t0)); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestMACOnlyOnLocalSegment(t *testing.T) {
	plc, gw := [6]byte{0x00, 0x0e, 0x8c, 0xaa, 0x01, 0x01}, [6]byte{0xa0, 0x36, 0x9f, 0x12, 0xab, 0xcd}
	// A local PLC talks to a remote historian through the gateway: the
	// frame carries the PLC's MAC and the gateway's MAC.
	out := rec("10.20.1.50", 51000, "192.0.2.10", 443, 6, 100, 1)
	out.SrcMAC, out.DstMAC, out.HasMAC = plc, gw, true
	in := rec("192.0.2.10", 443, "10.20.1.50", 51000, 6, 100, 1)
	in.SrcMAC, in.DstMAC, in.HasMAC = gw, plc, true

	for name, tc := range map[string]struct {
		subnets []netip.Prefix
		recs    []Record
		want    string
	}{
		"no local subnets configured: never a MAC": {nil, []Record{out, in}, "10.20.1.50 -> 192.0.2.10"},
		"local source gets its MAC, the remote end never the gateway's": {
			[]netip.Prefix{netip.MustParsePrefix("10.20.1.0/24")}, []Record{out, in}, "10.20.1.50/00:0e:8c:aa:01:01 -> 192.0.2.10",
		},
		"reply first": {
			[]netip.Prefix{netip.MustParsePrefix("10.20.1.0/24")}, []Record{in}, "10.20.1.50/00:0e:8c:aa:01:01 -> 192.0.2.10",
		},
		"both ends local": {
			[]netip.Prefix{netip.MustParsePrefix("10.20.1.0/24"), netip.MustParsePrefix("192.0.2.0/24")},
			[]Record{out},
			"10.20.1.50/00:0e:8c:aa:01:01 -> 192.0.2.10/a0:36:9f:12:ab:cd",
		},
	} {
		a := NewAggregator(AggConfig{LocalSubnets: tc.subnets})
		for i := range tc.recs {
			a.Add(&tc.recs[i], t0)
		}
		c := flushAll(t, a, t0)[0].GetConversation()
		if got := ids(c.GetSrc()) + " -> " + ids(c.GetDst()); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
	// A broadcast or zero MAC is never attached.
	bad := rec("10.20.1.50", 51000, "10.20.1.10", 502, 6, 1, 1)
	bad.SrcMAC, bad.DstMAC, bad.HasMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, [6]byte{}, true
	a := NewAggregator(AggConfig{LocalSubnets: []netip.Prefix{netip.MustParsePrefix("10.20.1.0/24")}})
	a.Add(&bad, t0)
	if c := flushAll(t, a, t0)[0].GetConversation(); ids(c.GetSrc())+" "+ids(c.GetDst()) != "10.20.1.50 10.20.1.10" {
		t.Errorf("bad MAC attached: %v", c)
	}
}

func TestCapKeepsHeavyTalkers(t *testing.T) {
	var logs bytes.Buffer
	a := NewAggregator(AggConfig{MaxConversations: 100, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	// Ten heavy conversations first, then 5000 small ones.
	var totalBytes uint64
	for i := 0; i < 10; i++ {
		r := rec("10.1.0.1", 50000, fmt.Sprintf("10.2.0.%d", i+1), 502, 6, 1_000_000, 1000)
		a.Add(&r, t0)
		totalBytes += r.Bytes
	}
	for i := 0; i < 5000; i++ {
		r := rec(fmt.Sprintf("10.3.%d.%d", i/250, i%250+1), 50000, "10.2.0.1", 80, 6, uint64(100+i%7), 1)
		a.Add(&r, t0)
		totalBytes += r.Bytes
		if a.Live() > 100 {
			t.Fatalf("live conversations = %d after %d inserts, cap 100", a.Live(), i)
		}
	}
	// Heavy conversations keep growing after the pruning.
	for i := 0; i < 10; i++ {
		r := rec(fmt.Sprintf("10.2.0.%d", i+1), 502, "10.1.0.1", 50000, 6, 500_000, 500)
		a.Add(&r, t0)
		totalBytes += r.Bytes
	}
	obs := flushAll(t, a, t0)
	if len(obs) > 100 || len(obs) < 50 {
		t.Fatalf("emitted %d conversations", len(obs))
	}
	var reported uint64
	for i, o := range obs {
		c := o.GetConversation()
		reported += c.GetBytesOut() + c.GetBytesIn()
		if i < 10 && (c.GetDstPort() != 502 || c.GetBytesOut() != 1_000_000 || c.GetBytesIn() != 500_000) {
			t.Errorf("conversation %d is not a heavy talker: %s", i, line(o))
		}
	}
	st := a.Stats()
	// Nothing vanishes silently: reported + overflow = everything.
	if reported+st.OverflowBytes != totalBytes {
		t.Errorf("reported %d + overflow %d != total %d", reported, st.OverflowBytes, totalBytes)
	}
	if st.OverflowConversations == 0 || int(st.OverflowConversations)+len(obs) != 5010 {
		t.Errorf("overflow conversations = %d, emitted = %d", st.OverflowConversations, len(obs))
	}
	if !strings.Contains(logs.String(), "flow bucket over its cap") || !strings.Contains(logs.String(), fmt.Sprintf("folded_conversations=%d", st.OverflowConversations)) {
		t.Errorf("overflow not logged:\n%s", logs.String())
	}
}

func TestHintCachesAreBounded(t *testing.T) {
	a := NewAggregator(AggConfig{MaxConversations: 1000})
	n := maxHints + maxListeners + 1000
	for i := 0; i < n; i++ {
		r := Record{
			Src: netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), Dst: ip("10.200.0.1"),
			SrcPort: 40000, DstPort: uint16(1024 + i%60000), Proto: 6, TCPFlags: 0x02, HasFlags: true, Bytes: 1, Packets: 1,
		}
		a.Add(&r, t0)
	}
	if len(a.hints) > maxHints || len(a.listeners) > maxListeners || a.Live() > 1000 {
		t.Errorf("hints = %d, listeners = %d, live = %d", len(a.hints), len(a.listeners), a.Live())
	}
}

// send writes datagrams to the receiver from a loopback socket.
func send(t *testing.T, to string, datagrams ...[]byte) {
	t.Helper()
	conn, err := net.Dial("udp", to)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for _, d := range datagrams {
		if _, err := conn.Write(d); err != nil {
			t.Fatal(err)
		}
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestReceiverLiveOnLoopback sends real UDP datagrams of all four formats
// to a receiver bound to 127.0.0.1.
func TestReceiverLiveOnLoopback(t *testing.T) {
	now := t0
	r, err := NewReceiver(Config{
		Listen:    []string{"127.0.0.1:0"},
		Exporters: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Agg:       AggConfig{LocalSubnets: []netip.Prefix{netip.MustParsePrefix("10.20.1.0/24")}},
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	addr := r.Addrs()[0]

	syn := ethFrame("a0:36:9f:12:ab:cd", "00:0e:8c:aa:01:01", []uint16{10}, 0x0800,
		ipv4Packet("10.20.1.50", "10.20.1.10", 6, 0, tcpHeader(51000, 502, 0x02, "payload")))
	v9rec := v9IPv4Record("10.20.1.60", "10.20.1.10", 50500, 102, 6, 0x1b, 5000, 20, 100)
	ipfixTpl := ipfixTemplate(400, field{id: 27, length: 16}, field{id: 28, length: 16}, field{id: 7, length: 2}, field{id: 11, length: 2}, field{id: 4, length: 1}, field{id: 1, length: 8}, field{id: 2, length: 8})
	w := &wbuf{}
	w.ip("2001:db8:10::50")
	w.ip("2001:db8:10::1")
	w.u16(51000)
	w.u16(4840)
	w.u8(6)
	w.u64(4000)
	w.u64(10)

	send(t, addr,
		buildV5(600_000, 1796385600, 0,
			v5rec{src: "10.20.1.50", dst: "10.20.1.10", sport: 51000, dport: 502, proto: 6, flags: 0x1b, packets: 12, bytes: 1440, last: 590_000},
			v5rec{src: "10.20.1.10", dst: "10.20.1.50", sport: 502, dport: 51000, proto: 6, flags: 0x1a, packets: 10, bytes: 900, last: 590_000}),
		v9Packet(1, 1796385600, 1, flowset(256, v9rec)), // data before its template: dropped
		v9Packet(1, 1796385600, 1, v9Template(256, v9IPv4Template...)),
		v9Packet(1, 1796385600, 1, flowset(256, v9rec)),
		ipfixMessage(1796385600, 7, ipfixTpl, flowset(400, w.b)),
		sflowDatagram("10.0.0.1", sflowSampleSpec{1, sflowFlowSampleBody(100, false, sflowRawRecord(1, 100, syn))}),
		[]byte("this is not flow export"),
		[]byte{0, 9, 0, 1}, // truncated NetFlow v9
	)
	waitUntil(t, "all datagrams", func() bool { s := r.Stats(); return s.Datagrams+s.UnknownFormat == 8 })

	st := r.Stats()
	if st.Datagrams != 7 || st.UnknownFormat != 1 || st.DecodeErrors != 1 || st.Records != 5 || st.Templates.NoTemplate != 1 ||
		st.ByFormat[FormatNetFlow5] != 1 || st.ByFormat[FormatNetFlow9] != 4 || st.ByFormat[FormatIPFIX] != 1 || st.ByFormat[FormatSFlow5] != 1 {
		t.Errorf("stats = %+v", st)
	}

	// A datagram from an address outside the allow-list changes nothing.
	r.Handle(ip("10.66.6.6"), buildV5(1, 1796385600, 0, v5rec{src: "10.9.9.9", dst: "10.9.9.8", sport: 1, dport: 2, proto: 6, bytes: 1, packets: 1, last: 1}), nil)
	if st := r.Stats(); st.NotAllowed != 1 || st.Records != 5 {
		t.Errorf("not allowed: %+v", st)
	}

	s := &convSink{t: t, now: now.Add(2 * time.Minute)}
	if err := r.Aggregator().Flush(ctx, now.Add(time.Minute), false, s); err != nil {
		t.Fatal(err)
	}
	// The Modbus conversation merges NetFlow v5 (both directions) and the
	// sFlow sample (one packet standing for 100, 100-byte frames); the
	// sFlow frame also gave the PLC-side MAC of the local client.
	want := "10.20.1.50/00:0e:8c:aa:01:01 -> 10.20.1.10/a0:36:9f:12:ab:cd tcp/502 modbus out=11440 in=900 pkts=122 flows=3 @12:00:00\n" +
		"10.20.1.60 -> 10.20.1.10 tcp/102 s7comm out=5000 in=0 pkts=20 flows=1 @12:00:00\n" +
		"2001:db8:10::50 -> 2001:db8:10::1 tcp/4840 opc-ua out=4000 in=0 pkts=10 flows=1 @12:00:00"
	if got := lines(s.obs); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}

	cancel()
	r.Wait()
}

func TestReceiverConfig(t *testing.T) {
	// Nothing listens unless asked.
	r, err := NewReceiver(Config{})
	if err != nil || r.Enabled() {
		t.Fatalf("default config: enabled=%v err=%v", r.Enabled(), err)
	}
	if err := r.Start(context.Background()); err != nil || len(r.Addrs()) != 0 {
		t.Errorf("start with nothing configured: %v %v", err, r.Addrs())
	}
	for name, cfg := range map[string]Config{
		"no allow-list": {Listen: []string{"127.0.0.1:2055"}},
		"host name":     {Listen: []string{"localhost:2055"}, Exporters: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}},
		"no port":       {Listen: []string{"127.0.0.1"}, Exporters: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}},
	} {
		if _, err := NewReceiver(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p, err := ParsePrefixes(" 10.0.0.1, 10.1.0.0/16 ,2001:db8::1,, ")
	if err != nil || fmt.Sprint(p) != "[10.0.0.1/32 10.1.0.0/16 2001:db8::1/128]" {
		t.Errorf("ParsePrefixes = %v, %v", p, err)
	}
	for _, bad := range []string{"switch1", "10.0.0.1/33", "fe80::1%eth0"} {
		if _, err := ParsePrefixes(bad); err == nil {
			t.Errorf("ParsePrefixes(%q) accepted", bad)
		}
	}
}

func TestReceiverRunFlushesOnShutdown(t *testing.T) {
	r, err := NewReceiver(Config{Listen: []string{"127.0.0.1:0"}, Exporters: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	s := &convSink{t: t, now: time.Now().Add(time.Minute)}
	flushed := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx, s, func(context.Context) { flushed++ })
	}()
	send(t, r.Addrs()[0], buildV5(1000, uint32(time.Now().Unix()), 0, v5rec{src: "10.20.1.50", dst: "10.20.1.10", sport: 51000, dport: 502, proto: 6, packets: 1, bytes: 100, last: 1000}))
	waitUntil(t, "the record", func() bool { return r.Stats().Records == 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	// The open, partial bucket was emitted on the way out.
	if len(s.obs) != 1 || flushed != 1 {
		t.Fatalf("observations = %d, flush callbacks = %d", len(s.obs), flushed)
	}
}

func TestImportNfdumpCSV(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "nfdump.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	now := time.Date(2026, 12, 4, 12, 30, 0, 0, time.UTC)
	s := &convSink{t: t, now: now}
	cfg := AggConfig{LocalSubnets: []netip.Prefix{netip.MustParsePrefix("10.20.1.0/24")}}
	stats, err := ImportCSV(context.Background(), f, cfg, now, s)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		// Bucketed by the end time of each record.
		"10.20.1.50/00:0e:8c:aa:01:01 -> 10.20.1.10/a0:36:9f:12:ab:cd tcp/502 modbus out=7200 in=9440 pkts=238 flows=2 @11:58:00",
		"10.20.1.50 -> 10.20.1.1 icmp/0 icmp out=336 in=0 pkts=4 flows=1 @11:58:00",
		"10.20.1.50 -> 10.20.1.10 tcp/502 modbus out=2400 in=0 pkts=40 flows=1 @11:59:00",
		"2001:db8:10::50 -> 2001:db8:10::1 tcp/4840 opc-ua out=80 in=0 pkts=1 flows=1 @11:59:00",
	}, "\n")
	if got := lines(s.obs); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	// Two unreadable rows, the multicast row dropped as noise, and the
	// "Summary" block not read as flows.
	if stats.Rows != 8 || stats.Skipped != 2 || stats.Agg.DroppedNoise != 1 || stats.Agg.Records != 5 {
		t.Errorf("stats = %+v", stats)
	}
}

func TestImportSimpleCSV(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "flows_simple.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	now := time.Date(2026, 12, 4, 12, 30, 0, 0, time.UTC)
	var got []*scanitv1.Observation
	a := &Adapter{Now: func() time.Time { return now }}
	sink := adapter.SinkFunc(func(_ context.Context, o *scanitv1.Observation) error {
		got = append(got, o)
		return nil
	})
	if err := a.Import(context.Background(), &adapter.FileInput{Type: FileFlowsCSV, R: f, Zone: "office"}, sink); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		// Bidirectional rows (out_bytes) and two time formats in one bucket.
		"192.168.5.20 -> 192.168.5.1 tcp/443 https out=1500 in=50000 pkts=55 flows=3 @10:00:00",
		// GRE has no ports and no flags: the lower address is listed first.
		"192.168.5.9 -> 192.168.5.20 other/0 gre out=0 in=9000 pkts=9 flows=1 @10:00:00",
		"192.168.5.7 -> 192.168.5.20 udp/123 ntp out=76 in=76 pkts=2 flows=2 @10:00:00",
	}, "\n")
	if g := lines(got); g != want {
		t.Errorf("got\n%s\nwant\n%s", g, want)
	}
	if got[0].GetZone() != "office" {
		t.Errorf("zone = %q", got[0].GetZone())
	}
	if err := a.Import(context.Background(), &adapter.FileInput{Type: "nmap-xml", R: strings.NewReader("")}, sink); err == nil {
		t.Error("wrong type accepted")
	}
	if err := a.Run(context.Background(), nil, sink); err == nil {
		t.Error("flow reception is not a job")
	}
}

func TestImportCSVBadInput(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 30, 0, 0, time.UTC)
	ctx := context.Background()
	for name, in := range map[string]string{
		"empty":         "",
		"no src column": "da,dp\n10.0.0.1,80\n",
		"no dst column": "sa,sp\n10.0.0.1,80\n",
		"too many cols": strings.Repeat("x,", 200) + "sa,da\n",
	} {
		if _, err := ImportCSV(ctx, strings.NewReader(in), AggConfig{}, now, &convSink{t: t, now: now}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Rows with bad values are skipped, never fatal; a record dated in the
	// future is refused.
	in := "ts,sa,da,sp,dp,pr,ibyt,ipkt,flg\n" +
		"2026-12-04 12:00:00,10.0.0.1,10.0.0.2,99999,80,TCP,1,1,\n" +
		"2026-12-04 12:00:00,10.0.0.1,10.0.0.2,1,80,WAT,1,1,\n" +
		"2031-01-01 00:00:00,10.0.0.1,10.0.0.2,1,80,TCP,1,1,\n" +
		"yesterday,10.0.0.1,10.0.0.2,1,80,TCP,1,1,\n" +
		"2026-12-04 12:00:00,10.0.0.1,10.0.0.2,50000,80,TCP,1.2 M,3,zz\n" +
		"\"unterminated,10.0.0.1\n"
	s := &convSink{t: t, now: now}
	stats, err := ImportCSV(ctx, strings.NewReader(in), AggConfig{}, now, s)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Skipped != 5 || len(s.obs) != 1 || line(s.obs[0]) != "10.0.0.1 -> 10.0.0.2 tcp/80 http out=0 in=0 pkts=3 flows=1 @12:00:00" {
		t.Errorf("stats = %+v\n%s", stats, lines(s.obs))
	}
	// A long file spanning hours keeps memory bounded: buckets are emitted
	// as the file advances, and rows far out of order are dropped.
	var b strings.Builder
	b.WriteString("ts,sa,da,sp,dp,pr,ibyt,ipkt\n")
	start := now.Add(-6 * time.Hour)
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&b, "%d,10.0.%d.%d,10.9.0.1,50000,502,tcp,100,1\n", start.Add(time.Duration(i)*time.Second).Unix(), i%200, i%250+1)
	}
	fmt.Fprintf(&b, "%d,10.0.0.1,10.9.0.1,50000,502,tcp,100,1\n", start.Unix()) // hours out of order
	s = &convSink{t: t, now: now}
	stats, err = ImportCSV(ctx, strings.NewReader(b.String()), AggConfig{}, now, s)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Agg.DroppedOld != 1 || stats.Agg.Records != 20000 || len(s.obs) != 20000 {
		t.Errorf("stats = %+v, observations = %d", stats.Agg, len(s.obs))
	}
}

func FuzzImportCSV(f *testing.F) {
	for _, name := range []string{"nfdump.csv", "flows_simple.csv"} {
		raw, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(raw))
	}
	now := time.Date(2026, 12, 4, 12, 30, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, in string) {
		sink := adapter.SinkFunc(func(_ context.Context, o *scanitv1.Observation) error {
			if hygiene.Sanitize(o, now) {
				if _, err := proto.Marshal(o); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		})
		_, _ = ImportCSV(context.Background(), strings.NewReader(in), AggConfig{MaxConversations: 16}, now, sink)
	})
}

// BenchmarkDecodeAggregate measures the whole receive path (allow-list,
// decode, aggregate) on NetFlow v5 datagrams of 30 records spread over
// 100 000 distinct conversations. Memory is measured separately, by
// TestMemoryAt100kConversations.
func BenchmarkDecodeAggregate(b *testing.B) {
	const flows = 100_000
	r, err := NewReceiver(Config{Exporters: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Agg: AggConfig{MaxConversations: 2 * flows}})
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	r.cfg.Now = func() time.Time { return now }
	// Pre-build datagrams covering every conversation once.
	var pkts [][]byte
	for i := 0; i < flows; i += 30 {
		recs := make([]v5rec, 0, 30)
		for j := i; j < i+30 && j < flows; j++ {
			recs = append(recs, v5rec{
				src: fmt.Sprintf("10.%d.%d.%d", 1+j/65536, (j/256)%256, j%256), dst: fmt.Sprintf("10.200.%d.%d", (j/7)%256, j%250+1),
				sport: uint16(32768 + j%20000), dport: 502, proto: 6, flags: 0x1b, packets: 10, bytes: 1500, last: 1000,
			})
		}
		pkts = append(pkts, buildV5(2000, uint32(now.Unix()), 0, recs...))
	}
	scratch := make([]Record, 0, 64)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		scratch = r.Handle(exporterA, pkts[i%len(pkts)], scratch[:0])
	}
	b.StopTimer()
	live := r.Aggregator().Live()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "datagrams/s")
	b.ReportMetric(float64(b.N)*30/b.Elapsed().Seconds(), "records/s")
	b.ReportMetric(float64(live), "live_conversations")
}

func BenchmarkDecodeSFlow(b *testing.B) {
	syn := ethFrame("a0:36:9f:12:ab:cd", "00:0e:8c:aa:01:01", []uint16{10}, 0x0800,
		ipv4Packet("10.20.1.50", "10.20.1.10", 6, 0, tcpHeader(51000, 502, 0x02, strings.Repeat("x", 80))))
	var specs []sflowSampleSpec
	for i := 0; i < 8; i++ {
		specs = append(specs, sflowSampleSpec{1, sflowFlowSampleBody(256, false, sflowRawRecord(1, 1518, syn))})
	}
	pkt := sflowDatagram("10.0.0.1", specs...)
	scratch := make([]Record, 0, 16)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		scratch, _ = DecodeSFlow5(pkt, scratch[:0])
	}
	b.ReportMetric(float64(b.N)*8/b.Elapsed().Seconds(), "samples/s")
}

func BenchmarkDecodeIPFIX(b *testing.B) {
	ts := NewTemplates()
	tpl := ipfixTemplate(400, field{id: 8, length: 4}, field{id: 12, length: 4}, field{id: 7, length: 2}, field{id: 11, length: 2}, field{id: 4, length: 1}, field{id: 6, length: 1}, field{id: 1, length: 8}, field{id: 2, length: 8})
	w := &wbuf{}
	for i := 0; i < 30; i++ {
		w.ip("10.1.1.1")
		w.ip("10.1.1.2")
		w.u16(uint16(40000 + i))
		w.u16(502)
		w.u8(6)
		w.u8(0x1b)
		w.u64(1500)
		w.u64(10)
	}
	_, _ = ts.DecodeIPFIX(exporterA, ipfixMessage(1, 7, tpl), t0, nil)
	pkt := ipfixMessage(1, 7, flowset(400, w.b))
	scratch := make([]Record, 0, 64)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		scratch, _ = ts.DecodeIPFIX(exporterA, pkt, t0, scratch[:0])
	}
	b.ReportMetric(float64(b.N)*30/b.Elapsed().Seconds(), "records/s")
}

// TestSendToCollector is the test exporter for live proofs: with
// SCANIT_FLOW_SEND=127.0.0.1:port it sends one datagram of each format to a
// running collector on loopback, several times over a few seconds.
func TestSendToCollector(t *testing.T) {
	to := os.Getenv("SCANIT_FLOW_SEND")
	if to == "" {
		t.Skip("set SCANIT_FLOW_SEND=127.0.0.1:port to send flow export to a running collector")
	}
	ap, err := netip.ParseAddrPort(to)
	if err != nil || !ap.Addr().IsLoopback() {
		t.Fatalf("SCANIT_FLOW_SEND must be a loopback ip:port, got %q", to)
	}
	now := uint32(time.Now().Unix())
	syn := ethFrame("a0:36:9f:12:ab:cd", "00:0e:8c:aa:01:01", []uint16{10}, 0x0800,
		ipv4Packet("10.20.1.50", "10.20.1.10", 6, 0, tcpHeader(51000, 502, 0x02, "payload")))
	ipfixTpl := ipfixTemplate(400, field{id: 27, length: 16}, field{id: 28, length: 16}, field{id: 7, length: 2}, field{id: 11, length: 2}, field{id: 4, length: 1}, field{id: 1, length: 8}, field{id: 2, length: 8})
	w := &wbuf{}
	w.ip("2001:db8:10::50")
	w.ip("2001:db8:10::1")
	w.u16(51000)
	w.u16(4840)
	w.u8(6)
	w.u64(4000)
	w.u64(10)
	datagrams := [][]byte{
		buildV5(600_000, now, 0,
			v5rec{src: "10.20.1.50", dst: "10.20.1.10", sport: 51000, dport: 502, proto: 6, flags: 0x1b, packets: 12, bytes: 1440, last: 590_000},
			v5rec{src: "10.20.1.10", dst: "10.20.1.50", sport: 502, dport: 51000, proto: 6, flags: 0x1a, packets: 10, bytes: 900, last: 590_000},
			v5rec{src: "10.20.1.50", dst: "198.51.100.7", sport: 52000, dport: 443, proto: 6, flags: 0x1b, packets: 30, bytes: 42000, last: 590_000}),
		v9Packet(1, now, 1, v9Template(256, v9IPv4Template...), flowset(256, v9IPv4Record("10.20.1.60", "10.20.1.10", 50500, 102, 6, 0x1b, 5000, 20, 100))),
		ipfixMessage(now, 7, ipfixTpl, flowset(400, w.b)),
		sflowDatagram("10.0.0.1", sflowSampleSpec{1, sflowFlowSampleBody(100, false, sflowRawRecord(1, 100, syn))}),
	}
	for round := 0; round < 3; round++ {
		send(t, to, datagrams...)
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("sent %d datagrams (NetFlow v5, NetFlow v9, IPFIX, sFlow v5) x3 to %s", len(datagrams), to)
}
