package hostagent

import (
	"context"
	"net/netip"
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/health"
	"scanit.local/scanit/internal/collector/sockets"
)

type scripted struct{ snaps []sockets.Snapshot }

func (s *scripted) Snapshot(context.Context) (sockets.Snapshot, error) {
	snap := s.snaps[0]
	if len(s.snaps) > 1 {
		s.snaps = s.snaps[1:]
	}
	return snap, nil
}

var (
	host   = netip.MustParseAddr("192.0.2.10")
	remote = netip.MustParseAddr("198.51.100.20")
	web    = netip.MustParseAddr("203.0.113.5")
)

func snap(extra ...sockets.Sock) sockets.Snapshot {
	socks := []sockets.Sock{
		{Proto: sockets.TCP, Local: netip.AddrPortFrom(netip.IPv4Unspecified(), 22), Listen: true, PID: 10},
		{Proto: sockets.TCP, Local: netip.AddrPortFrom(host, 22), Remote: netip.AddrPortFrom(remote, 51000), PID: 11},
		{Proto: sockets.TCP, Local: netip.AddrPortFrom(host, 49800), Remote: netip.AddrPortFrom(web, 443), PID: 20},
		{Proto: sockets.TCP, Local: netip.MustParseAddrPort("127.0.0.1:5000"), Remote: netip.MustParseAddrPort("127.0.0.1:6000"), PID: 20},
	}
	return sockets.Snapshot{Socks: append(socks, extra...), Procs: map[int]sockets.Proc{10: {Name: "sshd"}, 20: {Name: "TeamViewer"}, 30: {Name: "curl"}}}
}

func TestSampledConnections(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 10, 0, time.UTC)
	src := &scripted{snaps: []sockets.Snapshot{
		snap(),
		snap(sockets.Sock{Proto: sockets.TCP, Local: netip.AddrPortFrom(host, 49801), Remote: netip.AddrPortFrom(web, 443), PID: 30}),
	}}
	h := health.New("agent", nil)
	a := New(Config{
		Source: src, Health: h, Now: func() time.Time { return now },
		Addrs:   func() []netip.Addr { return []netip.Addr{host} },
		ToolFor: func(p string) string { return map[string]string{"TeamViewer": "teamviewer"}[p] },
	})
	a.selfIDs = []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID, Value: "0123456789abcdef0123456789abcdef"}}
	ctx := context.Background()
	if n, err := a.Sample(ctx); err != nil || n != 3 {
		t.Fatalf("sample: %d %v", n, err)
	}
	now = now.Add(15 * time.Second)
	if _, err := a.Sample(ctx); err != nil {
		t.Fatal(err)
	}
	var got []*scanitv1.Observation
	if _, err := a.Flush(ctx, true, adapter.SinkFunc(func(_ context.Context, o *scanitv1.Observation) error { got = append(got, o); return nil })); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 { // ssh in, https out (two connections); loopback dropped
		t.Fatalf("conversations = %d: %v", len(got), got)
	}
	var in, out *scanitv1.ConversationSighting
	for _, o := range got {
		if o.GetSource() != scanitv1.Source_SOURCE_AGENT {
			t.Errorf("source = %v", o.GetSource())
		}
		c := o.GetConversation()
		if c.GetDstPort() == 22 {
			in = c
		} else {
			out = c
		}
		if c.GetBytesOut() != 0 || c.GetBytesIn() != 0 || c.GetPackets() != 0 || !c.GetPresenceOnly() || c.GetSampled() {
			t.Errorf("sampled edges carry no volume: %v", c)
		}
	}
	hasAgentID := func(e *scanitv1.Endpoint) bool {
		for _, id := range e.GetIdentifiers() {
			if id.GetKind() == scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID {
				return true
			}
		}
		return false
	}
	if in.GetSrc().GetIdentifiers()[0].GetValue() != remote.String() || in.GetDstProcess() != "sshd" || in.GetSrcProcess() != "" ||
		!hasAgentID(in.GetDst()) || hasAgentID(in.GetSrc()) || in.GetFlows() != 1 {
		t.Errorf("inbound = %v", in)
	}
	// Two distinct connections to web:443 (one seen twice): two flows.
	if out.GetSrcProcess() != "TeamViewer" || out.GetDstPort() != 443 || !hasAgentID(out.GetSrc()) || out.GetFlows() != 2 {
		t.Errorf("outbound = %v", out)
	}
	if !a.tools["teamviewer"] {
		t.Error("remote-access tool not noted")
	}
	if h.Status().GetObservations() != 2 {
		t.Errorf("health observations = %d", h.Status().GetObservations())
	}
}

func TestUsage(t *testing.T) {
	u := ReadUsage()
	if u.Heap == 0 || u.RSS == 0 {
		t.Errorf("usage = %+v", u)
	}
}
