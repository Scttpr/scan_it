package accesslog

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/flow"
	"scanit.local/scanit/internal/collector/hygiene"
)

// Samples in the documented formats (OpenVPN status and log messages,
// wg(8) dump, strongSwan charon messages, Netgate filterlog, ArcSight CEF)
// with documentation addresses.
const (
	ovpnStatusV2 = `TITLE,OpenVPN 2.6.8 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL]
TIME,2026-12-05 10:00:00,1796464800
HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher
CLIENT_LIST,vendor-acme,198.51.100.7:51234,10.8.0.6,,123456,654321,2026-12-05 09:30:00,1796463000,UNDEF,0,0,AES-256-GCM
HEADER,ROUTING_TABLE,Virtual Address,Common Name,Real Address,Last Ref,Last Ref (time_t)
ROUTING_TABLE,10.8.0.6,vendor-acme,198.51.100.7:51234,2026-12-05 09:59:58,1796464798
GLOBAL_STATS,Max bcast/mcast queue length,0
END
`
	ovpnStatusV1 = `OpenVPN CLIENT LIST
Updated,Sat Dec  5 10:00:00 2026
Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since
vendor-acme,198.51.100.7:51234,123456,654321,Sat Dec  5 09:30:00 2026
ROUTING TABLE
Virtual Address,Common Name,Real Address,Last Ref
10.8.0.6,vendor-acme,198.51.100.7:51234,Sat Dec  5 09:59:58 2026
GLOBAL STATS
Max bcast/mcast queue length,0
END
`
	ovpnLog = `2026-12-05 10:00:01 198.51.100.7:51234 TLS: Initial packet from [AF_INET]198.51.100.7:51234
2026-12-05 10:00:01 198.51.100.7:51234 [vendor-acme] Peer Connection Initiated with [AF_INET]198.51.100.7:51234
2026-12-05 10:00:01 vendor-acme/198.51.100.7:51234 MULTI_sva: pool returned IPv4=10.8.0.6, IPv6=(Not enabled)
`
	wgDump = "wg0\tSERVERPRIVATEKEYxxxxxxxxxxxxxxxxxxxxxxxxxxx=\tSERVERPUBLICKEYxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\t51820\toff\n" +
		"wg0\tVENDORPUBLICKEYxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\t(none)\t198.51.100.9:43210\t10.9.0.2/32\t1796464700\t10240\t20480\t25\n" +
		"wg0\tIDLEPEERKEYxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\t(none)\t(none)\t10.9.0.3/32\t0\t0\t0\toff\n"
	swanLog = `Dec  5 10:00:01 vpn charon: 09[IKE] assigning virtual IP 10.10.0.5 to peer 'carol@example.org'
Dec  5 10:00:01 vpn charon: 09[IKE] IKE_SA rw[3] established between 192.0.2.1[vpn.example.org]...198.51.100.20[carol@example.org]
Dec  5 10:00:02 vpn charon: 10[NET] received packet: from 198.51.100.20[4500] to 192.0.2.1[4500] (80 bytes)
`
	filterlogSample = `Dec  5 10:00:02 fw filterlog[1234]: 5,,,1000000103,igb1,match,pass,in,4,0x0,,64,7364,0,DF,6,tcp,60,198.51.100.98,192.0.2.12,35102,5001,0,S,3474465290,,29200,,mss;sackOK;TS;nop;wscale
Dec  5 10:00:02 fw filterlog[1234]: 5,,,1000000103,igb1,match,block,in,4,0x0,,64,7365,0,DF,6,tcp,60,198.51.100.99,192.0.2.12,35103,23,0,S,1,,29200,,mss
5,,,1000000104,igb0,match,pass,out,6,0x00,0x00000,64,udp,17,72,2001:db8::1,2001:db8::53,53000,53,32
`
	cefSample = `Dec  5 10:00:03 fw CEF:0|Example|FW\|Pro|1.0|100|Connection allowed|3|src=198.51.100.30 spt=40000 dst=192.0.2.80 dpt=5938 proto=TCP act=allow suser=jdoe rt=1796464803000 msg=pipe \| and equals \= inside
Dec  5 10:00:04 fw CEF:0|Example|FW|1.0|101|Connection denied|5|src=198.51.100.31 dst=192.0.2.80 dpt=23 proto=TCP act=deny
`
	fwCSV = `time,src,dst,proto,src_port,dst_port,action,bytes_out,bytes_in,account
2026-12-05T10:00:04Z,198.51.100.40,192.0.2.10,tcp,50000,3389,allow,1000,2000,vendor1
2026-12-05T10:00:05Z,198.51.100.41,192.0.2.10,tcp,50001,22,deny,0,0,
not,a,row
`
	fwJSONL = `{"time":"2026-12-05T10:00:04Z","src":"198.51.100.40","dst":"192.0.2.10","proto":"tcp","src_port":50000,"dst_port":3389,"action":"accept","account":"vendor1"}
{"time":1796464805,"src":"198.51.100.41","dst":"192.0.2.10","proto":"udp","dst_port":161,"action":"drop"}
{broken
`
	vpnCSVSample = `time,account,remote_address,assigned_address,tool,gateway,bytes_in,bytes_out
2026-12-05 10:00:06,vendor-x,198.51.100.50,10.20.0.7,FortiGate-SSLVPN,,500,700
`
)

var testNow = time.Date(2026, 12, 5, 10, 30, 0, 0, time.UTC)

type sink struct{ obs []*scanitv1.Observation }

func (s *sink) Emit(_ context.Context, o *scanitv1.Observation) error {
	if hygiene.Sanitize(o, testNow) {
		s.obs = append(s.obs, o)
	}
	return nil
}

func run(t *testing.T, typ, data string, o Options) ([]*scanitv1.ConversationSighting, Stats, []*scanitv1.Observation) {
	t.Helper()
	o.Now = func() time.Time { return testNow }
	var s sink
	st, err := Import(context.Background(), typ, strings.NewReader(data), o, flow.AggConfig{}, &s)
	if err != nil {
		t.Fatalf("%s: %v", typ, err)
	}
	var out []*scanitv1.ConversationSighting
	for _, ob := range s.obs {
		out = append(out, ob.GetConversation())
	}
	return out, st, s.obs
}

func ip(e *scanitv1.Endpoint) string { return e.GetIdentifiers()[0].GetValue() }

func TestOpenVPNStatus(t *testing.T) {
	for name, data := range map[string]string{"v1": ovpnStatusV1, "v2": ovpnStatusV2, "v3": strings.ReplaceAll(ovpnStatusV2, ",", "\t")} {
		convs, _, obs := run(t, OpenVPNStatus, data, Options{})
		if len(convs) != 1 {
			t.Fatalf("%s: %d conversations", name, len(convs))
		}
		c := convs[0]
		if ip(c.GetSrc()) != "10.8.0.6" || ip(c.GetDst()) != "198.51.100.7" || !c.GetInbound() || c.GetRemoteAccessTool() != "openvpn" ||
			c.GetRemoteAccessEvidence() != scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_LOG ||
			c.GetClassHint() != scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY || c.GetBytesIn() != 123456 || c.GetBytesOut() != 654321 ||
			obs[0].GetSource() != scanitv1.Source_SOURCE_VPN_LOG {
			t.Errorf("%s: %v", name, c)
		}
		if c.GetRemoteAccessAccount() != "" {
			t.Errorf("%s: account sent without the switch", name)
		}
		if c.GetBucketStart().AsTime() != time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC) {
			t.Errorf("%s: bucket %v (the status time)", name, c.GetBucketStart().AsTime())
		}
	}
	gw := netip.MustParseAddr("192.0.2.1")
	convs, _, _ := run(t, OpenVPNStatus, ovpnStatusV2, Options{Gateway: gw, Accounts: true})
	if ip(convs[0].GetDst()) != "192.0.2.1" || convs[0].GetRemoteAccessAccount() != "vendor-acme" {
		t.Errorf("with gateway and accounts: %v", convs[0])
	}
}

func TestVPNLogs(t *testing.T) {
	convs, _, _ := run(t, OpenVPNLog, ovpnLog, Options{Accounts: true})
	if len(convs) != 1 || ip(convs[0].GetDst()) != "198.51.100.7" || ip(convs[0].GetSrc()) != "10.8.0.6" || !convs[0].GetInbound() || convs[0].GetRemoteAccessAccount() != "vendor-acme" {
		t.Errorf("openvpn log: %v", convs)
	}
	convs, _, _ = run(t, WireGuardDump, wgDump, Options{Gateway: netip.MustParseAddr("192.0.2.1")})
	if len(convs) != 1 || ip(convs[0].GetSrc()) != "198.51.100.9" || convs[0].GetDstPort() != 51820 || convs[0].GetTransport() != scanitv1.Transport_TRANSPORT_UDP ||
		convs[0].GetRemoteAccessTool() != "wireguard" || convs[0].GetBytesOut() != 10240 {
		t.Errorf("wireguard: %v", convs)
	}
	for _, c := range convs {
		if strings.Contains(c.String(), "PRIVATE") {
			t.Fatal("a private key leaked")
		}
	}
	convs, _, _ = run(t, StrongSwanLog, swanLog, Options{Accounts: true})
	if len(convs) != 1 || ip(convs[0].GetSrc()) != "198.51.100.20" || ip(convs[0].GetDst()) != "192.0.2.1" ||
		convs[0].GetRemoteAccessTool() != "ipsec" || convs[0].GetRemoteAccessAccount() != "carol@example.org" {
		t.Errorf("strongswan: %v", convs)
	}
	convs, _, _ = run(t, VPNCSV, vpnCSVSample, Options{})
	if len(convs) != 1 || convs[0].GetRemoteAccessTool() != "fortigate-sslvpn" || ip(convs[0].GetSrc()) != "10.20.0.7" || !convs[0].GetInbound() || convs[0].GetBytesIn() != 500 {
		t.Errorf("vpn csv: %v", convs)
	}
}

func TestFirewallLogs(t *testing.T) {
	convs, st, obs := run(t, Filterlog, filterlogSample, Options{})
	if len(convs) != 2 || st.Dropped != 1 || obs[0].GetSource() != scanitv1.Source_SOURCE_FIREWALL_LOG {
		t.Fatalf("filterlog: %d convs, %+v", len(convs), st)
	}
	ports := map[uint32]bool{}
	for _, c := range convs {
		ports[c.GetDstPort()] = true
	}
	if !ports[5001] || !ports[53] {
		t.Errorf("filterlog ports %v", ports)
	}
	convs, st, _ = run(t, CEF, cefSample, Options{Accounts: true})
	if len(convs) != 1 || st.Dropped != 1 || convs[0].GetDstPort() != 5938 || convs[0].GetRemoteAccessAccount() != "jdoe" ||
		convs[0].GetBucketStart().AsTime() != time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC) {
		t.Errorf("cef: %v %+v", convs, st)
	}
	convs, st, _ = run(t, FirewallCSV, fwCSV, Options{})
	if len(convs) != 1 || st.Dropped != 1 || st.Skipped != 1 || convs[0].GetBytesOut() != 1000 || convs[0].GetRemoteAccessAccount() != "" {
		t.Errorf("firewall csv: %v %+v", convs, st)
	}
	convs, st, _ = run(t, FirewallJSONL, fwJSONL, Options{Accounts: true})
	if len(convs) != 1 || st.Dropped != 1 || st.Skipped != 1 || convs[0].GetRemoteAccessAccount() != "vendor1" {
		t.Errorf("firewall jsonl: %v %+v", convs, st)
	}
}

func TestCEFExtension(t *testing.T) {
	kv := cefExtension(`src=10.0.0.1 msg=a b c\=d \\ e dst=10.0.0.2 cs1=x\ny`)
	if kv["src"] != "10.0.0.1" || kv["msg"] != `a b c=d \ e` || kv["dst"] != "10.0.0.2" || kv["cs1"] != "x y" {
		t.Errorf("%q", kv)
	}
}

func TestHostileLines(t *testing.T) {
	long := strings.Repeat("A", MaxLine+100)
	data := long + "\n" + "\x00\x01\x02\n" + "CEF:0|a|b\n" + "CEF:0|a|b|c|d|e|f|src=999.1.1.1 dst=2.2.2.2\n" +
		"5,,,1,igb1,match,pass,in,4,0x0\n" + "Dec  5 10:00:03 fw CEF:0|V|P|1|1|n|1|src=198.51.100.30 dst=192.0.2.80 dpt=99999 proto=NOPE\n"
	for _, typ := range []string{CEF, Filterlog, FirewallJSONL, OpenVPNLog, StrongSwanLog} {
		convs, st, _ := run(t, typ, data, Options{})
		if len(convs) != 0 {
			t.Errorf("%s: hostile lines produced %v", typ, convs)
		}
		if st.Overlong != 1 {
			t.Errorf("%s: overlong = %d", typ, st.Overlong)
		}
	}
	for _, typ := range []string{OpenVPNStatus, WireGuardDump, VPNCSV, FirewallCSV} {
		if convs, _, _ := run(t, typ, data, Options{}); len(convs) != 0 {
			t.Errorf("%s: hostile input produced %v", typ, convs)
		}
	}
	if _, err := Import(context.Background(), "nope", strings.NewReader(""), Options{}, flow.AggConfig{}, &sink{}); err == nil {
		t.Error("unknown type accepted")
	}
}

func TestFollower(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "filter.log")
	write := func(s string, appendMode bool) {
		flag := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		if appendMode {
			flag = os.O_CREATE | os.O_WRONLY | os.O_APPEND
		}
		f, err := os.OpenFile(path, flag, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(s)
		_ = f.Close()
	}
	lines := strings.Split(strings.TrimSpace(filterlogSample), "\n")
	write(lines[0]+"\n", false) // history: not read by the follower
	now := testNow
	f := &Follower{Type: Filterlog, Path: path, Options: Options{Now: func() time.Time { return now }}}
	ctx := context.Background()
	if err := f.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	write(lines[2][:20], true) // partial line
	_ = f.Poll(ctx)
	write(lines[2][20:]+"\n", true)
	_ = f.Poll(ctx)
	// Rotation: the old file gets a last line, then a new file appears.
	write(lines[1]+"\n", true)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	write(lines[0]+"\n", false)
	_ = f.Poll(ctx)
	f.Close()
	if f.Stats.Records != 2 || f.Stats.Dropped != 1 {
		t.Errorf("follower stats %+v (want the v6 line and the line of the new file, and one block)", f.Stats)
	}
	var s sink
	if n, err := f.Flush(ctx, true, &s); err != nil || n != 2 {
		t.Errorf("flush: %d %v", n, err)
	}

	// A status file: deltas between readings; the first reading has none.
	st := filepath.Join(dir, "status.log")
	_ = os.WriteFile(st, []byte(ovpnStatusV2), 0o600)
	g := &Follower{Type: OpenVPNStatus, Path: st, Options: Options{Now: func() time.Time { return now }}}
	_ = g.Poll(ctx)
	grown := strings.Replace(ovpnStatusV2, "123456,654321", "123956,655321", 1)
	_ = os.WriteFile(st, []byte(grown+"\n"), 0o600)
	_ = g.Poll(ctx)
	var s2 sink
	_, _ = g.Flush(ctx, true, &s2)
	var out, in uint64
	for _, o := range s2.obs {
		out, in = out+o.GetConversation().GetBytesOut(), in+o.GetConversation().GetBytesIn()
	}
	if in != 500 || out != 1000 { // reported from the internal end (inbound)
		t.Errorf("status deltas out %d in %d, want 1000 500", out, in)
	}
}

func FuzzLines(f *testing.F) {
	for _, s := range []string{ovpnLog, swanLog, filterlogSample, cefSample, fwJSONL, ovpnStatusV2, wgDump, fwCSV, vpnCSVSample} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, data string) {
		for _, typ := range Types {
			_, _ = Import(context.Background(), typ, strings.NewReader(data), Options{Now: func() time.Time { return testNow }, Accounts: true},
				flow.AggConfig{MaxConversations: 16}, adapter.SinkFunc(func(context.Context, *scanitv1.Observation) error { return nil }))
		}
	})
}

// Accounts need the server switch as well as the local flag when a server
// policy is consulted (live); offline the local flag alone decides.
func TestAccountSwitch(t *testing.T) {
	off := false
	convs, _, _ := run(t, OpenVPNStatus, ovpnStatusV2, Options{Accounts: true, AccountsAllowed: func() bool { return off }})
	if convs[0].GetRemoteAccessAccount() != "" {
		t.Error("account sent while the server policy forbids it")
	}
	off = true
	convs, _, _ = run(t, OpenVPNStatus, ovpnStatusV2, Options{Accounts: true, AccountsAllowed: func() bool { return off }})
	if convs[0].GetRemoteAccessAccount() != "vendor-acme" {
		t.Error("account missing with both switches on")
	}
	convs, _, _ = run(t, OpenVPNStatus, ovpnStatusV2, Options{Accounts: false, AccountsAllowed: func() bool { return true }})
	if convs[0].GetRemoteAccessAccount() != "" {
		t.Error("account sent without the local flag")
	}
}

// A FIFO at a followed path is refused instead of blocking the follower.
func TestFollowerRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := mkfifo(p); err != nil {
		t.Skip("no FIFO on this platform")
	}
	done := make(chan error, 1)
	go func() { done <- (&Follower{Type: CEF, Path: p}).Poll(context.Background()) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("FIFO: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the follower blocked on a FIFO")
	}
}

// F-43: for every format, no account leaves the collector unless both the
// local flag and the server switch allow it.
func TestNoAccountUnlessBothSwitches(t *testing.T) {
	samples := map[string]string{
		OpenVPNStatus: ovpnStatusV2, OpenVPNLog: ovpnLog, WireGuardDump: wgDump, StrongSwanLog: swanLog,
		VPNCSV: vpnCSVSample, FirewallCSV: fwCSV, FirewallJSONL: fwJSONL, Filterlog: filterlogSample, CEF: cefSample,
	}
	hasAccount := map[string]bool{
		OpenVPNStatus: true, OpenVPNLog: true, WireGuardDump: true, StrongSwanLog: true, VPNCSV: true,
		FirewallCSV: true, FirewallJSONL: true, CEF: true,
	} // filterlog has no account field
	for _, typ := range Types {
		for _, c := range []struct {
			local, server bool
		}{{false, false}, {true, false}, {false, true}, {true, true}} {
			server := c.server
			convs, _, _ := run(t, typ, samples[typ], Options{Accounts: c.local, AccountsAllowed: func() bool { return server }})
			if len(convs) == 0 {
				t.Fatalf("%s: no conversation", typ)
			}
			got := false
			for _, cv := range convs {
				got = got || cv.GetRemoteAccessAccount() != ""
			}
			if want := c.local && c.server && hasAccount[typ]; got != want {
				t.Errorf("%s local=%v server=%v: account sent = %v, want %v", typ, c.local, c.server, got, want)
			}
		}
	}
}
