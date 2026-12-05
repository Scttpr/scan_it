package ingest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// collector returns a collector of a zone with the given modes (enforced).
func (e *env) collector(zone string, modes ...string) Collector {
	c := e.cols[zone]
	c.Modes = modes
	c.Agent = false
	return c
}

func (e *env) ingestAs(c Collector, obs ...*scanitv1.Observation) *Result {
	e.t.Helper()
	res, err := e.ing.IngestBatch(context.Background(), c, uuid.NewString(), "", obs)
	if err != nil {
		e.t.Fatalf("ingest: %v", err)
	}
	return res
}

func (e *env) minute(port uint32, at time.Time) (bo int64, sampled bool) {
	e.t.Helper()
	if err := e.pool.QueryRow(context.Background(), `select f.bytes_out, f.sampled from flow_stats f join conversations c on c.id = f.conversation_id
		where c.dst_port = $1 and f.granularity = 60 and f.bucket = $2`, port, at).Scan(&bo, &sampled); err != nil {
		e.t.Fatalf("minute: %v", err)
	}
	return bo, sampled
}

func (e *env) rollup(port uint32, gran int) int64 {
	e.t.Helper()
	var bo int64
	if err := e.pool.QueryRow(context.Background(), `select coalesce(sum(f.bytes_out), 0) from flow_stats f join conversations c on c.id = f.conversation_id
		where c.dst_port = $1 and f.granularity = $2`, port, gran).Scan(&bo); err != nil {
		e.t.Fatalf("rollup: %v", err)
	}
	return bo
}

// The same traffic reported by flow export and by the sensor is counted
// once: per minute the best source class (decoded sensor, then unsampled
// export, then sampled estimates), never a sum; roll-ups follow.
func TestVolumesWithoutDoubleCounting(t *testing.T) {
	e := newEnv(t)
	at := e.now.Add(-30 * time.Minute)
	sensor := e.collector("cell-a", "sensor")
	e.addCollector("cell-a-flow", "cell-a")
	flow := e.cols["cell-a-flow"]
	flow.Modes = []string{"flow"}
	conv := func(src scanitv1.Source, bucket time.Time, bytes uint64, sampled bool) *scanitv1.Observation {
		o := e.conv("192.168.10.20", "192.168.10.10", 102, "s7comm", bucket, bytes)
		o.Source = src
		o.GetConversation().Sampled = sampled
		o.GetConversation().AppProtoDecoded = src == scanitv1.Source_SOURCE_ZEEK
		return o
	}
	// minute 1: sampled flow estimate only
	e.ingestAs(flow, conv(scanitv1.Source_SOURCE_FLOW, at, 5000, true))
	if bo, s := e.minute(102, at); bo != 5000 || !s {
		t.Fatalf("estimate only: %d sampled=%v", bo, s)
	}
	// unsampled export arrives for the same minute: it replaces the estimate
	e.ingestAs(flow, conv(scanitv1.Source_SOURCE_FLOW, at, 1200, false))
	if bo, s := e.minute(102, at); bo != 1200 || s {
		t.Fatalf("export over estimate: %d sampled=%v", bo, s)
	}
	// the sensor counted the packets: it wins
	e.ingestAs(sensor, conv(scanitv1.Source_SOURCE_ZEEK, at, 1000, false))
	if bo, s := e.minute(102, at); bo != 1000 || s {
		t.Fatalf("sensor over export: %d sampled=%v", bo, s)
	}
	// minute 2: sensor first, then export: still the sensor
	at2 := at.Add(time.Minute)
	e.ingestAs(sensor, conv(scanitv1.Source_SOURCE_ZEEK, at2, 700, false))
	e.ingestAs(flow, conv(scanitv1.Source_SOURCE_FLOW, at2, 900, false))
	if bo, _ := e.minute(102, at2); bo != 700 {
		t.Fatalf("order must not matter: %d", bo)
	}
	// the sensor reports more of the same minute later: its reports add up
	e.ingestAs(sensor, conv(scanitv1.Source_SOURCE_ZEEK, at2, 50, false))
	if bo, _ := e.minute(102, at2); bo != 750 {
		t.Fatalf("one collector's reports of a minute add up: %d", bo)
	}
	// roll-ups are the sum of the chosen minutes, never of every source
	if h, d := e.rollup(102, 3600), e.rollup(102, 86400); h != 1750 || d != 1750 {
		t.Fatalf("roll-ups: hour %d day %d, want 1750", h, d)
	}
	if e.count("flow_stats_src") != 5 { // minute 1: flow estimate, flow, sensor; minute 2: sensor, flow
		t.Fatalf("every source report is kept apart: %d", e.count("flow_stats_src"))
	}
}

// A low-trust collector cannot win the volume by claiming to be the sensor:
// the class comes from its enrolled modes. An import collector may push
// Zeek logs, but they count as an export, below the live sensor.
func TestVolumeClassFromModesNotClaims(t *testing.T) {
	e := newEnv(t)
	at := e.now.Add(-20 * time.Minute)
	o := func(bytes uint64) *scanitv1.Observation {
		x := e.conv("192.168.10.21", "192.168.10.11", 502, "modbus", at, bytes)
		x.Source = scanitv1.Source_SOURCE_ZEEK
		return x
	}
	e.ingestAs(e.collector("cell-a", "sensor"), o(100))
	imp := e.collector("cell-b", "import")
	imp.ZoneID, imp.ID = e.zones["cell-a"], e.cols["cell-a"].ID // same zone, but enrolled for imports
	e.addCollector("cell-a-import", "cell-a")
	imp.ID = e.cols["cell-a-import"].ID
	e.ingestAs(imp, o(999999))
	if bo, _ := e.minute(502, at); bo != 100 {
		t.Fatalf("an imported Zeek log beat the live sensor: %d", bo)
	}
	// a flow collector cannot even send sensor data
	res := e.ingestAs(e.collector("cell-a", "flow"), o(5))
	if res.Rejected != 1 || !strings.Contains(res.Errors[0], "sensor") {
		t.Fatalf("flow collector claiming the sensor: %+v", res)
	}
}

// collect_domains off (the default): names never reach the inventory nor
// the stored evidence.
func TestCollectDomainsSwitch(t *testing.T) {
	e := newEnv(t)
	e.exec("update zones set collect_domains = false where id = $1", e.zones["office"])
	o := e.conv("10.10.40.1", "93.184.216.40", 443, "tls", e.now.Add(-time.Minute), 1)
	o.GetConversation().DstDomain = "health-forum.example"
	e.push("office", o, &scanitv1.Observation{Source: scanitv1.Source_SOURCE_IMPORT, Kind: &scanitv1.Observation_External{
		External: &scanitv1.ExternalSighting{Ip: "93.184.216.40", Domain: "health-forum.example", AsOrg: "Example"},
	}})
	if e.count("conversations where dst_domains <> '{}'") != 0 || e.count("external_endpoints where domain <> ''") != 0 ||
		e.count("external_facts where domain <> ''") != 0 || e.count("observations where payload::text like '%health-forum%'") != 0 {
		t.Fatal("with collect_domains off no name may be stored")
	}
	if e.count("external_endpoints where as_org = 'Example'") != 1 {
		t.Fatal("the rest of the enrichment is kept")
	}
	e.exec("update zones set collect_domains = true where id = $1", e.zones["office"])
	o = e.conv("10.10.40.1", "93.184.216.40", 443, "tls", e.now.Add(-time.Minute), 1)
	o.GetConversation().DstDomain = "health-forum.example"
	e.push("office", o)
	if e.count("conversations where dst_domains = '{health-forum.example}'") != 1 {
		t.Fatal("with the switch on, names are kept")
	}
}

func agentObs(agentID string, ids ...*scanitv1.Identifier) *scanitv1.Observation {
	return &scanitv1.Observation{Source: agentS, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
		Identifiers: append([]*scanitv1.Identifier{agent(agentID)}, ids...),
		Processes:   []*scanitv1.ProcessSighting{{Name: "sshd", Path: "/usr/sbin/sshd"}},
		Software:    []*scanitv1.SoftwareSighting{{Vendor: " OpenBSD ", Product: "OpenSSH", Version: " 9.6p1 "}},
	}}}
}

// Phase 4: a host agent describes its own host only.
func TestAgentDescribesItsOwnHostOnly(t *testing.T) {
	e := newEnv(t)
	e.addCollector("agent-1", "servers")
	a1 := e.cols["agent-1"]
	a1.ZoneID, a1.Agent, a1.Modes = "", true, []string{"agent"} // agents are site-wide, bound to their host
	e.addCollector("agent-2", "servers")
	a2 := e.cols["agent-2"]
	a2.ZoneID, a2.Agent, a2.Modes = "", true, []string{"agent"}
	if r := e.ingestAs(a1, inZone(agentObs("host-1", ip("10.20.0.31")), "servers")); r.Rejected != 0 {
		t.Fatalf("first sighting binds the agent: %+v", r)
	}
	if e.str("select agent_id from collectors where id = $1", a1.ID) != "host-1" {
		t.Fatal("the collector must be bound to its host's agent_id")
	}
	e.push("servers", dev(arp, mac("aa:00:00:00:40:02"), ip("10.20.0.32")))
	for name, o := range map[string]*scanitv1.Observation{
		"another agent_id": inZone(agentObs("host-2", ip("10.20.0.33")), "servers"),
		"two agent_ids":    inZone(agentObs("host-1", agent("host-9")), "servers"),
		"no agent_id":      inZone(dev(agentS, ip("10.20.0.31")), "servers"),
		"conversation of others": inZone(func() *scanitv1.Observation {
			x := e.conv("10.20.0.32", "10.20.0.99", 22, "ssh", e.now.Add(-time.Minute), 1)
			x.Source = agentS
			return x
		}(), "servers"),
	} {
		if r := e.ingestAs(a1, o); r.Rejected != 1 {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// a second agent cannot take the first one's host
	if r := e.ingestAs(a2, inZone(agentObs("host-1"), "servers")); r.Rejected != 1 || !strings.Contains(r.Errors[0], "another collector") {
		t.Fatalf("agent_id of another collector: %+v", r)
	}
	// its own conversations, with processes, are accepted
	c := e.conv("10.20.0.31", "10.20.0.32", 5432, "postgres", e.now.Add(-time.Minute), 10)
	c.Source = agentS
	c.GetConversation().SrcProcess, c.GetConversation().DstProcess = "app-server", "postgres"
	if r := e.ingestAs(a1, inZone(c, "servers")); r.Rejected != 0 {
		t.Fatalf("own conversation: %+v", r)
	}
	if e.count("conversations where src_processes = '{app-server}' and dst_processes = '{postgres}'") != 1 {
		t.Fatal("process-level edge not stored")
	}
	if e.count("software where vendor = 'openbsd' and product = 'openssh' and version = '9.6p1'") != 1 {
		t.Fatal("software must be normalised (vendor, product lower case; trimmed version)")
	}
}

// Phase 5: third-party context and defaults.
func TestThirdPartyAccessContext(t *testing.T) {
	e := newEnv(t)
	vpn := func(dst string, tool, account string) *scanitv1.Observation {
		o := e.conv("10.10.50.1", dst, 3389, "rdp", e.now.Add(-time.Minute), 1)
		o.Source = scanitv1.Source_SOURCE_VPN_LOG
		o.GetConversation().ClassHint = scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY
		o.GetConversation().RemoteAccessTool, o.GetConversation().RemoteAccessAccount = tool, account
		return o
	}
	e.push("office", vpn("198.51.100.50", "OpenVPN", "vendor-jdoe"))
	if e.count("conversations where flow_class = 'third_party' and remote_access_tool = 'openvpn' and remote_access_account = 'vendor-jdoe'") != 1 ||
		e.count("external_endpoints where host(ip) = '198.51.100.50' and third_party_peer") != 1 {
		t.Fatal("third-party context must be kept and the peer remembered")
	}
	// later traffic to the same peer, without a hint, is third-party too
	e.push("office", e.conv("10.10.50.2", "198.51.100.50", 443, "tls", e.now.Add(-time.Minute), 1))
	if e.count("conversations where dst_port = 443 and flow_class = 'third_party'") != 1 {
		t.Fatal("a known third-party peer makes later conversations third-party")
	}
	// a vendor endpoint by category
	e.push("site", &scanitv1.Observation{Source: scanitv1.Source_SOURCE_IMPORT, Kind: &scanitv1.Observation_External{
		External: &scanitv1.ExternalSighting{Ip: "198.51.100.60", Category: "vendor"},
	}})
	e.push("office", e.conv("10.10.50.3", "198.51.100.60", 443, "tls", e.now.Add(-time.Minute), 1))
	if e.count("conversations where dst_port = 443 and flow_class = 'third_party'") != 2 {
		t.Fatal("a vendor endpoint makes its conversations third-party")
	}
	// a remote-access tool from a log is enough; from flow export (a port) it is only a hint
	tv := e.conv("10.10.50.4", "185.188.32.99", 5938, "teamviewer", e.now.Add(-time.Minute), 1)
	tv.Source = scanitv1.Source_SOURCE_FIREWALL_LOG
	tv.GetConversation().RemoteAccessTool = "TeamViewer"
	e.push("office", tv)
	if e.count("conversations where dst_port = 5938 and flow_class = 'third_party' and remote_access_tool = 'teamviewer'") != 1 {
		t.Fatal("a remote-access tool marks the conversation third-party")
	}
	hint := e.conv("10.10.50.5", "185.188.32.98", 6568, "anydesk", e.now.Add(-time.Minute), 1)
	hint.GetConversation().RemoteAccessTool = "anydesk"
	e.push("office", hint)
	if e.count("conversations where dst_port = 6568 and flow_class = 'internet' and remote_access_tool = 'anydesk'") != 1 {
		t.Fatal("a port-based tool hint sets the tool, not the class")
	}
	// hostile strings are cleaned and bounded
	bad := vpn("198.51.100.51", "x'); drop table conversations;--\x00", strings.Repeat("a", 500)+"\n")
	e.push("office", bad)
	if e.count("conversations where length(remote_access_account) <= 128 and remote_access_tool not like '%\x01%' and dst_port = 3389") != 2 {
		t.Fatal("tool and account must be cleaned and bounded")
	}
}

// Collector round 4: <protocol>.serial is a good hint, presence-only agent
// sightings never replace a measured volume, an agent reports inbound
// connections from the listening side.
func TestCollectorRoundFourFacts(t *testing.T) {
	e := newEnv(t)
	e.push("cell-a", withAttrs(dev(scanitv1.Source_SOURCE_ZEEK, mac("00:00:bc:00:00:60"), ip("192.168.10.60")),
		attr("enip.serial", "0X00C0FFEE", 80)))
	if e.device("passive_serial", "0X00C0FFEE") == "" || e.count("identifiers where kind = 'serial'") != 0 {
		t.Fatal("enip.serial is a passive (good) identifier, never a strong one")
	}
	// an agent host listening on 443
	e.addCollector("agent-w", "servers")
	a := e.cols["agent-w"]
	a.ZoneID, a.Agent, a.Modes = "", true, []string{"agent"}
	host := agentObs("host-w", ip("10.20.0.80"))
	host.GetDevice().Processes = []*scanitv1.ProcessSighting{{
		Name: "nginx", Path: "/usr/sbin/nginx",
		Listening: []*scanitv1.ListeningSocket{{Transport: scanitv1.Transport_TRANSPORT_TCP, Port: 443}},
	}}
	e.ingestAs(a, inZone(host, "servers"))
	at := e.now.Add(-10 * time.Minute)
	in := e.conv("10.20.0.80", "203.0.113.80", 443, "https", at, 500)
	in.Source = agentS
	in.GetConversation().DstProcess = ""
	in.GetConversation().SrcProcess = "nginx"
	if r := e.ingestAs(a, inZone(in, "servers")); r.Rejected != 0 {
		t.Fatalf("inbound: %+v", r)
	}
	if e.count("conversations where dst_port = 443 and inbound and src_processes = '{nginx}'") != 1 {
		t.Fatal("a connection to the host's listening port is inbound")
	}
	// presence only (zero counters, sampled): never replaces a measured volume
	e.push("servers", e.conv("10.20.0.80", "203.0.113.80", 443, "https", at.Add(time.Minute), 700))
	seen := e.conv("10.20.0.80", "203.0.113.80", 443, "https", at.Add(time.Minute), 0)
	seen.Source = agentS
	seen.GetConversation().BytesIn, seen.GetConversation().Packets, seen.GetConversation().Flows = 0, 0, 3
	seen.GetConversation().Sampled = true
	e.ingestAs(a, inZone(seen, "servers"))
	if bo, s := e.minute(443, at.Add(time.Minute)); bo != 700 || s {
		t.Fatalf("a presence-only sighting replaced a measured volume: %d sampled=%v", bo, s)
	}
	// alone, it shows as seen (flows) without volume
	alone := e.conv("10.20.0.80", "203.0.113.80", 443, "https", at.Add(2*time.Minute), 0)
	alone.Source = agentS
	alone.GetConversation().BytesIn, alone.GetConversation().Packets, alone.GetConversation().Flows = 0, 0, 3
	alone.GetConversation().Sampled = true
	e.ingestAs(a, inZone(alone, "servers"))
	var bo, fl int64
	var sampled bool
	if err := e.pool.QueryRow(context.Background(), `select f.bytes_out, f.flows, f.sampled from flow_stats f join conversations c on c.id = f.conversation_id
		where c.dst_port = 443 and f.granularity = 60 and f.bucket = $1`, at.Add(2*time.Minute)).Scan(&bo, &fl, &sampled); err != nil {
		t.Fatal(err)
	}
	if bo != 0 || fl != 3 || !sampled {
		t.Fatalf("presence only: %d bytes, %d flows, sampled=%v", bo, fl, sampled)
	}
}
