package ingest

import (
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// agentCollector returns a site-wide agent-mode collector (as enrolled in
// agent mode: bound to its host, not to a zone).
func (e *env) agentCollector(name string, modes ...string) Collector {
	e.t.Helper()
	e.addCollector(name, "servers")
	c := e.cols[name]
	if len(modes) == 0 {
		modes = []string{"agent"}
	}
	c.ZoneID, c.Agent, c.Modes = "", true, modes
	e.cols[name] = c
	return c
}

// F-41 (bypass): an agent cannot plant its agent_id on another device through
// a link endpoint, then bind to that device with an agent_id-only sighting.
func TestF41AgentIDThroughLinkEndpoint(t *testing.T) {
	e := newEnv(t)
	e.push("servers", withAttrs(dev(snmp, mac("aa:00:00:00:41:11"), ip("10.20.0.111")), attr("vendor", "Netgear", 90)))
	sw := e.device("mac", "aa:00:00:00:41:11")
	a := e.agentCollector("agent-link")
	l := link(ep(agent("rogue"), mac("aa:00:00:00:41:11")), ep(mac("aa:00:00:00:41:12")), scanitv1.LinkKind_LINK_KIND_LLDP)
	l.Source = agentS
	e.ingestAs(a, inZone(l, "servers"))
	e.ingestAs(a, inZone(withAttrs(agentObs("rogue"), attr("vendor", "Evil", 100)), "servers"))
	if e.count("identifiers where device_id = $1 and kind = 'agent_id'", sw) != 0 ||
		e.str("select vendor from devices where id = $1", sw) != "Netgear" {
		t.Fatal("an agent_id planted through a link endpoint let the agent adopt the switch")
	}
}

// F-41 (bypass): an agent-mode collector with another mode may not carry
// agent_id identifiers in a sighting of another source, which skips the
// agent checks.
func TestF41AgentIDFromAnotherSource(t *testing.T) {
	e := newEnv(t)
	e.push("servers", withAttrs(dev(snmp, mac("aa:00:00:00:41:21"), ip("10.20.0.121")), attr("vendor", "Netgear", 90)))
	sw := e.device("mac", "aa:00:00:00:41:21")
	a := e.agentCollector("agent-scan", "agent", "scan")
	if r := e.ingestAs(a, inZone(dev(nmap, agent("rogue"), mac("aa:00:00:00:41:21")), "servers")); r.Rejected != 1 {
		t.Fatalf("agent_id outside the agent's own device sighting must be refused: %+v", r)
	}
	e.ingestAs(a, inZone(withAttrs(agentObs("rogue"), attr("vendor", "Evil", 100)), "servers"))
	if e.count("identifiers where device_id = $1 and kind = 'agent_id'", sw) != 0 ||
		e.str("select vendor from devices where id = $1", sw) != "Netgear" {
		t.Fatal("an agent_id from an nmap sighting let the agent adopt the switch")
	}
}

// F-41/F-48 (bypass): a bound agent cannot plant another agent_id on a device
// through its conversations, for a second agent-mode collector to bind.
func TestF41AgentIDThroughConversation(t *testing.T) {
	e := newEnv(t)
	e.push("servers", withAttrs(dev(snmp, mac("aa:00:00:00:41:31"), ip("10.20.0.131")), attr("vendor", "Netgear", 90)))
	sw := e.device("mac", "aa:00:00:00:41:31")
	a := e.agentCollector("agent-a")
	if r := e.ingestAs(a, inZone(agentObs("host-a", mac("aa:00:00:00:41:3a"), ip("10.20.0.130")), "servers")); r.Accepted != 1 {
		t.Fatalf("own host: %+v", r)
	}
	c := e.conv("10.20.0.130", "10.20.0.131", 22, "ssh", e.now.Add(-time.Minute), 1)
	c.Source = agentS
	c.GetConversation().Dst = ep(ip("10.20.0.131"), mac("aa:00:00:00:41:31"), agent("phantom"))
	if r := e.ingestAs(a, inZone(c, "servers")); r.Rejected != 1 {
		t.Fatalf("a conversation end carrying another agent_id must be refused: %+v", r)
	}
	b := e.agentCollector("agent-b")
	e.ingestAs(b, inZone(withAttrs(agentObs("phantom"), attr("vendor", "Evil", 100)), "servers"))
	if e.count("identifiers where device_id = $1 and kind = 'agent_id'", sw) != 0 ||
		e.str("select vendor from devices where id = $1", sw) != "Netgear" {
		t.Fatal("a second agent bound to the switch through a planted agent_id")
	}
	// naming its own host by its agent_id in a conversation stays allowed
	own := e.conv("10.20.0.130", "10.20.0.131", 443, "https", e.now.Add(-time.Minute), 1)
	own.Source = agentS
	own.GetConversation().Src = ep(ip("10.20.0.130"), agent("host-a"))
	if r := e.ingestAs(a, inZone(own, "servers")); r.Rejected != 0 {
		t.Fatalf("own agent_id on its own end: %+v", r)
	}
}

// F-48 (trust on first use, residual): before a host's agent reports, a rogue
// agent-mode collector can claim that host's agent_id, but only for a new,
// empty device: naming the host's MAC is queued, the host is unchanged, and
// the real agent is then refused until an admin revokes the rogue collector.
func TestF48FirstBindingCannotAdoptTheHost(t *testing.T) {
	e := newEnv(t)
	e.push("servers", withAttrs(dev(snmp, mac("aa:00:00:00:48:01"), ip("10.20.0.148")), attr("vendor", "Dell", 90)))
	hostDev := e.device("mac", "aa:00:00:00:48:01")
	rogue := e.agentCollector("rogue")
	if r := e.ingestAs(rogue, inZone(agentObs("host-48", mac("aa:00:00:00:48:01")), "servers")); r.Quarantined != 1 {
		t.Fatalf("naming the host's MAC at binding must be queued: %+v", r)
	}
	if r := e.ingestAs(rogue, inZone(withAttrs(agentObs("host-48"), attr("vendor", "Evil", 100)), "servers")); r.Accepted != 1 {
		t.Fatalf("agent_id alone binds to a new device: %+v", r)
	}
	if e.device("agent_id", "host-48") == hostDev || e.str("select vendor from devices where id = $1", hostDev) != "Dell" {
		t.Fatal("the rogue binding reached the real host")
	}
	real := e.agentCollector("real")
	if r := e.ingestAs(real, inZone(agentObs("host-48", mac("aa:00:00:00:48:01"), ip("10.20.0.148")), "servers")); r.Rejected != 1 {
		t.Fatalf("an agent_id bound to another active collector must be refused: %+v", r)
	}
}
