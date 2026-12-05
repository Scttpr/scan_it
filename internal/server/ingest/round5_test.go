package ingest

import (
	"strings"
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// Round 5: remote_access_evidence decides; the strongest evidence stays on
// the edge; the account is dropped unless the zone keeps it.
func TestRemoteAccessEvidence(t *testing.T) {
	e := newEnv(t)
	sight := func(src, dst string, port uint32, tool string, ev scanitv1.RemoteAccessEvidence, source scanitv1.Source) *scanitv1.Observation {
		o := e.conv(src, dst, port, "x", e.now.Add(-time.Minute), 1)
		o.Source = source
		o.GetConversation().RemoteAccessTool, o.GetConversation().RemoteAccessEvidence = tool, ev
		o.GetConversation().RemoteAccessAccount = "acct-" + tool
		return o
	}
	// DOMAIN and PORT name the tool only, even from a log source
	e.push("office", sight("10.10.60.1", "203.0.113.61", 5938, "teamviewer", scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_DOMAIN, scanitv1.Source_SOURCE_FIREWALL_LOG))
	e.push("office", sight("10.10.60.2", "203.0.113.62", 6568, "anydesk", scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PORT, scanitv1.Source_SOURCE_FIREWALL_LOG))
	if e.count("conversations where remote_access_tool in ('teamviewer', 'anydesk') and flow_class = 'internet'") != 2 ||
		e.count("conversations where remote_access_evidence = 2 and remote_access_tool = 'teamviewer'") != 1 {
		t.Fatal("domain/port evidence sets the tool, never the class")
	}
	// LOG evidence from flow export (a source that alone would be a hint) classes
	e.push("office", sight("10.10.60.3", "203.0.113.63", 1194, "openvpn", scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_LOG, scanitv1.Source_SOURCE_FLOW))
	if e.count("conversations where remote_access_tool = 'openvpn' and flow_class = 'third_party' and remote_access_evidence = 4") != 1 {
		t.Fatal("log evidence classes the conversation third-party")
	}
	// the strongest evidence stays: a later port hint naming another tool does not replace it
	e.push("office", sight("10.10.60.3", "203.0.113.63", 1194, "wireguard", scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PORT, scanitv1.Source_SOURCE_FLOW))
	if e.count("conversations where dst_port = 1194 and remote_access_tool = 'openvpn' and remote_access_evidence = 4") != 1 {
		t.Fatal("a weaker hint replaced the strongest evidence")
	}
	// a stronger one upgrades a hint
	e.push("office", sight("10.10.60.2", "203.0.113.62", 6568, "anydesk", scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PROCESS, scanitv1.Source_SOURCE_FIREWALL_LOG))
	if e.count("conversations where dst_port = 6568 and flow_class = 'third_party' and remote_access_evidence = 3") != 1 {
		t.Fatal("process evidence upgrades the edge")
	}
	// collect_access_accounts off: dropped on ingest, also from the stored evidence
	e.exec("update zones set collect_access_accounts = false where id = $1", e.zones["office"])
	e.push("office", sight("10.10.60.4", "203.0.113.64", 3389, "rdp-gateway", scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_LOG, scanitv1.Source_SOURCE_VPN_LOG))
	if e.count("conversations where dst_port = 3389 and remote_access_account = ''") != 1 ||
		e.count("observations where payload::text like '%acct-rdp-gateway%'") != 0 {
		t.Fatal("with collect_access_accounts off the account must not be stored")
	}
}

// presence_only and inbound from the sighting win over the heuristics.
func TestPresenceAndInboundFromSighting(t *testing.T) {
	e := newEnv(t)
	at := e.now.Add(-10 * time.Minute)
	e.push("servers", e.conv("10.20.0.90", "203.0.113.90", 8443, "https", at, 900))
	// counters present but the collector says presence only: never replaces the measurement
	p := e.conv("10.20.0.90", "203.0.113.90", 8443, "https", at, 5)
	p.Source = scanitv1.Source_SOURCE_ZEEK
	p.GetConversation().PresenceOnly = true
	e.push("servers", p)
	if bo, _ := e.minute(8443, at); bo != 900 {
		t.Fatalf("presence-only sighting replaced the measured volume: %d", bo)
	}
	// inbound from the sighting, no listening socket known
	in := e.conv("10.20.0.91", "203.0.113.91", 9000, "x", at, 1)
	in.GetConversation().Inbound = true
	e.push("servers", in)
	if e.count("conversations where dst_port = 9000 and inbound") != 1 {
		t.Fatal("inbound from the sighting must be kept")
	}
}

// F-19 residual: a link end known only by its MAC, named by another zone's
// collector, never places the device: every arrival order of the rightful
// zone's sighting, the foreign link and a site-wide report ends the same.
func TestF19LinkEndpointEveryArrivalOrder(t *testing.T) {
	const target = "aa:00:00:00:19:71"
	sightings := map[string]func(e *env) *Result{
		"rightful": func(e *env) *Result {
			return e.pushRes("servers", withAttrs(dev(snmp, mac(target), ip("10.20.0.71")), attr("vendor", "Real", 90)))
		},
		"foreign-link": func(e *env) *Result {
			return e.pushRes("office", link(ep(mac("aa:00:00:00:19:70"), ip("10.10.19.70")), ep(mac(target)), scanitv1.LinkKind_LINK_KIND_LLDP))
		},
		"site-wide": func(e *env) *Result {
			return e.pushRes("site", withAttrs(dev(scanitv1.Source_SOURCE_IMPORT, mac(target), ip("10.20.0.71")), attr("model", "SiteModel", 50)))
		},
	}
	orders := [][]string{
		{"rightful", "foreign-link", "site-wide"},
		{"rightful", "site-wide", "foreign-link"},
		{"foreign-link", "rightful", "site-wide"},
		{"foreign-link", "site-wide", "rightful"},
		{"site-wide", "rightful", "foreign-link"},
		{"site-wide", "foreign-link", "rightful"},
	}
	want := ""
	for _, order := range orders {
		e := newEnv(t)
		for _, s := range order {
			if r := sightings[s](e); r.Rejected != 0 {
				t.Fatalf("%v: %s rejected: %+v", order, s, r)
			}
		}
		got := e.devState(target) + " | links " + e.str(`select string_agg(least(coalesce(za.name, '-'), coalesce(zb.name, '-')) || '~' || greatest(coalesce(za.name, '-'), coalesce(zb.name, '-')), ',')
			from physical_links l join devices a on a.id = l.a_device join devices b on b.id = l.b_device
			left join zones za on za.id = a.zone_id left join zones zb on zb.id = b.zone_id`) +
			" | unplaced " + itoa(e.count("devices where unplaced")) + " | devices " + itoa(e.liveDevices())
		if want == "" {
			want = got
			continue
		}
		if got != want {
			t.Errorf("%v:\n got %s\nwant %s", order, got, want)
		}
	}
	if !strings.HasPrefix(want, "servers | ") || !strings.Contains(want, "unplaced 0 | devices 2") || !strings.Contains(want, "links ") {
		t.Fatalf("end state: %s", want)
	}
	// alone, the foreign link leaves the end unplaced and provisional
	e := newEnv(t)
	sightings["foreign-link"](e)
	if e.count("devices where unplaced and zone_id is null and provisional and claimed_by is null") != 1 {
		t.Fatal("a foreign MAC-only link end must stay unplaced")
	}
}

// F-41: an agent binds only to a brand-new device; naming an existing device
// (at binding or afterwards) is queued for review, never applied, and the
// agent's top trust class never reaches another device.
func TestF41AgentCannotAdoptAnotherDevice(t *testing.T) {
	e := newEnv(t)
	e.push("servers", withAttrs(dev(snmp, mac("aa:00:00:00:41:01"), ip("10.20.0.41")), attr("vendor", "Netgear", 90)))
	sw := e.device("mac", "aa:00:00:00:41:01")
	e.addCollector("agent-x", "servers")
	a := e.cols["agent-x"]
	a.ZoneID, a.Agent, a.Modes = "", true, []string{"agent"}
	// first report names the switch's MAC
	r := e.ingestAs(a, inZone(withAttrs(agentObs("rogue", mac("aa:00:00:00:41:01")), attr("vendor", "Evil", 100)), "servers"))
	if r.Quarantined != 1 || r.Rejected != 0 {
		t.Fatalf("adoption must be queued: %+v", r)
	}
	if e.count("collectors where id = $1 and agent_id is null", a.ID) != 1 || e.count("identifiers where kind = 'agent_id'") != 0 ||
		e.str("select vendor from devices where id = $1", sw) != "Netgear" ||
		e.count("quarantined_sightings where conflict_kind = 'agent_adoption' and device_id = $1", sw) != 1 {
		t.Fatal("the agent must stay unbound and the switch unchanged")
	}
	// its conversations are refused while it has no host
	c := e.conv("10.20.0.41", "10.20.0.9", 22, "ssh", e.now.Add(-time.Minute), 1)
	c.Source = agentS
	if r := e.ingestAs(a, inZone(c, "servers")); r.Rejected != 1 {
		t.Fatalf("conversation of an unbound agent: %+v", r)
	}
	// a brand-new host binds; naming the switch afterwards is queued too
	if r := e.ingestAs(a, inZone(agentObs("rogue", mac("aa:00:00:00:41:99"), ip("10.20.0.99")), "servers")); r.Accepted != 1 {
		t.Fatalf("own host: %+v", r)
	}
	r = e.ingestAs(a, inZone(withAttrs(agentObs("rogue", ip("10.20.0.99"), mac("aa:00:00:00:41:01")), attr("vendor", "Evil", 100)), "servers"))
	if r.Quarantined != 1 || e.str("select vendor from devices where id = $1", sw) != "Netgear" ||
		e.count("identifiers where device_id = $1 and kind = 'agent_id'", sw) != 0 {
		t.Fatalf("after binding, another device's MAC is queued: %+v", r)
	}
	// the agent's fabricated conversation for the switch is refused
	c2 := e.conv("10.20.0.41", "10.20.0.9", 502, "modbus", e.now.Add(-time.Minute), 1)
	c2.Source = agentS
	if r := e.ingestAs(a, inZone(c2, "servers")); r.Rejected != 1 {
		t.Fatalf("conversation of another device: %+v", r)
	}
}

// F-19 (decision, round 5): a second claim with authority from another zone
// puts the device under review: unplaced pending review (provisional, no
// claimant, zone = the zone whose CIDR alone holds its addresses, otherwise
// none), both claims queued in one group, the evidence of both kept.
func TestF19ConflictingAuthority(t *testing.T) {
	e := newEnv(t)
	e.push("office", withAttrs(dev(snmp, mac("aa:00:00:00:19:30"), ip("10.10.19.30")), attr("vendor", "OfficeSays", 80)))
	res := e.pushRes("servers", withAttrs(dev(snmp, mac("aa:00:00:00:19:30"), ip("10.20.0.130")), attr("vendor", "ServersSay", 80)))
	d := e.device("mac", "aa:00:00:00:19:30")
	if res.Quarantined != 2 || e.count("devices where id = $1 and zone_id is null and provisional and conflict_pending and not zone_authoritative and claimed_by is null", d) != 1 ||
		e.count("attributes where device_id = $1 and value in ('OfficeSays', 'ServersSay')", d) != 2 || e.device("ip", "10.20.0.130") != d {
		t.Fatalf("the device is unplaced pending review and keeps both claims' evidence: %+v", res)
	}
	if e.count("quarantined_sightings where device_id = $1 and status = 'open' and conflict_kind = 'conflicting_authority' and conflict_group = $2 and suggested_zone_id is null",
		d, ConflictGroup(d)) != 2 {
		t.Fatal("both claims go to review in one group, without a suggestion when the addresses lie in two zones")
	}
	// a third claim with authority joins the review; the device stays pending
	e.push("office", withAttrs(dev(snmp, mac("aa:00:00:00:19:30"), ip("10.10.19.30")), attr("vendor", "OfficeSays", 80)))
	if e.count("devices where id = $1 and conflict_pending and zone_id is null", d) != 1 {
		t.Fatal("a later claim must not place a device under review")
	}
	// a public address in the DMZ (outside every CIDR) counts for the DMZ;
	// a servers claim then: the suggestion is the zone holding every address
	// of the device in its CIDR (servers only: the public address is in none)
	e.push("dmz", dev(snmp, mac("aa:00:00:00:19:40"), ip("198.51.100.40")))
	e.pushRes("servers", dev(snmp, mac("aa:00:00:00:19:40"), ip("10.20.0.140")))
	d2 := e.device("mac", "aa:00:00:00:19:40")
	if e.count("quarantined_sightings where conflict_group = $1 and suggested_zone_id = $2 and reason like '%Suggested: zone servers%'",
		ConflictGroup(d2), e.zones["servers"]) != 2 || e.str("select zone_id::text from devices where id = $1", d2) != e.zones["servers"] ||
		e.count("devices where id = $1 and conflict_pending and provisional", d2) != 1 {
		t.Fatal("the device under review shows the suggested zone, provisional")
	}
}

// F-19 (decision, rules 1 and 4): a site-wide report is a claim with
// authority; a zone-bound claim on its device opens a review, it is never a
// take-over; nothing is deleted.
func TestF19SiteWideDevicesAreNotTakenOver(t *testing.T) {
	e := newEnv(t)
	e.push("site", withAttrs(dev(arp, mac("aa:00:00:00:19:50")), attr("vendor", "SiteSays", 50)))
	d := e.device("mac", "aa:00:00:00:19:50")
	e.pushRes("office", withAttrs(dev(snmp, mac("aa:00:00:00:19:50"), ip("10.10.19.50")), attr("vendor", "Mine", 90)))
	if e.count("devices where id = $1 and conflict_pending and claimed_by is null and not zone_authoritative", d) != 1 ||
		e.count("attributes where device_id = $1 and value = 'SiteSays'", d) != 1 {
		t.Fatal("a site-wide device must not be taken over")
	}
	if e.count("quarantined_sightings where conflict_kind = 'conflicting_authority' and conflict_group = $1", ConflictGroup(d)) != 2 {
		t.Fatal("both claims (site-wide placement, office claim) go to review")
	}
}

// F-19: every arrival order of two claims with authority from different
// zones and a site-wide report ends in byte-for-byte the same device state
// (every column but its id and timestamps), the same identifiers and facts,
// and the same review queue.
func TestF19ConflictEveryArrivalOrderFullState(t *testing.T) {
	const target = "aa:00:00:00:19:81"
	sightings := map[string]func(e *env) *Result{
		"servers": func(e *env) *Result {
			return e.pushRes("servers", withAttrs(dev(snmp, mac(target), ip("10.20.0.81")), attr("vendor", "Real", 90)))
		},
		"office": func(e *env) *Result {
			return e.pushRes("office", withAttrs(dev(snmp, mac(target), ip("10.10.19.81")), attr("vendor", "Claimed", 90)))
		},
		"site-wide": func(e *env) *Result {
			return e.pushRes("site", withAttrs(dev(scanitv1.Source_SOURCE_IMPORT, mac(target), ip("10.20.0.81")), attr("model", "SiteModel", 50)))
		},
	}
	orders := [][]string{
		{"servers", "office", "site-wide"},
		{"servers", "site-wide", "office"},
		{"office", "servers", "site-wide"},
		{"office", "site-wide", "servers"},
		{"site-wide", "servers", "office"},
		{"site-wide", "office", "servers"},
	}
	want := ""
	for _, order := range orders {
		e := newEnv(t)
		for _, s := range order {
			if r := sightings[s](e); r.Rejected != 0 {
				t.Fatalf("%v: %s rejected: %+v", order, s, r)
			}
		}
		d := e.device("mac", target)
		row := e.str(`select (to_jsonb(d) - 'id' - 'first_seen' - 'last_seen' - 'created_at' - 'updated_at' - 'site_id'
			|| jsonb_build_object('zone', (select name from zones where id = d.zone_id)) - 'zone_id')::text from devices d where id = $1`, d)
		got := row + " | " + e.devState(target) + " | queue " + e.str(`select string_agg(c.name || ':' || q.status || ':' || q.conflict_kind || ':' ||
			coalesce((select name from zones where id = q.suggested_zone_id), '-') || ':' || (q.conflict_group = $1)::text || ':' || q.seen_count, ',' order by c.name)
			from quarantined_sightings q join collectors c on c.id = q.collector_id`, ConflictGroup(d)) +
			" | devices " + itoa(e.liveDevices()) + " | evidence " + itoa(e.count("observations"))
		if want == "" {
			want = got
			continue
		}
		if got != want {
			t.Errorf("%v:\n got %s\nwant %s", order, got, want)
		}
	}
	if !strings.Contains(want, `"conflict_pending": true`) || !strings.Contains(want, "col-office:open:conflicting_authority") {
		t.Fatalf("end state: %s", want)
	}
}

// F-43: collect_access_accounts (default off) scrubs the remote-access
// account on ingest whatever the source, before the evidence is encoded.
func TestF43AccountScrubbedFromEverySource(t *testing.T) {
	e := newEnv(t)
	e.exec("update zones set collect_access_accounts = false")
	for n, src := range []scanitv1.Source{
		scanitv1.Source_SOURCE_FLOW, scanitv1.Source_SOURCE_ZEEK, scanitv1.Source_SOURCE_VPN_LOG,
		scanitv1.Source_SOURCE_FIREWALL_LOG, scanitv1.Source_SOURCE_IMPORT, scanitv1.Source_SOURCE_DNS_LOG,
	} {
		o := e.conv("10.10.43."+itoa(n+1), "203.0.113.43", uint32(4300+n), "x", e.now.Add(-time.Minute), 1)
		o.Source = src
		o.GetConversation().RemoteAccessTool, o.GetConversation().RemoteAccessAccount = "openvpn", "person-"+src.String()
		if r := e.pushRes("office", o); r.Rejected != 0 {
			t.Fatalf("%s: %+v", src, r)
		}
		if e.count("conversations where dst_port = $1 and remote_access_account = '' and remote_access_tool = 'openvpn'", 4300+n) != 1 ||
			e.count("observations where payload::text like $1", "%person-"+src.String()+"%") != 0 {
			t.Errorf("%s: the account must be dropped on ingest", src)
		}
	}
	// switched on, it is kept
	e.exec("update zones set collect_access_accounts = true where id = $1", e.zones["office"])
	o := e.conv("10.10.43.99", "203.0.113.43", 4399, "x", e.now.Add(-time.Minute), 1)
	o.Source = scanitv1.Source_SOURCE_VPN_LOG
	o.GetConversation().RemoteAccessTool, o.GetConversation().RemoteAccessAccount = "openvpn", "kept-account"
	e.push("office", o)
	if e.count("conversations where dst_port = 4399 and remote_access_account = 'kept-account'") != 1 {
		t.Fatal("with the switch on the account is kept")
	}
}

// F-49: a device created as the end of a conversation is a placeholder, not
// a placement: no claimant, no authority; the first authoritative sighting
// places it without review.
func TestF49ConversationEndIsNotAPlacement(t *testing.T) {
	e := newEnv(t)
	e.push("office", e.conv("10.10.49.1", "10.10.49.2", 445, "smb", e.now.Add(-time.Minute), 1))
	d := e.device("ip", "10.10.49.2")
	if e.count("devices where id = $1 and placeholder and claimed_by is null and not zone_authoritative", d) != 1 {
		t.Fatal("a conversation end must be a placeholder")
	}
	r := e.pushRes("office", dev(snmp, mac("aa:00:00:00:49:02"), ip("10.10.49.2")))
	if r.Quarantined != 0 || e.count("devices where id = $1 and not placeholder and zone_authoritative and zone_id = $2", d, e.zones["office"]) != 1 {
		t.Fatalf("the authoritative sighting places the placeholder: %+v", r)
	}
}

// F-46: within the best class, the collectors with authority over the zone
// of an internal end are preferred, and among them the median report wins:
// one collector cannot inflate a minute.
func TestF46VolumeFromAuthorityAndMedian(t *testing.T) {
	e := newEnv(t)
	cols := map[string]Collector{}
	for _, n := range []string{"office-a", "office-b", "office-c"} {
		e.addCollector(n, "office")
		c := e.cols[n]
		c.Modes = []string{"flow"}
		cols[n] = c
	}
	e.addCollector("servers-x", "servers")
	x := e.cols["servers-x"]
	x.Modes = []string{"flow"}
	cols["servers-x"] = x
	report := func(col string, at time.Time, bytes uint64) {
		o := e.conv("10.10.46.1", "10.10.46.2", 4646, "x", at, bytes)
		o.Source = scanitv1.Source_SOURCE_FLOW
		if col != "servers-x" {
			o = inZone(o, "office")
		}
		if r := e.ingestAs(cols[col], o); r.Rejected != 0 {
			t.Fatalf("%s: %+v", col, r)
		}
	}
	m1, m2 := e.now.Add(-20*time.Minute), e.now.Add(-19*time.Minute)
	report("office-a", m1, 100)
	report("servers-x", m1, 99999)
	if bo, _ := e.minute(4646, m1); bo != 100 {
		t.Fatalf("a collector without authority over the zone inflated the minute: %d", bo)
	}
	report("office-a", m2, 100)
	report("office-b", m2, 300)
	report("office-c", m2, 90000)
	report("servers-x", m2, 99999)
	if bo, _ := e.minute(4646, m2); bo != 300 {
		t.Fatalf("the median of the reports with authority must win: %d", bo)
	}
}
