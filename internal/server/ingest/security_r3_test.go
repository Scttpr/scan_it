package ingest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// devState describes a device for comparisons: zone, identifiers, facts
// (with the collector that reported them), and the review queue.
func (e *env) devState(macValue string) string {
	e.t.Helper()
	d := e.device("mac", macValue)
	if d == "" {
		return "no device"
	}
	zone := e.str("select coalesce((select z.name from devices d join zones z on z.id = d.zone_id where d.id = $1), '-')", d)
	ids := e.str(`select string_agg(kind || '=' || value || '@' || coalesce((select name from zones where id = i.zone_id), '-'), ',' order by kind, value)
		from identifiers i where device_id = $1`, d)
	facts := e.str(`select string_agg(a.key || '=' || a.value || '/' || c.name, ',' order by a.key, a.value)
		from attributes a join collectors c on c.id = a.collector_id where a.device_id = $1`, d)
	flags := e.str("select provisional::text || '/' || zone_authoritative::text from devices where id = $1", d)
	queue := e.str(`select string_agg(c.name || ':' || q.status || ':' || (q.device_id = $1)::text || ':' || coalesce(q.observation->'device'->'attributes'->0->>'value', ''), ',' order by c.name)
		from quarantined_sightings q join collectors c on c.id = q.collector_id`, d)
	return strings.Join([]string{zone, ids, facts, flags, queue}, " | ")
}

// F-20: links need an end in the collector's zone; conversations between two
// other zones are accepted only from transit observers (flow, sensor), never
// refresh the foreign devices, and create placeholders only within a budget.
func TestF20ForeignToForeignEdges(t *testing.T) {
	e := newEnv(t)
	e.push("servers", dev(arp, mac("aa:00:00:00:20:01"), ip("10.20.0.21")), dev(arp, mac("aa:00:00:00:20:02"), ip("10.20.0.22")))
	srv := e.device("mac", "aa:00:00:00:20:01")
	seen := e.str("select last_seen::text || sources::text from devices where id = $1", srv)

	// links between two server-zone devices, from the office collector
	res := e.pushRes("office", link(ep(mac("aa:00:00:00:20:01")), ep(mac("aa:00:00:00:20:02")), scanitv1.LinkKind_LINK_KIND_LLDP))
	if res.Rejected != 1 || e.count("physical_links") != 0 {
		t.Fatalf("a link with no end in the collector's zone must be refused: %+v", res)
	}
	// conversations between two other zones: import (or scan) collectors get them queued
	at := e.now.Add(-2 * time.Minute)
	c := Collector{ID: e.cols["office"].ID, SiteID: e.site, ZoneID: e.zones["office"], Modes: []string{"import"}}
	fwLog := func(o *scanitv1.Observation) *scanitv1.Observation {
		o.Source = scanitv1.Source_SOURCE_FIREWALL_LOG
		return o
	}
	r, err := e.ing.IngestBatch(context.Background(), c, uuid.NewString(), "", []*scanitv1.Observation{fwLog(e.conv("10.20.0.21", "10.20.0.22", 22, "ssh", at, 1))})
	if err != nil || r.Quarantined != 1 || e.count("conversations") != 0 {
		t.Fatalf("import-only collector, transit conversation: %+v %v", r, err)
	}
	// a flow collector may report transit traffic, without refreshing the ends
	c.Modes = []string{"flow"}
	r, err = e.ing.IngestBatch(context.Background(), c, uuid.NewString(), "", []*scanitv1.Observation{e.conv("10.20.0.21", "10.20.0.22", 22, "ssh", at, 1)})
	if err != nil || r.Accepted != 1 || r.Quarantined != 0 || e.count("conversations") != 1 {
		t.Fatalf("flow collector, transit conversation: %+v %v", r, err)
	}
	if got := e.str("select last_seen::text || sources::text from devices where id = $1", srv); got != seen {
		t.Fatalf("a foreign device was refreshed: %s -> %s", seen, got)
	}
	// placeholders in other zones are budgeted
	var obs []*scanitv1.Observation
	for i := 0; i < MaxRemotePlaceholdersPerHour+10; i++ {
		obs = append(obs, e.conv("10.20.0.21", "10.20.0."+itoa(100+i), 22, "ssh", at, 1))
	}
	r, err = e.ing.IngestBatch(context.Background(), c, uuid.NewString(), "", obs)
	if err != nil {
		t.Fatal(err)
	}
	if n := e.count("devices where seen_from_outside"); n > MaxRemotePlaceholdersPerHour {
		t.Fatalf("%d placeholders created, the budget is %d", n, MaxRemotePlaceholdersPerHour)
	}
	if r.Rejected == 0 {
		t.Fatal("conversations beyond the placeholder budget must be refused")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// F-23: a low-trust source cannot win the shown value by claiming
// confidence 100, and one collector cannot evict another's facts.
func TestF23FactRanking(t *testing.T) {
	e := newEnv(t)
	e.push("servers", withAttrs(dev(snmp, mac("aa:00:00:00:23:01"), ip("10.20.0.23")), attr("vendor", "Cisco", 60)))
	d := e.device("mac", "aa:00:00:00:23:01")
	e.addCollector("servers-2", "servers")
	e.push("servers-2", withAttrs(dev(arp, mac("aa:00:00:00:23:01")), attr("vendor", "EVIL", 100)))
	if v := e.str("select vendor from devices where id = $1", d); v != "Cisco" {
		t.Fatalf("an ARP claim of 100 beat SNMP: %s", v)
	}
	// a flood of facts from one collector only evicts its own rows
	obs := withAttrs(dev(arp, mac("aa:00:00:00:23:01")))
	for round := 0; round < 3; round++ {
		o := withAttrs(dev(arp, mac("aa:00:00:00:23:01")))
		for i := 0; i < 120; i++ {
			o.GetDevice().Attributes = append(o.GetDevice().Attributes, attr("x"+itoa(round)+"_"+itoa(i), strings.Repeat("y", 200), 100))
		}
		e.push("servers-2", o)
	}
	_ = obs
	if e.count("attributes where device_id = $1 and collector_id = $2 and value = 'Cisco'", d, e.cols["servers"].ID) != 1 ||
		e.count("attributes where device_id = $1 and collector_id = $2", d, e.cols["servers-2"].ID) != MaxAttributesPerDevice {
		t.Fatal("caps are per collector")
	}
	// within one collector, identity keys outlive bulky detail
	if e.count("attributes where device_id = $1 and collector_id = $2 and key = 'vendor'", d, e.cols["servers-2"].ID) != 1 {
		t.Fatal("identity keys must not be evicted in favour of bulkier ones")
	}
}

// The passive sensor's per-protocol keys feed the display columns and its
// serial identifiers (ENIP:...) are strong.
func TestSensorProtocolFacts(t *testing.T) {
	e := newEnv(t)
	e.push("cell-a", withAttrs(dev(scanitv1.Source_SOURCE_ZEEK, ip("192.168.10.50"), mac("00:00:bc:00:00:50"), serial("ENIP:1:0X00C0FFEE")),
		attr("enip.vendor", "Rockwell Automation", 80), attr("enip.product_name", "1756-L83E/B", 80), attr("enip.revision", "33.11", 80),
		attr("modbus.writes_from", "192.168.10.30,192.168.10.31", 60), attr("device_kind", "plc", 80)))
	d := e.device("passive_serial", "ENIP:1:0X00C0FFEE") // F-40: decoded from traffic, a good identifier
	if got := e.str("select vendor || '|' || model || '|' || firmware || '|' || kind from devices where id = $1", d); got != "Rockwell Automation|1756-L83E/B|33.11|plc" {
		t.Fatalf("display columns from per-protocol keys: %s", got)
	}
	// dotted keys from a CSV import are ordinary attributes
	e.push("office", withAttrs(dev(scanitv1.Source_SOURCE_IMPORT, mac("aa:00:00:00:23:77"), ip("10.10.23.77")), attr("os.version", "22H2", 60)))
	if e.count("attributes where key = 'os.version' and value = '22H2'") != 1 {
		t.Fatal("dotted keys are stored as they are")
	}
}

// F-28: a collector may only push the sources of its modes.
func TestF28SourcesFollowModes(t *testing.T) {
	e := newEnv(t)
	c := Collector{ID: e.cols["office"].ID, SiteID: e.site, ZoneID: e.zones["office"], Modes: []string{"scan"}}
	nm := dev(nmap, mac("aa:00:00:00:28:01"), ip("10.10.28.1"))
	zk := dev(scanitv1.Source_SOURCE_ZEEK, mac("aa:00:00:00:28:02"), ip("10.10.28.2"))
	r, err := e.ing.IngestBatch(context.Background(), c, uuid.NewString(), "", []*scanitv1.Observation{nm, zk})
	if err != nil || r.Accepted != 1 || r.Rejected != 1 || !strings.Contains(r.Errors[0], "source zeek needs the sensor or import mode") {
		t.Fatalf("scan collector: %+v %v", r, err)
	}
	// file imports may carry engine output, but never agent sightings
	c.Modes = []string{"import"}
	ag := dev(agentS, mac("aa:00:00:00:28:03"), ip("10.10.28.3"))
	r, err = e.ing.IngestBatch(context.Background(), c, uuid.NewString(), "", []*scanitv1.Observation{zk, ag})
	if err != nil || r.Accepted != 1 || r.Rejected != 1 || !strings.Contains(r.Errors[0], "source agent needs the agent mode") {
		t.Fatalf("import collector: %+v %v", r, err)
	}
	c.Modes = []string{} // any mode except agent
	r, err = e.ing.IngestBatch(context.Background(), c, uuid.NewString(), "", []*scanitv1.Observation{nm, ag})
	if err != nil || r.Accepted != 1 || r.Rejected != 1 {
		t.Fatalf("empty modes: %+v %v", r, err)
	}
}

func TestProcessPathProfileRedacted(t *testing.T) {
	for in, want := range map[string]string{
		"/home/jdupont/bin/tool":           "/home/*/bin/tool",
		`C:\Users\J.Dupont\AppData\x.exe`:  `C:\Users\*\AppData\x.exe`,
		"/Users/anna/Applications/Foo.app": "/Users/*/Applications/Foo.app",
		"/usr/bin/sshd":                    "/usr/bin/sshd",
		"/var/home/bob/x":                  "/var/home/*/x",
	} {
		if got := redactProfile(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	e := newEnv(t)
	e.push("office", &scanitv1.Observation{Source: agentS, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
		Identifiers: []*scanitv1.Identifier{agent("ag-1"), ip("10.10.30.1")},
		Processes:   []*scanitv1.ProcessSighting{{Name: "tool", Path: "/home/jdupont/bin/tool", User: "jdupont"}},
	}}})
	if e.count("processes where path = '/home/*/bin/tool' and username = ''") != 1 ||
		e.count("observations where payload::text like '%jdupont%'") != 0 {
		t.Fatal("the account name must leave the process path and the stored evidence")
	}
}

// F-21: external endpoints are per site; what each collector says about one
// is kept apart, and the shown value is chosen by trust, not by the last
// writer.
func TestF21ExternalEndpointsPerSiteAndCollector(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var site2, col2 string
	if err := e.pool.QueryRow(ctx, "insert into sites (name) values ('other') returning id").Scan(&site2); err != nil {
		t.Fatal(err)
	}
	var zone2 string
	if err := e.pool.QueryRow(ctx, "insert into zones (site_id, name, collect_domains) values ($1, 'z', true) returning id", site2).Scan(&zone2); err != nil {
		t.Fatal(err)
	}
	if err := e.pool.QueryRow(ctx, "insert into collectors (name, site_id, cert_fingerprint) values ('c2', $1, '\\x02') returning id", site2).Scan(&col2); err != nil {
		t.Fatal(err)
	}
	ext := func(org, domain, zone string) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_IMPORT, Zone: zone, Kind: &scanitv1.Observation_External{External: &scanitv1.ExternalSighting{
			Ip: "203.0.113.50", AsOrg: org, Domain: domain, Asn: 64500, Country: "FR",
		}}}
	}
	e.push("site", ext("Real Org", "real.example", "office"))
	if _, err := e.ing.IngestBatch(ctx, Collector{ID: col2, SiteID: site2}, uuid.NewString(), "", []*scanitv1.Observation{ext("Hijack", "evil.example", "z")}); err != nil {
		t.Fatal(err)
	}
	if e.str("select as_org || '/' || domain from external_endpoints where site_id = $1", e.site) != "Real Org/real.example" ||
		e.str("select as_org || '/' || domain from external_endpoints where site_id = $1", site2) != "Hijack/evil.example" {
		t.Fatal("each site keeps its own endpoint")
	}
	// on the same site, a flow observer's domain (a guess) does not replace the imported one
	o := e.conv("10.10.21.1", "203.0.113.50", 443, "tls", e.now.Add(-time.Minute), 1)
	o.GetConversation().DstDomain = "spoofed.example"
	e.push("office", o)
	if e.str("select domain from external_endpoints where site_id = $1", e.site) != "real.example" ||
		e.count("external_facts f join external_endpoints x on x.id = f.external_id where x.site_id = $1", e.site) != 2 {
		t.Fatal("facts are kept per collector and the trusted one is shown")
	}
}

// f19State is the end state compared across arrival orders: the device's
// zone, identifiers and facts with their collectors, the open review queue
// (collector and what it claimed), and the evidence count.
func (e *env) f19State(macValue string) string {
	e.t.Helper()
	queue := e.str(`select string_agg(c.name || ':' || q.status || ':' || coalesce(q.observation->'device'->'attributes'->0->>'value', ''), ',' order by c.name)
		from quarantined_sightings q join collectors c on c.id = q.collector_id`)
	// the queue row of a claim made before the device existed cannot name it:
	// compare the claims, not that link
	parts := strings.Split(e.devState(macValue), " | ")
	return strings.Join(parts[:4], " | ") + " | queue " + queue + " | evidence " + itoa(e.count("observations"))
}

// F-19 (decision): every arrival order of the rightful zone's collector, a
// squatting zone's collector and a site-wide collector ends in the same
// state, and no evidence is lost: the squat never holds the device, nothing
// is taken over, nothing is deleted.
func TestF19EveryArrivalOrder(t *testing.T) {
	sightings := map[string]func(e *env) *Result{
		"rightful": func(e *env) *Result {
			return e.pushRes("servers", withAttrs(dev(snmp, mac("aa:00:00:00:19:01"), ip("10.20.0.19")), attr("vendor", "Real", 90)))
		},
		"squat": func(e *env) *Result {
			return e.pushRes("office", withAttrs(dev(arp, mac("aa:00:00:00:19:01")), attr("vendor", "Claimed", 90)))
		},
		"site-wide": func(e *env) *Result {
			return e.pushRes("site", withAttrs(dev(scanitv1.Source_SOURCE_IMPORT, mac("aa:00:00:00:19:01"), ip("10.20.0.19")), attr("model", "SiteModel", 50)))
		},
	}
	orders := [][]string{
		{"rightful", "squat", "site-wide"},
		{"rightful", "site-wide", "squat"},
		{"squat", "rightful", "site-wide"},
		{"squat", "site-wide", "rightful"},
		{"site-wide", "rightful", "squat"},
		{"site-wide", "squat", "rightful"},
	}
	want := ""
	for _, order := range orders {
		e := newEnv(t)
		for _, s := range order {
			if r := sightings[s](e); r.Rejected != 0 {
				t.Fatalf("%v: %s rejected: %+v", order, s, r)
			}
		}
		got := e.f19State("aa:00:00:00:19:01")
		if want == "" {
			want = got
			continue
		}
		if got != want {
			t.Errorf("%v:\n got %s\nwant %s", order, got, want)
		}
	}
	if !strings.HasPrefix(want, "servers | ip=10.20.0.19@servers,mac=aa:00:00:00:19:01@- | model=SiteModel/col-site,vendor=Real/col-servers") ||
		!strings.Contains(want, "queue col-office:open:Claimed | evidence 3") {
		t.Fatalf("end state: %s", want)
	}
}

// F-34: trust comes from the collector's enrolled modes, never from the
// source it claims: SNMP data pushed by an import collector is a file
// import, below live SNMP; "manual" is refused from collectors; Zeek
// output imported as a file ranks below the live sensor for an endpoint.
func TestF34TrustFromModesNotClaims(t *testing.T) {
	e := newEnv(t)
	live := e.collector("servers", "netgear")
	e.addCollector("servers-import", "servers")
	imp := e.cols["servers-import"]
	imp.Modes = []string{"import"}
	e.ingestAs(live, withAttrs(dev(snmp, mac("aa:00:00:00:34:01"), ip("10.20.0.34")), attr("vendor", "Cisco", 60)))
	if r := e.ingestAs(imp, withAttrs(dev(snmp, mac("aa:00:00:00:34:01"), ip("10.20.0.34")), attr("vendor", "Fake", 100))); r.Rejected != 0 {
		t.Fatalf("an import collector may push SNMP dumps: %+v", r)
	}
	d := e.device("mac", "aa:00:00:00:34:01")
	if v := e.str("select vendor from devices where id = $1", d); v != "Cisco" {
		t.Fatalf("an imported SNMP dump beat live SNMP: %s", v)
	}
	if e.count("attributes where device_id = $1 and value = 'Fake' and trust = 5", d) != 1 ||
		e.count("attributes where device_id = $1 and value = 'Cisco' and trust = 2", d) != 1 {
		t.Fatal("trust classes: live SNMP 2, import 5")
	}
	r := e.ingestAs(imp, withAttrs(dev(scanitv1.Source_SOURCE_MANUAL, mac("aa:00:00:00:34:01"), ip("10.20.0.34")), attr("vendor", "Manual", 100)))
	if r.Rejected != 1 || !strings.Contains(r.Errors[0], "manual is not accepted from collectors") {
		t.Fatalf("manual from a collector: %+v", r)
	}
	// the default for a collector without recorded modes is narrow
	none := e.collector("office")
	none.Modes = []string{}
	r = e.ingestAs(none, &scanitv1.Observation{Source: scanitv1.Source_SOURCE_IMPORT, Kind: &scanitv1.Observation_External{
		External: &scanitv1.ExternalSighting{Ip: "203.0.113.34", AsOrg: "x"},
	}})
	if r.Rejected != 1 {
		t.Fatalf("no modes recorded must not imply import: %+v", r)
	}
	// endpoint enrichment: the live sensor's name over an imported Zeek log
	sensor := e.collector("cell-a", "sensor")
	e.addCollector("cell-a-import", "cell-a")
	zimp := e.cols["cell-a-import"]
	zimp.Modes = []string{"import"}
	ext := func(domain string) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_ZEEK, Kind: &scanitv1.Observation_External{
			External: &scanitv1.ExternalSighting{Ip: "203.0.113.35", Domain: domain},
		}}
	}
	e.ingestAs(sensor, ext("real.example"))
	e.ingestAs(zimp, ext("imported.example"))
	if got := e.str("select domain from external_endpoints where host(ip) = '203.0.113.35'"); got != "real.example" {
		t.Fatalf("an imported Zeek log beat the live sensor: %s", got)
	}
}

// F-23 residual: services, software and processes caps are per collector:
// one collector's flood never evicts another collector's rows.
func TestF23CapsPerCollector(t *testing.T) {
	e := newEnv(t)
	e.push("servers", &scanitv1.Observation{Source: snmp, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
		Identifiers: []*scanitv1.Identifier{mac("aa:00:00:00:23:50"), ip("10.20.0.50")},
		Services:    []*scanitv1.ServiceSighting{{Ip: "10.20.0.50", Transport: scanitv1.Transport_TRANSPORT_TCP, Port: 22, Name: "ssh"}},
	}}})
	d := e.device("mac", "aa:00:00:00:23:50")
	e.addCollector("servers-2", "servers")
	for round := 0; round < 3; round++ {
		var svcs []*scanitv1.ServiceSighting
		for p := 0; p < 2000; p++ {
			svcs = append(svcs, &scanitv1.ServiceSighting{Ip: "10.20.0.50", Transport: scanitv1.Transport_TRANSPORT_UDP, Port: uint32(round*2000 + p + 1)})
		}
		e.push("servers-2", &scanitv1.Observation{Source: nmap, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
			Identifiers: []*scanitv1.Identifier{mac("aa:00:00:00:23:50"), ip("10.20.0.50")}, Services: svcs,
		}}})
	}
	if e.count("services where device_id = $1 and port = 22 and collector_id = $2", d, e.cols["servers"].ID) != 1 ||
		e.count("services where device_id = $1 and collector_id = $2", d, e.cols["servers-2"].ID) != MaxServicesPerDevice {
		t.Fatal("the SNMP collector's service must survive another collector's flood")
	}
}
