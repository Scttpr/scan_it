// Package seed generates a realistic demo site by pushing observations
// through the real ingest path, exactly as collectors would: nothing is
// written to the inventory tables directly. The same seed produces the same
// observations.
package seed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/pki"
	"scanit.local/scanit/internal/server/store"
	"scanit.local/scanit/internal/server/tasks"
)

// Options control the generated site.
type Options struct {
	SiteName string
	Seed     uint64
	Days     int       // days of flow history (1..6, inside the 60 s retention)
	Now      time.Time // end of the history; zero means the current time
	Reset    bool      // delete an existing site of the same name first
	// Scale adds Scale-1 extra office buildings of about 200 devices each
	// with thin traffic (245 gives a 50,000-device site). 0 or 1 = none.
	Scale int
	// LiveCollector leaves one usable (not revoked) collector bound to the
	// office zone so job creation can be demonstrated.
	LiveCollector bool
	// LiveState, when set (with LiveCollector), is a directory where a real
	// key, certificate and state file of the live collector are written in
	// the layout of the collector's state directory, so `scanit-collector
	// run --state-dir <dir>` connects as that collector. The certificate is
	// signed by CA (the server's internal CA) and the server is reached at
	// LiveServer.
	LiveState  string
	LiveServer string
	CA         *pki.CA
}

// Summary reports what the seeding produced.
type Summary struct {
	SiteID          string
	Observations    int
	Rejected        int
	Devices         int
	Conversations   int
	Links           int
	Externals       int
	Buckets         int
	MergeCandidates int
	Quarantined     int
}

type zoneDef struct {
	name, kind string
	purdue     int
	cidr       string
	passive    bool
}

var zoneDefs = []zoneDef{
	{"office", "it", 4, "10.10.0.0/22", false},
	{"servers", "it", 4, "10.20.0.0/24", false},
	{"dmz", "dmz", 3, "172.16.50.0/24", false},
	{"remote-access", "dmz", 3, "10.99.0.0/24", false},
	// Two OT cells that reuse one address range: weak identifiers are zone scoped.
	{"cell-a", "ot", 1, "192.168.10.0/24", true},
	{"cell-b", "ot", 1, "192.168.10.0/24", true},
}

// device is one generated machine.
type device struct {
	zone, name, ip, mac  string
	kind, vendor, model  string
	os, firmware, serial string
	agent                bool // reports through a host agent
	snmp                 bool
	ot                   bool
	uplink               *device // switch it is plugged into
	port                 string
	services             []svc
	nameless             bool // no host name known (phones)
}

type svc struct {
	port uint32
	udp  bool
	name string
	prod string
	vers string
}

type external struct {
	ip, domain, org, country, category string
	asn                                uint32
}

type gen struct {
	rng      *rand.Rand
	scale    int
	sink     func(collector string, list []*scanitv1.Observation) error
	err      error
	now      time.Time
	macSeq   map[string]int
	devices  []*device
	byName   map[string]*device
	obs      map[string][]*scanitv1.Observation // per collector, in order
	claimant string                             // collector of the office-side quarantine claims
	order    []string
}

var ouis = map[string]string{
	"Dell": "f8:bc:12", "HP": "3c:d9:2b", "Lenovo": "54:ee:75", "Apple": "a4:83:e7", "Siemens": "00:1b:1b",
	"Rockwell Automation": "00:00:bc", "Schneider Electric": "00:80:f4", "Cisco": "58:97:1e", "Moxa": "00:90:e8",
	"Hirschmann": "00:80:63", "Aruba": "94:b4:0f", "Fortinet": "00:09:0f", "Brother": "00:80:77", "VMware": "00:50:56",
	"Axis": "ac:cc:8e", "Samsung": "8c:f5:a3", "HPE": "94:18:82", "Supermicro": "ac:1f:6b", "Beckhoff": "00:01:05",
}

func (g *gen) mac(vendor string) string {
	oui, ok := ouis[vendor]
	if !ok {
		oui = "02:5c:a1" // locally administered
	}
	g.macSeq[oui]++
	n := g.macSeq[oui]
	return fmt.Sprintf("%s:%02x:%02x:%02x", oui, (n>>16)&0xff, (n>>8)&0xff, n&0xff)
}

func (g *gen) add(d *device) *device {
	if d.mac == "" {
		d.mac = g.mac(d.vendor)
	}
	if d.serial == "" && (d.snmp || d.agent || d.ot) {
		d.serial = fmt.Sprintf("%s%07d", strings.ToUpper(d.vendor[:2]), 1000000+g.rng.IntN(8999999))
	}
	g.devices = append(g.devices, d)
	g.byName[d.zone+"/"+d.name] = d
	return d
}

// emit queues an observation for a collector and ingests the queue when it
// reaches a batch, so memory stays flat whatever the scale. Observations of
// the generated extra buildings go through the site-level "scale" collector
// and name their zone.
func (g *gen) emit(collector string, o *scanitv1.Observation) {
	if g.err != nil {
		return
	}
	if strings.HasPrefix(collector, buildingPrefix) {
		o.Zone, collector = collector, "scale"
	}
	if _, ok := g.obs[collector]; !ok {
		g.order = append(g.order, collector)
	}
	g.obs[collector] = append(g.obs[collector], o)
	if len(g.obs[collector]) >= batchSize {
		g.flush(collector)
	}
}

const (
	batchSize      = 2000
	buildingPrefix = "office-b"
)

func (g *gen) flush(collector string) {
	list := g.obs[collector]
	if len(list) == 0 || g.err != nil {
		return
	}
	g.err = g.sink(collector, list)
	g.obs[collector] = make([]*scanitv1.Observation, 0, batchSize)
}

// flushAll ingests what is queued, in a stable order; called between the
// phases so that devices are known before their links and conversations.
func (g *gen) flushAll() {
	for _, c := range g.order {
		g.flush(c)
	}
}

// buildingZone is the zone of extra building i (1-based) and its /22.
func buildingZone(i int) (name, cidr string) {
	return fmt.Sprintf("%s%03d", buildingPrefix, i), fmt.Sprintf("10.%d.%d.0/22", 32+i/64, (i%64)*4)
}

// addBuildings generates scale-1 extra office buildings of about 200
// devices each, to study behaviour on a large site.
func (g *gen) addBuildings(core *device) {
	for i := 1; i < g.scale; i++ {
		zone, _ := buildingZone(i)
		addr := func(k int) string { return fmt.Sprintf("10.%d.%d.%d", 32+i/64, (i%64)*4+k/250, 1+k%250) }
		var sws []*device
		for s := 0; s < 4; s++ {
			sws = append(sws, g.add(&device{
				zone: zone, name: fmt.Sprintf("sw-b%03d-%d", i, s+1), ip: addr(s), kind: "switch",
				vendor: "Aruba", model: "2930F-48G", firmware: "WC.16.11.0012", snmp: true, uplink: core, port: fmt.Sprintf("Te2/%d/%d", i, s+1),
			}))
		}
		for w := 0; w < 200; w++ {
			g.add(&device{
				zone: zone, name: fmt.Sprintf("ws-b%03d-%03d", i, w+1), ip: addr(10 + w), kind: "workstation",
				vendor: "Dell", model: "OptiPlex 7010", os: "Windows 11 Pro 23H2", uplink: sws[w%4], port: fmt.Sprintf("%d", 1+w/4),
			})
		}
	}
}

func id(kind scanitv1.IdentifierKind, v string) *scanitv1.Identifier {
	return &scanitv1.Identifier{Kind: kind, Value: v}
}

const (
	kMAC    = scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC
	kIP     = scanitv1.IdentifierKind_IDENTIFIER_KIND_IP
	kHost   = scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME
	kFQDN   = scanitv1.IdentifierKind_IDENTIFIER_KIND_FQDN
	kSerial = scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL
	kAgent  = scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID
)

func attr(k, v string, conf uint32) *scanitv1.Attribute {
	return &scanitv1.Attribute{Key: k, Value: v, Confidence: conf}
}

func attrs(pairs ...*scanitv1.Attribute) []*scanitv1.Attribute {
	out := pairs[:0]
	for _, p := range pairs {
		if p.Value != "" {
			out = append(out, p)
		}
	}
	return out
}

// ---------------------------------------------------------------- topology

func (g *gen) buildTopology() {
	core := g.add(&device{
		zone: "servers", name: "core-sw-01", ip: "10.20.0.1", kind: "switch", vendor: "Cisco",
		model: "Catalyst 9300-48P", firmware: "IOS-XE 17.9.4", snmp: true,
	})
	fw := g.add(&device{
		zone: "dmz", name: "fw-01", ip: "172.16.50.1", kind: "firewall", vendor: "Fortinet",
		model: "FortiGate 100F", firmware: "FortiOS 7.4.3", snmp: true, uplink: core, port: "Te1/1/1",
	})

	// office
	var officeSw []*device
	for i := 1; i <= 4; i++ {
		officeSw = append(officeSw, g.add(&device{
			zone: "office", name: fmt.Sprintf("sw-office-%d", i), ip: fmt.Sprintf("10.10.0.%d", 10+i),
			kind: "switch", vendor: "Aruba", model: "2930F-48G", firmware: "WC.16.11.0012", snmp: true, uplink: core, port: fmt.Sprintf("Gi1/0/%d", i),
		}))
	}
	port := map[*device]int{}
	plug := func(sw *device) string {
		port[sw]++
		return fmt.Sprintf("%d", port[sw])
	}
	for i := 1; i <= 6; i++ {
		sw := officeSw[i%4]
		g.add(&device{
			zone: "office", name: fmt.Sprintf("ap-%02d", i), ip: fmt.Sprintf("10.10.0.%d", 30+i), kind: "access_point",
			vendor: "Aruba", model: "AP-515", firmware: "AOS 8.10.0.6", snmp: true, uplink: sw, port: plug(sw),
		})
	}
	for i := 1; i <= 8; i++ {
		sw := officeSw[i%4]
		vendor, model := "HP", "LaserJet Enterprise M507"
		if i%3 == 0 {
			vendor, model = "Brother", "MFC-L8900CDW"
		}
		g.add(&device{
			zone: "office", name: fmt.Sprintf("prn-%02d", i), ip: fmt.Sprintf("10.10.0.%d", 50+i), kind: "printer",
			vendor: vendor, model: model, snmp: true, uplink: sw, port: plug(sw),
			services: []svc{{port: 9100, name: "jetdirect"}, {port: 631, name: "ipp"}, {port: 161, udp: true, name: "snmp"}},
		})
	}
	for i := 1; i <= 5; i++ {
		sw := officeSw[i%4]
		g.add(&device{
			zone: "office", name: fmt.Sprintf("cam-%02d", i), ip: fmt.Sprintf("10.10.0.%d", 70+i), kind: "iot",
			vendor: "Axis", model: "P3245-V", firmware: "10.12.199", uplink: sw, port: plug(sw),
			services: []svc{{port: 80, name: "http"}, {port: 554, name: "rtsp"}},
		})
	}
	wsKinds := []struct{ vendor, model, os string }{
		{"Dell", "Latitude 5540", "Windows 11 Pro 23H2"},
		{"Dell", "OptiPlex 7010", "Windows 10 Pro 22H2"},
		{"HP", "EliteBook 840 G10", "Windows 11 Pro 23H2"},
		{"Lenovo", "ThinkPad T14 Gen 4", "Windows 11 Pro 22H2"},
		{"Lenovo", "ThinkCentre M70q", "Windows 10 Pro 22H2"},
		{"Apple", "MacBook Pro 14", "macOS 14.5"},
	}
	for i := 1; i <= 170; i++ {
		k := wsKinds[g.rng.IntN(len(wsKinds))]
		sw := officeSw[i%4]
		g.add(&device{
			zone: "office", name: fmt.Sprintf("ws-%03d", i), ip: fmt.Sprintf("10.10.%d.%d", 1+i/200, 1+i%200), kind: "workstation",
			vendor: k.vendor, model: k.model, os: k.os, agent: g.rng.IntN(100) < 40, uplink: sw, port: plug(sw),
			services: []svc{{port: 135, name: "msrpc"}, {port: 445, name: "microsoft-ds"}},
		})
	}
	for i := 1; i <= 15; i++ {
		// phones on Wi-Fi: randomised MAC, no name, never anchored by a serial
		g.add(&device{
			zone: "office", name: fmt.Sprintf("phone-%02d", i), ip: fmt.Sprintf("10.10.3.%d", 100+i), kind: "mobile",
			mac:      fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", 0x02|g.rng.IntN(64)<<2, g.rng.IntN(256), g.rng.IntN(256), g.rng.IntN(256), g.rng.IntN(256), g.rng.IntN(256)),
			nameless: true,
		})
	}

	// servers
	srvSw := []*device{
		g.add(&device{
			zone: "servers", name: "sw-srv-1", ip: "10.20.0.2", kind: "switch", vendor: "Cisco", model: "Nexus 93180YC-FX",
			firmware: "NX-OS 10.3(4)", snmp: true, uplink: core, port: "Te1/1/3",
		}),
		g.add(&device{
			zone: "servers", name: "sw-srv-2", ip: "10.20.0.3", kind: "switch", vendor: "Cisco", model: "Nexus 93180YC-FX",
			firmware: "NX-OS 10.3(4)", snmp: true, uplink: core, port: "Te1/1/4",
		}),
	}
	win, lin := "Windows Server 2022", "Debian 12"
	servers := []struct {
		name, kind, vendor, model, os string
		services                      []svc
	}{
		{"dc-01", "server", "Dell", "PowerEdge R650", win, []svc{{port: 53, udp: true, name: "domain"}, {port: 88, name: "kerberos"}, {port: 389, name: "ldap"}, {port: 445, name: "microsoft-ds"}}},
		{"dc-02", "server", "Dell", "PowerEdge R650", win, []svc{{port: 53, udp: true, name: "domain"}, {port: 88, name: "kerberos"}, {port: 389, name: "ldap"}, {port: 445, name: "microsoft-ds"}}},
		{"fs-01", "server", "HPE", "ProLiant DL380 Gen10", win, []svc{{port: 445, name: "microsoft-ds"}}},
		{"sql-01", "server", "HPE", "ProLiant DL380 Gen10", win, []svc{{port: 1433, name: "ms-sql-s", prod: "Microsoft SQL Server", vers: "2022"}}},
		{"erp-01", "server", "Dell", "PowerEdge R750", lin, []svc{{port: 443, name: "https", prod: "nginx", vers: "1.24.0"}, {port: 22, name: "ssh", prod: "OpenSSH", vers: "9.2p1"}}},
		{"backup-01", "server", "Supermicro", "SSG-6049P", lin, []svc{{port: 9102, name: "bacula-fd"}, {port: 22, name: "ssh", prod: "OpenSSH", vers: "9.2p1"}}},
		{"wsus-01", "server", "VMware", "Virtual Machine", win, []svc{{port: 8530, name: "http"}}},
		{"mail-01", "server", "VMware", "Virtual Machine", win, []svc{{port: 25, name: "smtp"}, {port: 993, name: "imaps"}, {port: 443, name: "https"}}},
		{"print-01", "server", "VMware", "Virtual Machine", win, []svc{{port: 631, name: "ipp"}, {port: 445, name: "microsoft-ds"}}},
		{"mon-01", "server", "VMware", "Virtual Machine", lin, []svc{{port: 443, name: "https", prod: "Zabbix", vers: "6.4"}, {port: 10051, name: "zabbix-trapper"}}},
		{"git-01", "server", "VMware", "Virtual Machine", lin, []svc{{port: 443, name: "https", prod: "GitLab"}, {port: 22, name: "ssh"}}},
		{"historian-01", "historian", "Dell", "PowerEdge R650", win, []svc{{port: 5450, name: "pi-data"}, {port: 443, name: "https"}}},
		{"esx-01", "hypervisor", "Dell", "PowerEdge R750", "VMware ESXi 8.0", []svc{{port: 443, name: "https"}, {port: 902, name: "vmware-auth"}}},
		{"esx-02", "hypervisor", "Dell", "PowerEdge R750", "VMware ESXi 8.0", []svc{{port: 443, name: "https"}, {port: 902, name: "vmware-auth"}}},
		{"esx-03", "hypervisor", "Dell", "PowerEdge R750", "VMware ESXi 8.0", []svc{{port: 443, name: "https"}, {port: 902, name: "vmware-auth"}}},
	}
	for i := 1; i <= 8; i++ {
		servers = append(servers, struct {
			name, kind, vendor, model, os string
			services                      []svc
		}{fmt.Sprintf("app-%02d", i), "server", "VMware", "Virtual Machine", lin, []svc{{port: 443, name: "https"}, {port: 22, name: "ssh", prod: "OpenSSH", vers: "9.2p1"}}})
	}
	for i, s := range servers {
		sw := srvSw[i%2]
		g.add(&device{
			zone: "servers", name: s.name, ip: fmt.Sprintf("10.20.0.%d", 10+i), kind: s.kind, vendor: s.vendor, model: s.model,
			os: s.os, agent: s.kind != "hypervisor", snmp: s.kind == "hypervisor", uplink: sw, port: "Eth1/" + plug(sw), services: s.services,
		})
	}

	// dmz
	dmzSw := g.add(&device{
		zone: "dmz", name: "sw-dmz-1", ip: "172.16.50.2", kind: "switch", vendor: "Cisco", model: "Catalyst 9200L-24T",
		firmware: "IOS-XE 17.9.4", snmp: true, uplink: fw, port: "port3",
	})
	for i, s := range []struct {
		name, kind, os string
		services       []svc
	}{
		{"proxy-01", "server", lin, []svc{{port: 3128, name: "http-proxy", prod: "Squid", vers: "5.7"}}},
		{"mailgw-01", "server", lin, []svc{{port: 25, name: "smtp", prod: "Postfix"}}},
		{"jump-01", "server", win, []svc{{port: 3389, name: "ms-wbt-server"}}},
		{"vpn-01", "router", "", []svc{{port: 443, name: "https"}, {port: 500, udp: true, name: "isakmp"}}},
		{"hist-dmz-01", "historian", win, []svc{{port: 5450, name: "pi-data"}, {port: 443, name: "https"}}},
		{"web-01", "server", lin, []svc{{port: 443, name: "https", prod: "nginx", vers: "1.24.0"}}},
		{"rproxy-01", "server", lin, []svc{{port: 443, name: "https", prod: "HAProxy", vers: "2.8"}}},
	} {
		vendor, model := "VMware", "Virtual Machine"
		if s.kind == "router" {
			vendor, model = "Fortinet", "FortiGate 60F"
		}
		g.add(&device{
			zone: "dmz", name: s.name, ip: fmt.Sprintf("172.16.50.%d", 10+i), kind: s.kind, vendor: vendor, model: model, os: s.os,
			snmp: s.kind == "router", uplink: dmzSw, port: fmt.Sprintf("Gi1/0/%d", i+1), services: s.services,
		})
	}

	// OT cells: same addresses in both
	for _, cell := range []string{"cell-a", "cell-b"} {
		siemens := cell == "cell-a"
		swVendor, swModel := "Hirschmann", "RSP35"
		if !siemens {
			swVendor, swModel = "Moxa", "EDS-G516E"
		}
		sw := g.add(&device{
			zone: cell, name: "sw-" + cell, ip: "192.168.10.1", kind: "switch", vendor: swVendor, model: swModel,
			firmware: "07.1.03", ot: true, uplink: fw, port: map[bool]string{true: "port5", false: "port6"}[siemens],
		})
		p := 0
		addOT := func(name, ip, kind, vendor, model, fwv, os string, services ...svc) {
			p++
			g.add(&device{
				zone: cell, name: name, ip: ip, kind: kind, vendor: vendor, model: model, firmware: fwv, os: os, ot: true,
				uplink: sw, port: fmt.Sprintf("1/%d", p), services: services,
			})
		}
		for i := 0; i < 8; i++ {
			ip := fmt.Sprintf("192.168.10.%d", 10+i)
			switch {
			case i >= 6:
				addOT(fmt.Sprintf("plc-%02d", i+1), ip, "plc", "Schneider Electric", map[bool]string{true: "Modicon M340", false: "Modicon M580"}[siemens], "3.60", "", svc{port: 502, name: "modbus"})
			case siemens && i < 4:
				addOT(fmt.Sprintf("plc-%02d", i+1), ip, "plc", "Siemens", "SIMATIC S7-1500 CPU 1516-3 PN/DP", "V2.9.4", "", svc{port: 102, name: "s7comm"})
			case siemens:
				addOT(fmt.Sprintf("plc-%02d", i+1), ip, "plc", "Siemens", "SIMATIC S7-1200 CPU 1215C", "V4.5.2", "", svc{port: 102, name: "s7comm"})
			case i < 4:
				addOT(fmt.Sprintf("plc-%02d", i+1), ip, "plc", "Rockwell Automation", "ControlLogix 1756-L83E", "33.011", "", svc{port: 44818, name: "ethernet-ip"})
			default:
				addOT(fmt.Sprintf("plc-%02d", i+1), ip, "plc", "Rockwell Automation", "CompactLogix 5380", "33.011", "", svc{port: 44818, name: "ethernet-ip"})
			}
		}
		for i := 0; i < 3; i++ {
			if siemens {
				addOT(fmt.Sprintf("hmi-%02d", i+1), fmt.Sprintf("192.168.10.%d", 20+i), "hmi", "Siemens", "SIMATIC HMI TP1500 Comfort", "V17.0.0.2", "Windows CE 6.0")
			} else {
				addOT(fmt.Sprintf("hmi-%02d", i+1), fmt.Sprintf("192.168.10.%d", 20+i), "hmi", "Rockwell Automation", "PanelView Plus 7", "12.011", "Windows 10 IoT")
			}
		}
		addOT("eng-01", "192.168.10.30", "engineering_station", "Dell", "Precision 3660", "", "Windows 10 Pro 21H2", svc{port: 3389, name: "ms-wbt-server"}, svc{port: 445, name: "microsoft-ds"})
		addOT("scada-01", "192.168.10.40", "server", "Dell", "PowerEdge R350", "", "Windows Server 2019", svc{port: 4840, name: "opcua"}, svc{port: 3389, name: "ms-wbt-server"})
		for i := 0; i < 6; i++ {
			ip := fmt.Sprintf("192.168.10.%d", 50+i)
			switch {
			case siemens && i < 4:
				addOT(fmt.Sprintf("io-%02d", i+1), ip, "rtu", "Siemens", "SIMATIC ET 200SP IM 155-6 PN", "V4.2.0", "")
			case siemens:
				addOT(fmt.Sprintf("drive-%02d", i-3), ip, "iot", "Siemens", "SINAMICS G120", "V4.7.13", "")
			case i < 4:
				addOT(fmt.Sprintf("io-%02d", i+1), ip, "rtu", "Rockwell Automation", "POINT I/O 1734-AENTR", "6.013", "")
			default:
				addOT(fmt.Sprintf("drive-%02d", i-3), ip, "iot", "Rockwell Automation", "PowerFlex 755", "14.002", "")
			}
		}
		addOT("hist-node-01", "192.168.10.60", "historian", "Beckhoff", "C6030", "", "Windows 10 IoT", svc{port: 5450, name: "pi-data"})
	}
	g.addBuildings(core)
}

// ------------------------------------------------------- device sightings

func (g *gen) deviceObservations() {
	discovered := g.now.Add(-time.Duration(2+g.rng.IntN(4)) * time.Hour)
	// Host agents report first, so each binds to a brand-new device (F-41: an
	// agent whose first report names an existing device is queued for review).
	for _, d := range g.devices {
		if !d.agent {
			continue
		}
		at := timestamppb.New(discovered)
		fqdn := d.name + ".corp.example.net"
		vendorSW, product := "microsoft", "edge"
		if strings.HasPrefix(d.os, "Debian") {
			vendorSW, product = "openssl", "openssl"
		}
		g.emit("agent-"+d.name, &scanitv1.Observation{Source: scanitv1.Source_SOURCE_AGENT, ObservedAt: at, Zone: d.zone, Kind: &scanitv1.Observation_Device{
			Device: &scanitv1.DeviceSighting{
				Identifiers: []*scanitv1.Identifier{id(kAgent, uuidFrom(g.rng)), id(kSerial, serialOr(d, g.rng)), id(kHost, d.name), id(kFQDN, fqdn)},
				Attributes: attrs(attr("vendor", d.vendor, 95), attr("model", d.model, 95), attr("os", d.os, 95),
					attr("device_kind", d.kind, 90)),
				Interfaces: []*scanitv1.InterfaceSighting{{Name: "eth0", Mac: d.mac, Ips: []string{d.ip + "/24"}, Up: true, SpeedBps: 1e9}},
				Software: []*scanitv1.SoftwareSighting{
					{Vendor: vendorSW, Product: product, Version: fmt.Sprintf("12%d.0.%d", g.rng.IntN(5), g.rng.IntN(3000))},
					{Vendor: "scanit", Product: "scanit-collector", Version: "0.1.0"},
				},
				// the process inventory names every process the demo conversations of
				// agent hosts carry (processFor), servers listening on their ports
				Processes: agentProcesses(),
			},
		}})
		g.flush("agent-" + d.name)
	}
	for _, d := range g.devices {
		at := timestamppb.New(discovered.Add(time.Duration(g.rng.IntN(3600)) * time.Second))
		ids := []*scanitv1.Identifier{id(kIP, d.ip), id(kMAC, d.mac)}
		if !d.nameless {
			ids = append(ids, id(kHost, d.name))
		}
		var services []*scanitv1.ServiceSighting
		for _, s := range d.services {
			tr := scanitv1.Transport_TRANSPORT_TCP
			if s.udp {
				tr = scanitv1.Transport_TRANSPORT_UDP
			}
			services = append(services, &scanitv1.ServiceSighting{Ip: d.ip, Transport: tr, Port: s.port, Name: s.name, Product: s.prod, Version: s.vers})
		}
		switch {
		case d.ot:
			// passive sensor: what the protocols reveal, nothing probed
			sensed := attrs(attr("vendor", d.vendor, 85), attr("model", d.model, 85), attr("firmware", d.firmware, 80),
				attr("os", d.os, 60), attr("device_kind", d.kind, 80))
			switch d.vendor { // the industrial protocols the sensor decoded, and what they give away
			case "Siemens":
				sensed = append(sensed, attr("ot.protocols", "s7comm,profinet", 90), attr("s7.module", d.model, 85))
			case "Rockwell Automation":
				sensed = append(sensed, attr("ot.protocols", "ethernet-ip", 90), attr("enip.product_code", fmt.Sprintf("%d", 50+len(d.model)), 85))
			case "Schneider Electric":
				sensed = append(sensed, attr("ot.protocols", "modbus", 90), attr("modbus.unit_ids", "1", 70))
			}
			if d.kind == "plc" && d.serial != "" {
				// the serial the protocol gives away: a <protocol>.serial attribute, a
				// good matching hint (the collector never sends it as an identifier)
				sensed = append(sensed, attr(map[string]string{"Siemens": "s7.serial", "Rockwell Automation": "enip.serial"}[d.vendor]+map[bool]string{true: "modbus.serial", false: ""}[d.vendor == "Schneider Electric"], d.serial, 85),
					attr("order_number", orderNumber(d), 85))
			}
			g.emit(d.zone, &scanitv1.Observation{Source: scanitv1.Source_SOURCE_ZEEK, ObservedAt: at, Kind: &scanitv1.Observation_Device{
				Device: &scanitv1.DeviceSighting{Identifiers: ids, Services: services, Attributes: sensed},
			}})
			if d.serial != "" && d.kind == "plc" {
				// asset register import: serial numbers from the maintenance team
				g.emit(d.zone, &scanitv1.Observation{Source: scanitv1.Source_SOURCE_IMPORT, ObservedAt: at, Kind: &scanitv1.Observation_Device{
					Device: &scanitv1.DeviceSighting{
						Identifiers: []*scanitv1.Identifier{id(kSerial, d.serial), id(kMAC, d.mac)},
						Attributes:  attrs(attr("location", "Hall 2, "+d.zone, 90)),
					},
				}})
			}
			continue
		case d.nameless:
			g.emit(d.zone, &scanitv1.Observation{Source: scanitv1.Source_SOURCE_ARP, ObservedAt: at, Kind: &scanitv1.Observation_Device{
				Device: &scanitv1.DeviceSighting{Identifiers: ids, Attributes: attrs(attr("device_kind", d.kind, 40))},
			}})
			continue
		}
		osGuess := d.os // a scanner only gets the family right
		switch {
		case strings.HasPrefix(d.os, "Windows"):
			osGuess = "Windows"
		case strings.HasPrefix(d.os, "Debian"):
			osGuess = "Linux"
		}
		g.emit(d.zone, &scanitv1.Observation{Source: scanitv1.Source_SOURCE_NMAP, ObservedAt: at, Kind: &scanitv1.Observation_Device{
			Device: &scanitv1.DeviceSighting{
				Identifiers: ids, Services: services,
				Attributes: attrs(attr("os", osGuess, 40), attr("device_kind", d.kind, 45), attr("vendor", d.vendor, 35)),
			},
		}})
		if d.snmp {
			g.emit(d.zone, &scanitv1.Observation{Source: scanitv1.Source_SOURCE_SNMP, ObservedAt: at, Kind: &scanitv1.Observation_Device{
				Device: &scanitv1.DeviceSighting{
					Identifiers: []*scanitv1.Identifier{id(kSerial, d.serial), id(kMAC, d.mac), id(kIP, d.ip), id(kHost, d.name)},
					Attributes: attrs(attr("vendor", d.vendor, 90), attr("model", d.model, 90), attr("firmware", d.firmware, 90),
						attr("os", d.os, 80), attr("device_kind", d.kind, 85), attr("location", "Building A", 70)),
					Interfaces: []*scanitv1.InterfaceSighting{{Name: "mgmt0", Mac: d.mac, Ips: []string{d.ip + "/24"}, Up: true, SpeedBps: 1e9}},
				},
			}})
		}
	}
}

func uuidFrom(r *rand.Rand) string {
	var b [16]byte
	for i := range b {
		b[i] = byte(r.IntN(256)) //nolint:gosec // IntN(256) fits a byte
	}
	u, _ := uuid.FromBytes(b[:])
	return u.String()
}

func serialOr(d *device, r *rand.Rand) string {
	if d.serial == "" {
		d.serial = fmt.Sprintf("%s%07d", strings.ToUpper(d.vendor[:2]), 1000000+r.IntN(8999999))
	}
	return d.serial
}

// ------------------------------------------------------------------ links

func (g *gen) linkObservations() {
	at := timestamppb.New(g.now.Add(-90 * time.Minute))
	for _, d := range g.devices {
		if d.uplink == nil {
			continue
		}
		sw := d.uplink
		if d.kind == "switch" || d.kind == "firewall" || d.kind == "access_point" || d.kind == "router" {
			// neighbours announce themselves: LLDP, seen from the upstream switch
			g.emit(collectorFor(sw.zone), &scanitv1.Observation{Source: scanitv1.Source_SOURCE_LLDP, ObservedAt: at, Kind: &scanitv1.Observation_Link{
				Link: &scanitv1.LinkSighting{
					A:    &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(kMAC, sw.mac)}, InterfaceName: d.port},
					B:    &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(kMAC, d.mac)}, InterfaceName: "uplink"},
					Kind: scanitv1.LinkKind_LINK_KIND_LLDP,
				},
			}})
			continue
		}
		// end devices: the switch's MAC table says which access port they are on
		g.emit(collectorFor(sw.zone), &scanitv1.Observation{Source: scanitv1.Source_SOURCE_MAC_TABLE, ObservedAt: at, Kind: &scanitv1.Observation_Link{
			Link: &scanitv1.LinkSighting{
				A:    &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(kMAC, sw.mac)}, InterfaceName: d.port},
				B:    &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(kMAC, d.mac)}},
				Kind: scanitv1.LinkKind_LINK_KIND_MAC_TABLE, Vlan: vlanOf(d.zone),
			},
		}})
	}
}

func collectorFor(zone string) string { return zone }

func vlanOf(zone string) uint32 {
	switch zone {
	case "office":
		return 10
	case "servers":
		return 20
	case "dmz":
		return 50
	case "cell-a":
		return 110
	case "cell-b":
		return 120
	}
	return 0
}

// ---------------------------------------------------------- conversations

var externalOrgs = []struct {
	org, domain, country, category string
	asn                            uint32
	prefix                         string
	n                              int
}{
	{"Microsoft Corporation", "office365.com", "US", "cloud", 8075, "52.96.", 14},
	{"Microsoft Corporation", "windowsupdate.com", "US", "update", 8075, "20.190.", 6},
	{"Google LLC", "google.com", "US", "cloud", 15169, "142.250.", 12},
	{"Amazon.com, Inc.", "amazonaws.com", "US", "cloud", 16509, "54.239.", 12},
	{"Cloudflare, Inc.", "cloudflare.com", "US", "cdn", 13335, "104.16.", 8},
	{"Akamai Technologies", "akamaiedge.net", "NL", "cdn", 20940, "23.45.", 8},
	{"GitHub, Inc.", "github.com", "US", "saas", 36459, "140.82.", 4},
	{"Slack Technologies", "slack.com", "US", "saas", 16509, "3.120.", 4},
	{"Zoom Video Communications", "zoom.us", "US", "saas", 30103, "170.114.", 5},
	{"Salesforce, Inc.", "salesforce.com", "US", "saas", 14340, "136.147.", 4},
	{"OVH SAS", "ovh.net", "FR", "hosting", 16276, "51.91.", 6},
	{"Hetzner Online GmbH", "your-server.de", "DE", "hosting", 24940, "88.198.", 6},
	{"Deutsche Telekom AG", "t-online.de", "DE", "isp", 3320, "80.156.", 3},
	{"Fastly, Inc.", "fastly.net", "US", "cdn", 54113, "151.101.", 6},
	{"Adobe Inc.", "adobe.com", "IE", "saas", 15224, "63.140.", 3},
	{"Alibaba Cloud", "aliyuncs.com", "CN", "cloud", 45102, "47.88.", 2},
	{"Selectel", "selcdn.ru", "RU", "hosting", 49505, "92.53.", 1},
}

var thirdParties = []external{
	{"185.188.32.12", "router12.teamviewer.com", "TeamViewer Germany GmbH", "DE", "remote-access", 43304},
	{"185.229.191.44", "relay-4f1a.net.anydesk.com", "AnyDesk Software GmbH", "DE", "remote-access", 203561},
	{"146.254.10.21", "support.industry.siemens.com", "Siemens AG", "DE", "vendor", 35517},
	{"198.51.100.77", "remote.integrator.example", "Example Integration Services", "FR", "vendor", 64500},
}

func (g *gen) externals() []external {
	var out []external
	for _, o := range externalOrgs {
		for i := 0; i < o.n; i++ {
			sub := []string{"www", "api", "cdn", "login", "edge", "static", "mail", "gw"}[g.rng.IntN(8)]
			out = append(out, external{
				ip:     fmt.Sprintf("%s%d.%d", o.prefix, 1+g.rng.IntN(250), 1+g.rng.IntN(250)),
				domain: fmt.Sprintf("%s%d.%s", sub, i+1, o.domain), org: o.org, country: o.country, category: o.category, asn: o.asn,
			})
		}
	}
	return out
}

type flow struct {
	collector string
	zone      string // explicit observation zone ("" = the collector's)
	src, dst  string // addresses
	port      uint32
	udp       bool
	app       string
	domain    string
	source    scanitv1.Source
	hint      scanitv1.FlowClass
	profile   string // ot, office, server
	scale     float64
	tool      string // remote-access tool of a third-party session
	account   string // remote-access account (personal data: operators only)
	writes    bool   // the initiator writes to the industrial device (OT writes)
}

func (g *gen) conversationObservations(days int) {
	exts := g.externals()
	for _, e := range append(exts, thirdParties...) {
		// what is known about the addresses outside the site
		// enrichment from the DMZ, whose zone keeps names (collect_domains)
		g.emit("dmz", &scanitv1.Observation{Source: scanitv1.Source_SOURCE_IMPORT, Kind: &scanitv1.Observation_External{
			External: &scanitv1.ExternalSighting{Ip: e.ip, Domain: e.domain, Asn: e.asn, AsOrg: e.org, Country: e.country, Category: e.category},
		}})
	}
	var list []flow
	dev := func(zone, name string) *device { return g.byName[zone+"/"+name] }
	add := func(f flow) {
		if f.source == 0 {
			f.source = scanitv1.Source_SOURCE_FLOW
		}
		if f.scale == 0 {
			f.scale = 1
		}
		list = append(list, f)
	}
	srv := func(name string) string { return dev("servers", name).ip }
	dmz := func(name string) string { return dev("dmz", name).ip }

	// office workstations
	internalTargets := []struct {
		ip   string
		port uint32
		udp  bool
		app  string
	}{
		{srv("dc-01"), 53, true, "dns"},
		{srv("dc-02"), 53, true, "dns"},
		{srv("dc-01"), 389, false, "ldap"},
		{srv("dc-01"), 88, false, "kerberos"},
		{srv("fs-01"), 445, false, "smb"},
		{srv("erp-01"), 443, false, "https"},
		{srv("print-01"), 631, false, "ipp"},
		{srv("mail-01"), 993, false, "imaps"},
		{dmz("proxy-01"), 3128, false, "http"},
		{srv("git-01"), 443, false, "https"},
	}
	for _, d := range g.devices {
		if strings.HasPrefix(d.zone, buildingPrefix) && d.kind == "workstation" {
			// extra buildings: a thin, cheap traffic profile
			for _, n := range g.rng.Perm(len(internalTargets))[:3] {
				t := internalTargets[n]
				add(flow{collector: "scale", zone: d.zone, src: d.ip, dst: t.ip, port: t.port, udp: t.udp, app: t.app, profile: "sparse"})
			}
			for _, n := range g.rng.Perm(len(exts))[:3] {
				add(flow{collector: "scale", zone: d.zone, src: d.ip, dst: exts[n].ip, port: 443, app: "tls", domain: exts[n].domain, profile: "sparse", scale: 4})
			}
			continue
		}
		if d.zone != "office" || (d.kind != "workstation" && d.kind != "mobile") {
			continue
		}
		if d.kind == "workstation" {
			for _, n := range g.rng.Perm(len(internalTargets))[:4+g.rng.IntN(3)] {
				t := internalTargets[n]
				add(flow{collector: "office", src: d.ip, dst: t.ip, port: t.port, udp: t.udp, app: t.app, profile: "office"})
			}
		}
		for _, n := range g.rng.Perm(len(exts))[:4+g.rng.IntN(5)] {
			e := exts[n]
			add(flow{collector: "office", src: d.ip, dst: e.ip, port: 443, app: "tls", domain: e.domain, profile: "office", scale: 4})
		}
	}
	for _, d := range g.devices {
		if d.kind == "printer" {
			add(flow{collector: "office", src: srv("print-01"), dst: d.ip, port: 9100, app: "jetdirect", profile: "office"})
		}
		if d.kind == "iot" && d.zone == "office" {
			add(flow{collector: "office", src: d.ip, dst: srv("app-01"), port: 443, app: "https", profile: "server", scale: 20})
		}
	}
	// servers
	for _, d := range g.devices {
		if d.zone != "servers" || d.kind == "switch" {
			continue
		}
		if d.name != "mon-01" {
			add(flow{collector: "servers", src: srv("mon-01"), dst: d.ip, port: 10050, app: "zabbix", profile: "server", scale: 0.2})
		}
		if d.agent && d.name != "backup-01" {
			add(flow{collector: "servers", src: srv("backup-01"), dst: d.ip, port: 9102, app: "bacula", profile: "server", scale: 50})
		}
		if strings.HasPrefix(d.name, "app-") {
			add(flow{collector: "servers", src: d.ip, dst: srv("sql-01"), port: 1433, app: "mssql", profile: "server", scale: 5})
			add(flow{collector: "servers", src: d.ip, dst: srv("dc-01"), port: 53, udp: true, app: "dns", profile: "server", scale: 0.1})
		}
	}
	for _, n := range g.rng.Perm(len(exts))[:12] {
		add(flow{collector: "servers", src: srv("wsus-01"), dst: exts[n].ip, port: 443, app: "tls", domain: exts[n].domain, profile: "server", scale: 30})
	}
	for _, n := range g.rng.Perm(len(exts))[:10] {
		add(flow{collector: "dmz", src: dmz("mailgw-01"), dst: exts[n].ip, port: 25, app: "smtp", domain: exts[n].domain, profile: "server"})
	}
	for _, n := range g.rng.Perm(len(exts))[:60] {
		add(flow{collector: "dmz", src: dmz("proxy-01"), dst: exts[n].ip, port: 443, app: "tls", domain: exts[n].domain, profile: "office", scale: 30})
	}
	add(flow{collector: "servers", src: srv("mail-01"), dst: dmz("mailgw-01"), port: 25, app: "smtp", profile: "server"})
	add(flow{collector: "servers", src: srv("historian-01"), dst: dmz("hist-dmz-01"), port: 5450, app: "pi", profile: "ot", scale: 10})
	// inbound from the internet to the DMZ web server
	for _, n := range g.rng.Perm(len(exts))[:8] {
		add(flow{collector: "dmz", src: exts[n].ip, dst: dmz("web-01"), port: 443, app: "https", profile: "office", scale: 3})
	}

	// OT cells, seen by each cell's passive sensor
	for _, cell := range []string{"cell-a", "cell-b"} {
		var plcs, hmis, ios []*device
		for _, d := range g.devices {
			if d.zone != cell {
				continue
			}
			switch d.kind {
			case "plc":
				plcs = append(plcs, d)
			case "hmi":
				hmis = append(hmis, d)
			case "rtu", "iot":
				ios = append(ios, d)
			}
		}
		proto := func(p *device) (uint32, string) {
			switch p.vendor {
			case "Siemens":
				return 102, "s7comm"
			case "Rockwell Automation":
				return 44818, "ethernet-ip"
			}
			return 502, "modbus"
		}
		eng, scada, hist := dev(cell, "eng-01"), dev(cell, "scada-01"), dev(cell, "hist-node-01")
		for i, p := range plcs {
			port, app := proto(p)
			add(flow{collector: cell, src: scada.ip, dst: p.ip, port: port, app: app, source: scanitv1.Source_SOURCE_ZEEK, profile: "ot", scale: 2})
			add(flow{collector: cell, src: hmis[i%len(hmis)].ip, dst: p.ip, port: port, app: app, source: scanitv1.Source_SOURCE_ZEEK, profile: "ot"})
			if i%2 == 0 {
				add(flow{collector: cell, src: eng.ip, dst: p.ip, port: port, app: app, source: scanitv1.Source_SOURCE_ZEEK, profile: "office", scale: 3})
			}
			io := ios[i%len(ios)]
			switch p.vendor {
			case "Siemens":
				add(flow{collector: cell, src: p.ip, dst: io.ip, port: 34964, udp: true, app: "profinet", source: scanitv1.Source_SOURCE_ZEEK, profile: "ot", scale: 0.5})
			case "Rockwell Automation":
				add(flow{collector: cell, src: p.ip, dst: io.ip, port: 2222, udp: true, app: "ethernet-ip", source: scanitv1.Source_SOURCE_ZEEK, profile: "ot", scale: 0.5})
			default:
				add(flow{collector: cell, src: p.ip, dst: io.ip, port: 502, app: "modbus", source: scanitv1.Source_SOURCE_ZEEK, profile: "ot", scale: 0.5})
			}
			if i > 0 && i%3 == 0 {
				pport, papp := proto(plcs[i-1])
				add(flow{collector: cell, src: p.ip, dst: plcs[i-1].ip, port: pport, app: papp, source: scanitv1.Source_SOURCE_ZEEK, profile: "ot", scale: 0.3})
			}
		}
		add(flow{collector: cell, src: hist.ip, dst: scada.ip, port: 4840, app: "opcua", source: scanitv1.Source_SOURCE_ZEEK, profile: "ot", scale: 5})
		// the cell historian replicates up to the DMZ, through the firewall
		add(flow{collector: cell, src: hist.ip, dst: dmz("hist-dmz-01"), port: 5450, app: "pi", source: scanitv1.Source_SOURCE_ZEEK, profile: "ot", scale: 10})
		// operators reach the engineering station through the jump host
		add(flow{
			collector: "site-logs", zone: cell, src: dmz("jump-01"), dst: eng.ip, port: 3389, app: "rdp",
			source: scanitv1.Source_SOURCE_FIREWALL_LOG, profile: "office", scale: 8,
		})
	}

	// third-party maintenance paths
	tp := scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY
	// 1. vendor VPN: an address of the VPN pool reaches cell A (seen in the VPN and firewall logs)
	add(flow{
		collector: "site-logs", zone: "cell-a", src: "10.99.0.10", dst: dev("cell-a", "eng-01").ip, port: 3389, app: "rdp",
		source: scanitv1.Source_SOURCE_VPN_LOG, hint: tp, tool: "openvpn", account: "integrator-ops", profile: "office", scale: 10,
	})
	add(flow{
		collector: "site-logs", zone: "cell-a", src: "10.99.0.10", dst: dev("cell-a", "plc-01").ip, port: 102, app: "s7comm",
		source: scanitv1.Source_SOURCE_VPN_LOG, hint: tp, tool: "openvpn", account: "integrator-ops", writes: true, profile: "office", scale: 2,
	})
	add(flow{
		collector: "site-logs", zone: "cell-b", src: "10.99.0.11", dst: dev("cell-b", "eng-01").ip, port: 3389, app: "rdp",
		source: scanitv1.Source_SOURCE_VPN_LOG, hint: tp, tool: "ipsec", account: "siemens-remote-mhuber", profile: "office", scale: 10,
	})
	// 2. inbound from the vendor's network: support staff reaching the jump
	// host and an integrator reaching the VPN gateway from the internet
	add(flow{
		collector: "dmz", src: thirdParties[2].ip, dst: dmz("jump-01"), port: 3389, app: "rdp",
		source: scanitv1.Source_SOURCE_FIREWALL_LOG, hint: tp, tool: "rdp-gateway", account: "siemens-support", profile: "office", scale: 12,
	})
	add(flow{
		collector: "dmz", src: thirdParties[3].ip, dst: dmz("vpn-01"), port: 443, app: "tls",
		source: scanitv1.Source_SOURCE_FIREWALL_LOG, hint: tp, tool: "ipsec", account: "integrator-ops", profile: "office", scale: 6,
	})
	// 3. remote-access tools dialling out to their vendor's cloud
	add(flow{
		collector: "cell-b", src: dev("cell-b", "eng-01").ip, dst: thirdParties[0].ip, port: 5938, app: "teamviewer", domain: thirdParties[0].domain,
		source: scanitv1.Source_SOURCE_ZEEK, hint: tp, tool: "teamviewer", profile: "office", scale: 6,
	})
	add(flow{
		collector: "office", src: dev("office", "ws-017").ip, dst: thirdParties[1].ip, port: 6568, app: "anydesk", domain: thirdParties[1].domain,
		hint: tp, tool: "anydesk", profile: "office", scale: 6,
	})
	add(flow{
		collector: "cell-a", src: dev("cell-a", "scada-01").ip, dst: thirdParties[2].ip, port: 443, app: "tls", domain: thirdParties[2].domain,
		source: scanitv1.Source_SOURCE_ZEEK, hint: tp, profile: "server", scale: 2,
	})

	// buckets
	agentHosts := map[string]*device{} // zone/ip -> host running an agent
	for _, d := range g.devices {
		if d.agent {
			agentHosts[d.zone+"/"+d.ip] = d
		}
	}
	end := g.now.Truncate(time.Minute)
	start := end.Add(-time.Duration(days) * 24 * time.Hour)
	for _, f := range list {
		var minutes []time.Time
		for day := start; day.Before(end); day = day.Add(24 * time.Hour) {
			switch f.profile {
			case "ot": // steady polling, sampled every 15 minutes
				for m := g.rng.IntN(15); m < 24*60; m += 15 {
					minutes = append(minutes, day.Add(time.Duration(m)*time.Minute))
				}
			case "server":
				for range 6 + g.rng.IntN(6) {
					minutes = append(minutes, day.Add(time.Duration(g.rng.IntN(24*60))*time.Minute))
				}
			case "sparse":
				for range 2 {
					minutes = append(minutes, day.Add(time.Duration(8*60+g.rng.IntN(10*60))*time.Minute))
				}
			default: // office hours
				for range 6 + g.rng.IntN(9) {
					minutes = append(minutes, day.Add(time.Duration(8*60+g.rng.IntN(10*60))*time.Minute))
				}
			}
		}
		if f.profile == "ot" { // every minute for the last six hours: a real 60 s series
			for m := 6 * 60; m > 0; m-- {
				minutes = append(minutes, end.Add(-time.Duration(m)*time.Minute))
			}
		}
		tr := scanitv1.Transport_TRANSPORT_TCP
		if f.udp {
			tr = scanitv1.Transport_TRANSPORT_UDP
		}
		// Only the passive sensor decodes protocols; every other source
		// (flow export, firewall and VPN logs) names them from the port.
		decoded := f.source == scanitv1.Source_SOURCE_ZEEK
		// The core router exports sampled flows of what leaves the cells:
		// the same edges the cell sensors decode, seen a second time with a
		// port-based guess. Ingest keeps one edge with both sources and the
		// decoded name.
		guess, exported := portGuess[f.port]
		exported = exported && decoded && strings.HasPrefix(f.collector, "cell-")
		zoneOf := f.zone
		if zoneOf == "" {
			zoneOf = f.collector
		}
		agentMinutes := 0 // agent reports of this flow (a few per flow)
		for _, at := range minutes {
			if !at.Before(end) {
				continue
			}
			out := uint64(f.scale * float64(2000+g.rng.IntN(60000)))
			g.emit(f.collector, &scanitv1.Observation{
				Source: f.source, ObservedAt: timestamppb.New(at.Add(time.Minute)), Zone: f.zone,
				Kind: &scanitv1.Observation_Conversation{Conversation: &scanitv1.ConversationSighting{
					Src:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(kIP, f.src)}},
					Dst:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(kIP, f.dst)}},
					Transport: tr, DstPort: f.port, AppProto: f.app, BucketStart: timestamppb.New(at), BucketSeconds: 60,
					BytesOut: out, BytesIn: out * (1 + g.rng.Uint64N(8)), Packets: out/700 + 2, Flows: 1 + g.rng.Uint64N(4),
					DstDomain: f.domain, ClassHint: f.hint, AppProtoDecoded: decoded,
					RemoteAccessTool: f.tool, RemoteAccessAccount: f.account,
					WritesObserved: f.writes || (decoded && f.profile == "ot" && g.rng.IntN(20) == 0),
				}},
			})
			// A host agent on either end reports its side, with the process
			// holding the socket (process-level edges); three minutes per flow.
			if agentMinutes < 3 && end.Sub(at) <= 24*time.Hour {
				agentMinutes++
				for _, side := range []struct {
					host *device
					src  bool
				}{{agentHosts[zoneOf+"/"+f.src], true}, {agentHosts[zoneOf+"/"+f.dst], false}} {
					if side.host == nil {
						continue
					}
					cs := &scanitv1.ConversationSighting{
						Src:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(kIP, f.src)}},
						Dst:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(kIP, f.dst)}},
						Transport: tr, DstPort: f.port, AppProto: f.app, BucketStart: timestamppb.New(at), BucketSeconds: 60,
						BytesOut: out, BytesIn: out, Packets: out/700 + 2, Flows: 1,
					}
					if side.src {
						cs.SrcProcess = processFor(f.app, true)
					} else {
						cs.DstProcess = processFor(f.app, false)
					}
					g.emit("agent-"+side.host.name, &scanitv1.Observation{
						Source: scanitv1.Source_SOURCE_AGENT, ObservedAt: timestamppb.New(at.Add(time.Minute)),
						Zone: zoneOf, Kind: &scanitv1.Observation_Conversation{Conversation: cs},
					})
				}
			}
			if exported && at.Minute()%30 == 0 && end.Sub(at) <= 6*time.Hour {
				g.emit("core-flow", &scanitv1.Observation{
					Source: scanitv1.Source_SOURCE_FLOW, ObservedAt: timestamppb.New(at.Add(time.Minute)), Zone: f.collector,
					Kind: &scanitv1.Observation_Conversation{Conversation: &scanitv1.ConversationSighting{
						Src:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(kIP, f.src)}},
						Dst:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(kIP, f.dst)}},
						Transport: tr, DstPort: f.port, AppProto: guess, BucketStart: timestamppb.New(at), BucketSeconds: 60,
						BytesOut: 1000, BytesIn: 1000, Packets: 10, Flows: 1, Sampled: true,
					}},
				})
			}
		}
	}
}

// portGuess is what flow export calls a port: the names of the collector's
// flow port table where it has one (so one name exists per protocol), IANA
// service names otherwise.
var portGuess = map[uint32]string{
	102: "s7comm", 502: "modbus", 44818: "ethernet-ip", 2222: "ethernet-ip", 34964: "profinet", 4840: "opcua-tcp",
	5450: "tiepie", 3389: "ms-wbt-server",
}

// orderNumber is the vendor article number of a generated PLC.
func orderNumber(d *device) string {
	switch {
	case strings.Contains(d.model, "1516"):
		return "6ES7 516-3AN02-0AB0"
	case strings.Contains(d.model, "1215C"):
		return "6ES7 215-1AG40-0XB0"
	case strings.Contains(d.model, "1756"):
		return "1756-L83E"
	case strings.Contains(d.model, "CompactLogix"):
		return "5069-L320ER"
	case strings.Contains(d.model, "M340"):
		return "BMXP342020"
	}
	return "BMEP582040"
}

// ------------------------------------------------------- review queues

// reviewObservations leaves work in both review queues, through the ingest
// rules that produce it in real life:
//   - a NAS and its management interface, two established devices, both
//     report the same serial number: a merge candidate (shared serial);
//   - DNS says a printer's address belongs to another printer: a merge
//     candidate (address and host name point to two devices);
//   - zone-bound collectors describing devices of other zones: a laptop
//     that took a server's address (three times), a rogue access point on a
//     server-zone address, and the DMZ historian as seen by the cell-a
//     sensor on the replication link. They are quarantined.
func (g *gen) reviewObservations() {
	at := func(minutesAgo int) *timestamppb.Timestamp {
		return timestamppb.New(g.now.Add(-time.Duration(minutesAgo) * time.Minute))
	}
	device := func(src scanitv1.Source, t *timestamppb.Timestamp, ids []*scanitv1.Identifier, a ...*scanitv1.Attribute) *scanitv1.Observation {
		return &scanitv1.Observation{Source: src, ObservedAt: t, Kind: &scanitv1.Observation_Device{
			Device: &scanitv1.DeviceSighting{Identifiers: ids, Attributes: a},
		}}
	}
	nasMAC, ipmiMAC := g.mac("Supermicro"), g.mac("Supermicro")
	g.emit("servers", device(scanitv1.Source_SOURCE_NMAP, at(50), []*scanitv1.Identifier{id(kIP, "10.20.0.80"), id(kMAC, nasMAC), id(kHost, "nas-01")},
		attr("device_kind", "server", 45), attr("vendor", "Supermicro", 35)))
	g.emit("servers", device(scanitv1.Source_SOURCE_NMAP, at(50), []*scanitv1.Identifier{id(kIP, "10.20.0.81"), id(kMAC, ipmiMAC), id(kHost, "nas-01-ipmi")},
		attr("vendor", "Supermicro", 35)))
	g.emit("servers", device(scanitv1.Source_SOURCE_SNMP, at(40), []*scanitv1.Identifier{id(kSerial, "S41K7Q2K9"), id(kMAC, nasMAC)},
		attr("model", "SuperStorage 6029P", 90)))
	g.emit("servers", device(scanitv1.Source_SOURCE_SNMP, at(40), []*scanitv1.Identifier{id(kSerial, "S41K7Q2K9"), id(kMAC, ipmiMAC)},
		attr("model", "SuperStorage 6029P BMC", 90)))

	g.emit("office", device(scanitv1.Source_SOURCE_NMAP, at(50), []*scanitv1.Identifier{id(kIP, "10.10.3.240"), id(kMAC, g.mac("Brother")), id(kHost, "label-prn-1")},
		attr("device_kind", "printer", 45)))
	g.emit("office", device(scanitv1.Source_SOURCE_NMAP, at(50), []*scanitv1.Identifier{id(kIP, "10.10.3.241"), id(kMAC, g.mac("Brother")), id(kHost, "label-prn-2")},
		attr("device_kind", "printer", 45)))
	g.emit("office", device(scanitv1.Source_SOURCE_DNS_LOG, at(30), []*scanitv1.Identifier{id(kIP, "10.10.3.240"), id(kHost, "label-prn-2")}))

	claimant := g.claimant
	if claimant == "" {
		claimant = "office"
	}
	fs := g.byName["servers/fs-01"]
	laptop := g.mac("Dell")
	for _, m := range []int{25, 15, 5} {
		g.emit(claimant, device(scanitv1.Source_SOURCE_ARP, at(m), []*scanitv1.Identifier{id(kIP, fs.ip), id(kMAC, laptop)},
			attr("device_kind", "workstation", 40)))
	}
	g.emit(claimant, device(scanitv1.Source_SOURCE_NMAP, at(20), []*scanitv1.Identifier{id(kIP, "10.20.0.200"), id(kMAC, g.mac("Aruba")), id(kHost, "rogue-ap")},
		attr("device_kind", "access_point", 45), attr("vendor", "Aruba", 35)))
	if hist := g.byName["dmz/hist-dmz-01"]; hist != nil {
		g.emit("cell-a", device(scanitv1.Source_SOURCE_ZEEK, at(10), []*scanitv1.Identifier{id(kIP, hist.ip), id(kMAC, hist.mac)},
			attr("ot.protocols", "pi", 80), attr("vendor", "OSIsoft", 60)))
	}
	// conflicting authority: the servers collector and the office collector
	// each place one machine (same MAC) by an address of their own zone (a
	// dual-homed box, or a moved one): both claims go to review as one group
	// and the device is shown unplaced pending review (F-19)
	dual := g.mac("HPE")
	g.emit("servers", device(scanitv1.Source_SOURCE_NMAP, at(12), []*scanitv1.Identifier{id(kIP, "10.20.0.210"), id(kMAC, dual), id(kHost, "backup-02")},
		attr("device_kind", "server", 45), attr("vendor", "HPE", 35)))
	g.emit(claimant, device(scanitv1.Source_SOURCE_NMAP, at(8), []*scanitv1.Identifier{id(kIP, "10.10.3.210"), id(kMAC, dual), id(kHost, "backup-02")},
		attr("device_kind", "server", 45), attr("vendor", "HPE", 35)))
}

// historyObservations adds identity changes to the change feed through the
// ingest path: a DHCP lease that moves between two cameras (identity.moved)
// and a camera first known by address only, then by its MAC, that ingest
// folds into one device (identity.merged).
func (g *gen) historyObservations() {
	at := func(minutesAgo int) *timestamppb.Timestamp {
		return timestamppb.New(g.now.Add(-time.Duration(minutesAgo) * time.Minute))
	}
	device := func(src scanitv1.Source, t *timestamppb.Timestamp, ids []*scanitv1.Identifier, a ...*scanitv1.Attribute) *scanitv1.Observation {
		return &scanitv1.Observation{Source: src, ObservedAt: t, Kind: &scanitv1.Observation_Device{
			Device: &scanitv1.DeviceSighting{Identifiers: ids, Attributes: a},
		}}
	}
	camA, camB, camC := g.mac("Axis"), g.mac("Axis"), g.mac("Axis")
	g.emit("office", device(scanitv1.Source_SOURCE_ARP, at(600), []*scanitv1.Identifier{id(kIP, "10.10.3.230"), id(kMAC, camA)},
		attr("device_kind", "iot", 40), attr("vendor", "Axis", 35)))
	g.flush("office")
	g.emit("office", device(scanitv1.Source_SOURCE_ARP, at(180), []*scanitv1.Identifier{id(kIP, "10.10.3.230"), id(kMAC, camB)},
		attr("device_kind", "iot", 40), attr("vendor", "Axis", 35)))
	g.flush("office")
	g.emit("office", device(scanitv1.Source_SOURCE_NMAP, at(420), []*scanitv1.Identifier{id(kIP, "10.10.3.232"), id(kHost, "cam-lobby")}))
	g.flush("office")
	g.emit("office", device(scanitv1.Source_SOURCE_ARP, at(400), []*scanitv1.Identifier{id(kIP, "10.10.3.233"), id(kMAC, camC)},
		attr("device_kind", "iot", 40), attr("vendor", "Axis", 35)))
	g.flush("office")
	g.emit("office", device(scanitv1.Source_SOURCE_ARP, at(90), []*scanitv1.Identifier{id(kIP, "10.10.3.232"), id(kMAC, camC), id(kHost, "cam-lobby")}))
}

// spreadChanges makes the demo feed look accumulated: the generator ingests
// days of history in a few seconds, so every event would be recorded "now".
// The site's events are rewritten in the order they happened, each recorded
// a minute after it occurred (ids follow), as if the server had been running.
func spreadChanges(ctx context.Context, pool *pgxpool.Pool, site string) error {
	_, err := pool.Exec(ctx, `with moved as (delete from change_events where site_id = $1 returning *)
		insert into change_events (recorded_at, occurred_at, site_id, zone_id, kind, severity, device_id, peer_device_id,
			conversation_id, external_id, link_id, collector_id, field, old_value, new_value, actor, detail, backfilled)
		select least(occurred_at + interval '1 minute', now()), occurred_at, site_id, zone_id, kind, severity, device_id, peer_device_id,
			conversation_id, external_id, link_id, collector_id, field, old_value, new_value, actor, detail, backfilled
		from moved order by occurred_at, id`, site)
	if err != nil {
		return fmt.Errorf("demo change history: %w", err)
	}
	return nil
}

// ------------------------------------------------------------------- run

type collectorDef struct {
	name, zone string
	modes      []string
}

var collectorDefs = []collectorDef{
	{"office", "office", []string{"scan", "netgear", "flow"}},
	{"servers", "servers", []string{"scan", "netgear", "flow"}},
	{"dmz", "dmz", []string{"scan", "netgear", "flow"}},
	{"cell-a", "cell-a", []string{"sensor"}},
	{"cell-b", "cell-b", []string{"sensor"}},
	// host agents: one collector per host, created on first use (agent-<name>)
	{"site-logs", "", []string{"import"}}, // firewall and VPN logs span zones
	{"core-flow", "", []string{"flow"}},   // sampled flow export of the core router, for every zone
}

// LiveCollectorName is the demo collector that is left usable (not revoked)
// when Options.LiveCollector is set, so jobs can be created for it.
const LiveCollectorName = "demo-office-live"

// Run generates the demo site.
func Run(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger, opt Options) (*Summary, error) {
	if opt.SiteName == "" {
		opt.SiteName = "Demo Plant"
	}
	if opt.Days < 1 || opt.Days > 6 {
		return nil, errors.New("days must be between 1 and 6 (the 60 s buckets are kept 7 days)")
	}
	if opt.Scale == 0 {
		opt.Scale = 1
	}
	if opt.Scale < 1 || opt.Scale > 1000 {
		return nil, errors.New("scale must be between 1 and 1000")
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	opt.Now = opt.Now.UTC().Truncate(time.Minute)
	sum := &Summary{}

	var existing string
	err := pool.QueryRow(ctx, "select id from sites where name = $1", opt.SiteName).Scan(&existing)
	switch {
	case err == nil && !opt.Reset:
		return nil, fmt.Errorf("site %q already exists; use --reset to replace it", opt.SiteName)
	case err == nil:
		if err := deleteSite(ctx, pool, existing); err != nil {
			return nil, err
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, fmt.Errorf("look up site: %w", err)
	}
	if err := tasks.EnsurePartitions(ctx, pool, opt.Now); err != nil {
		log.Warn("partitions", "error", err)
	}

	zones := append([]zoneDef{}, zoneDefs...)
	for i := 1; i < opt.Scale; i++ {
		name, cidr := buildingZone(i)
		zones = append(zones, zoneDef{name, "it", 4, cidr, false})
	}
	defs := append([]collectorDef{}, collectorDefs...)
	if opt.Scale > 1 {
		defs = append(defs, collectorDef{"scale", "", []string{"scan", "flow"}})
	}
	collectors := map[string]ingest.Collector{}
	err = store.InTx(ctx, pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "insert into sites (name) values ($1) returning id", opt.SiteName).Scan(&sum.SiteID); err != nil {
			return err
		}
		zoneIDs := map[string]string{}
		for _, z := range zones {
			allowed := []string{z.cidr}
			if z.passive {
				allowed = []string{}
			}
			var zid string
			// names (DNS, TLS) are kept where the demo shows them; the OT cells and
			// the extra buildings keep the default (off)
			// remote-access accounts are kept everywhere in the demo (the default
			// is off): the third-party paths show who connected
			if err := tx.QueryRow(ctx, `insert into zones (site_id, name, kind, purdue_level, cidrs, passive_only, allowed_cidrs, max_packets_per_second, collect_domains,
					collect_access_accounts)
				values ($1, $2, $3, $4, $5::cidr[], $6, $7::cidr[], 200, $8, true) returning id`,
				sum.SiteID, z.name, z.kind, z.purdue, []string{z.cidr}, z.passive, allowed, z.name == "office" || z.name == "servers" || z.name == "dmz").Scan(&zid); err != nil {
				return err
			}
			zoneIDs[z.name] = zid
		}
		for _, c := range defs {
			// Demo collectors have no certificate anyone holds: the stored
			// fingerprint is a hash of their name, and they are revoked so
			// the rows can never authenticate.
			fp := sha256.Sum256([]byte("scanit demo collector " + sum.SiteID + c.name))
			col := ingest.Collector{SiteID: sum.SiteID, ZoneID: zoneIDs[c.zone]}
			for _, m := range c.modes {
				col.Agent = col.Agent || m == "agent"
			}
			if err := tx.QueryRow(ctx, `insert into collectors (name, site_id, zone_id, modes, cert_fingerprint, version, os, arch, last_seen, revoked_at)
				values ($1, $2, $3, $4, $5, 'demo', 'linux', 'amd64', $6, now()) returning id`,
				"demo-"+c.name, sum.SiteID, nullableStr(zoneIDs[c.zone]), c.modes, fp[:], opt.Now).Scan(&col.ID); err != nil {
				return err
			}
			collectors[c.name] = col
		}
		// A second collector, degraded (its sensor drops packets) and with a
		// certificate close to expiry, for the UI's health view. Its
		// fingerprint is a hash nobody holds a certificate for: it cannot connect.
		degraded := sha256.Sum256([]byte("scanit demo degraded collector " + sum.SiteID))
		if _, err := tx.Exec(ctx, `insert into collectors (name, site_id, zone_id, modes, cert_fingerprint, version, os, arch, last_seen, components, cert_not_after)
			values ('demo-dmz-sensor', $1, $2, '{sensor,flow}', $3, 'demo', 'linux', 'arm64', $4, $5::jsonb, $6)`,
			sum.SiteID, zoneIDs["dmz"], degraded[:], opt.Now.Add(-3*time.Minute),
			`[{"name": "sensor", "healthy": false, "detail": "dropping 12% of packets on eth1", "observations": 88123},
				{"name": "flow", "healthy": true, "detail": "listening on :2055", "observations": 40210}]`,
			opt.Now.Add(5*24*time.Hour)); err != nil {
			return err
		}
		if opt.LiveCollector {
			// Not revoked, bound to the office zone (whose subnet is opted in
			// to active scanning): jobs can be created for it in the UI.
			// Without LiveState its fingerprint matches no certificate, so it
			// cannot connect and its jobs stay pending; with LiveState a real
			// key and certificate are written for it.
			fp := sha256.Sum256([]byte("scanit demo live collector " + sum.SiteID))
			var liveID string
			// its health as its last poll reported it (shown in ListCollectors)
			components := `[{"name": "netgear", "healthy": true, "detail": "polling 3 switches", "observations": 1240},
				{"name": "scan", "healthy": true, "detail": "nmap 7.95, no job running", "observations": 312}]`
			if err := tx.QueryRow(ctx, `insert into collectors (name, site_id, zone_id, modes, cert_fingerprint, version, os, arch, last_seen, components)
				values ($1, $2, $3, '{scan,netgear}', $4, 'demo', 'linux', 'amd64', $5, $6::jsonb) returning id`,
				LiveCollectorName, sum.SiteID, zoneIDs["office"], fp[:], opt.Now, components).Scan(&liveID); err != nil {
				return err
			}
			// the live collector makes the office-side claims of the review
			// queue, so they can be applied (the other demo collectors are revoked)
			collectors["office-live"] = ingest.Collector{ID: liveID, SiteID: sum.SiteID, ZoneID: zoneIDs["office"]}
			if opt.LiveState != "" {
				cert, notAfter, err := writeLiveState(opt, liveID, "office")
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "update collectors set cert_fingerprint = $2, cert_not_after = $3 where id = $1", liveID, cert, notAfter); err != nil {
					return err
				}
			}
		}
		_, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'seed-demo', $1, $2)`,
			sum.SiteID, map[string]any{"seed": opt.Seed, "days": opt.Days, "scale": opt.Scale})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("create demo site: %w", err)
	}

	ing := ingest.New(pool, log)
	ing.Now = func() time.Time { return opt.Now }
	ing.NewDevicesPerHour = 0 // the generator is not a collector to be rate limited
	g := &gen{
		rng: rand.New(rand.NewPCG(opt.Seed, 0x5ca9117)), //nolint:gosec // deterministic demo data, not security
		now: opt.Now, scale: opt.Scale, macSeq: map[string]int{}, byName: map[string]*device{}, obs: map[string][]*scanitv1.Observation{},
	}
	if opt.LiveCollector {
		g.claimant = "office-live"
	}
	g.sink = func(name string, list []*scanitv1.Observation) error {
		col, ok := collectors[name]
		if !ok && strings.HasPrefix(name, "agent-") {
			// one host agent per host: an agent collector describes its own
			// host only (bound to its agent_id on first use)
			fp := sha256.Sum256([]byte("scanit demo collector " + sum.SiteID + name))
			col = ingest.Collector{SiteID: sum.SiteID, Agent: true}
			if err := pool.QueryRow(ctx, `insert into collectors (name, site_id, modes, cert_fingerprint, version, os, arch, last_seen, revoked_at)
				values ($1, $2, '{agent}', $3, 'demo', 'linux', 'amd64', $4, now()) returning id`, "demo-"+name, sum.SiteID, fp[:], opt.Now).Scan(&col.ID); err != nil {
				return fmt.Errorf("demo agent collector: %w", err)
			}
			collectors[name], ok = col, true
		}
		if !ok {
			return fmt.Errorf("no demo collector %q", name)
		}
		res, err := ing.IngestBatch(ctx, col, uuidFrom(g.rng), "", list)
		if err != nil {
			return fmt.Errorf("ingest (%s): %w", name, err)
		}
		sum.Observations += int(res.Accepted)
		sum.Rejected += int(res.Rejected)
		for _, e := range res.Errors {
			log.Warn("demo observation rejected", "collector", name, "error", e)
		}
		if n := sum.Observations; n/100000 != (n-int(res.Accepted))/100000 {
			log.Info("demo observations ingested", "observations", n)
		}
		return nil
	}
	g.buildTopology()
	for _, phase := range []func(){
		g.deviceObservations, g.linkObservations, func() { g.conversationObservations(opt.Days) }, g.reviewObservations,
		g.historyObservations,
	} {
		phase()
		g.flushAll()
		if g.err != nil {
			return nil, g.err
		}
	}
	if err := spreadChanges(ctx, pool, sum.SiteID); err != nil {
		return nil, err
	}
	// Fresh statistics after the bulk load, so the first queries are planned well.
	if _, err := pool.Exec(ctx, "analyze"); err != nil {
		log.Warn("analyze", "error", err)
	}
	// The roll-ups are kept by ingest; this only reconciles them.
	since := opt.Now.Add(-time.Duration(opt.Days+1) * 24 * time.Hour)
	if err := tasks.Rollup(ctx, pool, since, since); err != nil {
		return nil, err
	}
	for q, dst := range map[string]*int{
		"select count(*) from devices where site_id = $1 and merged_into is null":                               &sum.Devices,
		"select count(*) from conversations where site_id = $1":                                                 &sum.Conversations,
		"select count(*) from physical_links where site_id = $1":                                                &sum.Links,
		"select count(distinct dst_external) from conversations where site_id = $1":                             &sum.Externals,
		"select count(*) from flow_stats f join conversations c on c.id = f.conversation_id and c.site_id = $1": &sum.Buckets,
		"select count(*) from merge_candidates where site_id = $1 and status = 'open'":                          &sum.MergeCandidates,
		"select count(*) from quarantined_sightings where site_id = $1 and status = 'open'":                     &sum.Quarantined,
	} {
		if err := pool.QueryRow(ctx, q, sum.SiteID).Scan(dst); err != nil {
			return nil, fmt.Errorf("summary: %w", err)
		}
	}
	return sum, nil
}

func nullableStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// deleteSite removes a site and what does not cascade from it.
func deleteSite(ctx context.Context, pool *pgxpool.Pool, siteID string) error {
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		for _, q := range []string{
			"delete from flow_stats_src where conversation_id in (select id from conversations where site_id = $1)",
			"delete from flow_stats where conversation_id in (select id from conversations where site_id = $1)",
			"delete from observations where collector_id in (select id from collectors where site_id = $1)",
			"delete from merge_decisions where device_a in (select id from devices where site_id = $1)",
			"delete from change_events where site_id = $1", // partitioned, no foreign key
			"delete from sites where id = $1",
		} {
			if _, err := tx.Exec(ctx, q, siteID); err != nil {
				return fmt.Errorf("reset demo site: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, "delete from external_endpoints e where not exists (select 1 from conversations c where c.dst_external = e.id)"); err != nil {
			return fmt.Errorf("reset demo site: %w", err)
		}
		return nil
	})
}

// writeLiveState writes the state directory of the live demo collector: a
// key generated here (P-256, PKCS#8, mode 0600), a certificate for it signed
// by the server CA, the CA certificate, and state.json, in the layout of
// internal/collector/identity. It returns the certificate fingerprint to
// store for the collector. An existing enrolment in the directory is never
// overwritten.
func writeLiveState(opt Options, collectorID, zone string) ([]byte, time.Time, error) {
	if opt.CA == nil {
		return nil, time.Time{}, errors.New("live collector state: the server CA is needed (--data-dir)")
	}
	server := opt.LiveServer
	if server == "" {
		server = "https://127.0.0.1:8443"
	}
	if u, err := url.Parse(server); err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, time.Time{}, fmt.Errorf("live collector state: server %q is not an https URL", server)
	}
	dir := opt.LiveState
	if err := prepareStateDir(dir); err != nil {
		return nil, time.Time{}, fmt.Errorf("live collector state: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("live collector state: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(crand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: LiveCollectorName}}, key)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("live collector state: %w", err)
	}
	cert, err := opt.CA.SignClientCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), collectorID, 30*24*time.Hour)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("live collector state: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("live collector state: %w", err)
	}
	state, err := json.MarshalIndent(map[string]any{
		"collector_id": collectorID, "name": LiveCollectorName, "server": server, "site": opt.SiteName, "zone": zone,
		"modes": []string{"scan", "netgear"}, "pin": opt.CA.FingerprintHex(), "enrolled_at": opt.Now.UTC(),
	}, "", "  ")
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("live collector state: %w", err)
	}
	for _, f := range []struct {
		name string
		data []byte
	}{
		{"collector-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})},
		{"collector-cert.pem", cert.PEM},
		{"server-ca.pem", opt.CA.CertPEM()},
		{"state.json", append(state, '\n')}, // last: its presence means the rest is there
	} {
		if err := writeNew(filepath.Join(dir, f.name), f.data); err != nil {
			return nil, time.Time{}, fmt.Errorf("live collector state: %w", err)
		}
	}
	return cert.Fingerprint, cert.NotAfter, nil
}

// processFor is the process holding a demo conversation's socket on the
// client (src) or the server side.
func processFor(app string, src bool) string {
	names := map[string][2]string{
		"mssql": {"java", "sqlservr"}, "dns": {"systemd-resolved", "named"}, "bacula": {"bacula-dir", "bacula-fd"},
		"zabbix": {"zabbix_server", "zabbix_agentd"}, "https": {"curl", "nginx"}, "ldap": {"sssd", "slapd"},
		"smb": {"smbclient", "smbd"}, "smtp": {"postfix", "postfix"}, "tls": {"wsusservice", "nginx"}, "pi": {"piarchss", "pinetmgr"},
	}
	n, ok := names[app]
	if !ok {
		return ""
	}
	if src {
		return n[0]
	}
	return n[1]
}

// prepareStateDir accepts a directory that does not exist (it is created
// 0700) or an empty one owned with mode 0700 (F-36): an existing,
// non-empty or wider directory, or a symbolic link, is refused and never
// changed.
func prepareStateDir(dir string) error {
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return os.Mkdir(dir, 0o700)
	case err != nil:
		return err
	case fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir():
		return fmt.Errorf("%s is not a directory (symbolic links are refused)", dir)
	case fi.Mode().Perm() != 0o700:
		return fmt.Errorf("%s has mode %04o; give an absent directory or an empty one with mode 0700", dir, fi.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("%s is not empty; give an absent or empty directory", dir)
	}
	return nil
}

// writeNew creates a file that must not exist yet, without following a
// symbolic link, with mode 0600 (F-36).
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // path inside the checked state directory
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// agentProcesses is the process inventory of a demo agent host: the
// collector itself and every process processFor names, the server side
// listening on its usual port.
func agentProcesses() []*scanitv1.ProcessSighting {
	out := []*scanitv1.ProcessSighting{{Name: "scanit-collector", Path: "/usr/bin/scanit-collector"}}
	ports := map[string]uint32{
		"sqlservr": 1433, "named": 53, "bacula-fd": 9102, "zabbix_agentd": 10050, "nginx": 443,
		"slapd": 389, "smbd": 445, "postfix": 25, "pinetmgr": 5450,
	}
	seen := map[string]bool{"scanit-collector": true}
	for _, app := range []string{"mssql", "dns", "bacula", "zabbix", "https", "ldap", "smb", "smtp", "tls", "pi"} {
		for _, side := range []bool{true, false} {
			name := processFor(app, side)
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			p := &scanitv1.ProcessSighting{Name: name, Path: "/usr/sbin/" + name}
			if port, ok := ports[name]; ok && !side {
				p.Listening = []*scanitv1.ListeningSocket{{Transport: scanitv1.Transport_TRANSPORT_TCP, Port: port}}
			}
			out = append(out, p)
		}
	}
	return out
}
