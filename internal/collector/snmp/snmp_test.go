package snmp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"google.golang.org/protobuf/proto"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
	"scanit.local/scanit/internal/collector/policy"
)

var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func loadWalk(t *testing.T, name string) (*FileWalker, int) {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fw, skipped, err := ParseWalk(f, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fw, skipped
}

func decodeFixture(t *testing.T, name, target string, opt DecodeOptions) ([]*scanitv1.Observation, DecodeStats) {
	t.Helper()
	fw, _ := loadWalk(t, name)
	data, err := Collect(context.Background(), fw, WalkRoots(opt.CollectContact), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if target != "" {
		opt.Target = netip.MustParseAddr(target)
	}
	opt.Now = testNow
	obs, stats, ok := Decode(data, opt)
	if !ok {
		t.Fatal("device not identified")
	}
	// Everything the decoder emits must survive hygiene and marshal.
	for i, o := range obs {
		if !hygiene.Sanitize(o, testNow) {
			t.Fatalf("observation %d dropped by hygiene: %v", i, o)
		}
		if _, err := proto.Marshal(o); err != nil {
			t.Fatal(err)
		}
	}
	return obs, stats
}

func idString(ids []*scanitv1.Identifier) string {
	var parts []string
	for _, i := range ids {
		parts = append(parts, strings.ToLower(strings.TrimPrefix(i.GetKind().String(), "IDENTIFIER_KIND_"))+"="+i.GetValue())
	}
	return strings.Join(parts, " ")
}

func attrMap(d *scanitv1.DeviceSighting) map[string]string {
	m := map[string]string{}
	for _, a := range d.GetAttributes() {
		m[a.GetKey()] = a.GetValue()
	}
	return m
}

// summarise renders links and non-self devices compactly for comparison.
func summarise(obs []*scanitv1.Observation) []string {
	var out []string
	for _, o := range obs {
		src := strings.TrimPrefix(o.GetSource().String(), "SOURCE_")
		switch k := o.GetKind().(type) {
		case *scanitv1.Observation_Link:
			l := k.Link
			out = append(out, fmt.Sprintf("%s link %s[%s] -> %s[%s] vlan=%d",
				src, idString(l.GetA().GetIdentifiers()), l.GetA().GetInterfaceName(),
				idString(l.GetB().GetIdentifiers()), l.GetB().GetInterfaceName(), l.GetVlan()))
		case *scanitv1.Observation_Device:
			out = append(out, fmt.Sprintf("%s device %s", src, idString(k.Device.GetIdentifiers())))
		}
	}
	return out
}

func compare(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("observations:\n%s\n\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestDecodeNetgear(t *testing.T) {
	obs, stats := decodeFixture(t, "netgear_gs724t.walk", "10.10.1.2", DecodeOptions{})
	self := "serial=4D12345X00042 mac=28:c6:8e:11:22:30 ip=10.10.1.2"
	compare(t, summarise(obs), []string{
		"SNMP device " + self + " hostname=sw-ot-cell1",
		"LLDP link " + self + "[g24] -> mac=a0:36:9f:12:ab:c0 ip=10.10.1.1 fqdn=core-sw1.plant.example[Gi1/0/48] vlan=0",
		"LLDP device mac=a0:36:9f:12:ab:c0 ip=10.10.1.1 fqdn=core-sw1.plant.example",
		// Access ports g1..g4: one end device each, with its VLAN.
		"MAC_TABLE link " + self + "[g1] -> mac=00:0e:8c:aa:01:01[] vlan=10",
		"MAC_TABLE link " + self + "[g2] -> mac=00:0e:8c:aa:01:02[] vlan=10",
		"MAC_TABLE link " + self + "[g3] -> mac=00:80:f4:10:20:30[] vlan=10",
		"MAC_TABLE link " + self + "[g4] -> mac=00:1b:21:3c:4d:5e[] vlan=20",
		// g5 carries six MACs (an unmanaged switch) and g24 has an LLDP
		// neighbour: both are uplinks and yield no per-MAC link.
		"ARP device mac=a0:36:9f:12:ab:cd ip=10.10.1.1",
		"ARP device mac=00:0e:8c:aa:01:01 ip=10.10.1.50",
	})
	if stats.UplinkPorts != 2 || stats.AccessLinks != 4 || stats.LLDPNeighbors != 1 || stats.ARPEntries != 2 || stats.Interfaces != 7 {
		t.Errorf("stats = %+v", stats)
	}

	dev := obs[0].GetDevice()
	a := attrMap(dev)
	for k, want := range map[string]string{
		"vendor": "NETGEAR", "model": "GS724Tv4", "firmware": "6.3.1.19", "device_kind": "switch",
		"location": "Hall B, cabinet 3", "sys_name": "SW-OT-Cell1", "sys_object_id": "1.3.6.1.4.1.4526.100.4.31",
		"description": "GS724Tv4 ProSafe 24-port Gigabit Ethernet Smart Switch, 6.3.1.19, B1.0.0.4",
	} {
		if a[k] != want {
			t.Errorf("attribute %s = %q, want %q", k, a[k], want)
		}
	}
	if _, has := a["contact"]; has {
		t.Errorf("sysContact must not be collected by default: %q", a["contact"])
	}

	ifs := map[string]*scanitv1.InterfaceSighting{}
	for _, i := range dev.GetInterfaces() {
		ifs[i.GetName()] = i
	}
	g1 := ifs["g1"]
	if g1 == nil || g1.GetMac() != "28:c6:8e:11:22:31" || !g1.GetUp() || g1.GetSpeedBps() != 100_000_000 || g1.GetDescription() != "PLC filler 1" {
		t.Errorf("g1 = %v", g1)
	}
	if g := ifs["g2"]; g == nil || g.GetDescription() != "Slot: 0 Port: 2 Gigabit - Level" {
		t.Errorf("g2 = %v", g)
	}
	cpu := ifs["CPU"]
	if cpu == nil || len(cpu.GetIps()) != 1 || cpu.GetIps()[0] != "10.10.1.2/24" {
		t.Errorf("CPU interface = %v (loopback must not be listed)", cpu)
	}

	// Neighbour learnt over LLDP.
	n := attrMap(obs[2].GetDevice())
	if n["vendor"] != "Cisco" || n["os_family"] != "IOS" || n["os_version"] != "15.2(7)E3" || n["device_kind"] != "switch" {
		t.Errorf("neighbour attributes = %v", n)
	}
}

func TestDecodeCisco(t *testing.T) {
	obs, stats := decodeFixture(t, "cisco_c2960x.walk", "10.10.1.1", DecodeOptions{CollectContact: true})
	self := "serial=FOC1932X0K7 mac=a0:36:9f:12:ab:c0 ip=10.10.1.1"
	compare(t, summarise(obs), []string{
		"SNMP device " + self + " fqdn=core-sw1.plant.example",
		"LLDP link " + self + "[Gi1/0/3] -> ip=10.10.1.20 hostname=ap-hall-b[eth0] vlan=0",
		"LLDP device ip=10.10.1.20 hostname=ap-hall-b",
		"LLDP link " + self + "[Gi1/0/48] -> mac=28:c6:8e:11:22:30 ip=10.10.1.2 hostname=sw-ot-cell1[g24] vlan=0",
		"LLDP device mac=28:c6:8e:11:22:30 ip=10.10.1.2 hostname=sw-ot-cell1",
		// Gi1/0/2 has a phone and a PC behind it: two MACs is still an
		// access port. Gi1/0/3 and Gi1/0/48 have LLDP neighbours.
		"MAC_TABLE link " + self + "[Gi1/0/2] -> mac=00:04:f2:11:11:11[] vlan=0",
		"MAC_TABLE link " + self + "[Gi1/0/1] -> mac=00:25:90:aa:00:01[] vlan=0",
		"MAC_TABLE link " + self + "[Gi1/0/2] -> mac=3c:52:82:22:22:22[] vlan=0",
		"ARP device mac=28:c6:8e:11:22:30 ip=10.10.1.2",
		"ARP device mac=00:0e:8c:aa:01:01 ip=10.10.1.50",
		"ARP device mac=00:0e:8c:aa:01:01 ip=2001:db8:10::50",
	})
	if stats.UplinkPorts != 2 || stats.AccessLinks != 3 || stats.LLDPNeighbors != 2 || stats.ARPEntries != 3 {
		t.Errorf("stats = %+v", stats)
	}
	dev := obs[0].GetDevice()
	a := attrMap(dev)
	for k, want := range map[string]string{
		"vendor": "Cisco", "model": "WS-C2960X-48TS-L", "os_family": "IOS", "os_version": "15.2(7)E3",
		"firmware": "15.2(7)E3", "device_kind": "switch", "software_image": "C2960X-UNIVERSALK9-M",
		"location": `Server room "A", rack 2`, "contact": "noc@plant.example",
	} {
		if a[k] != want {
			t.Errorf("attribute %s = %q, want %q", k, a[k], want)
		}
	}
	if !strings.HasPrefix(a["description"], "Cisco IOS Software") || !strings.Contains(a["description"], "Compiled Tue 28-Jul-20") || strings.ContainsAny(a["description"], "\r\n") {
		t.Errorf("multi-line sysDescr = %q", a["description"])
	}
	var vl1, gi48 *scanitv1.InterfaceSighting
	for _, i := range dev.GetInterfaces() {
		switch i.GetName() {
		case "Vl1":
			vl1 = i
		case "Gi1/0/48":
			gi48 = i
		}
	}
	if vl1 == nil || strings.Join(vl1.GetIps(), " ") != "10.10.1.1/24 2001:db8:10::1/64 fe80::a236:9fff:fe12:abc0" {
		t.Errorf("Vl1 = %v", vl1)
	}
	if gi48 == nil || gi48.GetMac() != "a0:36:9f:12:ab:cd" || gi48.GetDescription() != "uplink SW-OT-Cell1" || gi48.GetSpeedBps() != 1_000_000_000 {
		t.Errorf("Gi1/0/48 = %v", gi48)
	}
	ap := attrMap(obs[2].GetDevice())
	if ap["device_kind"] != "access_point" || ap["os_family"] != "Linux" || ap["os_version"] != "4.14.221" {
		t.Errorf("access point attributes = %v", ap)
	}
}

func TestUplinkThreshold(t *testing.T) {
	// With a higher threshold the six MACs on g5 become end devices; the
	// LLDP port never does.
	obs, stats := decodeFixture(t, "netgear_gs724t.walk", "10.10.1.2", DecodeOptions{UplinkMACThreshold: 6})
	if stats.AccessLinks != 10 || stats.UplinkPorts != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	for _, s := range summarise(obs) {
		if strings.HasPrefix(s, "MAC_TABLE") && strings.Contains(s, "[g24]") {
			t.Fatalf("per-MAC link on the LLDP uplink: %s", s)
		}
	}
	// With a threshold of 1 only single-MAC ports count as access ports.
	_, stats = decodeFixture(t, "cisco_c2960x.walk", "10.10.1.1", DecodeOptions{UplinkMACThreshold: 1})
	if stats.AccessLinks != 1 || stats.UplinkPorts != 3 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestDecodeWithoutTarget(t *testing.T) {
	obs, _ := decodeFixture(t, "netgear_gs724t.walk", "", DecodeOptions{Zone: "ot-cell-1"})
	if got := idString(obs[0].GetDevice().GetIdentifiers()); got != "serial=4D12345X00042 mac=28:c6:8e:11:22:30 hostname=sw-ot-cell1" {
		t.Errorf("identifiers = %q", got)
	}
	for _, o := range obs {
		if o.GetZone() != "ot-cell-1" {
			t.Fatalf("zone = %q", o.GetZone())
		}
	}
}

func TestDecodeNothingUseful(t *testing.T) {
	fw, _, err := ParseWalk(strings.NewReader(".1.3.6.1.2.1.1.3.0 = Timeticks: (1) 0:00:00.01\n"), 0)
	if err != nil {
		t.Fatal(err)
	}
	data, err := Collect(context.Background(), fw, Roots, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := Decode(data, DecodeOptions{}); ok {
		t.Fatal("a device with no identifier must not be emitted")
	}
}

func TestParseWalkFormats(t *testing.T) {
	fw, skipped := loadWalk(t, "cisco_c2960x.walk")
	if skipped != 3 { // the comment, the timeout line and the No Such Instance line
		t.Errorf("skipped = %d, want 3", skipped)
	}
	if fw.Len() < 100 {
		t.Errorf("pdus = %d", fw.Len())
	}
	in := strings.Join([]string{
		`.1.3.6.1.2.1.1.5.0 = STRING: "a \"quoted\" name"`,
		`.1.3.6.1.2.1.1.6.0 = ""`,
		`.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 00 1B 21 3C 4D 5E `,
		`.1.3.6.1.2.1.2.2.1.6.2 = Hex-STRING: 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F`,
		`10 11 12 13 `,
		`1.3.6.1.2.1.2.2.1.8.1 = INTEGER: up(1)`,
		`.1.3.6.1.2.1.2.2.1.5.1 = Gauge32: 4294967295`,
		`.1.3.6.1.2.1.31.1.1.1.6.1 = Counter64: 18446744073709551615`,
		`.1.3.6.1.2.1.4.20.1.3.10.0.0.1 = IpAddress: 255.255.255.0`,
		`.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.9.1.1208`,
		`.1.3.6.1.2.1.1.9.1.4.1 = Timeticks: (42) 0:00:00.42`,
		`garbage line`,
		`.1.3.6.1.2.1.1.8.0 = INTEGER: not a number`,
		`.not.an.oid = STRING: "x"`,
	}, "\r\n")
	fw, skipped, err := ParseWalk(strings.NewReader(in), 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]gosnmp.SnmpPDU{}
	_ = fw.Walk(context.Background(), "1", func(p gosnmp.SnmpPDU) error {
		got[p.Name] = p
		return nil
	})
	if s := string(pduBytes(got[".1.3.6.1.2.1.1.5.0"])); s != `a "quoted" name` {
		t.Errorf("quoted string = %q", s)
	}
	if b := pduBytes(got[".1.3.6.1.2.1.1.6.0"]); len(b) != 0 {
		t.Errorf("empty string = %v", b)
	}
	if b := pduBytes(got[".1.3.6.1.2.1.2.2.1.6.2"]); len(b) != 20 || b[19] != 0x13 {
		t.Errorf("multi-line hex = %x", b)
	}
	if v := got[".1.3.6.1.2.1.2.2.1.8.1"].Value; v != 1 {
		t.Errorf("enum integer = %v", v)
	}
	if v := got[".1.3.6.1.2.1.31.1.1.1.6.1"].Value; v != uint64(18446744073709551615) {
		t.Errorf("counter64 = %v", v)
	}
	if v := got[".1.3.6.1.2.1.1.2.0"]; v.Type != gosnmp.ObjectIdentifier || v.Value != ".1.3.6.1.4.1.9.1.1208" {
		t.Errorf("oid = %v", v)
	}
	if skipped != 3 {
		t.Errorf("skipped = %d, want 3", skipped)
	}
	if _, _, err := ParseWalk(strings.NewReader("nothing here\n\n"), 0); err == nil {
		t.Error("a file with no usable line must be an error")
	}
}

func TestMACForms(t *testing.T) {
	tests := []struct {
		pdu  gosnmp.SnmpPDU
		want string
		ok   bool
	}{
		{gosnmpBytes([]byte{0x00, 0x1b, 0x21, 0x3c, 0x4d, 0x5e}), "00:1b:21:3c:4d:5e", true},
		{gosnmpBytes([]byte("0:1b:21:3c:4d:5e")), "00:1b:21:3c:4d:5e", true},
		{gosnmpBytes([]byte("00-1B-21-3C-4D-5E")), "00:1b:21:3c:4d:5e", true},
		{gosnmpBytes([]byte("ABCDEF")), "41:42:43:44:45:46", false}, // 0x41 has the group bit set
		{gosnmpBytes([]byte("BBCDEF")), "42:42:43:44:45:46", true},  // six printable octets are raw octets
		{gosnmpBytes(nil), "", false},
		{gosnmpBytes([]byte{0, 0, 0, 0, 0, 0}), "", false},
		{gosnmpBytes([]byte("0:1b:21:3c:4d")), "", false},
		{gosnmpBytes([]byte("0:1b:21:3c:4d:5e:6f")), "", false},
		{gosnmpBytes([]byte("0:1b:21:3c:4d:zz")), "", false},
		{gosnmp.SnmpPDU{Value: 42}, "", false},
	}
	for _, tt := range tests {
		got, ok := pduMAC(tt.pdu)
		if ok != tt.ok || (ok && got != tt.want) {
			t.Errorf("pduMAC(%v) = %q, %v; want %q, %v", tt.pdu.Value, got, ok, tt.want, tt.ok)
		}
	}
}

func TestParseSysDescr(t *testing.T) {
	tests := []struct {
		descr, oid string
		want       SysInfo
	}{
		{
			"Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)", "1.3.6.1.4.1.9.1.1208",
			SysInfo{Vendor: "Cisco", OSFamily: "IOS", OSVersion: "15.2(7)E3"},
		},
		{
			"Cisco IOS Software [Gibraltar], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.12.4, RELEASE SOFTWARE (fc5)", "",
			SysInfo{Vendor: "Cisco", OSFamily: "IOS XE", OSVersion: "16.12.4"},
		},
		{
			"Cisco NX-OS(tm) n5000, Software (n5000-uk9), Version 7.3(8)N1(1), RELEASE SOFTWARE", "",
			SysInfo{Vendor: "Cisco", OSFamily: "NX-OS", OSVersion: "7.3(8)N1(1)"},
		},
		{
			"GS724Tv4 ProSafe 24-port Gigabit Ethernet Smart Switch, 6.3.1.19, B1.0.0.4", "1.3.6.1.4.1.4526.100.4.31",
			SysInfo{Vendor: "NETGEAR", Model: "GS724Tv4", Firmware: "6.3.1.19", Kind: scanitv1.DeviceKind_DEVICE_KIND_SWITCH},
		},
		{
			"NETGEAR M4300-28G ProSAFE 24-port 1G and 2-port 10GBASE-T and 2-port 10G SFP+, 12.0.11.8, 1.0.0.9", "",
			SysInfo{Vendor: "NETGEAR", Model: "M4300-28G", Firmware: "12.0.11.8", Kind: scanitv1.DeviceKind_DEVICE_KIND_SWITCH},
		},
		{
			"HP J9773A 2530-24G-PoEP Switch, revision YA.16.10.0011, ROM YA.15.20 (/ws/swbuildm/rel_ukiah_qaoff/code/build/lakes(swbuildm_rel_ukiah_qaoff_rel_ukiah))", "1.3.6.1.4.1.11.2.3.7.11.137",
			SysInfo{Vendor: "HP", Model: "J9773A 2530-24G-PoEP Switch", Firmware: "YA.16.10.0011", Kind: scanitv1.DeviceKind_DEVICE_KIND_SWITCH},
		},
		{
			"Aruba JL253A 2930F-24G-4SFP+ Switch, revision WC.16.10.0012, ROM WC.16.01.0008 (/ws/swbuildm/x)", "",
			SysInfo{Vendor: "Aruba", Model: "JL253A 2930F-24G-4SFP+ Switch", Firmware: "WC.16.10.0012", Kind: scanitv1.DeviceKind_DEVICE_KIND_SWITCH},
		},
		{
			"Siemens, SIMATIC NET, SCALANCE X208, 6GK5 208-0BA10-2AA3, HW: 7, FW: V5.2.6", "1.3.6.1.4.1.4329.6.1.2",
			SysInfo{Vendor: "Siemens", Model: "SCALANCE X208", Firmware: "V5.2.6", Kind: scanitv1.DeviceKind_DEVICE_KIND_SWITCH},
		},
		{
			"Siemens, SIMATIC S7, CPU315-2 PN/DP, 6ES7 315-2EH14-0AB0, HW: 4, FW: V3.2.6. S C-C9R27832 2012", "",
			SysInfo{Vendor: "Siemens", Model: "CPU315-2 PN/DP", Firmware: "V3.2.6", Kind: scanitv1.DeviceKind_DEVICE_KIND_PLC},
		},
		{
			"Juniper Networks, Inc. ex2300-24t Ethernet Switch, kernel JUNOS 20.4R3-S2.6, Build date: 2022-03-02 18:07:01 UTC Copyright (c) 1996-2022 Juniper Networks, Inc.", "",
			SysInfo{Vendor: "Juniper", Model: "ex2300-24t", OSFamily: "Junos", OSVersion: "20.4R3-S2.6"},
		},
		{"RouterOS CRS328-24P-4S+", "1.3.6.1.4.1.14988.1", SysInfo{Vendor: "MikroTik", Model: "CRS328-24P-4S+", OSFamily: "RouterOS"}},
		{
			"Linux gw01 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64", "1.3.6.1.4.1.8072.3.2.10",
			SysInfo{OSFamily: "Linux", OSVersion: "5.15.0-91-generic"},
		},
		{
			"Hardware: Intel64 Family 6 Model 85 Stepping 7 AT/AT COMPATIBLE - Software: Windows Version 6.3 (Build 17763 Multiprocessor Free)", "1.3.6.1.4.1.311.1.1.3.1.2",
			SysInfo{Vendor: "Microsoft", OSFamily: "Windows", OSVersion: "6.3 build 17763"},
		},
		{"Some unknown appliance v2", "1.3.6.1.4.1.12356.101.1.1", SysInfo{Vendor: "Fortinet"}},
		{"Some unknown appliance v2", "1.3.6.1.4.1.99999.1", SysInfo{}},
		{"", "", SysInfo{}},
		{"Cisco", "garbage", SysInfo{Vendor: "Cisco"}},
		{"Siemens", "", SysInfo{Vendor: "Siemens"}},
		{"HP ", "", SysInfo{}},
		{"NETGEAR", "", SysInfo{Vendor: "NETGEAR"}},
		{strings.Repeat("Cisco (", 50000), "", SysInfo{Vendor: "Cisco"}},
	}
	for _, tt := range tests {
		got := ParseSysDescr(tt.descr, tt.oid)
		got.Extra = nil
		if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", tt.want) {
			t.Errorf("ParseSysDescr(%.60q)\n got %+v\nwant %+v", tt.descr, got, tt.want)
		}
	}
}

// slowWalker blocks until the context ends, like a device that stops
// answering mid-walk.
type slowWalker struct{ calls int }

func (s *slowWalker) Walk(ctx context.Context, _ string, fn func(gosnmp.SnmpPDU) error) error {
	s.calls++
	if s.calls == 1 {
		return fn(gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.1.5.0", Type: gosnmp.OctetString, Value: []byte("slow")})
	}
	<-ctx.Done()
	return ctx.Err()
}

// endlessWalker returns rows forever, like a device with a looping agent.
type endlessWalker struct{ n uint32 }

func (e *endlessWalker) Walk(_ context.Context, root string, fn func(gosnmp.SnmpPDU) error) error {
	for {
		e.n++
		pdu := gosnmp.SnmpPDU{Name: fmt.Sprintf(".%s.%d.0", root, e.n), Type: gosnmp.OctetString, Value: make([]byte, 100000)}
		if err := fn(pdu); err != nil {
			return err
		}
	}
}

type failingWalker struct{ failFrom, calls int }

func (f *failingWalker) Walk(_ context.Context, root string, fn func(gosnmp.SnmpPDU) error) error {
	f.calls++
	if f.calls >= f.failFrom {
		return errors.New("request timeout (after 1 retries)")
	}
	return fn(gosnmp.SnmpPDU{Name: "." + root + ".5.0", Type: gosnmp.OctetString, Value: []byte("sw1")})
}

func TestCollectIsBounded(t *testing.T) {
	t.Run("row limits stop an endless walk", func(t *testing.T) {
		w := &endlessWalker{}
		data, err := Collect(context.Background(), w, Roots, Limits{MaxRowsPerTable: 50, MaxRowsTotal: 120})
		if err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, rows := range data.cols {
			total += len(rows)
			for _, r := range rows {
				if b, ok := r.pdu.Value.([]byte); ok && len(b) > maxValueBytes {
					t.Fatalf("value of %d bytes kept", len(b))
				}
			}
		}
		if total != 120 || len(data.Truncated) != len(Roots) {
			t.Fatalf("rows = %d, truncated roots = %d of %d", total, len(data.Truncated), len(Roots))
		}
	})
	t.Run("a hanging device ends with the deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := Collect(ctx, &slowWalker{}, Roots, Limits{})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("took too long")
		}
	})
	t.Run("a device that never answers is an error", func(t *testing.T) {
		_, err := Collect(context.Background(), &failingWalker{failFrom: 1}, Roots, Limits{})
		if err == nil || !strings.Contains(err.Error(), "did not answer") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a table that fails later is skipped", func(t *testing.T) {
		data, err := Collect(context.Background(), &failingWalker{failFrom: 2}, Roots, Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if len(data.Errors) != len(Roots)-1 {
			t.Fatalf("errors = %d", len(data.Errors))
		}
	})
}

func writeCreds(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snmp.json")
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

const goodCreds = `{"credentials": {
  "core": {"version": "2c", "community": "s3cr3t-community"},
  "ot_v3": {"version": "3", "username": "scanit", "auth_protocol": "SHA256", "auth_password": "auth-pass-123", "priv_protocol": "AES", "priv_password": "priv-pass-123"}
}}`

func TestLoadCredentials(t *testing.T) {
	creds, err := LoadCredentials(writeCreds(t, goodCreds, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if creds["core"].Community != "s3cr3t-community" || creds["ot_v3"].Username != "scanit" {
		t.Fatalf("creds = %v", creds)
	}
	if s := fmt.Sprintf("%v %+v %s", creds["core"], creds["core"], creds["core"]); strings.Contains(s, "s3cr3t") {
		t.Fatalf("formatting a credential leaks the secret: %s", s)
	}
	if runtime.GOOS != "windows" {
		if _, err := LoadCredentials(writeCreds(t, goodCreds, 0o644)); err == nil || !strings.Contains(err.Error(), "readable by group or others") {
			t.Errorf("world-readable file: %v", err)
		}
	}
	bad := map[string]string{
		"not json":            `community = public`,
		"unknown field":       `{"credentials": {"a": {"version": "2c", "community": "x", "comunity": "y"}}}`,
		"v2c no community":    `{"credentials": {"a": {"version": "2c"}}}`,
		"v1":                  `{"credentials": {"a": {"version": "1", "community": "public"}}}`,
		"v3 without priv":     `{"credentials": {"a": {"version": "3", "username": "u", "auth_password": "longenough"}}}`,
		"v3 short password":   `{"credentials": {"a": {"version": "3", "username": "u", "auth_password": "short", "priv_password": "longenough"}}}`,
		"v3 unknown protocol": `{"credentials": {"a": {"version": "3", "username": "u", "auth_password": "longenough", "priv_password": "longenough", "auth_protocol": "ROT13"}}}`,
	}
	for name, body := range bad {
		_, err := LoadCredentials(writeCreds(t, body, 0o600))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "longenough") || strings.Contains(err.Error(), "public") {
			t.Errorf("%s: error leaks file content: %v", name, err)
		}
	}
	if _, err := LoadCredentials(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file accepted")
	}
}

func snmpReq(ref string, targets ...string) *adapter.JobRequest {
	var p []netip.Prefix
	for _, s := range targets {
		p = append(p, netip.MustParsePrefix(s))
	}
	return &adapter.JobRequest{
		Job: &scanitv1.Job{Id: "j", Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK, Spec: &scanitv1.Job_SnmpWalk{
			// The secret-looking fields of the job are ignored: only the name is used.
			SnmpWalk: &scanitv1.SnmpWalkSpec{Targets: []string{"evil.example.com"}, CredentialRef: ref},
		}},
		Targets: p,
		Policy:  policy.Offline(&policy.Local{AllowedCIDRs: []string{"0.0.0.0/0"}}),
	}
}

type sink struct{ obs []*scanitv1.Observation }

func (s *sink) Emit(_ context.Context, o *scanitv1.Observation) error {
	s.obs = append(s.obs, o)
	return nil
}

func TestAdapterRun(t *testing.T) {
	netgear, _ := loadWalk(t, "netgear_gs724t.walk")
	var dialled []string
	var usedCred []Credential
	cfg := Config{
		CredentialsFile: writeCreds(t, goodCreds, 0o600),
		Now:             func() time.Time { return testNow },
		Dial: func(_ context.Context, target netip.Addr, cred Credential, _ *Config) (Walker, func(), error) {
			dialled = append(dialled, target.String())
			usedCred = append(usedCred, cred)
			if target.String() == "10.10.1.3" {
				return &failingWalker{failFrom: 1}, func() {}, nil
			}
			return netgear, func() {}, nil
		},
	}
	a := New(cfg)

	var s sink
	if err := a.Run(context.Background(), snmpReq("core", "10.10.1.2/31"), &s); err != nil {
		t.Fatal(err)
	}
	if strings.Join(dialled, ",") != "10.10.1.2,10.10.1.3" {
		t.Fatalf("dialled = %v (only validated targets may be contacted)", dialled)
	}
	if usedCred[0].Community != "s3cr3t-community" {
		t.Fatalf("credential = %+v", usedCred[0].Version)
	}
	if len(s.obs) != 9 { // one device answered; the other is logged and skipped
		t.Fatalf("observations = %d", len(s.obs))
	}

	// Unknown credential, no credentials file, nothing answering.
	if err := a.Run(context.Background(), snmpReq("nope", "10.10.1.2/32"), &s); err == nil || !strings.Contains(err.Error(), "not in the local credentials file") {
		t.Errorf("unknown ref: %v", err)
	}
	if err := New(Config{}).Run(context.Background(), snmpReq("core", "10.10.1.2/32"), &s); err == nil || !strings.Contains(err.Error(), "no credentials file") {
		t.Errorf("no file: %v", err)
	}
	err := a.Run(context.Background(), snmpReq("core", "10.10.1.3/32"), &s)
	if err == nil || !strings.Contains(err.Error(), "no device answered") {
		t.Errorf("dead device: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("error leaks the community: %v", err)
	}
}

func TestAdapterImport(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "cisco_c2960x.walk"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var s sink
	a := New(Config{Now: func() time.Time { return testNow }})
	in := &adapter.FileInput{Type: adapter.FileSNMPWalk, Name: "cisco", R: f, Zone: "it", Options: map[string]string{"target": "10.10.1.1"}}
	if err := a.Import(context.Background(), in, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.obs) != 11 || s.obs[0].GetZone() != "it" {
		t.Fatalf("observations = %d", len(s.obs))
	}
	if _, has := attrMap(s.obs[0].GetDevice())["contact"]; has {
		t.Error("contact imported without the switch")
	}
	bad := &adapter.FileInput{Type: adapter.FileSNMPWalk, R: strings.NewReader("x"), Options: map[string]string{"target": "sw1.example.com"}}
	if err := a.Import(context.Background(), bad, &s); err == nil {
		t.Error("host name accepted as target")
	}
}

func FuzzWalkDecode(f *testing.F) {
	for _, name := range []string{"netgear_gs724t.walk", "cisco_c2960x.walk"} {
		raw, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(raw))
	}
	f.Add(".1.0.8802.1.1.2.1.4.1.1.5.0.1.1 = Hex-STRING: 01\n.1.0.8802.1.1.2.1.4.2.1.3.0.1.1.2.16.1 = INTEGER: 1\n")
	f.Add(".1.3.6.1.2.1.17.7.1.2.2.1.2.4294967295.1.2.3.4.5.6 = INTEGER: -1\n.1.3.6.1.2.1.1.5.0 = STRING: \"x\"\n")
	f.Fuzz(func(t *testing.T, in string) {
		fw, _, err := ParseWalk(strings.NewReader(in), 5000)
		if err != nil {
			return
		}
		data, err := Collect(context.Background(), fw, Roots, Limits{MaxRowsPerTable: 2000})
		if err != nil {
			return
		}
		obs, _, _ := Decode(data, DecodeOptions{Target: netip.MustParseAddr("10.0.0.1"), Now: testNow, CollectContact: true})
		for _, o := range obs {
			if hygiene.Sanitize(o, testNow) {
				if _, err := proto.Marshal(o); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}

func TestARPOnlyFromConnectedSubnets(t *testing.T) {
	// The Netgear fixture holds 8.8.8.8 resolved to the gateway's MAC
	// (proxy ARP) and an entry on an interface with no address; the Cisco
	// one holds 192.168.99.5 on an interface whose subnet is 10.10.1.0/24.
	// None may become an IP/MAC pair.
	for name, target := range map[string]string{"netgear_gs724t.walk": "10.10.1.2", "cisco_c2960x.walk": "10.10.1.1"} {
		obs, stats := decodeFixture(t, name, target, DecodeOptions{})
		if stats.ARPOffLink == 0 {
			t.Errorf("%s: no off-link entry was counted", name)
		}
		for _, s := range summarise(obs) {
			if strings.HasPrefix(s, "ARP") && (strings.Contains(s, "8.8.8.8") || strings.Contains(s, "192.168.99.5") || strings.Contains(s, "10.10.1.60")) {
				t.Errorf("%s: off-link ARP pair emitted: %s", name, s)
			}
		}
	}
}

// recordingWalker notes which subtrees were requested from the device.
type recordingWalker struct {
	inner Walker
	roots []string
}

func (r *recordingWalker) Walk(ctx context.Context, root string, fn func(gosnmp.SnmpPDU) error) error {
	r.roots = append(r.roots, root)
	return r.inner.Walk(ctx, root, fn)
}

func TestContactNeedsServerAndLocalSwitch(t *testing.T) {
	netgear, _ := loadWalk(t, "netgear_gs724t.walk")
	for _, tc := range []struct {
		local, server, want bool
	}{{false, false, false}, {true, false, false}, {false, true, false}, {true, true, true}} {
		rec := &recordingWalker{inner: netgear}
		a := New(Config{
			CredentialsFile: writeCreds(t, goodCreds, 0o600), CollectContact: tc.local,
			Dial: func(context.Context, netip.Addr, Credential, *Config) (Walker, func(), error) {
				return rec, func() {}, nil
			},
		})
		req := snmpReq("core", "10.10.1.2/32")
		req.Policy = policy.Combine(&scanitv1.Policy{AllowedCidrs: []string{"10.0.0.0/8"}, CollectSnmpContact: tc.server}, &policy.Local{AllowedCIDRs: []string{"10.0.0.0/8"}})
		var s sink
		if err := a.Run(context.Background(), req, &s); err != nil {
			t.Fatal(err)
		}
		asked := false
		for _, root := range rec.roots {
			asked = asked || root == oidSysContact || root == "1.3.6.1.2.1.1"
		}
		_, sent := attrMap(s.obs[0].GetDevice())["contact"]
		if asked != tc.want || sent != tc.want {
			t.Errorf("local=%v server=%v: sysContact requested=%v sent=%v, want %v", tc.local, tc.server, asked, sent, tc.want)
		}
	}
}

// F-09: SNMP requests are paced to the policy rate.
func TestPacer(t *testing.T) {
	// A fake clock: sleeping advances it, so the test is exact and instant.
	clock := time.Unix(1_800_000_000, 0)
	var slept []time.Duration
	p := NewPacer(50, func() time.Time { return clock })
	p.sleep = func(_ context.Context, d time.Duration) {
		slept = append(slept, d)
		clock = clock.Add(d)
	}
	for i := 0; i < 101; i++ {
		p.Wait(context.Background())
	}
	// 101 requests at 50 per second span exactly 2 seconds.
	if got := clock.Sub(time.Unix(1_800_000_000, 0)); got != 2*time.Second {
		t.Errorf("101 requests took %s, want 2s", got)
	}
	if len(slept) != 100 || slept[0] != 20*time.Millisecond || p.Count() != 101 {
		t.Errorf("sleeps = %d (first %v), count = %d", len(slept), slept[:1], p.Count())
	}
	// Time that passes between requests is credited: no sleep after a pause.
	clock = clock.Add(time.Second)
	slept = nil
	p.Wait(context.Background())
	if len(slept) != 0 {
		t.Errorf("slept %v after an idle second", slept)
	}
	// ...but there is no burst afterwards.
	p.Wait(context.Background())
	if len(slept) != 1 || slept[0] != 20*time.Millisecond {
		t.Errorf("after the pause: %v", slept)
	}

	// With the real clock: 6 requests at 50 per second take at least 100 ms.
	wall := NewPacer(50, nil)
	start := time.Now()
	for i := 0; i < 6; i++ {
		wall.Wait(context.Background())
	}
	if d := time.Since(start); d < 95*time.Millisecond {
		t.Errorf("6 requests at 50/s took %s", d)
	}
	// A cancelled context does not block.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slow := NewPacer(1, nil)
	start = time.Now()
	slow.Wait(ctx)
	slow.Wait(ctx)
	if time.Since(start) > 500*time.Millisecond {
		t.Error("Wait ignored the cancelled context")
	}
	var none *Pacer
	none.Wait(context.Background()) // a nil pacer is a no-op
}

// TestLiveSNMP runs the real gosnmp path against an agent on loopback. Set
// SCANIT_LIVE_SNMP to "127.0.0.1" and SCANIT_LIVE_SNMP_CREDS to a
// credentials file with entries "lab_v2c" and "lab_v3" (and "lab_wrong").
func TestLiveSNMP(t *testing.T) {
	target, credsFile := os.Getenv("SCANIT_LIVE_SNMP"), os.Getenv("SCANIT_LIVE_SNMP_CREDS")
	if target == "" || credsFile == "" {
		t.Skip("set SCANIT_LIVE_SNMP and SCANIT_LIVE_SNMP_CREDS to run against a loopback agent")
	}
	addr := netip.MustParseAddr(target)
	if !addr.IsLoopback() {
		t.Fatal("this test only talks to loopback")
	}
	for _, tc := range []struct {
		ref     string
		rate    uint32
		contact bool
		wantErr string
	}{
		{ref: "lab_v2c", rate: 1000},
		{ref: "lab_v3", rate: 1000, contact: true},
		{ref: "lab_v3", rate: 25}, // paced
		{ref: "lab_wrong", rate: 1000, wantErr: "no device answered"},
	} {
		a := New(Config{CredentialsFile: credsFile, CollectContact: tc.contact})
		req := snmpReq(tc.ref, addr.String()+"/32")
		req.Policy = policy.Offline(&policy.Local{AllowedCIDRs: []string{"10.0.0.0/8"}, MaxPacketsPerSecond: tc.rate})
		var s sink
		start := time.Now()
		err := a.Run(context.Background(), req, &s)
		elapsed := time.Since(start)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: err = %v", tc.ref, err)
			}
			t.Logf("%s: refused as expected: %v", tc.ref, err)
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.ref, err)
		}
		dev := s.obs[0].GetDevice()
		attrs := attrMap(dev)
		_, hasContact := attrs["contact"]
		t.Logf("%s at %d req/s: %d observations in %s; sys_name=%q description=%.40q os=%s interfaces=%d contact_sent=%v",
			tc.ref, tc.rate, len(s.obs), elapsed.Round(time.Millisecond), attrs["sys_name"], attrs["description"], attrs["os_family"], len(dev.GetInterfaces()), hasContact)
		if attrs["sys_name"] == "" || len(dev.GetInterfaces()) == 0 {
			t.Errorf("%s: device = %v", tc.ref, dev)
		}
		if hasContact != tc.contact {
			t.Errorf("%s: contact sent = %v, want %v", tc.ref, hasContact, tc.contact)
		}
		// At 25 requests per second the walk of ~35 subtrees cannot finish
		// in under a second.
		if tc.rate == 25 && elapsed < time.Second {
			t.Errorf("paced walk took only %s", elapsed)
		}
	}
}
