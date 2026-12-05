package nmap

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
	"scanit.local/scanit/internal/collector/policy"
)

var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

type collect struct {
	obs []*scanitv1.Observation
}

func (c *collect) Emit(_ context.Context, o *scanitv1.Observation) error {
	c.obs = append(c.obs, o)
	return nil
}

func parseFile(t *testing.T, name string) ([]*scanitv1.Observation, ParseStats) {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var c collect
	stats, err := ParseXML(context.Background(), f, "", testNow, &c)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return c.obs, stats
}

func ids(d *scanitv1.DeviceSighting) string {
	var parts []string
	for _, i := range d.GetIdentifiers() {
		parts = append(parts, strings.ToLower(strings.TrimPrefix(i.GetKind().String(), "IDENTIFIER_KIND_"))+"="+i.GetValue())
	}
	return strings.Join(parts, " ")
}

func attrs(d *scanitv1.DeviceSighting) map[string]*scanitv1.Attribute {
	m := map[string]*scanitv1.Attribute{}
	for _, a := range d.GetAttributes() {
		m[a.GetKey()] = a
	}
	return m
}

func services(d *scanitv1.DeviceSighting) string {
	var parts []string
	for _, s := range d.GetServices() {
		tr := strings.ToLower(strings.TrimPrefix(s.GetTransport().String(), "TRANSPORT_"))
		parts = append(parts, fmt.Sprintf("%d/%s:%s", s.GetPort(), tr, s.GetName()))
	}
	return strings.Join(parts, " ")
}

func TestParseLANWithOSDetection(t *testing.T) {
	obs, stats := parseFile(t, "lan_os_detection.xml")
	if stats.HostsUp != 4 || stats.HostsDown != 1 || len(obs) != 4 {
		t.Fatalf("stats = %+v, observations = %d", stats, len(obs))
	}
	for _, o := range obs {
		if o.GetSource() != scanitv1.Source_SOURCE_NMAP {
			t.Errorf("source = %v", o.GetSource())
		}
	}

	// Linux server.
	srv := obs[0].GetDevice()
	if got, want := ids(srv), "ip=192.168.10.1 mac=00:1b:21:3c:4d:5e fqdn=srv-files01.plant.example"; got != want {
		t.Errorf("server identifiers = %q, want %q", got, want)
	}
	if got := obs[0].GetObservedAt().AsTime().Unix(); got != 1710234901 {
		t.Errorf("observed_at = %d, want the host end time", got)
	}
	a := attrs(srv)
	if a["vendor"].GetValue() != "Intel Corporate" {
		t.Errorf("vendor = %v", a["vendor"])
	}
	if a["os_family"].GetValue() != "Linux" || a["os_version"].GetValue() != "4.X" || a["os_name"].GetValue() != "Linux 4.15 - 5.19" {
		t.Errorf("os attributes = %v", a)
	}
	// nmap said 100%; the collector keeps it modest.
	if c := a["os_family"].GetConfidence(); c != 40 {
		t.Errorf("os confidence = %d, want 40", c)
	}
	if _, has := a["device_kind"]; has {
		t.Errorf("general purpose must not guess a device kind: %v", a["device_kind"])
	}
	if got, want := services(srv), "22/tcp:ssh 80/tcp:http 443/tcp:http"; got != want {
		t.Errorf("server services = %q, want %q (filtered ports are not services)", got, want)
	}
	ssh := srv.GetServices()[0]
	if ssh.GetProduct() != "OpenSSH" || ssh.GetVersion() != "8.9p1 Ubuntu 3ubuntu0.6" || ssh.GetIp() != "192.168.10.1" || ssh.GetBanner() != "Ubuntu Linux; protocol 2.0" {
		t.Errorf("ssh service = %v", ssh)
	}
	if len(srv.GetInterfaces()) != 1 || srv.GetInterfaces()[0].GetMac() != "00:1b:21:3c:4d:5e" || srv.GetInterfaces()[0].GetIps()[0] != "192.168.10.1" {
		t.Errorf("interfaces = %v", srv.GetInterfaces())
	}

	// Cisco switch: kind from osclass type, scaled confidence.
	sw := obs[1].GetDevice()
	a = attrs(sw)
	if a["device_kind"].GetValue() != "switch" || a["os_family"].GetValue() != "IOS" || a["os_version"].GetValue() != "15.X" {
		t.Errorf("switch attributes = %v", a)
	}
	if c := a["os_family"].GetConfidence(); c != 38 { // 96 * 40 / 100
		t.Errorf("switch os confidence = %d, want 38", c)
	}
	if c := a["device_kind"].GetConfidence(); c != 28 { // 96 * 30 / 100
		t.Errorf("switch kind confidence = %d, want 28", c)
	}
	if got, want := services(sw), "22/tcp:ssh 23/tcp:telnet 161/udp:snmp"; got != want {
		t.Errorf("switch services = %q, want %q", got, want)
	}

	// Printer: short host name, banner from the banner script.
	pr := obs[2].GetDevice()
	if got, want := ids(pr), "ip=192.168.10.3 mac=00:80:77:aa:bb:01 hostname=brn008077aabb01"; got != want {
		t.Errorf("printer identifiers = %q, want %q", got, want)
	}
	if attrs(pr)["device_kind"].GetValue() != "printer" {
		t.Errorf("printer kind = %v", attrs(pr)["device_kind"])
	}
	if b := pr.GetServices()[2].GetBanner(); b != `@PJL INFO STATUS CODE=10001 DISPLAY="Ready"` {
		t.Errorf("banner = %q", b)
	}

	// PLC: "specialized" gives no kind; osgen is absent so the match name
	// stands in for the version.
	plc := attrs(obs[3].GetDevice())
	if _, has := plc["device_kind"]; has {
		t.Errorf("specialized must not guess a kind")
	}
	if plc["os_version"].GetValue() != "Siemens Simatic 1200 PLC" || plc["vendor"].GetValue() != "Siemens AG" {
		t.Errorf("plc attributes = %v", plc)
	}
}

func TestParseRemoteHostsWithoutMAC(t *testing.T) {
	obs, stats := parseFile(t, "remote_no_mac.xml")
	if stats.HostsUp != 2 || stats.HostsDown != 1 || len(obs) != 2 {
		t.Fatalf("stats = %+v", stats)
	}
	hmi := obs[0].GetDevice()
	if got, want := ids(hmi), "ip=10.20.30.10 fqdn=hmi-line2.ot.example.net hostname=hmi-line2"; got != want {
		t.Errorf("identifiers = %q, want %q", got, want)
	}
	if len(hmi.GetInterfaces()) != 0 {
		t.Errorf("no MAC means no interface sighting, got %v", hmi.GetInterfaces())
	}
	if _, has := attrs(hmi)["vendor"]; has {
		t.Error("vendor without a MAC")
	}
	if got, want := services(hmi), "80/tcp:http 3389/tcp:ms-wbt-server"; got != want {
		t.Errorf("services = %q, want %q (closed ports are not services)", got, want)
	}
	if got, want := services(obs[1].GetDevice()), "502/tcp:mbap"; got != want {
		t.Errorf("services = %q, want %q", got, want)
	}
}

func TestParseIPv6(t *testing.T) {
	obs, stats := parseFile(t, "ipv6.xml")
	if stats.HostsUp != 3 || stats.HostsDown != 1 || len(obs) != 3 {
		t.Fatalf("stats = %+v", stats)
	}
	if got, want := ids(obs[0].GetDevice()), "ip=2001:db8:10::1 mac=a0:36:9f:12:ab:cd fqdn=gw6.plant.example"; got != want {
		t.Errorf("identifiers = %q, want %q", got, want)
	}
	if got, want := ids(obs[1].GetDevice()), "ip=fe80::a236:9fff:fe12:abcd mac=a0:36:9f:12:ab:cd"; got != want {
		t.Errorf("link-local identifiers = %q, want %q", got, want)
	}
	// SCTP maps to OTHER; open|filtered is not open.
	third := obs[2].GetDevice()
	if got, want := services(third), "2905/other:m3ua"; got != want {
		t.Errorf("services = %q, want %q", got, want)
	}
	if third.GetServices()[0].GetIp() != "2001:db8:10::2" {
		t.Errorf("service ip = %q", third.GetServices()[0].GetIp())
	}
}

func TestParseDownHosts(t *testing.T) {
	obs, stats := parseFile(t, "down_hosts.xml")
	if stats.HostsUp != 1 || stats.HostsDown != 7 || len(obs) != 1 {
		t.Fatalf("stats = %+v, observations = %d", stats, len(obs))
	}
	if got := ids(obs[0].GetDevice()); got != "ip=172.16.5.1" {
		t.Errorf("identifiers = %q", got)
	}
	// No per-host time in a ping scan: the run start is used.
	if got := obs[0].GetObservedAt().AsTime().Unix(); got != 1711000000 {
		t.Errorf("observed_at = %d", got)
	}
}

func TestParseHostileInput(t *testing.T) {
	obs, stats := parseFile(t, "hostile.xml")
	if stats.HostsUp != 3 {
		t.Fatalf("stats = %+v", stats)
	}
	// Host 2 has no address at all; host 3 has only loopback/unspecified
	// addresses, which the adapter reports and hygiene then drops.
	if len(obs) != 2 {
		t.Fatalf("observations = %d", len(obs))
	}
	raw, _ := proto.Clone(obs[0]).(*scanitv1.Observation)
	if !hygiene.Sanitize(obs[0], testNow) {
		t.Fatal("first host dropped by hygiene")
	}
	if hygiene.Sanitize(obs[1], testNow) {
		t.Fatalf("a host known only by loopback must be dropped, kept %v", obs[1])
	}
	d := obs[0].GetDevice()
	if got, want := ids(d), "ip=10.66.0.1 mac=00:0c:29:ab:cd:ef fqdn=evilgnp.example.com fqdn=ok-host.example.com"; got != want {
		t.Errorf("identifiers = %q, want %q", got, want)
	}
	// The absurd start/end times fall back to the collector's clock.
	if !raw.GetObservedAt().AsTime().Equal(testNow) {
		t.Errorf("observed_at = %v", raw.GetObservedAt().AsTime())
	}
	a := attrs(d)
	if got := a["vendor"].GetValue(); got != "VMware[31m Inc line2" {
		t.Errorf("vendor = %q", got)
	}
	if a["device_kind"].GetValue() != "access_point" || a["os_family"].GetValue() != "Embedded" {
		t.Errorf("os attributes = %v", a)
	}
	if c := a["os_family"].GetConfidence(); c != 40 { // accuracy 900 is clamped to 100
		t.Errorf("confidence = %d", c)
	}
	if got, want := services(d), "22/tcp:ssh 7/other: 8080/tcp:"; got != want {
		t.Errorf("services = %q, want %q (ports 99999, -1 and abc are refused)", got, want)
	}
	// Shell and template metacharacters are data, kept verbatim but inert;
	// control characters are gone.
	ssh := d.GetServices()[0]
	if ssh.GetProduct() != "$(reboot)" || ssh.GetVersion() != "`id`" || ssh.GetBanner() != "]0;pwned ${jndi:ldap://x/a}" {
		t.Errorf("ssh = %q %q %q", ssh.GetProduct(), ssh.GetVersion(), ssh.GetBanner())
	}
	if b := d.GetServices()[2].GetBanner(); b != "HTTP/1.1 200 OK Server: evil" {
		t.Errorf("banner = %q", b)
	}
	if _, err := proto.Marshal(obs[0]); err != nil {
		t.Fatalf("marshal: %v", err)
	}
}

func TestParseHugeFields(t *testing.T) {
	big := strings.Repeat("A", 3<<20)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><nmaprun start="1710000000"><host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/>`)
	b.WriteString(`<hostnames><hostname name="` + big + `.example.com"/></hostnames><ports>`)
	for i := 0; i < 70000; i++ {
		fmt.Fprintf(&b, `<port protocol="tcp" portid="%d"><state state="open"/><service name="s" product="%s"/></port>`, i%65536, "P")
	}
	b.WriteString(`<port protocol="tcp" portid="1"><state state="open"/><service name="x" extrainfo="` + big + `"/><script id="banner" output="` + big + `"/></port>`)
	b.WriteString(`</ports></host></nmaprun>`)

	var c collect
	stats, err := ParseXML(context.Background(), strings.NewReader(b.String()), "", testNow, &c)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if stats.Emitted != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	d := c.obs[0].GetDevice()
	if len(d.GetServices()) > maxPortsPerHost {
		t.Errorf("services = %d, want at most %d", len(d.GetServices()), maxPortsPerHost)
	}
	if !hygiene.Sanitize(c.obs[0], testNow) {
		t.Fatal("dropped")
	}
	if n := proto.Size(c.obs[0]); n > 1<<20 {
		t.Errorf("sanitised observation is %d bytes", n)
	}
	for _, s := range d.GetServices() {
		if len(s.GetBanner()) > hygiene.MaxBanner {
			t.Fatalf("banner of %d bytes", len(s.GetBanner()))
		}
	}
}

func TestParseOversizedHostElement(t *testing.T) {
	// One host element larger than the per-element budget is an error, not
	// an out-of-memory.
	head := `<nmaprun><host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/><ports>`
	port := `<port protocol="tcp" portid="1"><state state="open"/><service name="` + strings.Repeat("x", 1000) + `"/></port>`
	r := strings.NewReader(head + strings.Repeat(port, (maxHostBytes/len(port))+200) + `</ports></host></nmaprun>`)
	var c collect
	_, err := ParseXML(context.Background(), r, "", testNow, &c)
	if err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("err = %v, want the size limit error", err)
	}
}

func TestParseMalformed(t *testing.T) {
	good, err := os.ReadFile(filepath.Join("testdata", "lan_os_detection.xml"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"empty":                  "",
		"not xml":                "Starting Nmap 7.94 ( https://nmap.org )\nNmap scan report for 10.0.0.1\n",
		"json":                   `{"hosts": []}`,
		"wrong root":             `<?xml version="1.0"?><html><host/></html>`,
		"truncated":              string(good[:len(good)/2]),
		"truncated in attribute": `<nmaprun><host><status state="up"/><address addr="10.0.0`,
		"unclosed":               `<nmaprun><host><status state="up"/>`,
		"mismatched tags":        `<nmaprun><host></nmaprun></host>`,
		"illegal char reference": `<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><hostnames><hostname name="a&#x1b;b"/></hostnames></host></nmaprun>`,
		"undefined entity":       `<nmaprun><host><status state="&xxe;"/></host></nmaprun>`,
		"doctype entity bomb":    `<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]><nmaprun><host><status state="up"/><address addr="&lol2;" addrtype="ipv4"/></host></nmaprun>`,
		"external entity":        `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><hostnames><hostname name="&xxe;"/></hostnames></host></nmaprun>`,
		"latin1 declared":        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><nmaprun><host><status state=\"up\"/></host></nmaprun>",
		"invalid utf8":           "<nmaprun><host><status state=\"up\"/><address addr=\"10.0.0.1\xff\" addrtype=\"ipv4\"/></host></nmaprun>",
		"binary":                 "\x00\x01\x02\xff\xfe<nmaprun>",
		"deep nesting":           "<nmaprun>" + strings.Repeat("<a>", 100000),
		"nul bytes":              "<nmaprun>\x00\x00</nmaprun>",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			var c collect
			_, err := ParseXML(context.Background(), strings.NewReader(in), "", testNow, &c)
			if err == nil {
				t.Fatalf("accepted malformed input, emitted %d", len(c.obs))
			}
			for _, o := range c.obs {
				for _, id := range o.GetDevice().GetIdentifiers() {
					if strings.Contains(id.GetValue(), "root:") {
						t.Fatalf("external entity was expanded: %q", id.GetValue())
					}
				}
			}
		})
	}
}

func TestParseKeepsHostsBeforeAnError(t *testing.T) {
	in := `<nmaprun start="1710000000"><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/></host><host><status state="up"/><address addr="10.0.0.2"`
	var c collect
	stats, err := ParseXML(context.Background(), strings.NewReader(in), "zone-a", testNow, &c)
	if err == nil {
		t.Fatal("expected an error")
	}
	if stats.Emitted != 1 || len(c.obs) != 1 || c.obs[0].GetZone() != "zone-a" {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestParseCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f, err := os.Open(filepath.Join("testdata", "lan_os_detection.xml"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var c collect
	if _, err := ParseXML(ctx, f, "", testNow, &c); err == nil {
		t.Fatal("expected a context error")
	}
}

func FuzzParseXML(f *testing.F) {
	for _, name := range []string{"lan_os_detection.xml", "remote_no_mac.xml", "ipv6.xml", "down_hosts.xml", "hostile.xml"} {
		raw, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte(`<nmaprun><host><status state="up"/><address addr="1.2.3.4" addrtype="ipv4"/><os><osmatch accuracy="1"/></os></host></nmaprun>`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var c collect
		_, _ = ParseXML(context.Background(), bytes.NewReader(raw), "", testNow, &c)
		for _, o := range c.obs {
			if hygiene.Sanitize(o, testNow) {
				if _, err := proto.Marshal(o); err != nil {
					t.Fatalf("marshal: %v", err)
				}
				for _, s := range o.GetDevice().GetServices() {
					if len(s.GetBanner()) > hygiene.MaxBanner || !utf8.ValidString(s.GetBanner()) || s.GetPort() > 65535 {
						t.Fatalf("bad service %v", s)
					}
				}
			}
		}
	})
}

func pfx(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func TestBuildArgs(t *testing.T) {
	tests := []struct {
		name    string
		p       Params
		want    string
		wantErr string
	}{
		{
			name: "minimal",
			p:    Params{Targets: pfx("10.1.2.0/24"), Timing: 3, MaxRate: 100},
			want: "-oX - -T3 --max-rate 100 --max-parallelism 25 --max-hostgroup 25 --scan-delay 10ms 10.1.2.0/24",
		},
		{
			name: "single address printed without a prefix",
			p:    Params{Targets: pfx("10.1.2.3/32", "10.1.4.0/30"), Timing: 2, MaxRate: 50},
			want: "-oX - -T2 --max-rate 50 --max-parallelism 12 --max-hostgroup 12 --scan-delay 20ms 10.1.2.3 10.1.4.0/30",
		},
		{
			name: "everything",
			p: Params{
				Targets: pfx("10.1.2.3/32"), Ports: "22,80,U:161", ServiceDetection: true, OSDetection: true,
				Timing: 1, MaxRate: 10, Privileged: true, NoDNS: true,
			},
			want: "-oX - -T1 --max-rate 10 --max-parallelism 2 --max-hostgroup 2 --scan-delay 100ms -n --privileged -p 22,80,U:161 -sV -O 10.1.2.3",
		},
		{
			name: "ipv6",
			p:    Params{Targets: pfx("2001:db8::/120", "2001:db8::1:1/128"), Timing: 3, MaxRate: 100},
			want: "-oX - -T3 --max-rate 100 --max-parallelism 25 --max-hostgroup 25 --scan-delay 10ms -6 2001:db8::/120 2001:db8::1:1",
		},
		{
			name: "timing zero is a real template",
			p:    Params{Targets: pfx("10.1.2.3/32"), Timing: 0, MaxRate: 100},
			want: "-oX - -T0 --max-rate 100 --max-parallelism 25 --max-hostgroup 25 --scan-delay 10ms 10.1.2.3",
		},
		{
			name: "host bits are masked",
			p:    Params{Targets: pfx("10.1.2.77/24"), Timing: 3, MaxRate: 100},
			want: "-oX - -T3 --max-rate 100 --max-parallelism 25 --max-hostgroup 25 --scan-delay 10ms 10.1.2.0/24",
		},
		{name: "no targets", p: Params{Timing: 3, MaxRate: 100}, wantErr: "no targets"},
		{name: "no rate limit", p: Params{Targets: pfx("10.1.2.3/32"), Timing: 3}, wantErr: "rate limit is mandatory"},
		{name: "timing too high", p: Params{Targets: pfx("10.1.2.3/32"), Timing: 6, MaxRate: 1}, wantErr: "timing"},
		{name: "mixed families", p: Params{Targets: pfx("10.1.2.3/32", "2001:db8::1/128"), Timing: 3, MaxRate: 1}, wantErr: "mixed-family"},
		{name: "ports injection", p: Params{Targets: pfx("10.1.2.3/32"), Ports: "80 --script=vuln", Timing: 3, MaxRate: 1}, wantErr: "only numeric ports"},
		{name: "ports option", p: Params{Targets: pfx("10.1.2.3/32"), Ports: "-iL", Timing: 3, MaxRate: 1}, wantErr: "only numeric ports"},
		{name: "zero prefix value", p: Params{Targets: []netip.Prefix{{}}, Timing: 3, MaxRate: 1}, wantErr: "invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args, err := BuildArgs(tt.p)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q (args %v)", err, tt.wantErr, args)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(args, " "); got != tt.want {
				t.Fatalf("args = %q, want %q", got, tt.want)
			}
			for _, a := range args {
				if strings.Contains(a, "script") || a == "-sC" || a == "-A" {
					t.Fatalf("scripts must never be enabled: %v", args)
				}
			}
		})
	}
}

func TestResolveBinary(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "nmap")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveBinary(exe); err != nil || got != exe {
		t.Errorf("absolute path: %q, %v", got, err)
	}
	if _, err := ResolveBinary("nmap"); err == nil || !strings.Contains(err.Error(), "must be absolute") {
		t.Errorf("relative configured path: %v", err)
	}
	if _, err := ResolveBinary("./nmap"); err == nil {
		t.Error("relative path accepted")
	}
	if _, err := ResolveBinary(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing binary accepted")
	}
	if _, err := ResolveBinary(dir); err == nil {
		t.Error("directory accepted")
	}
	if runtime.GOOS != "windows" {
		plain := filepath.Join(dir, "notexec")
		if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveBinary(plain); err == nil || !strings.Contains(err.Error(), "not executable") {
			t.Errorf("non-executable file: %v", err)
		}
	}

	// PATH lookup happens once and yields an absolute path.
	t.Setenv("PATH", dir)
	got, err := ResolveBinary("")
	if err != nil || !filepath.IsAbs(got) || got != exe {
		t.Errorf("PATH lookup: %q, %v", got, err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := ResolveBinary(""); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("empty PATH: %v", err)
	}
}

func scanReq(targets []netip.Prefix, spec *scanitv1.NmapScanSpec) *adapter.JobRequest {
	return &adapter.JobRequest{
		Job:     &scanitv1.Job{Id: "j1", Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN, Spec: &scanitv1.Job_NmapScan{NmapScan: spec}},
		Targets: targets,
		Policy:  policy.Offline(&policy.Local{AllowedCIDRs: []string{"0.0.0.0/0", "::/0"}, MaxPacketsPerSecond: 77}),
	}
}

func TestRunWithoutBinaryFailsClearly(t *testing.T) {
	a := New(Config{BinaryError: "nmap not found in PATH"})
	var c collect
	err := a.Run(context.Background(), scanReq(pfx("10.1.2.3/32"), &scanitv1.NmapScanSpec{}), &c)
	if err == nil || !strings.Contains(err.Error(), "nmap is not available") || !strings.Contains(err.Error(), "not found in PATH") {
		t.Fatalf("err = %v", err)
	}
	// A relative path is never executed, whatever PATH says.
	a = New(Config{Binary: "nmap"})
	if err := a.Run(context.Background(), scanReq(pfx("10.1.2.3/32"), &scanitv1.NmapScanSpec{}), &c); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("err = %v", err)
	}
}

// fakeNmap writes a shell script standing in for nmap: it records its
// arguments and prints a fixture.
func fakeNmap(t *testing.T, body string) (bin, argsFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	bin = filepath.Join(dir, "nmap")
	// The adapter gives nmap an empty PATH; the stand-in restores the test's
	// own so that it can use cat and sleep, keeping what it was given.
	script := "#!/bin/sh\nGIVEN_PATH=\"$PATH\"\nPATH='" + os.Getenv("PATH") + "'\nexport PATH\nprintf '%s\\n' \"$@\" >> " + argsFile + "\n" + body + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

func TestRunExecutesWithValidatedArgs(t *testing.T) {
	fixture, err := filepath.Abs(filepath.Join("testdata", "lan_os_detection.xml"))
	if err != nil {
		t.Fatal(err)
	}
	bin, argsFile := fakeNmap(t, "cat "+fixture)
	a := New(Config{Binary: bin, NoDNS: true, Now: func() time.Time { return testNow }})
	var c collect
	// The raw targets in the spec are hostile; only req.Targets may be used.
	spec := &scanitv1.NmapScanSpec{Targets: []string{"--script=evil", "evil.example.com"}, Ports: "22,80", ServiceDetection: true, OsDetection: true, Timing: 5}
	req := scanReq(pfx("192.168.10.0/29", "2001:db8::1/128"), spec)
	if err := a.Run(context.Background(), req, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.obs) != 8 { // the fixture is printed once per address family
		t.Fatalf("observations = %d", len(c.obs))
	}
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(strings.Fields(string(raw)), " ")
	// Not root in tests, so -O is dropped; timing 5 is capped to 3; the
	// rate comes from the policy.
	want := "-oX - -T3 --max-rate 77 --max-parallelism 19 --max-hostgroup 19 --scan-delay 12ms -n -p 22,80 -sV 192.168.10.0/29 " +
		"-oX - -T3 --max-rate 77 --max-parallelism 19 --max-hostgroup 19 --scan-delay 12ms -n -6 -p 22,80 -sV 2001:db8::1"
	if os.Geteuid() == 0 {
		want = strings.ReplaceAll(want, "-sV", "-sV -O")
	}
	if got != want {
		t.Fatalf("argv = %q\nwant   %q", got, want)
	}
	if strings.Contains(got, "evil") {
		t.Fatal("raw spec targets reached the command line")
	}
}

func TestRunFailures(t *testing.T) {
	t.Run("non-zero exit with stderr", func(t *testing.T) {
		bin, _ := fakeNmap(t, "echo 'QUITTING! requires root' >&2; exit 1")
		var c collect
		err := New(Config{Binary: bin}).Run(context.Background(), scanReq(pfx("10.1.2.3/32"), &scanitv1.NmapScanSpec{}), &c)
		if err == nil || !strings.Contains(err.Error(), "requires root") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("garbage output", func(t *testing.T) {
		bin, _ := fakeNmap(t, "echo 'Starting Nmap'; exit 0")
		var c collect
		if err := New(Config{Binary: bin}).Run(context.Background(), scanReq(pfx("10.1.2.3/32"), &scanitv1.NmapScanSpec{}), &c); err == nil {
			t.Fatal("expected an error")
		}
	})
	t.Run("timeout kills the process", func(t *testing.T) {
		bin, _ := fakeNmap(t, "exec sleep 30")
		var c collect
		start := time.Now()
		err := New(Config{Binary: bin, Timeout: 300 * time.Millisecond}).Run(context.Background(), scanReq(pfx("10.1.2.3/32"), &scanitv1.NmapScanSpec{}), &c)
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("err = %v", err)
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("took %s", time.Since(start))
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		bin, _ := fakeNmap(t, "exec sleep 30")
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(200*time.Millisecond, cancel)
		var c collect
		start := time.Now()
		if err := New(Config{Binary: bin}).Run(ctx, scanReq(pfx("10.1.2.3/32"), &scanitv1.NmapScanSpec{}), &c); err == nil {
			t.Fatal("expected an error")
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("took %s", time.Since(start))
		}
	})
	t.Run("no policy", func(t *testing.T) {
		req := scanReq(pfx("10.1.2.3/32"), &scanitv1.NmapScanSpec{})
		req.Policy = nil
		var c collect
		if err := New(Config{Binary: "/bin/true"}).Run(context.Background(), req, &c); err == nil {
			t.Fatal("expected an error")
		}
	})
}

func TestImportFile(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "remote_no_mac.xml"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var c collect
	a := New(Config{})
	if err := a.Import(context.Background(), &adapter.FileInput{Type: adapter.FileNmapXML, Name: "remote", R: f, Zone: "dmz"}, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.obs) != 2 || c.obs[0].GetZone() != "dmz" {
		t.Fatalf("observations = %v", c.obs)
	}
	if err := a.Import(context.Background(), &adapter.FileInput{Type: "devices-csv", R: strings.NewReader("")}, &c); err == nil {
		t.Fatal("wrong file type accepted")
	}
}

// TestLiveNmapLoopback runs the real nmap binary against 127.0.0.1 and
// nothing else. It is skipped unless SCANIT_LIVE_NMAP=1.
func TestLiveNmapLoopback(t *testing.T) {
	if os.Getenv("SCANIT_LIVE_NMAP") != "1" {
		t.Skip("set SCANIT_LIVE_NMAP=1 to run nmap against 127.0.0.1")
	}
	bin, err := ResolveBinary(os.Getenv("SCANIT_NMAP_PATH"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("nmap binary: %s", bin)
	local := &policy.Local{AllowedCIDRs: []string{"127.0.0.1/32"}, AllowServiceDetection: true, MaxPacketsPerSecond: 500}
	eff := policy.Offline(local)
	job := &scanitv1.Job{Id: "live", Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN, Spec: &scanitv1.Job_NmapScan{NmapScan: &scanitv1.NmapScanSpec{
		Targets: []string{"127.0.0.1"}, Ports: "1-1024", ServiceDetection: true, Timing: 4,
	}}}
	// The safety policy refuses loopback as a target (it is never a device
	// to map), so this proof of the live path hands the adapter its one
	// target directly, exactly as the policy check would for a real one.
	if d := eff.CheckJob(job); d.Allowed || !strings.Contains(d.Reason, "loopback") {
		t.Fatalf("the policy must refuse loopback: %+v", d)
	}
	d := policy.Decision{Allowed: true, Targets: pfx("127.0.0.1/32")}
	var c collect
	a := New(Config{Binary: bin, Timeout: 2 * time.Minute})
	if err := a.Run(context.Background(), &adapter.JobRequest{Job: job, Targets: d.Targets, Policy: eff}, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.obs) != 1 {
		t.Fatalf("observations = %d, want 1 (the loopback host)", len(c.obs))
	}
	dev := c.obs[0].GetDevice()
	if got := dev.GetIdentifiers()[0].GetValue(); got != "127.0.0.1" {
		t.Fatalf("first identifier = %q", got)
	}
	t.Logf("live sighting: identifiers=%q open services=%d observed_at=%s", ids(dev), len(dev.GetServices()), c.obs[0].GetObservedAt().AsTime())
	// Hygiene then refuses a device known only by loopback.
	if hygiene.Sanitize(c.obs[0], time.Now()) {
		t.Fatalf("a loopback-only sighting must not be sent: %v", c.obs[0])
	}
}

func TestTLSFlag(t *testing.T) {
	obs, _ := parseFile(t, "lan_os_detection.xml")
	svcs := obs[0].GetDevice().GetServices()
	// 443 is http wrapped in TLS: the name stays "http" and the flag says so.
	if svcs[1].GetTls() || !svcs[2].GetTls() || svcs[2].GetName() != "http" || svcs[2].GetPort() != 443 {
		t.Errorf("services = %v", svcs)
	}
}

// F-14: nmap runs with a fixed, minimal environment and working directory.
func TestEngineEnvironmentIsFixed(t *testing.T) {
	fixture, err := filepath.Abs(filepath.Join("testdata", "down_hosts.xml"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	envFile, pwdFile, fdFile := filepath.Join(dir, "env"), filepath.Join(dir, "pwd"), filepath.Join(dir, "fds")
	// The stand-in uses only shell built-ins and absolute paths: PATH is empty.
	body := "set > " + envFile + "\npwd > " + pwdFile + "\n" +
		"for fd in /proc/self/fd/*; do echo \"$fd\"; done > " + fdFile + " 2>/dev/null\n" +
		"while IFS= read -r line; do printf '%s\\n' \"$line\"; done < " + fixture
	bin, _ := fakeNmap(t, body)

	// Things an attacker (or an accident) could plant in the collector's
	// environment to change what nmap does.
	t.Setenv("NMAPDIR", "/tmp/evil-nmap-data")
	t.Setenv("NMAP_ARGS", "--script=evil")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	t.Setenv("SCANIT_TOKEN", "secret-token")
	t.Setenv("HOME", "/home/someone")
	t.Chdir(dir)

	var c collect
	if err := New(Config{Binary: bin}).Run(context.Background(), scanReq(pfx("172.16.5.0/29"), &scanitv1.NmapScanSpec{}), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.obs) != 1 {
		t.Fatalf("observations = %d", len(c.obs))
	}
	env, _ := os.ReadFile(envFile)
	for _, leaked := range []string{"NMAPDIR", "NMAP_ARGS", "LD_PRELOAD", "HTTP_PROXY", "SCANIT_TOKEN", "secret-token", "/home/someone"} {
		if strings.Contains(string(env), leaked) {
			t.Errorf("the engine environment contains %q", leaked)
		}
	}
	for _, wantVar := range []string{"LC_ALL='C'", "LANG='C'", "GIVEN_PATH=''"} {
		if !strings.Contains(string(env), wantVar) && !strings.Contains(string(env), strings.ReplaceAll(wantVar, "'", "")) {
			t.Errorf("the engine environment lacks %s:\n%s", wantVar, env)
		}
	}
	if pwd, _ := os.ReadFile(pwdFile); strings.TrimSpace(string(pwd)) != "/" {
		t.Errorf("working directory = %q, want /", strings.TrimSpace(string(pwd)))
	}
	if got := strings.Join(engineEnv(), " "); runtime.GOOS != "windows" && got != "PATH= LC_ALL=C LANG=C" {
		t.Errorf("engineEnv = %q", got)
	}
	// Only stdin, stdout, stderr (and the descriptor the shell uses to
	// list the directory or read its script) are open in the child.
	if fds, err := os.ReadFile(fdFile); err == nil && len(fds) > 0 {
		for _, fd := range strings.Fields(string(fds)) {
			n := strings.TrimPrefix(fd, "/proc/self/fd/")
			if len(n) == 1 && n > "3" { // 10 and above are the shell's own
				t.Errorf("unexpected inherited file descriptor %s", n)
			}
		}
	}
}

func TestRateBoundingOptions(t *testing.T) {
	for rate, want := range map[uint32]string{
		1: "--max-parallelism 1 --max-hostgroup 1 --scan-delay 1000ms", 3: "--max-parallelism 1 --max-hostgroup 1 --scan-delay 333ms",
		100: "--max-parallelism 25 --max-hostgroup 25 --scan-delay 10ms", 1000: "--max-parallelism 64 --max-hostgroup 64 --scan-delay 1ms",
		10000: "--max-parallelism 64 --max-hostgroup 64 --scan-delay 1ms",
	} {
		args, err := BuildArgs(Params{Targets: pfx("10.1.2.3/32"), Timing: 3, MaxRate: rate})
		if err != nil || !strings.Contains(strings.Join(args, " "), fmt.Sprintf("--max-rate %d %s ", rate, want)) {
			t.Errorf("rate %d: %v %v", rate, args, err)
		}
	}
}

// F-29: a 16 MiB <host> element is streamed: per-host caps are applied,
// what is dropped is counted, and the memory allocated stays far below the
// unit's 1 GiB limit (before: 2.3 GiB allocated, 1.4 GiB peak).
func TestHugeHostIsStreamedAndCapped(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><nmaprun start="1710234000"><host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/><hostnames>`)
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, `<hostname name="h%d.example" type="PTR"/>`, i)
	}
	b.WriteString(`</hostnames><ports>`)
	script := `<script id="x" output="` + strings.Repeat("A", 200) + `"><elem key="k">v</elem></script>`
	i := 0
	for b.Len() < maxHostBytes-4096 {
		fmt.Fprintf(&b, `<port protocol="tcp" portid="%d"><state state="open"/><service name="svc"/>`, 1+i%65535)
		if i == 0 {
			for j := 0; j < 100; j++ {
				b.WriteString(script)
			}
		}
		b.WriteString(`</port>`)
		i++
	}
	b.WriteString(`</ports></host></nmaprun>`)
	doc := b.String()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var got []*scanitv1.Observation
	st, err := ParseXML(context.Background(), strings.NewReader(doc), "", time.Unix(1710240000, 0), adapter.SinkFunc(func(_ context.Context, o *scanitv1.Observation) error {
		got = append(got, o)
		return nil
	}))
	runtime.ReadMemStats(&after)
	if err != nil || len(got) != 1 {
		t.Fatalf("err %v, %d observations", err, len(got))
	}
	d := got[0].GetDevice()
	if len(d.GetServices()) != maxPortsPerHost {
		t.Errorf("services = %d, want the cap %d", len(d.GetServices()), maxPortsPerHost)
	}
	wantTrunc := (i - maxPortsPerHost) + (100 - maxScriptsPerEl) + (100 - maxHostnames)
	if st.Truncated != wantTrunc {
		t.Errorf("truncated = %d, want %d", st.Truncated, wantTrunc)
	}
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("host element %.1f MiB, %d ports: allocated %.1f MiB in total", float64(len(doc))/(1<<20), i, float64(alloc)/(1<<20))
	if alloc > 512<<20 {
		t.Errorf("allocated %d MiB parsing one host", alloc>>20)
	}
}
