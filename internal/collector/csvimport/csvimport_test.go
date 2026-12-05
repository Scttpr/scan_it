package csvimport

import (
	"context"
	"fmt"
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

var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

type sink struct{ obs []*scanitv1.Observation }

func (s *sink) Emit(_ context.Context, o *scanitv1.Observation) error {
	if !hygiene.Sanitize(o, testNow) {
		return fmt.Errorf("adapter emitted an observation hygiene refuses: %v", o)
	}
	if _, err := proto.Marshal(o); err != nil {
		return err
	}
	s.obs = append(s.obs, o)
	return nil
}

func fixture(t *testing.T, name string) *os.File {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func ids(in []*scanitv1.Identifier) string {
	var parts []string
	for _, i := range in {
		parts = append(parts, strings.ToLower(strings.TrimPrefix(i.GetKind().String(), "IDENTIFIER_KIND_"))+"="+i.GetValue())
	}
	return strings.Join(parts, " ")
}

func attrs(d *scanitv1.DeviceSighting) string {
	var parts []string
	for _, a := range d.GetAttributes() {
		parts = append(parts, a.GetKey()+"="+a.GetValue())
	}
	return strings.Join(parts, "|")
}

func TestDevicesAwkwardExcelExport(t *testing.T) {
	// Semicolons, a BOM, CRLF, quoted cells, several values per cell,
	// blank and ragged rows, invalid values.
	var s sink
	stats, err := ImportDevices(context.Background(), fixture(t, "devices_excel_fr.csv"), "default-zone", testNow, &s)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Rows != 7 || stats.Emitted != 5 || stats.Skipped != 2 {
		t.Fatalf("stats = %+v", stats)
	}
	want := []struct{ ids, attrs, zone string }{
		{
			"ip=10.20.1.10 mac=00:0e:8c:aa:01:01 fqdn=plc-filler-1.ot.example serial=S C-X4U123452019",
			"vendor=Siemens|model=S7-1500|device_kind=plc|rack_unit=B3/U12|notes=Main filler; do not scan", "ot-cell-1",
		},
		{
			"ip=10.20.1.11 ip=10.20.1.12 mac=00:0e:8c:aa:01:02 mac=00:0e:8c:aa:01:03 hostname=hmi-2",
			`vendor=Siemens|model=TP1200 "Comfort"|device_kind=hmi`, "ot-cell-1",
		},
		{"ip=192.168.5.20 hostname=srv-hist01", "vendor=Dell|model=PowerEdge R650|device_kind=historian", "default-zone"},
		{"mac=3c:52:82:22:22:22", "vendor=HP|device_kind=workstation", "default-zone"},
		{"ip=10.20.1.13", "", "default-zone"},
	}
	if len(s.obs) != len(want) {
		t.Fatalf("observations = %d", len(s.obs))
	}
	for i, w := range want {
		o := s.obs[i]
		if o.GetSource() != scanitv1.Source_SOURCE_IMPORT {
			t.Errorf("row %d: source = %v", i, o.GetSource())
		}
		if got := ids(o.GetDevice().GetIdentifiers()); got != w.ids {
			t.Errorf("row %d identifiers = %q, want %q", i, got, w.ids)
		}
		if got := attrs(o.GetDevice()); got != w.attrs {
			t.Errorf("row %d attributes = %q, want %q", i, got, w.attrs)
		}
		if o.GetZone() != w.zone {
			t.Errorf("row %d zone = %q, want %q", i, o.GetZone(), w.zone)
		}
	}
	problems := strings.Join(stats.Problems, "\n")
	for _, wantMsg := range []string{"line 5: no valid identifier", "line 7: no valid identifier", "line 6: ignored invalid value in column(s) serial"} {
		if !strings.Contains(problems, wantMsg) {
			t.Errorf("problems lack %q:\n%s", wantMsg, problems)
		}
	}
}

func TestDevicesSimple(t *testing.T) {
	var s sink
	stats, err := ImportDevices(context.Background(), fixture(t, "devices_simple.csv"), "", testNow, &s)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Emitted != 3 {
		t.Fatalf("stats = %+v", stats)
	}
	if got, want := attrs(s.obs[0].GetDevice()), "vendor=Cisco|model=C9300-24P|device_kind=switch|os_family=IOS XE|os_version=17.6.4|location=Floor 1 closet|contact=netops|asset_tag=A-00123"; got != want {
		t.Errorf("attributes = %q\nwant         %q", got, want)
	}
	if got, want := ids(s.obs[1].GetDevice().GetIdentifiers()), "ip=2001:db8:1::5 fqdn=ap-lobby.corp.example"; got != want {
		t.Errorf("identifiers = %q", got)
	}
	if !strings.Contains(attrs(s.obs[1].GetDevice()), "device_kind=access_point") {
		t.Errorf("AP alias not understood: %s", attrs(s.obs[1].GetDevice()))
	}
	// A spreadsheet-formula host name is refused; the multi-line model is
	// flattened.
	if got, want := ids(s.obs[2].GetDevice().GetIdentifiers()), "ip=10.1.1.7 mac=aa:bb:cc:00:11:33"; got != want {
		t.Errorf("identifiers = %q, want %q", got, want)
	}
	if !strings.Contains(attrs(s.obs[2].GetDevice()), "model=line1 line2") {
		t.Errorf("attributes = %s", attrs(s.obs[2].GetDevice()))
	}
	for _, a := range s.obs[0].GetDevice().GetAttributes() {
		if a.GetConfidence() != importConfidence {
			t.Errorf("confidence of %s = %d", a.GetKey(), a.GetConfidence())
		}
	}
}

func TestLinks(t *testing.T) {
	var s sink
	stats, err := ImportLinks(context.Background(), fixture(t, "links.csv"), "", testNow, &s)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Rows != 6 || stats.Emitted != 3 || stats.Skipped != 3 {
		t.Fatalf("stats = %+v", stats)
	}
	var got []string
	for _, o := range s.obs {
		l := o.GetLink()
		got = append(got, fmt.Sprintf("%s[%s] -> %s[%s] %s vlan=%d zone=%s",
			ids(l.GetA().GetIdentifiers()), l.GetA().GetInterfaceName(),
			ids(l.GetB().GetIdentifiers()), l.GetB().GetInterfaceName(),
			strings.TrimPrefix(l.GetKind().String(), "LINK_KIND_"), l.GetVlan(), o.GetZone()))
	}
	want := []string{
		"hostname=sw-floor1[Gi1/0/1] -> hostname=srv-hist01 ip=192.168.5.20[eno1] MANUAL vlan=10 zone=office",
		"hostname=sw-floor1 mac=aa:bb:cc:00:11:22[Gi1/0/24] -> fqdn=core-sw1.plant.example[Te1/1/1] LLDP vlan=0 zone=office",
		"mac=3c:52:82:22:22:22[] -> fqdn=ap-lobby.corp.example[eth0] MANUAL vlan=0 zone=",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("links:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	problems := strings.Join(stats.Problems, "\n")
	for _, m := range []string{"line 4: each endpoint needs", "line 5: unknown link kind", "line 6: invalid vlan"} {
		if !strings.Contains(problems, m) {
			t.Errorf("problems lack %q:\n%s", m, problems)
		}
	}
}

func TestBadFiles(t *testing.T) {
	ctx := context.Background()
	var s sink
	if _, err := ImportDevices(ctx, strings.NewReader(""), "", testNow, &s); err == nil {
		t.Error("empty file accepted")
	}
	if _, err := ImportLinks(ctx, strings.NewReader("ip,mac\n10.0.0.1,\n"), "", testNow, &s); err == nil {
		t.Error("devices file accepted as links")
	}
	if _, err := ImportDevices(ctx, strings.NewReader(strings.Repeat("c,", 300)+"\n"), "", testNow, &s); err == nil {
		t.Error("300 columns accepted")
	}
	// Header only, binary junk, unterminated quote, giant cell: no panic.
	for _, in := range []string{
		"ip,mac\n",
		"\x00\x01\x02\xff\n\xfe\xfd\n",
		"ip,hostname\n10.0.0.1,\"never closed\n10.0.0.2,x\n",
		"ip,notes\n10.0.0.1," + strings.Repeat("A", 2<<20) + "\n",
		"ip\tmac\n10.0.0.1\t00:11:22:33:44:55\n",
		"IP\n\n\n10.0.0.1\n",
	} {
		s = sink{}
		if _, err := ImportDevices(ctx, strings.NewReader(in), "", testNow, &s); err != nil {
			t.Errorf("ImportDevices(%.20q): %v", in, err)
		}
		for _, o := range s.obs {
			for _, a := range o.GetDevice().GetAttributes() {
				if len(a.GetValue()) > hygiene.MaxAttrValue {
					t.Errorf("attribute of %d bytes", len(a.GetValue()))
				}
			}
		}
	}
	// The tab-separated and blank-line inputs above must each give a device.
	s = sink{}
	if st, _ := ImportDevices(ctx, strings.NewReader("ip\tmac\n10.0.0.1\t00:11:22:33:44:55\n"), "", testNow, &s); st.Emitted != 1 || ids(s.obs[0].GetDevice().GetIdentifiers()) != "ip=10.0.0.1 mac=00:11:22:33:44:55" {
		t.Errorf("tab separated: %+v", st)
	}
}

func TestAdapter(t *testing.T) {
	a := New()
	a.Now = func() time.Time { return testNow }
	var s sink
	if err := a.Import(context.Background(), &adapter.FileInput{Type: adapter.FileDevicesCSV, R: fixture(t, "devices_simple.csv"), Zone: "z"}, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.obs) != 3 || s.obs[0].GetZone() != "office" {
		t.Fatalf("obs = %d", len(s.obs))
	}
	if err := a.Import(context.Background(), &adapter.FileInput{Type: adapter.FileNmapXML, R: strings.NewReader("")}, &s); err == nil {
		t.Error("wrong type accepted")
	}
	if err := a.Run(context.Background(), nil, &s); err == nil {
		t.Error("live run should not be supported")
	}
}

func FuzzImport(f *testing.F) {
	for _, name := range []string{"devices_excel_fr.csv", "devices_simple.csv", "links.csv"} {
		raw, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(raw))
	}
	f.Fuzz(func(t *testing.T, in string) {
		var s sink
		if _, err := ImportDevices(context.Background(), strings.NewReader(in), "", testNow, &s); err != nil && strings.Contains(err.Error(), "hygiene refuses") {
			t.Fatal(err)
		}
		if _, err := ImportLinks(context.Background(), strings.NewReader(in), "", testNow, &s); err != nil && strings.Contains(err.Error(), "hygiene refuses") {
			t.Fatal(err)
		}
	})
}

// The contact column names a person: like SNMP sysContact it is dropped
// unless the contact switch is on.
func TestContactColumnFollowsTheSwitch(t *testing.T) {
	const doc = "ip,hostname,contact,location\n10.0.0.5,plc-5,Jane Doe <jane@example.org>,Hall 3\n"
	for _, on := range []bool{false, true} {
		var got []*scanitv1.Observation
		a := &Adapter{CollectContact: on}
		err := a.Import(context.Background(), &adapter.FileInput{Type: adapter.FileDevicesCSV, Name: "d.csv", R: strings.NewReader(doc)},
			adapter.SinkFunc(func(_ context.Context, o *scanitv1.Observation) error { got = append(got, o); return nil }))
		if err != nil || len(got) != 1 {
			t.Fatalf("%v %d", err, len(got))
		}
		keys := map[string]bool{}
		for _, at := range got[0].GetDevice().GetAttributes() {
			keys[at.GetKey()] = true
		}
		if keys["contact"] != on || !keys["location"] {
			t.Errorf("switch %v: attributes %v", on, keys)
		}
	}
}
