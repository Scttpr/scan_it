package hostinv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// Recorded formats (shapes of real files; package names as found on Debian,
// Alpine and RHEL systems).
const dpkgStatus = `Package: openssh-server
Status: install ok installed
Priority: optional
Architecture: amd64
Version: 1:9.2p1-2+deb12u3
Description: secure shell (SSH) server
 continuation line: Package: not-a-package

Package: removed-thing
Status: deinstall ok config-files
Version: 1.0

Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.36-9+deb12u7
`

const apkInstalled = `C:Q1abc=
P:musl
V:1.2.4-r2
A:x86_64

P:busybox
V:1.36.1-r15
A:x86_64
`

const rpmOut = "openssl\t3.0.7-27.el9\tx86_64\tRed Hat, Inc.\ngpg-pubkey\t1-1\t(none)\t(none)\nbash\t5.1.8-9.el9\tx86_64\t(none)\nbad line\n"

func TestPackageDatabases(t *testing.T) {
	d := ParseDpkgStatus(strings.NewReader(dpkgStatus), "debian")
	if len(d) != 2 || d[0].Product != "openssh-server" || d[0].Version != "1:9.2p1-2+deb12u3" || d[0].Vendor != "debian" ||
		d[0].Purl != "pkg:deb/debian/openssh-server@1:9.2p1-2+deb12u3?arch=amd64" {
		t.Errorf("dpkg = %+v", d)
	}
	a := ParseApkInstalled(strings.NewReader(apkInstalled), "alpine")
	if len(a) != 2 || a[1].Product != "busybox" || a[1].Purl != "pkg:apk/alpine/busybox@1.36.1-r15?arch=x86_64" {
		t.Errorf("apk = %+v", a)
	}
	r := ParseRPMQuery(strings.NewReader(rpmOut), "rhel")
	if len(r) != 2 || r[0].Vendor != "Red Hat, Inc." || r[1].Vendor != "rhel" || r[1].Version != "5.1.8-9.el9" {
		t.Errorf("rpm = %+v", r)
	}
	// Hostile: control characters, a huge line, no stanza separator.
	h := ParseDpkgStatus(strings.NewReader("Package: x\x1b[31m\nStatus: install ok installed\nVersion: "+strings.Repeat("9", 5000)+"\n"), "debian")
	if len(h) != 1 || strings.ContainsRune(h[0].Product, 0x1b) || len(h[0].Version) > 255 {
		t.Errorf("hostile dpkg = %+v", h)
	}
}

func TestUninstallEntry(t *testing.T) {
	for _, c := range []struct {
		v    map[string]string
		ok   bool
		want Software
	}{
		{map[string]string{"DisplayName": "7-Zip 23.01 (x64)", "DisplayVersion": "23.01", "Publisher": "Igor Pavlov"}, true, Software{Vendor: "Igor Pavlov", Product: "7-Zip 23.01 (x64)", Version: "23.01"}},
		{map[string]string{"DisplayName": "Hidden", "SystemComponent": "1"}, false, Software{}},
		{map[string]string{"DisplayName": "Update for X", "ParentKeyName": "X"}, false, Software{}},
		{map[string]string{"DisplayVersion": "1"}, false, Software{}},
	} {
		got, ok := UninstallEntry(c.v)
		if ok != c.ok || got != c.want {
			t.Errorf("%v: %v %+v", c.v, ok, got)
		}
	}
}

func TestMacOSFormats(t *testing.T) {
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.teamviewer.TeamViewer</string>
<key>CFBundleName</key><string>TeamViewer</string>
<key>CFBundleShortVersionString</key><string>15.49.4</string>
<key>CFBundleDocumentTypes</key><array><dict><key>CFBundleName</key><string>nested</string></dict></array>
</dict></plist>`
	s, ok := InfoPlist(strings.NewReader(plist))
	if !ok || s.Product != "TeamViewer" || s.Version != "15.49.4" || s.Vendor != "teamviewer" {
		t.Errorf("plist = %v %+v", ok, s)
	}
	sw := KeyValues("ProductName:\t\tmacOS\nProductVersion:\t\t14.4.1\nBuildVersion:\t\t23E224\n", ":")
	if sw["ProductName"] != "macOS" || sw["ProductVersion"] != "14.4.1" {
		t.Errorf("sw_vers = %v", sw)
	}
	io := KeyValues(`+-o J314sAP  <class IOPlatformExpertDevice, id 0x100000215>
    {
      "IOPlatformSerialNumber" = "C02XG0FDH7JY"
      "IOPlatformUUID" = "5A3D1E0C-7F2B-5C49-9E1A-3B6F0D2C8E47"
    }`, "=")
	if io["IOPlatformSerialNumber"] != "C02XG0FDH7JY" || io["IOPlatformUUID"] != "5A3D1E0C-7F2B-5C49-9E1A-3B6F0D2C8E47" {
		t.Errorf("ioreg = %v", io)
	}
	if _, ok := InfoPlist(strings.NewReader("<plist><dict><key>CFBundleName</key>")); ok {
		t.Error("truncated plist accepted")
	}
}

func TestDMIHardware(t *testing.T) {
	sys := t.TempDir()
	dmi := filepath.Join(sys, "class/dmi/id")
	if err := os.MkdirAll(dmi, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"sys_vendor": "Example Systems\n", "product_name": "EX-100\n", "bios_version": "1.2.3\n", "product_serial": "SN-4242-XYZ\n"} {
		if err := os.WriteFile(filepath.Join(dmi, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := New(Config{SysRoot: sys, ProcRoot: sys, EtcRoot: sys})
	dev := &scanitv1.DeviceSighting{}
	attrs := map[string]string{}
	add := func(k, v string) { attrs[k] = v }
	var notes []string
	a.hardware(dev, add, &notes)
	if attrs["vendor"] != "Example Systems" || attrs["model"] != "EX-100" || attrs["firmware"] != "1.2.3" ||
		len(dev.GetIdentifiers()) != 1 || dev.GetIdentifiers()[0].GetValue() != "SN-4242-XYZ" || len(notes) != 0 {
		t.Errorf("attrs %v ids %v notes %v", attrs, dev.GetIdentifiers(), notes)
	}
	if os.Geteuid() == 0 {
		return // root reads anything
	}
	if err := os.Chmod(filepath.Join(dmi, "product_serial"), 0); err != nil {
		t.Fatal(err)
	}
	dev, notes = &scanitv1.DeviceSighting{}, nil
	a.hardware(dev, add, &notes)
	if len(dev.GetIdentifiers()) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "root only") {
		t.Errorf("unreadable serial: ids %v notes %v", dev.GetIdentifiers(), notes)
	}
}

// A host without a machine id (a container) gets no agent id, with a clear
// note, unless --agent-id-file gives one, hashed like a machine id.
func TestAgentIDFallback(t *testing.T) {
	a := New(Config{SysRoot: t.TempDir(), ProcRoot: t.TempDir(), EtcRoot: t.TempDir(), EmitAgentID: true})
	var notes []string
	if _, ok := a.agentID("", "/etc/machine-id", &notes); ok || len(notes) != 1 || !strings.Contains(notes[0], "--agent-id-file") {
		t.Errorf("no machine id: ok %v notes %v", ok, notes)
	}
	f := filepath.Join(t.TempDir(), "id")
	_ = os.WriteFile(f, []byte("container-host-0123456789abcdef\n"), 0o600)
	a.cfg.AgentIDFile = f
	notes = nil
	id, ok := a.agentID("", "/etc/machine-id", &notes)
	if !ok || id != AgentID("container-host-0123456789abcdef") || len(notes) != 0 {
		t.Errorf("from file: %q %v %v", id, ok, notes)
	}
	_ = os.WriteFile(f, []byte("short"), 0o600)
	if _, ok := a.agentID("", "/etc/machine-id", &notes); ok {
		t.Error("a short value accepted")
	}
	if id, ok := a.agentID("0123456789abcdef0123456789abcdef", "/etc/machine-id", &notes); !ok || id != AgentID("0123456789abcdef0123456789abcdef") {
		t.Error("the machine id must win over the file")
	}
}

func TestVirtualInterface(t *testing.T) {
	for _, v := range []string{"docker0", "br-1a2b", "veth9", "virbr0", "utun3", "awdl0", "vEthernet (WSL)", "VMware Network Adapter VMnet8", "lo", "tailscale0"} {
		if !VirtualInterface(v) {
			t.Errorf("%q not recognised as virtual", v)
		}
	}
	for _, p := range []string{"eth0", "enp3s0", "wlp2s0", "en0", "Ethernet", "Wi-Fi"} {
		if VirtualInterface(p) {
			t.Errorf("%q taken for virtual", p)
		}
	}
}
