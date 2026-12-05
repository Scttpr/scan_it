package sockets

import (
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A proc tree in the kernel's format (recorded layout; TEST-NET addresses).
// 10.0.2.15 is printed 0F02000A: each word in host byte order (x86, arm64).
const procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0000000000000000 100 0 0 10 0
   1: 0F02000A:0016 3200000C:C350 01 00000000:00000000 02:000A7A2B 00000000     0        0 101 2 0000000000000000 20 4 30 10 -1
   2: 0F02000A:A8CA 0764C6C6:01BB 01 00000000:00000000 02:000A7A2B 00000000  1000        0 102 2 0000000000000000 20 4 30 10 -1
   3: 0F02000A:A8CB 0764C6C6:01BB 06 00000000:00000000 03:00001234 00000000  1000        0 0 3 0000000000000000
garbage line that is not a socket
`

const procTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 103 1 0000000000000000 100 0 0 10 0
`

const procUDP = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  10: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 104 2 0000000000000000 0
  11: 0F02000A:D431 0100000A:0035 01 00000000:00000000 00:00000000 00000000  1000        0 105 2 0000000000000000 0
`

func procTree(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the recorded proc tree uses symbolic links")
	}
	root := t.TempDir()
	write := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(p, target string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, p)); err != nil {
			t.Fatal(err)
		}
	}
	write("net/tcp", procTCP)
	write("net/tcp6", procTCP6)
	write("net/udp", procUDP)
	write("net/udp6", "  sl  local_address remote_address st\n")
	write("10/comm", "sshd\n")
	link("10/exe", "/usr/sbin/sshd")
	link("10/fd/3", "socket:[100]")
	link("10/fd/4", "socket:[101]")
	write("20/comm", "curl\n")
	link("20/exe", "/home/alice/bin/curl")
	link("20/fd/5", "socket:[102]")
	link("20/fd/6", "socket:[105]")
	link("20/fd/0", "/dev/null")
	write("30/comm", "nginx\n")
	link("30/fd/7", "socket:[103]")
	return root
}

func TestProcSource(t *testing.T) {
	root := procTree(t)
	now := time.Unix(1000, 0)
	src := &ProcSource{Root: root, Now: func() time.Time { return now }, Redact: func(p string) string { return strings.Replace(p, "/home/alice", "/home/<user>", 1) }}
	s, err := src.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Socks) != 6 { // 3 tcp (one TIME_WAIT dropped), 1 tcp6, 2 udp
		t.Fatalf("sockets = %d: %+v", len(s.Socks), s.Socks)
	}
	d := NewDirection(s)
	var in, out, udp Sock
	for _, k := range s.Socks {
		switch {
		case k.Established() && k.Proto == TCP && k.Local.Port() == 22:
			in = k
		case k.Established() && k.Proto == TCP:
			out = k
		case k.Established() && k.Proto == UDP:
			udp = k
		}
	}
	if in.Remote != netip.MustParseAddrPort("12.0.0.50:50000") || in.PID != 10 {
		t.Errorf("inbound = %+v", in)
	}
	if ok, pid := d.Inbound(in); !ok || pid != 10 {
		t.Errorf("ssh connection must be inbound to the sshd listener: %v %d", ok, pid)
	}
	if out.Remote != netip.MustParseAddrPort("198.198.100.7:443") || out.PID != 20 {
		t.Errorf("outbound = %+v", out)
	}
	if ok, _ := d.Inbound(out); ok {
		t.Error("a connection from an ephemeral port is outbound")
	}
	if udp.Remote != netip.MustParseAddrPort("10.0.0.1:53") || udp.PID != 20 {
		t.Errorf("connected udp = %+v", udp)
	}
	if s.Procs[20].Path != "/home/<user>/bin/curl" || s.Procs[10].Name != "sshd" {
		t.Errorf("procs = %+v", s.Procs)
	}
	ls := s.Listeners()
	if len(ls) != 3 || ls[0].Local.Port() != 22 || ls[1].Local.Port() != 80 || ls[2].Proto != UDP || ls[2].PID != 0 {
		t.Errorf("listeners = %+v", ls)
	}

	// The fd walk is not repeated before RescanInterval, even with a new
	// socket; it is afterwards.
	if err := os.Symlink("socket:[104]", filepath.Join(root, "30/fd/8")); err != nil {
		t.Fatal(err)
	}
	s, _ = src.Snapshot(context.Background())
	for _, k := range s.Socks {
		if k.Proto == UDP && k.Listen && k.PID != 0 {
			t.Error("rescanned before the interval")
		}
	}
	now = now.Add(RescanInterval)
	s, _ = src.Snapshot(context.Background())
	for _, k := range s.Socks {
		if k.Proto == UDP && k.Listen && k.PID != 30 {
			t.Errorf("not rescanned after the interval: %+v", k)
		}
	}
}

func TestParseProcNetHostile(t *testing.T) {
	in := "x\n   0: ZZZZ:0016 00000000:0000 0A 0 0 0 0 0 0 1\n   1: 0100007F:FFFFF 0:0 0A 0 0 0 0 0 0 1\n" +
		"   2: 0100007F:0016 00000000:0000 0A 0 0 0 0 0 99999999999999999999999\n" + strings.Repeat("A", 1<<17) + "\n"
	if got := ParseProcNet(strings.NewReader(in), TCP, 10); len(got) != 0 {
		t.Errorf("hostile lines parsed: %+v", got)
	}
}

// Windows tables, laid out byte for byte as the documented
// MIB_*ROW_OWNER_PID structures (not captured on a Windows host).
func winTCP4(rows ...[6]uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
	for _, r := range rows {
		for _, v := range r {
			b = binary.LittleEndian.AppendUint32(b, v)
		}
	}
	return b
}

// addr4 returns the DWORD whose bytes in memory are the address.
func addr4(s string) uint32 {
	a := netip.MustParseAddr(s).As4()
	return binary.LittleEndian.Uint32(a[:])
}

// port returns the DWORD whose first two bytes are the port, big-endian.
func port(p uint16) uint32 { return uint32(p>>8) | uint32(p&0xff)<<8 }

func TestWindowsTables(t *testing.T) {
	b := winTCP4(
		[6]uint32{winTCPListen, addr4("0.0.0.0"), port(3389), 0, 0, 1100},
		[6]uint32{winTCPEstablished, addr4("192.0.2.10"), port(3389), addr4("198.51.100.20"), port(51000), 1100},
		[6]uint32{winTCPEstablished, addr4("192.0.2.10"), port(49800), addr4("203.0.113.5"), port(443), 2200},
		[6]uint32{8, addr4("192.0.2.10"), port(49801), addr4("203.0.113.5"), port(443), 2200}, // CLOSE_WAIT
	)
	socks, err := ParseWinTCP4(b)
	if err != nil || len(socks) != 3 {
		t.Fatalf("%v %+v", err, socks)
	}
	s := Snapshot{Socks: socks}
	if ok, pid := NewDirection(s).Inbound(socks[1]); !ok || pid != 1100 || socks[1].Remote != netip.MustParseAddrPort("198.51.100.20:51000") {
		t.Errorf("RDP connection: %+v", socks[1])
	}
	if socks[2].PID != 2200 || socks[2].Remote.Port() != 443 {
		t.Errorf("outbound: %+v", socks[2])
	}
	// IPv6 row: 56 bytes.
	row := make([]byte, tcp6Row)
	local := netip.MustParseAddr("2001:db8::10").As16()
	remote := netip.MustParseAddr("2001:db8::99").As16()
	copy(row[0:], local[:])
	binary.LittleEndian.PutUint32(row[20:], port(22))
	copy(row[24:], remote[:])
	binary.LittleEndian.PutUint32(row[44:], port(60000))
	binary.LittleEndian.PutUint32(row[48:], winTCPEstablished)
	binary.LittleEndian.PutUint32(row[52:], 77)
	socks, err = ParseWinTCP6(append(binary.LittleEndian.AppendUint32(nil, 1), row...))
	if err != nil || len(socks) != 1 || socks[0].Local != netip.MustParseAddrPort("[2001:db8::10]:22") || socks[0].PID != 77 {
		t.Errorf("tcp6: %v %+v", err, socks)
	}
	u := binary.LittleEndian.AppendUint32(nil, 1)
	u = binary.LittleEndian.AppendUint32(u, addr4("0.0.0.0"))
	u = binary.LittleEndian.AppendUint32(u, port(161))
	u = binary.LittleEndian.AppendUint32(u, 900)
	socks, err = ParseWinUDP4(u)
	if err != nil || len(socks) != 1 || !socks[0].Listen || socks[0].Local.Port() != 161 {
		t.Errorf("udp: %v %+v", err, socks)
	}
	// A row count that does not fit the buffer is refused, not read past.
	bad := binary.LittleEndian.AppendUint32(nil, 1000)
	if _, err := ParseWinTCP4(bad); err == nil {
		t.Error("oversized row count accepted")
	}
	if _, err := ParseWinUDP6([]byte{1}); err == nil {
		t.Error("short table accepted")
	}
}

// lsof field output as documented in lsof(8) (not captured on a Mac).
const lsofSample = `p501
cssh
f3
PTCP
n192.0.2.10:52100->198.51.100.30:22
TST=ESTABLISHED
TQR=0
TQS=0
p88
cControl Center
f12
PUDP
n*:5353
f13
PTCP
n[::1]:7000
TST=LISTEN
f14
PTCP
n[fe80::1%lo0]:7001->[fe80::2%lo0]:7002
TST=CLOSE_WAIT
`

func TestParseLsof(t *testing.T) {
	s := ParseLsof(strings.NewReader(lsofSample))
	if len(s.Socks) != 3 {
		t.Fatalf("socks = %+v", s.Socks)
	}
	if k := s.Socks[0]; k.PID != 501 || k.Remote != netip.MustParseAddrPort("198.51.100.30:22") || !k.Established() {
		t.Errorf("ssh = %+v", k)
	}
	if s.Procs[88].Name != "Control Center" || s.Procs[501].Name != "ssh" {
		t.Errorf("procs = %+v", s.Procs)
	}
	if k := s.Socks[1]; !k.Listen || k.Proto != UDP || k.Local.Port() != 5353 {
		t.Errorf("mdns = %+v", k)
	}
	if k := s.Socks[2]; !k.Listen || k.Local != netip.MustParseAddrPort("[::1]:7000") {
		t.Errorf("listener = %+v", k)
	}
	if got := ParseLsof(strings.NewReader("p-5\nf1\nPTCP\nnnot-an-addr\nTST=LISTEN\n\x00\n")); len(got.Socks) != 0 {
		t.Errorf("hostile lsof output parsed: %+v", got.Socks)
	}
}

func FuzzParsers(f *testing.F) {
	f.Add([]byte(procTCP))
	f.Add([]byte(lsofSample))
	f.Add(winTCP4([6]uint32{winTCPListen, 0, port(1), 0, 0, 1}))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_ = ParseProcNet(strings.NewReader(string(b)), TCP, 100)
		_ = ParseLsof(strings.NewReader(string(b)))
		for _, p := range []func([]byte) ([]Sock, error){ParseWinTCP4, ParseWinTCP6, ParseWinUDP4, ParseWinUDP6} {
			_, _ = p(b)
		}
	})
}
