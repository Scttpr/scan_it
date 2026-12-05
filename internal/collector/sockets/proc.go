package sockets

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"scanit.local/scanit/internal/collector/hygiene"
)

const (
	maxProcNetBytes = 32 << 20
	maxFDsPerPID    = 16384
	maxPIDs         = 65536
	// RescanInterval bounds how often every process's fd table is walked to
	// find the owners of new sockets: the costly part of a snapshot.
	RescanInterval = 60 * time.Second
)

// Linux TCP states in /proc/net/tcp.
const (
	tcpEstablished = 0x01
	tcpListen      = 0x0A
	udpClose       = 0x07 // an unconnected UDP socket
)

// ProcSource reads the Linux socket table from a proc tree. It keeps an
// inode-to-PID cache between snapshots so that the fd walk runs only when
// unknown sockets appear, at most once per RescanInterval.
type ProcSource struct {
	Root string // default /proc
	// Redact, when set, rewrites executable paths (profile directories).
	Redact func(string) string
	Now    func() time.Time

	owners   map[uint64]int
	procs    map[int]Proc
	lastScan time.Time
	partial  bool
}

func (p *ProcSource) root() string {
	if p.Root == "" {
		return "/proc"
	}
	return p.Root
}

// Snapshot implements Source.
func (p *ProcSource) Snapshot(ctx context.Context) (Snapshot, error) {
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	var s Snapshot
	for _, f := range []struct {
		name  string
		proto uint8
	}{{"net/tcp", TCP}, {"net/tcp6", TCP}, {"net/udp", UDP}, {"net/udp6", UDP}} {
		socks, err := readProcNet(filepath.Join(p.root(), f.name), f.proto, MaxSocks-len(s.Socks))
		if err != nil && f.name == "net/tcp" {
			return s, err
		}
		s.Socks = append(s.Socks, socks...)
	}
	if p.owners == nil {
		p.owners, p.procs = map[uint64]int{}, map[int]Proc{}
	}
	unknown := false
	for _, k := range s.Socks {
		if _, ok := p.owners[k.inode]; !ok && k.inode != 0 {
			unknown = true
			break
		}
	}
	if unknown && (p.lastScan.IsZero() || now().Sub(p.lastScan) >= RescanInterval) {
		p.scan(ctx)
		p.lastScan = now()
	}
	s.Procs = map[int]Proc{}
	for i := range s.Socks {
		pid, ok := p.owners[s.Socks[i].inode]
		if !ok {
			continue
		}
		s.Socks[i].PID = pid
		if pr, ok := p.procs[pid]; ok {
			s.Procs[pid] = pr
		}
	}
	if p.partial {
		s.Partial = true
		s.Note = "some processes are not readable without more privileges: their sockets have no process (run as root or with CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH to attribute every socket)"
	}
	return s, nil
}

// scan walks /proc/<pid>/fd to rebuild the inode-to-PID map and the process
// descriptions.
func (p *ProcSource) scan(ctx context.Context) {
	owners := map[uint64]int{}
	procs := map[int]Proc{}
	p.partial = false
	entries, err := os.ReadDir(p.root())
	if err != nil {
		return
	}
	n := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if n++; n > maxPIDs || ctx.Err() != nil {
			break
		}
		fdDir := filepath.Join(p.root(), e.Name(), "fd")
		d, err := os.Open(fdDir) //nolint:gosec // path built from a numeric pid under the proc root
		if err != nil {
			p.partial = true // another user's process
			continue
		}
		names, _ := d.Readdirnames(maxFDsPerPID)
		_ = d.Close()
		has := false
		for _, name := range names {
			target, err := os.Readlink(filepath.Join(fdDir, name))
			if err != nil {
				continue
			}
			rest, ok := strings.CutPrefix(target, "socket:[")
			if !ok {
				continue
			}
			inode, err := strconv.ParseUint(strings.TrimSuffix(rest, "]"), 10, 64)
			if err != nil {
				continue
			}
			// Bounded: a process holding very many sockets cannot grow the
			// map beyond twice the socket table bound.
			if _, have := owners[inode]; !have && len(owners) < 2*MaxSocks {
				owners[inode] = pid
				has = true
			}
		}
		if has && len(procs) < MaxProcs {
			if pr, ok := p.proc(pid); ok {
				procs[pid] = pr
			}
		}
	}
	p.owners, p.procs = owners, procs
}

func (p *ProcSource) proc(pid int) (Proc, bool) {
	dir := filepath.Join(p.root(), strconv.Itoa(pid))
	comm, err := readSmall(filepath.Join(dir, "comm"))
	if err != nil {
		return Proc{}, false
	}
	pr := Proc{Name: hygiene.CleanString(comm, maxNameLen)}
	if pr.Name == "" {
		return Proc{}, false
	}
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		pr.Path = hygiene.CleanString(strings.TrimSuffix(exe, " (deleted)"), maxPathLen)
		if p.Redact != nil {
			pr.Path = p.Redact(pr.Path)
		}
	}
	return pr, true
}

func readSmall(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // fixed names under the proc root
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	return string(b), err
}

// readProcNet parses one /proc/net table.
func readProcNet(path string, proto uint8, room int) ([]Sock, error) {
	f, err := os.Open(path) //nolint:gosec // fixed names under the proc root
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ParseProcNet(io.LimitReader(f, maxProcNetBytes), proto, room), nil
}

var procLineRe = regexp.MustCompile(`^\s*\d+:\s`)

// ParseProcNet parses the text of /proc/net/{tcp,tcp6,udp,udp6}: the
// listening sockets and the established connections, at most room of them.
func ParseProcNet(r io.Reader, proto uint8, room int) []Sock {
	var out []Sock
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxLineScan)
	for sc.Scan() && len(out) < room {
		line := sc.Text()
		if !procLineRe.MatchString(line) {
			continue // header or garbage
		}
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		local, ok1 := parseProcAddr(f[1])
		remote, ok2 := parseProcAddr(f[2])
		state, err := strconv.ParseUint(f[3], 16, 8)
		inode, err2 := strconv.ParseUint(f[9], 10, 64)
		if !ok1 || !ok2 || err != nil || err2 != nil {
			continue
		}
		s := Sock{Proto: proto, Local: local, inode: inode}
		switch {
		case proto == TCP && state == tcpListen:
			s.Listen = true
		case proto == TCP && state == tcpEstablished:
			s.Remote = remote
		case proto == UDP && state == udpClose && remote.Port() == 0:
			if local.Port() == 0 {
				continue
			}
			s.Listen = true
		case proto == UDP && state == tcpEstablished:
			s.Remote = remote
		default:
			continue
		}
		out = append(out, s)
	}
	return out
}

// parseProcAddr decodes "0100007F:1F90" (IPv4) or the 32-digit IPv6 form:
// the kernel prints each 32-bit word of the address in host byte order.
func parseProcAddr(s string) (netip.AddrPort, bool) {
	hexAddr, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(hexAddr)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:i+4], binary.BigEndian.Uint32(raw[i:i+4]))
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}
