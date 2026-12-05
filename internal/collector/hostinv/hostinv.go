// Package hostinv is a first, minimal host inventory: what the machine the
// collector runs on is, which interfaces and addresses it has, and which
// sockets are listening with the process that owns them. It reads /proc,
// /sys and /etc only; it sends nothing on the network.
//
// Privacy: process command lines and environments are never read. Account
// names are only attached when the policy in force enables them.
package hostinv

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
)

const (
	confAgent       = 95
	maxSmallFile    = 64 << 10
	maxProcNetBytes = 16 << 20
	maxPIDs         = 65536
	maxFDsPerPID    = 16384
	maxSockets      = 4096
	agentIDContext  = "scanit-agent-id-v1"
)

// Interface is one network interface as the OS reports it.
type Interface struct {
	Name  string
	MAC   string
	Addrs []string // CIDR form
	Up    bool
	Loop  bool
}

// Config configures the adapter. The roots exist so that tests can point the
// adapter at a recorded tree.
type Config struct {
	ProcRoot string // default /proc
	SysRoot  string // default /sys
	EtcRoot  string // default /etc
	VarRoot  string // default /var (dpkg status)
	LibRoot  string // default /lib (apk database)
	// RPMPath is the absolute path of rpm, queried with a fixed argument
	// vector when it exists. Default /usr/bin/rpm on a real system root;
	// empty (no exec) when the roots point at a recorded tree.
	RPMPath string
	// EmitAgentID adds the agent_id identifier. The server only accepts it
	// from collectors enrolled with the agent mode, so it is off unless that
	// mode is declared.
	EmitAgentID bool
	// AgentIDFile, when set, is read when the platform has no machine
	// identity (a container has no /etc/machine-id): its content is hashed
	// like a machine id.
	AgentIDFile string
	// GOOS overrides runtime.GOOS (tests).
	GOOS string
	// Hostname and Interfaces default to the os and net packages.
	Hostname   func() (string, error)
	Interfaces func() ([]Interface, error)
	Now        func() time.Time
}

// Adapter implements adapter.Adapter for JOB_KIND_HOST_INVENTORY.
type Adapter struct {
	cfg Config
}

// New returns a host inventory adapter.
func New(cfg Config) *Adapter {
	systemRoot := cfg.EtcRoot == "" && cfg.SysRoot == "" && cfg.ProcRoot == ""
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = "/proc"
	}
	if cfg.SysRoot == "" {
		cfg.SysRoot = "/sys"
	}
	if cfg.EtcRoot == "" {
		cfg.EtcRoot = "/etc"
	}
	if cfg.VarRoot == "" {
		cfg.VarRoot = "/var"
	}
	if cfg.LibRoot == "" {
		cfg.LibRoot = "/lib"
	}
	if cfg.RPMPath == "" && systemRoot {
		cfg.RPMPath = "/usr/bin/rpm"
	}
	if cfg.GOOS == "" {
		cfg.GOOS = runtime.GOOS
	}
	if cfg.Hostname == nil {
		cfg.Hostname = os.Hostname
	}
	if cfg.Interfaces == nil {
		cfg.Interfaces = systemInterfaces
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Adapter{cfg: cfg}
}

// Name implements adapter.Adapter.
func (*Adapter) Name() string { return "host-inventory" }

// JobKinds implements adapter.Adapter.
func (*Adapter) JobKinds() []scanitv1.JobKind {
	return []scanitv1.JobKind{scanitv1.JobKind_JOB_KIND_HOST_INVENTORY}
}

// FileTypes implements adapter.Adapter. There is no file form of a host
// inventory yet.
func (*Adapter) FileTypes() []string { return nil }

// Import implements adapter.Adapter.
func (*Adapter) Import(context.Context, *adapter.FileInput, adapter.Sink) error {
	return fmt.Errorf("host inventory from a file: %w", adapter.ErrNotSupported)
}

// Run implements adapter.Adapter.
func (a *Adapter) Run(ctx context.Context, req *adapter.JobRequest, sink adapter.Sink) error {
	usernames := req != nil && req.Policy != nil && req.Policy.CollectUsernames
	log := adapter.Logger(nil)
	if req != nil {
		log = adapter.Logger(req.Log)
	}
	dev, notes, err := a.Collect(ctx, usernames)
	if err != nil {
		return err
	}
	log.Info("host inventory collected", "interfaces", len(dev.GetInterfaces()),
		"listening_sockets", len(dev.GetServices()), "processes", len(dev.GetProcesses()), "software", len(dev.GetSoftware()), "usernames", usernames)
	for _, n := range notes {
		log.Warn("host inventory: partial", "note", n)
	}
	return sink.Emit(ctx, &scanitv1.Observation{
		Source:     scanitv1.Source_SOURCE_AGENT,
		ObservedAt: timestamppb.New(a.cfg.Now()),
		Kind:       &scanitv1.Observation_Device{Device: dev},
	})
}

func (a *Adapter) readSmall(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // fixed paths under the configured roots
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSmallFile))
	return string(b), err
}

func (a *Adapter) collect(ctx context.Context, usernames bool, notes *[]string) (*scanitv1.DeviceSighting, error) {
	dev := &scanitv1.DeviceSighting{}

	// Identity. The raw machine-id is confidential by convention
	// (machine-id(5)); an application-specific keyed hash of it is sent.
	if a.cfg.EmitAgentID {
		raw, _ := a.readSmall(filepath.Join(a.cfg.EtcRoot, "machine-id"))
		if id, ok := a.agentID(strings.TrimSpace(raw), "/etc/machine-id", notes); ok {
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID, Value: id})
		}
	}
	if h, err := a.cfg.Hostname(); err == nil {
		if name, ok := hygiene.CanonHostname(h); ok {
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: hygiene.HostnameKind(name), Value: name})
		}
	}

	add := func(key, value string) {
		if value = hygiene.CleanString(value, hygiene.MaxAttrValue); value != "" {
			dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: key, Value: value, Confidence: confAgent})
		}
	}
	add("os_family", "Linux")
	var rel map[string]string
	if raw, err := a.readSmall(filepath.Join(a.cfg.EtcRoot, "os-release")); err == nil {
		rel = parseOSRelease(raw)
		add("os_name", firstNonEmpty(rel["PRETTY_NAME"], rel["NAME"]))
		add("os_distribution", rel["ID"])
		add("os_version", firstNonEmpty(rel["VERSION_ID"], rel["VERSION"], rel["BUILD_ID"]))
	}
	if raw, err := a.readSmall(filepath.Join(a.cfg.ProcRoot, "sys/kernel/osrelease")); err == nil {
		add("kernel_version", strings.TrimSpace(raw))
	}
	add("architecture", runtime.GOARCH)
	a.hardware(dev, add, notes)
	dev.Software = a.linuxSoftware(ctx, rel["ID"], notes)

	// Interfaces.
	ifaces, err := a.cfg.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("host inventory: interfaces: %w", err)
	}
	for _, in := range ifaces {
		if in.Loop {
			continue
		}
		s := &scanitv1.InterfaceSighting{Name: in.Name, Up: in.Up, Ips: in.Addrs}
		if mac, ok := hygiene.CanonMAC(in.MAC); ok {
			s.Mac = mac
		}
		if raw, err := a.readSmall(filepath.Join(a.cfg.SysRoot, "class/net", filepath.Base(in.Name), "speed")); err == nil {
			if mbps, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && mbps > 0 && mbps < 1e7 {
				s.SpeedBps = uint64(mbps) * 1_000_000
			}
		}
		dev.Interfaces = append(dev.Interfaces, s)
		// Only hardware interfaces contribute identifiers: bridge, veth and
		// tunnel addresses repeat across hosts (docker0 is 172.17.0.1
		// everywhere) and would merge unrelated machines.
		if !a.physical(in.Name) {
			continue
		}
		if s.Mac != "" {
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: s.Mac})
		}
		for _, cidr := range in.Addrs {
			addr, _, _ := strings.Cut(cidr, "/")
			if a, ok := hygiene.ParseAddr(addr); ok && hygiene.Usable(a) && !a.IsLinkLocalUnicast() {
				dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: a.String()})
			}
		}
	}
	if len(dev.Identifiers) == 0 {
		return nil, errors.New("host inventory: nothing identifies this host (no machine-id, host name or hardware interface)")
	}

	// Listening sockets and their owners.
	socks := a.listeningSockets()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	owners := a.socketOwners(ctx, socks)
	type procKey struct {
		pid int
	}
	procs := map[procKey]*scanitv1.ProcessSighting{}
	var procOrder []procKey
	for _, s := range socks {
		// A socket bound to loopback is not a service of the device as seen
		// from the network; it is still listed with its process below.
		if !s.addr.IsLoopback() {
			svc := &scanitv1.ServiceSighting{Transport: s.transport, Port: uint32(s.port)}
			if !s.addr.IsUnspecified() {
				svc.Ip = s.addr.String()
			}
			dev.Services = append(dev.Services, svc)
		}
		pid, ok := owners[s.inode]
		if !ok {
			continue
		}
		k := procKey{pid}
		p, ok := procs[k]
		if !ok {
			info := a.process(pid, usernames)
			if info == nil {
				continue
			}
			p = info
			procs[k] = p
			procOrder = append(procOrder, k)
		}
		if len(p.Listening) < hygiene.MaxListening {
			p.Listening = append(p.Listening, &scanitv1.ListeningSocket{Ip: s.addr.String(), Transport: s.transport, Port: uint32(s.port)})
		}
	}
	sort.Slice(procOrder, func(i, j int) bool { return procOrder[i].pid < procOrder[j].pid })
	for _, k := range procOrder {
		dev.Processes = append(dev.Processes, procs[k])
	}
	return dev, nil
}

// AgentID derives the identifier sent to the server from the machine id, in
// the manner of sd_id128_get_machine_app_specific: a keyed hash that is
// stable for this host and this application but does not reveal the
// machine id itself.
func AgentID(machineID string) string {
	mac := hmac.New(sha256.New, []byte(strings.ToLower(strings.TrimSpace(machineID))))
	mac.Write([]byte(agentIDContext))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func parseOSRelease(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

// physical reports whether an interface is backed by a device, using sysfs
// when available and the interface name otherwise.
func (a *Adapter) physical(name string) bool {
	base := filepath.Join(a.cfg.SysRoot, "class/net", filepath.Base(name))
	if _, err := os.Stat(base); err == nil {
		_, err := os.Stat(filepath.Join(base, "device"))
		return err == nil
	}
	for _, prefix := range []string{"lo", "docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "tun", "tap", "wg", "tailscale", "zt", "vnet", "dummy", "bond", "kube"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

func systemInterfaces() ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(ifs))
	for _, in := range ifs {
		i := Interface{
			Name: in.Name,
			MAC:  in.HardwareAddr.String(),
			Up:   in.Flags&net.FlagUp != 0,
			Loop: in.Flags&net.FlagLoopback != 0,
		}
		if addrs, err := in.Addrs(); err == nil {
			for _, ad := range addrs {
				if p, err := netip.ParsePrefix(ad.String()); err == nil {
					i.Addrs = append(i.Addrs, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).String())
				}
			}
		}
		out = append(out, i)
	}
	return out, nil
}

type socket struct {
	addr      netip.Addr
	port      uint16
	transport scanitv1.Transport
	inode     uint64
}

// listeningSockets reads /proc/net/{tcp,tcp6,udp,udp6}: TCP sockets in
// LISTEN state and UDP sockets that are bound but not connected.
func (a *Adapter) listeningSockets() []socket {
	var out []socket
	seen := map[string]struct{}{}
	for _, f := range []struct {
		name      string
		transport scanitv1.Transport
		state     string
	}{
		{"net/tcp", scanitv1.Transport_TRANSPORT_TCP, "0A"},
		{"net/tcp6", scanitv1.Transport_TRANSPORT_TCP, "0A"},
		{"net/udp", scanitv1.Transport_TRANSPORT_UDP, "07"},
		{"net/udp6", scanitv1.Transport_TRANSPORT_UDP, "07"},
	} {
		file, err := os.Open(filepath.Join(a.cfg.ProcRoot, f.name)) //nolint:gosec // fixed names under the proc root
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(io.LimitReader(file, maxProcNetBytes))
		sc.Buffer(make([]byte, 0, 4096), 64<<10)
		first := true
		for sc.Scan() {
			if first { // header
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 || !strings.EqualFold(fields[3], f.state) {
				continue
			}
			addr, port, ok := parseProcAddr(fields[1])
			if !ok || port == 0 {
				continue
			}
			inode, _ := strconv.ParseUint(fields[9], 10, 64)
			key := f.transport.String() + addr.String() + ":" + strconv.Itoa(int(port))
			if _, dup := seen[key]; dup {
				continue // SO_REUSEPORT workers
			}
			seen[key] = struct{}{}
			out = append(out, socket{addr: addr, port: port, transport: f.transport, inode: inode})
			if len(out) >= maxSockets {
				break
			}
		}
		_ = file.Close()
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].transport != out[j].transport {
			return out[i].transport < out[j].transport
		}
		if out[i].port != out[j].port {
			return out[i].port < out[j].port
		}
		return out[i].addr.Compare(out[j].addr) < 0
	})
	return out
}

// parseProcAddr decodes "0100007F:1F90" (IPv4) or the 32-digit IPv6 form.
// The kernel prints each 32-bit word of the address in host byte order.
func parseProcAddr(s string) (netip.Addr, uint16, bool) {
	hexAddr, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(hexAddr)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < len(raw); i += 4 {
		word := binary.BigEndian.Uint32(raw[i : i+4])
		binary.NativeEndian.PutUint32(raw[i:i+4], word)
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.Addr{}, 0, false
	}
	return addr.Unmap(), uint16(port), true
}

// socketOwners maps socket inodes to the lowest PID holding them, by reading
// the fd links of every process the collector is allowed to inspect.
func (a *Adapter) socketOwners(ctx context.Context, socks []socket) map[uint64]int {
	want := map[uint64]struct{}{}
	for _, s := range socks {
		if s.inode != 0 {
			want[s.inode] = struct{}{}
		}
	}
	owners := map[uint64]int{}
	if len(want) == 0 {
		return owners
	}
	entries, err := os.ReadDir(a.cfg.ProcRoot)
	if err != nil {
		return owners
	}
	pids := make([]int, 0, len(entries))
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)
	if len(pids) > maxPIDs {
		pids = pids[:maxPIDs]
	}
	for _, pid := range pids {
		if ctx.Err() != nil || len(owners) == len(want) {
			break
		}
		fdDir := filepath.Join(a.cfg.ProcRoot, strconv.Itoa(pid), "fd")
		d, err := os.Open(fdDir) //nolint:gosec // path built from a numeric pid
		if err != nil {
			continue // not ours to look at
		}
		names, _ := d.Readdirnames(maxFDsPerPID)
		_ = d.Close()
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
			if _, wanted := want[inode]; !wanted {
				continue
			}
			if _, have := owners[inode]; !have {
				owners[inode] = pid
			}
		}
	}
	return owners
}

// process describes one process: its short name and executable path, never
// its arguments or environment.
func (a *Adapter) process(pid int, usernames bool) *scanitv1.ProcessSighting {
	dir := filepath.Join(a.cfg.ProcRoot, strconv.Itoa(pid))
	comm, err := a.readSmall(filepath.Join(dir, "comm"))
	if err != nil {
		return nil
	}
	p := &scanitv1.ProcessSighting{Name: hygiene.CleanString(comm, hygiene.MaxName)}
	if p.Name == "" {
		return nil
	}
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		p.Path = hygiene.CleanString(strings.TrimSuffix(exe, " (deleted)"), hygiene.MaxAttrValue)
		if !usernames {
			// A path under a home directory names its owner.
			p.Path = RedactProfile(p.Path)
		}
	}
	if usernames {
		if status, err := a.readSmall(filepath.Join(dir, "status")); err == nil {
			if uid, ok := statusUID(status); ok {
				p.User = a.username(uid)
			}
		}
	}
	return p
}

func statusUID(status string) (string, bool) {
	for _, line := range strings.Split(status, "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			f := strings.Fields(rest)
			if len(f) >= 2 {
				return f[1], true // effective uid
			}
		}
	}
	return "", false
}

// username resolves a uid with the local passwd file; a uid with no entry is
// reported as its number.
func (a *Adapter) username(uid string) string {
	f, err := os.Open(filepath.Join(a.cfg.EtcRoot, "passwd")) //nolint:gosec // fixed name under the etc root
	if err != nil {
		return uid
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return uid
	}
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		parts := strings.SplitN(string(line), ":", 4)
		if len(parts) >= 3 && parts[2] == uid {
			return hygiene.CleanString(parts[0], hygiene.MaxName)
		}
	}
	return uid
}

// ProfilePlaceholder replaces the account name in a path.
const ProfilePlaceholder = "<user>"

var (
	unixProfileRe    = regexp.MustCompile(`^/(home|Users|var/home|export/home)/[^/]+`)
	windowsProfileRe = regexp.MustCompile(`(?i)^([a-z]:[\\/](?:Users|Documents and Settings)[\\/])[^\\/]+`)
)

// RedactProfile replaces the profile segment of a path (/home/<name>/...,
// /Users/<name>/..., C:\Users\<name>\...) with a fixed placeholder, so that
// a process path does not reveal an account name when user names are not
// collected.
func RedactProfile(path string) string {
	if m := unixProfileRe.FindStringSubmatchIndex(path); m != nil {
		return "/" + path[m[2]:m[3]] + "/" + ProfilePlaceholder + path[m[1]:]
	}
	if m := windowsProfileRe.FindStringSubmatchIndex(path); m != nil {
		return path[m[2]:m[3]] + ProfilePlaceholder + path[m[1]:]
	}
	return path
}
