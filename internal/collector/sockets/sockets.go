// Package sockets reads the host's own socket table: listening sockets and
// established connections, with the process that owns each one when the
// platform lets an unprivileged process see it. It never opens a socket.
//
// # Sources
//
//   - Linux: /proc/net/{tcp,tcp6,udp,udp6} for the table and the fd links in
//     /proc/<pid>/fd for the owners. netlink sock_diag was considered: it is
//     faster on very large tables, but it does not give owners either (only
//     inodes and uids), so /proc/<pid>/fd is needed anyway, and the text
//     files can be recorded and replayed in tests on any OS. Without root
//     only the collector user's own processes are attributed; the others'
//     connections are still listed, without a process.
//   - Windows: GetExtendedTcpTable / GetExtendedUdpTable (iphlpapi) with the
//     OWNER_PID classes, through system calls (no cgo). Every connection
//     comes with its PID; the image path of another account's process needs
//     the PROCESS_QUERY_LIMITED_INFORMATION right, which a service running
//     as LocalSystem has and an ordinary user often lacks.
//   - macOS: there is no documented, stable kernel interface reachable
//     without cgo (the pcblist sysctl returns private structures), so the
//     table comes from /usr/sbin/lsof in its documented field output
//     (-F). Without root lsof only lists the collector user's own
//     processes: other users' and system daemons' sockets are missing.
//
// # Sampling
//
// A snapshot is a point in time. Connections that open and close between
// two snapshots are never seen, and no source gives byte counts without
// privileges or cgo, so edges built from snapshots mean "seen at least
// once" and carry no volume.
package sockets

import (
	"context"
	"net/netip"
	"slices"
)

// Protocols.
const (
	TCP uint8 = 6
	UDP uint8 = 17
)

// Sock is one socket of the host.
type Sock struct {
	Proto  uint8
	Local  netip.AddrPort
	Remote netip.AddrPort // invalid for listening and unconnected sockets
	Listen bool           // TCP LISTEN, or UDP bound and not connected
	PID    int            // 0 when unknown
	inode  uint64         // Linux only
}

// Established reports whether the socket is a connection with a peer.
func (s Sock) Established() bool { return !s.Listen && s.Remote.IsValid() && s.Remote.Port() != 0 }

// Proc is what is reported about a process: its short name and its
// executable path, never its arguments, environment or owner.
type Proc struct {
	Name string
	Path string
}

// Snapshot is the socket table at one time.
type Snapshot struct {
	Socks []Sock
	Procs map[int]Proc
	// Partial says some owners could not be seen (missing privileges);
	// Note says which.
	Partial bool
	Note    string
}

// Source produces snapshots.
type Source interface {
	Snapshot(ctx context.Context) (Snapshot, error)
}

// Bounds.
const (
	MaxSocks    = 65536
	MaxProcs    = 16384
	maxNameLen  = 255
	maxPathLen  = 1024
	maxLineScan = 64 << 10
)

// Direction decides, for an established socket, whether this host accepted
// it: its local port is a listening port on the same address (or on the
// wildcard address) for the same protocol.
type Direction struct {
	listen map[listenKey]int // owner PID of the listener
}

type listenKey struct {
	proto uint8
	addr  netip.Addr // unspecified for a wildcard listener
	port  uint16
}

// NewDirection indexes the listening sockets of a snapshot.
func NewDirection(s Snapshot) *Direction {
	d := &Direction{listen: map[listenKey]int{}}
	for _, k := range s.Socks {
		if !k.Listen {
			continue
		}
		a := k.Local.Addr().Unmap()
		if a.IsUnspecified() {
			a = netip.Addr{}
		}
		d.listen[listenKey{k.Proto, a, k.Local.Port()}] = k.PID
	}
	return d
}

// Inbound reports whether the established socket was accepted by this host,
// and the PID of the listener when known.
func (d *Direction) Inbound(s Sock) (bool, int) {
	a := s.Local.Addr().Unmap()
	if pid, ok := d.listen[listenKey{s.Proto, a, s.Local.Port()}]; ok {
		return true, pid
	}
	if pid, ok := d.listen[listenKey{s.Proto, netip.Addr{}, s.Local.Port()}]; ok {
		return true, pid
	}
	return false, 0
}

// Listeners returns the listening sockets, sorted.
func (s Snapshot) Listeners() []Sock {
	var out []Sock
	for _, k := range s.Socks {
		if k.Listen {
			out = append(out, k)
		}
	}
	slices.SortFunc(out, func(a, b Sock) int {
		if a.Proto != b.Proto {
			return int(a.Proto) - int(b.Proto)
		}
		if a.Local.Port() != b.Local.Port() {
			return int(a.Local.Port()) - int(b.Local.Port())
		}
		return a.Local.Addr().Compare(b.Local.Addr())
	})
	return out
}
