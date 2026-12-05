package sockets

import (
	"bufio"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"scanit.local/scanit/internal/collector/hygiene"
)

// LsofArgs is the argument vector given to lsof (macOS): no name or port
// resolution, Internet TCP and UDP sockets only, the full command name, and
// the documented field output (lsof(8), OUTPUT FOR OTHER PROGRAMS): one
// field per line, each prefixed by its letter.
var LsofArgs = []string{"-nP", "-w", "+c", "0", "-iTCP", "-iUDP", "-FpcfPnT"}

// ParseLsof reads lsof field output:
//
//	p<pid>  c<command>  f<fd>  P<TCP|UDP>  n<local>[-><remote>]  TST=<state>
//
// A p line starts a process; an f line starts one of its files.
func ParseLsof(r io.Reader) Snapshot {
	s := Snapshot{Procs: map[int]Proc{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxLineScan)
	pid := 0
	var cur *Sock
	var state string
	flush := func() {
		if cur == nil {
			return
		}
		switch {
		case cur.Proto == TCP && state == "LISTEN":
			cur.Listen = true
		case cur.Proto == TCP && state == "ESTABLISHED" && cur.Remote.IsValid():
		case cur.Proto == UDP && !cur.Remote.IsValid() && cur.Local.Port() != 0:
			cur.Listen = true
		case cur.Proto == UDP && cur.Remote.IsValid():
		default:
			cur = nil
		}
		if cur != nil && cur.Local.IsValid() && len(s.Socks) < MaxSocks {
			s.Socks = append(s.Socks, *cur)
		}
		cur, state = nil, ""
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		v := line[1:]
		switch line[0] {
		case 'p':
			flush()
			pid, _ = strconv.Atoi(v)
			if pid < 0 {
				pid = 0
			}
		case 'c':
			if pid > 0 && len(s.Procs) < MaxProcs {
				if name := hygiene.CleanString(v, maxNameLen); name != "" {
					s.Procs[pid] = Proc{Name: name}
				}
			}
		case 'f':
			flush()
			cur = &Sock{PID: pid}
		case 'P':
			if cur != nil {
				switch v {
				case "TCP":
					cur.Proto = TCP
				case "UDP":
					cur.Proto = UDP
				}
			}
		case 'n':
			if cur != nil {
				local, remote, _ := strings.Cut(v, "->")
				cur.Local, _ = lsofAddr(local)
				if remote != "" {
					cur.Remote, _ = lsofAddr(remote)
				}
			}
		case 'T':
			if st, ok := strings.CutPrefix(v, "ST="); ok {
				state = st
			}
		}
	}
	flush()
	return s
}

// lsofAddr parses "10.0.0.5:22", "[::1]:631", "*:5353" (wildcard).
func lsofAddr(s string) (netip.AddrPort, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return netip.AddrPort{}, false
	}
	host, port := s[:i], s[i+1:]
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	var a netip.Addr
	if host == "*" {
		a = netip.IPv4Unspecified()
	} else {
		if z := strings.IndexByte(host, '%'); z >= 0 {
			host = host[:z]
		}
		if a, err = netip.ParseAddr(host); err != nil {
			return netip.AddrPort{}, false
		}
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(p)), true
}
