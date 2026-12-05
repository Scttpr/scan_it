//go:build windows

package sockets

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"scanit.local/scanit/internal/collector/hygiene"
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	afInet               = 2
	afInet6              = 23
	tcpTableOwnerPIDAll  = 5
	udpTableOwnerPID     = 1
	errInsufficientBufer = 122
	maxTableBytes        = 64 << 20
)

// table calls GetExtendedTcpTable or GetExtendedUdpTable, growing the
// buffer as the API asks.
func table(proc *windows.LazyProc, af, class uint32) ([]byte, error) {
	size := uint32(64 << 10)
	for range 8 {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(class), 0) //nolint:gosec // G103: the documented iphlpapi call; buf and size outlive it
		switch r {
		case 0:
			return buf[:min(int(size), len(buf))], nil
		case errInsufficientBufer:
			if size > maxTableBytes {
				return nil, errors.New("sockets: socket table larger than allowed")
			}
			size += 16 << 10 // the table may grow between the two calls
			continue
		default:
			return nil, fmt.Errorf("sockets: %s: %w", proc.Name, syscall.Errno(r))
		}
	}
	return nil, errors.New("sockets: socket table kept growing")
}

// NewSource returns the system's socket table source.
func NewSource(redact func(string) string) Source { return &winSource{redact: redact} }

type winSource struct {
	redact func(string) string
}

func (w *winSource) Snapshot(ctx context.Context) (Snapshot, error) {
	var s Snapshot
	for _, t := range []struct {
		proc  *windows.LazyProc
		af    uint32
		class uint32
		parse func([]byte) ([]Sock, error)
	}{
		{procGetExtendedTCPTable, afInet, tcpTableOwnerPIDAll, ParseWinTCP4},
		{procGetExtendedTCPTable, afInet6, tcpTableOwnerPIDAll, ParseWinTCP6},
		{procGetExtendedUDPTable, afInet, udpTableOwnerPID, ParseWinUDP4},
		{procGetExtendedUDPTable, afInet6, udpTableOwnerPID, ParseWinUDP6},
	} {
		b, err := table(t.proc, t.af, t.class)
		if err != nil {
			if t.af == afInet && t.class == tcpTableOwnerPIDAll {
				return s, err
			}
			continue
		}
		socks, err := t.parse(b)
		if err == nil {
			s.Socks = append(s.Socks, socks[:min(len(socks), MaxSocks-len(s.Socks))]...)
		}
	}
	s.Procs = map[int]Proc{}
	for _, k := range s.Socks {
		if k.PID <= 4 || len(s.Procs) >= MaxProcs { // 0 idle, 4 System
			continue
		}
		if _, done := s.Procs[k.PID]; done {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		if pr, ok := w.proc(k.PID); ok {
			s.Procs[k.PID] = pr
		} else {
			s.Partial = true
		}
	}
	if s.Partial {
		s.Note = "the image path of some processes needs PROCESS_QUERY_LIMITED_INFORMATION (run the agent as a service under LocalSystem)"
	}
	return s, nil
}

func (w *winSource) proc(pid int) (Proc, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid)) //nolint:gosec // G115: PIDs are 32-bit on Windows
	if err != nil {
		return Proc{}, false
	}
	defer func() { _ = windows.CloseHandle(h) }()
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf)) //nolint:gosec // G115: MAX_LONG_PATH (32767) fits
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return Proc{}, false
	}
	path := hygiene.CleanString(windows.UTF16ToString(buf[:n]), maxPathLen)
	pr := Proc{Name: hygiene.CleanString(filepath.Base(path), maxNameLen), Path: path}
	if w.redact != nil {
		pr.Path = w.redact(pr.Path)
	}
	return pr, pr.Name != ""
}
