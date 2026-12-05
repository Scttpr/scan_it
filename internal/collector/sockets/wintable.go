package sockets

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Windows MIB_TCP_STATE values.
const (
	winTCPListen      = 2
	winTCPEstablished = 5
)

// Row sizes of the OWNER_PID tables (iphlpapi, documented structures):
//
//	MIB_TCPROW_OWNER_PID   state, localAddr, localPort, remoteAddr, remotePort, pid      6 x DWORD = 24
//	MIB_TCP6ROW_OWNER_PID  localAddr[16], localScope, localPort, remoteAddr[16],
//	                       remoteScope, remotePort, state, pid                          56
//	MIB_UDPROW_OWNER_PID   localAddr, localPort, pid                                     12
//	MIB_UDP6ROW_OWNER_PID  localAddr[16], localScope, localPort, pid                     28
//
// Each table starts with a DWORD row count. Addresses are in network byte
// order; a port is a DWORD whose first two bytes are the port in network
// byte order; the other DWORDs are little-endian (all Windows targets).
const (
	tcp4Row = 24
	tcp6Row = 56
	udp4Row = 12
	udp6Row = 28
)

var errWinTable = errors.New("sockets: malformed Windows socket table")

func winPort(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return uint16(b[0])<<8 | uint16(b[1])
}

func rows(b []byte, size int) (int, error) {
	if len(b) < 4 {
		return 0, errWinTable
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n < 0 || n > MaxSocks || 4+n*size > len(b) {
		return 0, errWinTable
	}
	return n, nil
}

// ParseWinTCP4 parses a MIB_TCPTABLE_OWNER_PID.
func ParseWinTCP4(b []byte) ([]Sock, error) {
	n, err := rows(b, tcp4Row)
	if err != nil {
		return nil, err
	}
	out := make([]Sock, 0, n)
	for i := 0; i < n; i++ {
		off := 4 + i*tcp4Row
		r := b[off : off+tcp4Row : off+tcp4Row]
		state := binary.LittleEndian.Uint32(r[0:])
		local := netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[4:8])), winPort(r[8:]))
		remote := netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[12:16])), winPort(r[16:]))
		pid := int(binary.LittleEndian.Uint32(r[20:]))
		switch state {
		case winTCPListen:
			out = append(out, Sock{Proto: TCP, Local: local, Listen: true, PID: pid})
		case winTCPEstablished:
			out = append(out, Sock{Proto: TCP, Local: local, Remote: remote, PID: pid})
		}
	}
	return out, nil
}

// ParseWinTCP6 parses a MIB_TCP6TABLE_OWNER_PID.
func ParseWinTCP6(b []byte) ([]Sock, error) {
	n, err := rows(b, tcp6Row)
	if err != nil {
		return nil, err
	}
	out := make([]Sock, 0, n)
	for i := 0; i < n; i++ {
		off := 4 + i*tcp6Row
		r := b[off : off+tcp6Row : off+tcp6Row]
		local := netip.AddrPortFrom(netip.AddrFrom16([16]byte(r[0:16])).Unmap(), winPort(r[20:])) //nolint:gosec // G602: r has exactly udp6Row (28) bytes
		remote := netip.AddrPortFrom(netip.AddrFrom16([16]byte(r[24:40])).Unmap(), winPort(r[44:]))
		state := binary.LittleEndian.Uint32(r[48:])
		pid := int(binary.LittleEndian.Uint32(r[52:]))
		switch state {
		case winTCPListen:
			out = append(out, Sock{Proto: TCP, Local: local, Listen: true, PID: pid})
		case winTCPEstablished:
			out = append(out, Sock{Proto: TCP, Local: local, Remote: remote, PID: pid})
		}
	}
	return out, nil
}

// ParseWinUDP4 parses a MIB_UDPTABLE_OWNER_PID: bound UDP sockets, which
// Windows reports without a peer.
func ParseWinUDP4(b []byte) ([]Sock, error) {
	n, err := rows(b, udp4Row)
	if err != nil {
		return nil, err
	}
	out := make([]Sock, 0, n)
	for i := 0; i < n; i++ {
		off := 4 + i*udp4Row
		r := b[off : off+udp4Row : off+udp4Row]
		local := netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[0:4])), winPort(r[4:]))
		if local.Port() != 0 {
			out = append(out, Sock{Proto: UDP, Local: local, Listen: true, PID: int(binary.LittleEndian.Uint32(r[8:]))})
		}
	}
	return out, nil
}

// ParseWinUDP6 parses a MIB_UDP6TABLE_OWNER_PID.
func ParseWinUDP6(b []byte) ([]Sock, error) {
	n, err := rows(b, udp6Row)
	if err != nil {
		return nil, err
	}
	out := make([]Sock, 0, n)
	for i := 0; i < n; i++ {
		off := 4 + i*udp6Row
		r := b[off : off+udp6Row : off+udp6Row]
		local := netip.AddrPortFrom(netip.AddrFrom16([16]byte(r[0:16])).Unmap(), winPort(r[20:])) //nolint:gosec // G602: r has exactly udp6Row (28) bytes
		if local.Port() != 0 {
			out = append(out, Sock{Proto: UDP, Local: local, Listen: true, PID: int(binary.LittleEndian.Uint32(r[24:]))}) //nolint:gosec // G602: r has exactly udp6Row (28) bytes
		}
	}
	return out, nil
}
