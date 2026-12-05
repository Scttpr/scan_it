// Package flow receives flow export (NetFlow v5, NetFlow v9, IPFIX and
// sFlow v5), and aggregates it into conversation sightings: "A talked to B
// on this service during this minute".
//
// # Why the decoders are written here
//
// The collector needs a dozen fields out of each record: addresses, ports,
// protocol, TCP flags, byte and packet counts, MAC addresses and the
// sampling rate. Decoding just those takes about a thousand lines of
// standard-library Go, with template caches whose bounds are under our
// control and every decoder fuzzed. The alternative, the decoders of
// goflow2, is a well-maintained library, but its module pulls a message
// bus client, a metrics library and their dependencies into go.mod (to be
// reviewed and tracked for vulnerabilities even when not linked), decodes
// every field into generic structures that are then converted again, and
// leaves cache bounds to the caller. For a tool that sits on OT networks
// the smaller audit surface wins.
//
// # Trust
//
// UDP source addresses can be forged. The receiver only accepts datagrams
// from an allow-list of exporter addresses, but that is a filter against
// accidents, not authentication: the listener belongs on a management
// network where only the exporters can reach it.
//
// # Privacy
//
// No payload is read. sFlow carries the first bytes of sampled packets; the
// decoder reads the Ethernet, VLAN, IP and TCP/UDP/ICMP headers and stops.
// Nothing but aggregated buckets ever leaves this package, and nothing is
// written to disk except those buckets in the collector's spool.
package flow

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// IP protocol numbers used here.
const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// Exported protocol numbers for other observers.
const (
	ProtoTCP uint8 = protoTCP
	ProtoUDP uint8 = protoUDP
)

// TCP flag bits.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

// Record is one unidirectional flow record, already scaled by the sampling
// rate, reduced to what aggregation needs.
type Record struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Proto            uint8
	// TCPFlags is valid when HasFlags is set. PerPacket says the flags are
	// those of a single packet (sFlow) rather than the OR of a whole flow
	// (NetFlow, IPFIX): only then does SYN+ACK identify the responder.
	TCPFlags  uint8
	HasFlags  bool
	PerPacket bool
	// ICMPType and ICMPCode are valid for ICMP when HasICMP is set.
	ICMPType, ICMPCode uint8
	HasICMP            bool

	Bytes, Packets uint64

	SrcMAC, DstMAC [6]byte
	HasMAC         bool

	// End is when the flow was last seen according to the exporter; zero
	// when unknown.
	End time.Time

	// Sampled says Bytes and Packets were scaled up from sampled packets.
	Sampled bool
	// Exporter is the address the record came from (live reception); it
	// selects the exporter's own local subnets when those are configured.
	Exporter netip.Addr

	// The fields below are set by observers that see whole connections
	// (the passive sensor), never by flow export decoders.

	// Oriented says Src is known to be the initiator (a real connection
	// tracker saw the handshake), so the port heuristics are skipped.
	Oriented bool
	// RevBytes and RevPackets count the responder-to-initiator direction
	// of a bidirectional record; Bytes and Packets are then the other way.
	RevBytes, RevPackets uint64
	// AppProto is the application protocol. AppDecoded says it was decoded
	// from the traffic rather than guessed from the port.
	AppProto   string
	AppDecoded bool
	// Domain is the responder's name learnt from DNS or TLS, when the
	// collection of domains is enabled.
	Domain string
	// SrcProcess and DstProcess name the process at either end when the
	// observer is on that host (host agent).
	SrcProcess, DstProcess string
	// WritesObserved says a writing request of an industrial protocol was
	// seen from source to destination.
	WritesObserved bool
	// RemoteTool and RemoteAccount describe third-party access (access logs,
	// remote-access tool detection); ClassHint is set with them.
	RemoteTool, RemoteAccount string
	ClassHint                 scanitv1.FlowClass
	// RemoteEvidence says how RemoteTool was established.
	RemoteEvidence scanitv1.RemoteAccessEvidence
	// PresenceOnly says the record only shows the connection existed (a
	// socket table sample): no volumes exist, not even estimated ones.
	PresenceOnly bool
	// Continuation says the record continues a connection already counted
	// (an interim report of a long connection): it adds bytes and packets
	// but not a flow.
	Continuation bool
}

// Errors returned by the decoders. A decoder returns the records it could
// read together with the error that stopped it.
var (
	ErrTruncated   = errors.New("flow: truncated datagram")
	ErrUnsupported = errors.New("flow: unsupported format or version")
	ErrMalformed   = errors.New("flow: malformed datagram")
)

// Format names a flow export format.
type Format int

// Formats recognised by Detect.
const (
	FormatUnknown Format = iota
	FormatNetFlow5
	FormatNetFlow9
	FormatIPFIX
	FormatSFlow5
)

func (f Format) String() string {
	switch f {
	case FormatNetFlow5:
		return "netflow5"
	case FormatNetFlow9:
		return "netflow9"
	case FormatIPFIX:
		return "ipfix"
	case FormatSFlow5:
		return "sflow5"
	}
	return "unknown"
}

// Detect tells the formats apart by their first bytes: NetFlow and IPFIX
// start with a 16-bit version (5, 9 or 10), sFlow with a 32-bit version 5.
func Detect(b []byte) Format {
	if len(b) < 4 {
		return FormatUnknown
	}
	switch binary.BigEndian.Uint16(b) {
	case 5:
		return FormatNetFlow5
	case 9:
		return FormatNetFlow9
	case 10:
		return FormatIPFIX
	case 0:
		if binary.BigEndian.Uint16(b[2:]) == 5 {
			return FormatSFlow5
		}
	}
	return FormatUnknown
}

func addr4(b []byte) netip.Addr {
	return netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]})
}

func addr16(b []byte) netip.Addr {
	var a [16]byte
	copy(a[:], b)
	return netip.AddrFrom16(a).Unmap()
}

// satMul multiplies without wrapping.
func satMul(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > ^uint64(0)/b {
		return ^uint64(0)
	}
	return a * b
}

// beUint reads a big-endian unsigned integer of 1 to 8 bytes.
func beUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}
