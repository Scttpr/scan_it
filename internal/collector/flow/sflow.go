package flow

import (
	"encoding/binary"
	"fmt"
)

const (
	sflowMaxSamples = 1024
	sflowMaxRecords = 64

	sflowFlowSample         = 1
	sflowExpandedFlowSample = 3

	sflowRawHeader    = 1
	sflowSampledIPv4  = 3
	sflowSampledIPv6  = 4
	sflowHdrEthernet  = 1
	sflowHdrIPv4      = 11
	sflowHdrIPv6      = 12
	etherTypeIPv4     = 0x0800
	etherTypeIPv6     = 0x86dd
	etherTypeVLAN     = 0x8100
	etherTypeQinQ     = 0x88a8
	maxVLANTags       = 2
	maxIPv6ExtHeaders = 8
)

// xdr is a cursor over XDR-encoded data (big-endian, 4-byte aligned).
type xdr struct {
	b   []byte
	bad bool
}

func (x *xdr) u32() uint32 {
	if len(x.b) < 4 {
		x.bad = true
		x.b = nil
		return 0
	}
	v := binary.BigEndian.Uint32(x.b)
	x.b = x.b[4:]
	return v
}

func (x *xdr) bytes(n int) []byte {
	if n < 0 || n > len(x.b) {
		x.bad = true
		x.b = nil
		return nil
	}
	v := x.b[:n]
	x.b = x.b[n:]
	return v
}

// DecodeSFlow5 decodes one sFlow version 5 datagram. Flow samples become
// records scaled by their sampling rate; counter samples are skipped.
func DecodeSFlow5(b []byte, out []Record) ([]Record, error) {
	x := &xdr{b: b}
	if x.u32() != 5 {
		return out, ErrUnsupported
	}
	switch x.u32() { // agent address type
	case 1:
		x.bytes(4)
	case 2:
		x.bytes(16)
	default:
		if x.bad {
			return out, ErrTruncated
		}
		return out, fmt.Errorf("%w: sflow agent address type", ErrMalformed)
	}
	x.u32() // sub-agent id
	x.u32() // sequence number
	x.u32() // uptime
	n := x.u32()
	if x.bad {
		return out, ErrTruncated
	}
	if n > sflowMaxSamples {
		return out, fmt.Errorf("%w: %d sflow samples", ErrMalformed, n)
	}
	for i := uint32(0); i < n; i++ {
		typ := x.u32()
		length := x.u32()
		if x.bad {
			return out, ErrTruncated
		}
		body := x.bytes(int(min(length, 1<<20)))
		if x.bad {
			return out, ErrTruncated
		}
		// Enterprise 0 only (the top 20 bits of the type).
		switch typ {
		case sflowFlowSample:
			out = sflowSample(body, false, out)
		case sflowExpandedFlowSample:
			out = sflowSample(body, true, out)
		}
	}
	return out, nil
}

func sflowSample(b []byte, expanded bool, out []Record) []Record {
	x := &xdr{b: b}
	x.u32() // sequence
	x.u32() // source id (expanded: its type)
	if expanded {
		x.u32() // source id index
	}
	rate := uint64(x.u32())
	x.u32() // sample pool
	x.u32() // drops
	x.u32() // input (expanded: format)
	x.u32() // output (expanded: input value)
	if expanded {
		x.u32() // output format
		x.u32() // output value
	}
	n := x.u32()
	if x.bad || n > sflowMaxRecords {
		return out
	}
	if rate == 0 || rate > maxSamplingRate {
		rate = 1
	}
	// One sampled packet yields at most one record; the raw header is the
	// richest description, the pre-parsed IPv4/IPv6 forms are fallbacks.
	var rec Record
	found := false
	for i := uint32(0); i < n; i++ {
		typ := x.u32()
		length := x.u32()
		if x.bad {
			break
		}
		body := x.bytes(int(min(length, 1<<16)))
		if x.bad {
			break
		}
		// Record bodies are padded to four bytes inside the sample.
		if pad := (4 - int(length)%4) % 4; pad > 0 && pad <= len(x.b) {
			x.b = x.b[pad:]
		}
		switch typ {
		case sflowRawHeader:
			if r, ok := sflowRaw(body); ok {
				rec, found = r, true
			}
		case sflowSampledIPv4:
			if r, ok := sflowSampledIP(body, false); ok && !found {
				rec, found = r, true
			}
		case sflowSampledIPv6:
			if r, ok := sflowSampledIP(body, true); ok && !found {
				rec, found = r, true
			}
		}
	}
	if !found {
		return out
	}
	// Each sample stands for "rate" packets like this one.
	rec.Bytes = satMul(rec.Bytes, rate)
	rec.Packets = rate
	rec.PerPacket = true
	rec.Sampled = rate > 1
	return append(out, rec)
}

// sflowRaw reads a "raw packet header" record: the first bytes of a sampled
// frame. Only the link, network and transport headers are examined.
func sflowRaw(b []byte) (Record, bool) {
	x := &xdr{b: b}
	proto := x.u32()
	frameLen := x.u32()
	x.u32() // stripped
	hdrLen := x.u32()
	if x.bad {
		return Record{}, false
	}
	hdr := x.bytes(int(min(hdrLen, 1<<12)))
	if x.bad {
		return Record{}, false
	}
	var rec Record
	var ok bool
	switch proto {
	case sflowHdrEthernet:
		rec, ok = parseEthernet(hdr)
	case sflowHdrIPv4:
		ok = parseIPv4(hdr, &rec)
	case sflowHdrIPv6:
		ok = parseIPv6(hdr, &rec)
	}
	rec.Bytes = uint64(frameLen)
	return rec, ok
}

func sflowSampledIP(b []byte, v6 bool) (Record, bool) {
	x := &xdr{b: b}
	var rec Record
	length := x.u32()
	proto := x.u32()
	if v6 {
		src, dst := x.bytes(16), x.bytes(16)
		if x.bad {
			return rec, false
		}
		rec.Src, rec.Dst = addr16(src), addr16(dst)
	} else {
		src, dst := x.bytes(4), x.bytes(4)
		if x.bad {
			return rec, false
		}
		rec.Src, rec.Dst = addr4(src), addr4(dst)
	}
	sport, dport, flags := x.u32(), x.u32(), x.u32()
	if x.bad || proto > 255 {
		return rec, false
	}
	rec.Proto = uint8(proto)
	rec.Bytes = uint64(length)
	if rec.Proto == protoTCP || rec.Proto == protoUDP {
		rec.SrcPort, rec.DstPort = uint16(sport&0xffff), uint16(dport&0xffff)
	}
	if rec.Proto == protoTCP {
		rec.TCPFlags, rec.HasFlags = uint8(flags&0xff), true
	}
	return rec, true
}

// parseEthernet reads an Ethernet header, up to two VLAN tags, and the IP
// packet behind them.
func parseEthernet(b []byte) (Record, bool) {
	var rec Record
	if len(b) < 14 {
		return rec, false
	}
	copy(rec.DstMAC[:], b[0:6])
	copy(rec.SrcMAC[:], b[6:12])
	rec.HasMAC = true
	etherType := binary.BigEndian.Uint16(b[12:])
	b = b[14:]
	for i := 0; i < maxVLANTags && (etherType == etherTypeVLAN || etherType == etherTypeQinQ); i++ {
		if len(b) < 4 {
			return rec, false
		}
		etherType = binary.BigEndian.Uint16(b[2:])
		b = b[4:]
	}
	switch etherType {
	case etherTypeIPv4:
		return rec, parseIPv4(b, &rec)
	case etherTypeIPv6:
		return rec, parseIPv6(b, &rec)
	}
	return rec, false // ARP, LLDP, PROFINET RT and other non-IP frames
}

func parseIPv4(b []byte, rec *Record) bool {
	if len(b) < 20 || b[0]>>4 != 4 {
		return false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || ihl > len(b) {
		return false
	}
	rec.Proto = b[9]
	rec.Src, rec.Dst = addr4(b[12:]), addr4(b[16:])
	// Only the first fragment carries the transport header.
	if fragOffset := binary.BigEndian.Uint16(b[6:]) & 0x1fff; fragOffset != 0 {
		return true
	}
	parseTransport(b[ihl:], rec)
	return true
}

func parseIPv6(b []byte, rec *Record) bool {
	if len(b) < 40 || b[0]>>4 != 6 {
		return false
	}
	next := b[6]
	rec.Src, rec.Dst = addr16(b[8:24]), addr16(b[24:40])
	b = b[40:]
	// Walk the extension headers that have the common "next, length" form.
	for i := 0; i < maxIPv6ExtHeaders; i++ {
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(b) < 8 {
				rec.Proto = next
				return true
			}
			n := (int(b[1]) + 1) * 8
			if n > len(b) {
				rec.Proto = b[0]
				return true
			}
			next, b = b[0], b[n:]
			continue
		case 44: // fragment
			if len(b) < 8 {
				rec.Proto = next
				return true
			}
			offset := binary.BigEndian.Uint16(b[2:]) >> 3
			next, b = b[0], b[8:]
			if offset != 0 {
				rec.Proto = next
				return true
			}
			continue
		}
		break
	}
	rec.Proto = next
	parseTransport(b, rec)
	return true
}

// parseTransport reads ports, TCP flags or the ICMP type. It never looks
// past the transport header.
func parseTransport(b []byte, rec *Record) {
	switch rec.Proto {
	case protoTCP:
		if len(b) >= 4 {
			rec.SrcPort, rec.DstPort = binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
		}
		if len(b) >= 14 {
			rec.TCPFlags, rec.HasFlags = b[13], true
		}
	case protoUDP:
		if len(b) >= 4 {
			rec.SrcPort, rec.DstPort = binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
		}
	case protoICMP, protoICMPv6:
		if len(b) >= 2 {
			rec.ICMPType, rec.ICMPCode, rec.HasICMP = b[0], b[1], true
		}
	}
}
