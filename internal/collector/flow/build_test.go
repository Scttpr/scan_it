package flow

import (
	"encoding/binary"
	"net/netip"
)

// Hand-built datagrams. Each builder follows the wire layout of its format
// (NetFlow v5 and v9 as documented by Cisco, IPFIX per RFC 7011, sFlow v5
// per the sFlow.org specification) so that the decoders are tested against
// an independent encoding, not against themselves.

type wbuf struct{ b []byte }

func (w *wbuf) u8(v uint8)   { w.b = append(w.b, v) }
func (w *wbuf) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *wbuf) u32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *wbuf) u64(v uint64) { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *wbuf) raw(v []byte) { w.b = append(w.b, v...) }
func (w *wbuf) ip(s string)  { w.b = append(w.b, netip.MustParseAddr(s).AsSlice()...) }
func (w *wbuf) pad4() {
	for len(w.b)%4 != 0 {
		w.b = append(w.b, 0)
	}
}

// --- NetFlow v5 --------------------------------------------------------------

type v5rec struct {
	src, dst       string
	sport, dport   uint16
	proto, flags   uint8
	packets, bytes uint32
	last           uint32 // sysUptime ms
}

func buildV5(sysUptime, unixSecs uint32, sampling uint16, recs ...v5rec) []byte {
	w := &wbuf{}
	w.u16(5)
	w.u16(uint16(len(recs)))
	w.u32(sysUptime)
	w.u32(unixSecs)
	w.u32(0)        // nanoseconds
	w.u32(1)        // flow sequence
	w.u8(0)         // engine type
	w.u8(0)         // engine id
	w.u16(sampling) // mode (2 bits) and interval (14 bits)
	for _, r := range recs {
		w.ip(r.src)
		w.ip(r.dst)
		w.u32(0) // next hop
		w.u16(1) // input
		w.u16(2) // output
		w.u32(r.packets)
		w.u32(r.bytes)
		w.u32(r.last - 1000) // first
		w.u32(r.last)
		w.u16(r.sport)
		w.u16(r.dport)
		w.u8(0) // pad
		w.u8(r.flags)
		w.u8(r.proto)
		w.u8(0)  // tos
		w.u16(0) // src as
		w.u16(0) // dst as
		w.u8(24) // src mask
		w.u8(24) // dst mask
		w.u16(0) // pad
	}
	return w.b
}

// --- NetFlow v9 --------------------------------------------------------------

type field struct {
	id, length uint16
	enterprise uint32 // IPFIX only; 0 for IANA elements
}

func v9Header(count uint16, sysUptime, unixSecs, sourceID uint32) *wbuf {
	w := &wbuf{}
	w.u16(9)
	w.u16(count)
	w.u32(sysUptime)
	w.u32(unixSecs)
	w.u32(7) // sequence
	w.u32(sourceID)
	return w
}

// flowset wraps a body with its id and length, padded to four bytes.
func flowset(id uint16, body []byte) []byte {
	w := &wbuf{}
	for (len(body)+4)%4 != 0 {
		body = append(body, 0)
	}
	w.u16(id)
	w.u16(uint16(len(body) + 4))
	w.raw(body)
	return w.b
}

func v9Template(id uint16, fields ...field) []byte {
	w := &wbuf{}
	w.u16(id)
	w.u16(uint16(len(fields)))
	for _, f := range fields {
		w.u16(f.id)
		w.u16(f.length)
	}
	return flowset(0, w.b)
}

func v9OptionsTemplate(id uint16, scope, opts []field) []byte {
	w := &wbuf{}
	w.u16(id)
	w.u16(uint16(len(scope) * 4))
	w.u16(uint16(len(opts) * 4))
	for _, f := range append(append([]field{}, scope...), opts...) {
		w.u16(f.id)
		w.u16(f.length)
	}
	return flowset(1, w.b)
}

func v9Packet(sysUptime, unixSecs, sourceID uint32, sets ...[]byte) []byte {
	w := v9Header(uint16(len(sets)), sysUptime, unixSecs, sourceID)
	for _, s := range sets {
		w.raw(s)
	}
	return w.b
}

// --- IPFIX -------------------------------------------------------------------

func ipfixTemplate(id uint16, fields ...field) []byte {
	w := &wbuf{}
	w.u16(id)
	w.u16(uint16(len(fields)))
	for _, f := range fields {
		if f.enterprise != 0 {
			w.u16(f.id | 0x8000)
			w.u16(f.length)
			w.u32(f.enterprise)
		} else {
			w.u16(f.id)
			w.u16(f.length)
		}
	}
	return flowset(2, w.b)
}

func ipfixOptionsTemplate(id uint16, scopeCount int, fields ...field) []byte {
	w := &wbuf{}
	w.u16(id)
	w.u16(uint16(len(fields)))
	w.u16(uint16(scopeCount))
	for _, f := range fields {
		w.u16(f.id)
		w.u16(f.length)
	}
	return flowset(3, w.b)
}

func ipfixMessage(exportTime, domain uint32, sets ...[]byte) []byte {
	body := &wbuf{}
	for _, s := range sets {
		body.raw(s)
	}
	w := &wbuf{}
	w.u16(10)
	w.u16(uint16(16 + len(body.b)))
	w.u32(exportTime)
	w.u32(3) // sequence
	w.u32(domain)
	w.raw(body.b)
	return w.b
}

// --- sFlow v5 ----------------------------------------------------------------

// ethFrame builds an Ethernet frame header: MACs, optional VLAN tags, and
// the given network-layer bytes.
func ethFrame(dstMAC, srcMAC string, vlans []uint16, etherType uint16, payload []byte) []byte {
	w := &wbuf{}
	w.raw(mustMAC(dstMAC))
	w.raw(mustMAC(srcMAC))
	for i, v := range vlans {
		if i == 0 && len(vlans) > 1 {
			w.u16(0x88a8)
		} else {
			w.u16(0x8100)
		}
		w.u16(v)
	}
	w.u16(etherType)
	w.raw(payload)
	return w.b
}

func mustMAC(s string) []byte {
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		var v byte
		for _, c := range s[i*3 : i*3+2] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			case c >= 'a' && c <= 'f':
				v |= byte(c-'a') + 10
			}
		}
		out[i] = v
	}
	return out
}

func ipv4Packet(src, dst string, proto uint8, fragOffset uint16, l4 []byte) []byte {
	w := &wbuf{}
	w.u8(0x45)
	w.u8(0)
	w.u16(uint16(20 + len(l4)))
	w.u16(0x1234)
	w.u16(fragOffset)
	w.u8(64)
	w.u8(proto)
	w.u16(0) // checksum
	w.ip(src)
	w.ip(dst)
	w.raw(l4)
	return w.b
}

func ipv6Packet(src, dst string, next uint8, l4 []byte) []byte {
	w := &wbuf{}
	w.u32(0x60000000)
	w.u16(uint16(len(l4)))
	w.u8(next)
	w.u8(64)
	w.ip(src)
	w.ip(dst)
	w.raw(l4)
	return w.b
}

func tcpHeader(sport, dport uint16, flags uint8, payload string) []byte {
	w := &wbuf{}
	w.u16(sport)
	w.u16(dport)
	w.u32(1000) // seq
	w.u32(0)    // ack
	w.u8(0x50)  // data offset
	w.u8(flags)
	w.u16(8192)
	w.u16(0)
	w.u16(0)
	w.raw([]byte(payload))
	return w.b
}

func udpHeader(sport, dport uint16, payload string) []byte {
	w := &wbuf{}
	w.u16(sport)
	w.u16(dport)
	w.u16(uint16(8 + len(payload)))
	w.u16(0)
	w.raw([]byte(payload))
	return w.b
}

// sflowRawRecord is flow record type 1: a sampled packet header.
func sflowRawRecord(headerProto, frameLen uint32, header []byte) []byte {
	w := &wbuf{}
	w.u32(headerProto)
	w.u32(frameLen)
	w.u32(4) // stripped (FCS)
	w.u32(uint32(len(header)))
	w.raw(header)
	w.pad4()
	return sflowRecord(1, w.b)
}

func sflowRecord(typ uint32, body []byte) []byte {
	w := &wbuf{}
	w.u32(typ)
	w.u32(uint32(len(body)))
	w.raw(body)
	return w.b
}

func sflowFlowSampleBody(rate uint32, expanded bool, records ...[]byte) []byte {
	w := &wbuf{}
	w.u32(42) // sequence
	if expanded {
		w.u32(0) // source id type
		w.u32(3) // source id index
	} else {
		w.u32(3)
	}
	w.u32(rate)
	w.u32(rate * 100) // sample pool
	w.u32(0)          // drops
	if expanded {
		w.u32(0)
		w.u32(3)
		w.u32(0)
		w.u32(4)
	} else {
		w.u32(3)
		w.u32(4)
	}
	w.u32(uint32(len(records)))
	for _, r := range records {
		w.raw(r)
	}
	return w.b
}

type sflowSampleSpec struct {
	typ  uint32
	body []byte
}

func sflowDatagram(agent string, samples ...sflowSampleSpec) []byte {
	w := &wbuf{}
	w.u32(5)
	a := netip.MustParseAddr(agent)
	if a.Is4() {
		w.u32(1)
	} else {
		w.u32(2)
	}
	w.raw(a.AsSlice())
	w.u32(0)     // sub-agent
	w.u32(99)    // sequence
	w.u32(12345) // uptime
	w.u32(uint32(len(samples)))
	for _, s := range samples {
		w.u32(s.typ)
		w.u32(uint32(len(s.body)))
		w.raw(s.body)
	}
	return w.b
}
