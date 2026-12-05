package flow

import (
	"encoding/binary"
	"fmt"
	"time"
)

const (
	nf5HeaderLen = 24
	nf5RecordLen = 48
	nf5MaxCount  = 30
)

// DecodeNetFlow5 decodes one NetFlow version 5 datagram, appending to out.
func DecodeNetFlow5(b []byte, out []Record) ([]Record, error) {
	if len(b) < nf5HeaderLen {
		return out, ErrTruncated
	}
	if binary.BigEndian.Uint16(b) != 5 {
		return out, ErrUnsupported
	}
	count := int(binary.BigEndian.Uint16(b[2:]))
	if count == 0 || count > nf5MaxCount {
		return out, fmt.Errorf("%w: netflow v5 count %d", ErrMalformed, count)
	}
	sysUptime := binary.BigEndian.Uint32(b[4:])
	unixSecs := binary.BigEndian.Uint32(b[8:])
	unixNsecs := binary.BigEndian.Uint32(b[12:])
	// The low 14 bits are the sampling interval, the top 2 the mode.
	sampling := uint64(binary.BigEndian.Uint16(b[22:]) & 0x3fff)
	if sampling == 0 {
		sampling = 1
	}
	exportTime := time.Unix(int64(unixSecs), int64(unixNsecs%1e9))

	var err error
	for i := 0; i < count; i++ {
		off := nf5HeaderLen + i*nf5RecordLen
		if off+nf5RecordLen > len(b) {
			err = ErrTruncated
			break
		}
		r := b[off : off+nf5RecordLen]
		rec := Record{
			Src:      addr4(r[0:]),
			Dst:      addr4(r[4:]),
			Packets:  satMul(uint64(binary.BigEndian.Uint32(r[16:])), sampling),
			Bytes:    satMul(uint64(binary.BigEndian.Uint32(r[20:])), sampling),
			SrcPort:  binary.BigEndian.Uint16(r[32:]),
			DstPort:  binary.BigEndian.Uint16(r[34:]),
			TCPFlags: r[37],
			Proto:    r[38],
			Sampled:  sampling > 1,
		}
		rec.HasFlags = rec.Proto == protoTCP
		if rec.Proto == protoICMP {
			// Exporters put type*256+code in the destination port.
			rec.ICMPType, rec.ICMPCode, rec.HasICMP = byte(rec.DstPort>>8), byte(rec.DstPort&0xff), true
			rec.SrcPort, rec.DstPort = 0, 0
		}
		// "last" is milliseconds of sysUptime; turn it into wall time.
		last := binary.BigEndian.Uint32(r[28:])
		if unixSecs != 0 {
			rec.End = exportTime.Add(-time.Duration(sysUptime-last) * time.Millisecond)
		}
		out = append(out, rec)
	}
	return out, err
}
