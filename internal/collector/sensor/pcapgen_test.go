package sensor

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
	"time"
)

// This file builds testdata/modbus_ident_synthetic.pcap: a Modbus/TCP
// session written from scratch (no real device, addresses from TEST-NET-1,
// locally administered MACs). An HMI reads device identification (function
// 43 / MEI 14), reads holding registers and writes one register; a second
// client only reads. Regenerate with:
//
//	SCANIT_WRITE_PCAP=testdata/modbus_ident_synthetic.pcap go test -run TestGenerateModbusPcap ./internal/collector/sensor/

type pcapWriter struct {
	buf bytes.Buffer
	t   time.Time
}

func newPcap(start time.Time) *pcapWriter {
	w := &pcapWriter{t: start}
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], 65535)
	binary.LittleEndian.PutUint32(hdr[20:], 1) // Ethernet
	w.buf.Write(hdr)
	return w
}

func csum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

type tcpEnd struct {
	mac  [6]byte
	ip   [4]byte
	port uint16
	seq  uint32
}

const (
	finF = 0x01
	synF = 0x02
	pshF = 0x08
	ackF = 0x10
)

func (w *pcapWriter) tcp(from, to *tcpEnd, flags byte, payload []byte, gap time.Duration) {
	w.t = w.t.Add(gap)
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:], from.port)
	binary.BigEndian.PutUint16(tcp[2:], to.port)
	binary.BigEndian.PutUint32(tcp[4:], from.seq)
	if flags&ackF != 0 {
		binary.BigEndian.PutUint32(tcp[8:], to.seq)
	}
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:], 8192)
	copy(tcp[20:], payload)
	pseudo := append(append(append([]byte{}, from.ip[:]...), to.ip[:]...), 0, 6, byte(len(tcp)>>8), byte(len(tcp)))
	binary.BigEndian.PutUint16(tcp[16:], csum(append(pseudo, tcp...)))

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(tcp)))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:], from.ip[:])
	copy(ip[16:], to.ip[:])
	binary.BigEndian.PutUint16(ip[10:], csum(ip))

	frame := append(append(append(append([]byte{}, to.mac[:]...), from.mac[:]...), 0x08, 0x00), ip...)
	frame = append(frame, tcp...)
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[0:], uint32(w.t.Unix()))
	binary.LittleEndian.PutUint32(rec[4:], uint32(w.t.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(frame)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(len(frame)))
	w.buf.Write(rec)
	w.buf.Write(frame)

	adv := uint32(len(payload))
	if flags&(synF|finF) != 0 {
		adv++
	}
	from.seq += adv
}

// session writes a handshake, request/response pairs and a close.
func (w *pcapWriter) session(c, s *tcpEnd, pairs [][2][]byte) {
	ms := time.Millisecond
	w.tcp(c, s, synF, nil, 100*ms)
	w.tcp(s, c, synF|ackF, nil, ms)
	w.tcp(c, s, ackF, nil, ms)
	for _, p := range pairs {
		w.tcp(c, s, pshF|ackF, p[0], 50*ms)
		w.tcp(s, c, pshF|ackF, p[1], 3*ms)
		w.tcp(c, s, ackF, nil, ms)
	}
	w.tcp(c, s, finF|ackF, nil, 20*ms)
	w.tcp(s, c, finF|ackF, nil, ms)
	w.tcp(c, s, ackF, nil, ms)
}

func mbap(tid uint16, unit byte, pdu []byte) []byte {
	b := make([]byte, 7, 7+len(pdu))
	binary.BigEndian.PutUint16(b[0:], tid)
	binary.BigEndian.PutUint16(b[4:], uint16(len(pdu)+1))
	b[6] = unit
	return append(b, pdu...)
}

func deviceIDResponse(objs map[byte]string) []byte {
	pdu := []byte{0x2b, 0x0e, 0x01, 0x01, 0x00, 0x00, byte(len(objs))}
	for id := byte(0); id < 8; id++ {
		v, ok := objs[id]
		if !ok {
			continue
		}
		pdu = append(pdu, id, byte(len(v)))
		pdu = append(pdu, v...)
	}
	return pdu
}

func buildModbusPcap() []byte {
	w := newPcap(time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC))
	plc := &tcpEnd{mac: [6]byte{0x02, 0, 0, 0, 0, 0x10}, ip: [4]byte{192, 0, 2, 10}, port: 502, seq: 5000}
	hmi := &tcpEnd{mac: [6]byte{0x02, 0, 0, 0, 0, 0x20}, ip: [4]byte{192, 0, 2, 20}, port: 49152, seq: 1000}
	hist := &tcpEnd{mac: [6]byte{0x02, 0, 0, 0, 0, 0x30}, ip: [4]byte{192, 0, 2, 30}, port: 50000, seq: 9000}
	w.session(hmi, plc, [][2][]byte{
		{mbap(1, 1, []byte{0x2b, 0x0e, 0x01, 0x00}), mbap(1, 1, deviceIDResponse(map[byte]string{
			0: "Example Automation", 1: "EA-PLC-200", 2: "V3.1", 4: "EA Controller 200", 5: "PLC-200/24DC",
		}))},
		{mbap(2, 1, []byte{0x03, 0x00, 0x00, 0x00, 0x02}), mbap(2, 1, []byte{0x03, 0x04, 0x00, 0x2a, 0x00, 0x07})},
		{mbap(3, 1, []byte{0x06, 0x00, 0x10, 0x00, 0x01}), mbap(3, 1, []byte{0x06, 0x00, 0x10, 0x00, 0x01})},
	})
	w.session(hist, plc, [][2][]byte{
		{mbap(1, 2, []byte{0x04, 0x00, 0x00, 0x00, 0x01}), mbap(1, 2, []byte{0x04, 0x02, 0x01, 0x00})},
	})
	return w.buf.Bytes()
}

func TestGenerateModbusPcap(t *testing.T) {
	out := os.Getenv("SCANIT_WRITE_PCAP")
	if out == "" {
		t.Skip("set SCANIT_WRITE_PCAP to regenerate the synthetic capture")
	}
	if err := os.WriteFile(out, buildModbusPcap(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The committed capture is what the generator builds.
func TestModbusPcapUpToDate(t *testing.T) {
	got, err := os.ReadFile("testdata/modbus_ident_synthetic.pcap")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, buildModbusPcap()) {
		t.Error("testdata/modbus_ident_synthetic.pcap is stale; regenerate it (see pcapgen_test.go)")
	}
}
