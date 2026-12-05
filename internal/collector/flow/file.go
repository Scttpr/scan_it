package flow

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
)

// FileFlowsCSV is the file type of a flow CSV.
const FileFlowsCSV = "flows-csv"

const (
	maxFlowRows = 50_000_000
	// maxFlowFileBytes and maxFlowLine bound a flows CSV: past them the
	// import stops with an error (what was read is still delivered).
	maxFlowFileBytes = 8 << 30
	maxFlowLine      = 64 << 10
	maxFlowColumns   = 128
)

// Adapter implements adapter.Adapter for flow files. Live flow reception is
// not a job: it is the Receiver, started by `run` when configured.
//
// # Flows CSV
//
// One unidirectional flow record per row, with a header row. It accepts
// what `nfdump -o csv` writes, and simpler hand-made files. Column names
// are case-insensitive; the separator may be a comma, a semicolon or a tab.
//
//	sa  (src, src_ip, srcaddr)       source address              required
//	da  (dst, dst_ip, dstaddr)       destination address         required
//	pr  (proto, protocol)            tcp, udp, icmp, ... or the IP protocol number; default tcp
//	sp  (src_port, srcport)          source port
//	dp  (dst_port, dstport)          destination port
//	ibyt (bytes, in_bytes)           bytes, source to destination
//	ipkt (packets, pkts, in_packets) packets, source to destination
//	obyt, opkt                       bytes and packets of the reverse direction (nfdump -B)
//	flg (flags, tcp_flags)           TCP flags: nfdump letters ("...AP.SF") or a number
//	te  (end, last)                  end of the flow; ts (start, first) is used when absent
//	ismc (src_mac), odmc (dst_mac)   MAC addresses, used only inside --flow-local-subnets
//
// Times may be "2006-01-02 15:04:05[.000]" (read as UTC), RFC 3339, or Unix
// seconds. Rows are aggregated exactly like live flow export, into
// one-minute buckets by the time of the record. Rows that cannot be read
// are counted and skipped; a line starting with "Summary" ends the file
// (nfdump appends statistics there). Other columns are ignored.
type Adapter struct {
	Agg AggConfig
	Now func() time.Time
}

// Name implements adapter.Adapter.
func (*Adapter) Name() string { return "flow" }

// JobKinds implements adapter.Adapter.
func (*Adapter) JobKinds() []scanitv1.JobKind { return nil }

// FileTypes implements adapter.Adapter.
func (*Adapter) FileTypes() []string { return []string{FileFlowsCSV} }

// Run implements adapter.Adapter.
func (*Adapter) Run(context.Context, *adapter.JobRequest, adapter.Sink) error {
	return fmt.Errorf("flow reception is not a job (configure --flow-listen): %w", adapter.ErrNotSupported)
}

// Import implements adapter.Adapter.
func (a *Adapter) Import(ctx context.Context, in *adapter.FileInput, sink adapter.Sink) error {
	if in.Type != FileFlowsCSV {
		return fmt.Errorf("flow: file type %q: %w", in.Type, adapter.ErrNotSupported)
	}
	cfg := a.Agg
	cfg.UseRecordTime = true
	cfg.Zone = in.Zone
	cfg.Log = adapter.Logger(in.Log)
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	stats, err := ImportCSV(ctx, in.R, cfg, now(), sink)
	adapter.Logger(in.Log).Info("flow file imported", "file", in.Name, "rows", stats.Rows, "skipped_rows", stats.Skipped,
		"records", stats.Agg.Records, "conversations", stats.Agg.Emitted, "dropped_noise", stats.Agg.DroppedNoise,
		"dropped_invalid", stats.Agg.DroppedInvalid, "dropped_out_of_order", stats.Agg.DroppedOld,
		"overflow_conversations", stats.Agg.OverflowConversations)
	return err
}

// FileStats summarises a flow file import.
type FileStats struct {
	Rows    int
	Skipped int
	Agg     AggStats
}

var flowColumns = map[string]string{
	"sa": "src", "src": "src", "src_ip": "src", "srcaddr": "src", "src_addr": "src", "source": "src",
	"da": "dst", "dst": "dst", "dst_ip": "dst", "dstaddr": "dst", "dst_addr": "dst", "destination": "dst",
	"pr": "proto", "proto": "proto", "protocol": "proto",
	"sp": "sport", "src_port": "sport", "srcport": "sport",
	"dp": "dport", "dst_port": "dport", "dstport": "dport",
	"ibyt": "bytes", "bytes": "bytes", "in_bytes": "bytes",
	"ipkt": "packets", "packets": "packets", "pkts": "packets", "in_packets": "packets",
	"obyt": "rbytes", "out_bytes": "rbytes",
	"opkt": "rpackets", "out_packets": "rpackets",
	"flg": "flags", "flags": "flags", "tcp_flags": "flags",
	"te": "end", "end": "end", "last": "end", "t_last": "end",
	"ts": "start", "start": "start", "first": "start", "t_first": "start",
	"ismc": "smac", "src_mac": "smac",
	"odmc": "dmac", "dst_mac": "dmac",
}

// ImportCSV reads a flows CSV and emits the aggregated conversations.
func ImportCSV(ctx context.Context, r io.Reader, cfg AggConfig, now time.Time, sink adapter.Sink) (FileStats, error) {
	var stats FileStats
	cfg.UseRecordTime = true
	agg := NewAggregator(cfg)

	br := bufio.NewReaderSize(adapter.LimitInput(r, maxFlowFileBytes, maxFlowLine), 64<<10)
	if bom, err := br.Peek(3); err == nil && bytes.Equal(bom, []byte{0xEF, 0xBB, 0xBF}) {
		_, _ = br.Discard(3)
	}
	peek, _ := br.Peek(4 << 10)
	if i := bytes.IndexAny(peek, "\r\n"); i >= 0 {
		peek = peek[:i]
	}
	sep, best := ',', bytes.Count(peek, []byte{','})
	for _, c := range []rune{';', '\t'} {
		if n := bytes.Count(peek, []byte(string(c))); n > best {
			sep, best = c, n
		}
	}
	cr := csv.NewReader(br)
	cr.Comma = sep
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.TrimLeadingSpace = true
	cr.ReuseRecord = true

	header, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return stats, errors.New("flow csv: file is empty")
	}
	if err != nil {
		return stats, fmt.Errorf("flow csv: header: %w", err)
	}
	if len(header) > maxFlowColumns {
		return stats, fmt.Errorf("flow csv: too many columns (%d)", len(header))
	}
	col := map[string]int{}
	for i, h := range header {
		if name, ok := flowColumns[hygiene.AttrKey(h)]; ok {
			if _, dup := col[name]; !dup {
				col[name] = i
			}
		}
	}
	if _, ok := col["src"]; !ok {
		return stats, errors.New("flow csv: no source address column (sa, src, src_ip)")
	}
	if _, ok := col["dst"]; !ok {
		return stats, errors.New("flow csv: no destination address column (da, dst, dst_ip)")
	}

	for {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		row, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) && !errors.Is(err, adapter.ErrInputTooLarge) && !errors.Is(err, adapter.ErrLineTooLong) {
				stats.Rows++
				stats.Skipped++
				continue
			}
			// What was read is still delivered, then the error is reported.
			ferr := agg.Flush(ctx, now, true, sink)
			stats.Agg = agg.Stats()
			return stats, errors.Join(fmt.Errorf("flow csv: %w", err), ferr)
		}
		if len(row) == 0 || len(row) == 1 && strings.TrimSpace(row[0]) == "" {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(row[0]), "Summary") {
			break
		}
		stats.Rows++
		if stats.Rows > maxFlowRows {
			return stats, fmt.Errorf("flow csv: more than %d rows", maxFlowRows)
		}
		get := func(name string) string {
			if i, ok := col[name]; ok && i < len(row) {
				return strings.TrimSpace(row[i])
			}
			return ""
		}
		rec, reverse, ok := rowToRecords(get, now)
		if !ok {
			stats.Skipped++
			continue
		}
		agg.Add(&rec, now)
		if reverse != nil {
			agg.Add(reverse, now)
		}
		// Buckets well behind the newest record are complete: emit them so
		// that memory does not grow with the length of the file.
		if stats.Rows%4096 == 0 || agg.OpenBuckets() > 2*int(recordTimeHorizon/time.Minute) {
			if err := agg.Flush(ctx, now, false, sink); err != nil {
				return stats, err
			}
		}
	}
	err = agg.Flush(ctx, now, true, sink)
	stats.Agg = agg.Stats()
	return stats, err
}

func rowToRecords(get func(string) string, now time.Time) (rec Record, reverse *Record, ok bool) {
	src, err1 := netip.ParseAddr(get("src"))
	dst, err2 := netip.ParseAddr(get("dst"))
	if err1 != nil || err2 != nil {
		return rec, nil, false
	}
	rec.Src, rec.Dst = src.WithZone("").Unmap(), dst.WithZone("").Unmap()
	proto, ok := parseProto(get("proto"))
	if !ok {
		return rec, nil, false
	}
	rec.Proto = proto
	sport, ok1 := parsePort(get("sport"))
	dport, ok2 := parsePort(get("dport"))
	if !ok1 || !ok2 {
		return rec, nil, false
	}
	switch proto {
	case protoTCP, protoUDP:
		rec.SrcPort, rec.DstPort = sport, dport
	case protoICMP, protoICMPv6:
		// nfdump prints "type.code" in the destination port column, or
		// type*256+code as a number.
		if t, c, ok := parseICMP(get("dport")); ok {
			rec.ICMPType, rec.ICMPCode, rec.HasICMP = t, c, true
		}
	}
	rec.Bytes, _ = parseCount(get("bytes"))
	rec.Packets, _ = parseCount(get("packets"))
	if f := get("flags"); f != "" && proto == protoTCP {
		if flags, ok := parseFlags(f); ok {
			rec.TCPFlags, rec.HasFlags = flags, true
		}
	}
	when := get("end")
	if when == "" {
		when = get("start")
	}
	if when != "" {
		t, ok := parseTime(when)
		if !ok || t.After(now.Add(time.Minute)) {
			return rec, nil, false
		}
		rec.End = t
	} else {
		rec.End = now
	}
	smac, okS := hygiene.CanonMAC(get("smac"))
	dmac, okD := hygiene.CanonMAC(get("dmac"))
	if okS && okD {
		rec.SrcMAC, rec.DstMAC, rec.HasMAC = macBytes(smac), macBytes(dmac), true
	}

	rb, _ := parseCount(get("rbytes"))
	rp, _ := parseCount(get("rpackets"))
	if rb > 0 || rp > 0 {
		rev := rec
		rev.Src, rev.Dst = rec.Dst, rec.Src
		rev.SrcPort, rev.DstPort = rec.DstPort, rec.SrcPort
		rev.SrcMAC, rev.DstMAC = rec.DstMAC, rec.SrcMAC
		rev.Bytes, rev.Packets = rb, rp
		// A bidirectional row is written from the initiator's side: keep
		// the orientation the first direction gets.
		rev.HasFlags, rev.HasICMP = false, false
		reverse = &rev
	}
	return rec, reverse, true
}

func macBytes(canonical string) [6]byte {
	var out [6]byte
	for i := 0; i < 6; i++ {
		v, _ := strconv.ParseUint(canonical[i*3:i*3+2], 16, 8)
		out[i] = byte(v)
	}
	return out
}

func parseProto(s string) (uint8, bool) {
	switch strings.ToLower(s) {
	case "", "tcp":
		return protoTCP, true
	case "udp":
		return protoUDP, true
	case "icmp":
		return protoICMP, true
	case "icmp6", "icmpv6", "ipv6-icmp":
		return protoICMPv6, true
	case "gre":
		return 47, true
	case "esp":
		return 50, true
	case "ah":
		return 51, true
	case "igmp":
		return 2, true
	case "ospf":
		return 89, true
	case "sctp":
		return 132, true
	case "vrrp":
		return 112, true
	}
	n, err := strconv.ParseUint(s, 10, 8)
	return uint8(n), err == nil
}

func parsePort(s string) (uint16, bool) {
	if s == "" {
		return 0, true
	}
	// ICMP "type.code" and "0.0" style values are not ports.
	if i := strings.IndexByte(s, '.'); i >= 0 {
		return 0, true
	}
	n, err := strconv.ParseUint(s, 10, 16)
	return uint16(n), err == nil
}

func parseICMP(s string) (typ, code uint8, ok bool) {
	if t, c, found := strings.Cut(s, "."); found {
		tv, err1 := strconv.ParseUint(t, 10, 8)
		cv, err2 := strconv.ParseUint(c, 10, 8)
		return uint8(tv), uint8(cv), err1 == nil && err2 == nil
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, 0, false
	}
	return uint8(n >> 8), uint8(n & 0xff), true
}

// parseCount reads a counter; nfdump may print "1.2 M"-style values in
// some formats, which are refused rather than guessed.
func parseCount(s string) (uint64, bool) {
	if s == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

// parseFlags reads TCP flags as a number ("0x1b", "27") or as nfdump's
// letters ("...AP.SF", "UAPRSF", ".A..S.").
func parseFlags(s string) (uint8, bool) {
	if n, err := strconv.ParseUint(s, 0, 8); err == nil {
		return uint8(n), true
	}
	var f uint8
	for _, c := range s {
		switch c {
		case 'F':
			f |= tcpFIN
		case 'S':
			f |= tcpSYN
		case 'R':
			f |= tcpRST
		case 'P':
			f |= 0x08
		case 'A':
			f |= tcpACK
		case 'U':
			f |= 0x20
		case '.', ' ', 'E', 'C', 'W', 'N':
		default:
			return 0, false
		}
	}
	return f, true
}

func parseTime(s string) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), t.Year() >= 2000
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 946684800 && f < 1e11 {
		return time.Unix(int64(f), 0).UTC(), true
	}
	return time.Time{}, false
}
