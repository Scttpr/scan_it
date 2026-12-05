package snmp

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"

	"scanit.local/scanit/internal/collector/hygiene"
)

// Walker walks one subtree of a device's MIB. The live implementation wraps
// gosnmp; tests and file imports replay a recorded walk.
type Walker interface {
	Walk(ctx context.Context, root string, fn func(gosnmp.SnmpPDU) error) error
}

const (
	maxOIDLen        = 512
	maxOIDComponents = 128
	maxValueBytes    = 4096
	maxWalkFileLine  = 64 << 10
)

// parseOID turns ".1.3.6.1" or "1.3.6.1" into its components.
func parseOID(s string) ([]uint32, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), ".")
	if s == "" || len(s) > maxOIDLen {
		return nil, false
	}
	parts := strings.Split(s, ".")
	if len(parts) > maxOIDComponents {
		return nil, false
	}
	out := make([]uint32, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, false
		}
		out[i] = uint32(n)
	}
	return out, true
}

func oidString(o []uint32) string {
	var b strings.Builder
	for i, c := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(c), 10))
	}
	return b.String()
}

// row is one cell of a column: the index (the OID suffix after the column)
// and the value.
type row struct {
	index []uint32
	pdu   gosnmp.SnmpPDU
}

// Data is the set of PDUs collected from one device, grouped by the column
// (walk root) they were found under.
type Data struct {
	cols      map[string][]row
	Truncated []string // roots cut short by the row limit
	Errors    []string // roots that failed (the others are still used)
}

func newData() *Data { return &Data{cols: map[string][]row{}} }

func (d *Data) col(root string) []row { return d.cols[root] }

// scalar returns the ".0" instance under root.
func (d *Data) scalar(root string) (gosnmp.SnmpPDU, bool) {
	for _, r := range d.cols[root] {
		if len(r.index) == 1 && r.index[0] == 0 {
			return r.pdu, true
		}
	}
	return gosnmp.SnmpPDU{}, false
}

// Limits bound a collection so that a slow or hostile device cannot hang or
// exhaust the collector.
type Limits struct {
	MaxRowsPerTable int
	MaxRowsTotal    int
}

// DefaultLimits are used when a limit is zero.
var DefaultLimits = Limits{MaxRowsPerTable: 20000, MaxRowsTotal: 200000}

var errRowLimit = errors.New("row limit reached")

// Collect walks every root in roots and stores the results. A failing or
// truncated root is recorded and the collection continues, except when the
// context ends or the very first root (the system group) fails, which means
// the device is not answering at all.
func Collect(ctx context.Context, w Walker, roots []string, lim Limits) (*Data, error) {
	if lim.MaxRowsPerTable <= 0 {
		lim.MaxRowsPerTable = DefaultLimits.MaxRowsPerTable
	}
	if lim.MaxRowsTotal <= 0 {
		lim.MaxRowsTotal = DefaultLimits.MaxRowsTotal
	}
	d := newData()
	total := 0
	for i, root := range roots {
		if err := ctx.Err(); err != nil {
			return d, err
		}
		rootOID, ok := parseOID(root)
		if !ok {
			return d, fmt.Errorf("snmp: bad root oid %q", root)
		}
		n := 0
		err := w.Walk(ctx, root, func(pdu gosnmp.SnmpPDU) error {
			switch pdu.Type {
			case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
				return nil
			}
			oid, ok := parseOID(pdu.Name)
			if !ok || len(oid) <= len(rootOID) || !hasPrefix(oid, rootOID) {
				return nil
			}
			if n >= lim.MaxRowsPerTable || total >= lim.MaxRowsTotal {
				return errRowLimit
			}
			n++
			total++
			pdu.Value = boundValue(pdu.Value)
			d.cols[root] = append(d.cols[root], row{index: oid[len(rootOID):], pdu: pdu})
			return nil
		})
		switch {
		case err == nil:
		case errors.Is(err, errRowLimit):
			d.Truncated = append(d.Truncated, root)
		case ctx.Err() != nil:
			return d, ctx.Err()
		case i == 0:
			return d, fmt.Errorf("snmp: device did not answer: %w", err)
		default:
			d.Errors = append(d.Errors, root+": "+hygiene.CleanString(err.Error(), 200))
		}
	}
	return d, nil
}

func hasPrefix(oid, prefix []uint32) bool {
	if len(oid) < len(prefix) {
		return false
	}
	for i := range prefix {
		if oid[i] != prefix[i] {
			return false
		}
	}
	return true
}

func boundValue(v any) any {
	switch t := v.(type) {
	case []byte:
		if len(t) > maxValueBytes {
			return t[:maxValueBytes]
		}
	case string:
		if len(t) > maxValueBytes {
			return t[:maxValueBytes]
		}
	}
	return v
}

// --- value helpers ---------------------------------------------------------

func pduBytes(p gosnmp.SnmpPDU) []byte {
	switch v := p.Value.(type) {
	case []byte:
		return v
	case string:
		return []byte(v)
	}
	return nil
}

func pduString(p gosnmp.SnmpPDU, maxLen int) string {
	b := pduBytes(p)
	// Some agents pad strings with NULs.
	return hygiene.CleanString(strings.TrimRight(string(b), "\x00"), maxLen)
}

func pduInt(p gosnmp.SnmpPDU) (int64, bool) {
	switch v := p.Value.(type) {
	case int:
		return int64(v), true
	case int32:
		return int64(v), true
	case int64:
		return v, true
	case uint:
		return int64(v), true //nolint:gosec // SNMP integers are at most 64 bits; callers range-check
	case uint32:
		return int64(v), true
	case uint64:
		return int64(v), true //nolint:gosec // counters are not used as signed values
	}
	return 0, false
}

func pduOID(p gosnmp.SnmpPDU) string {
	if s, ok := p.Value.(string); ok && p.Type == gosnmp.ObjectIdentifier {
		return strings.TrimPrefix(s, ".")
	}
	return ""
}

// pduMAC reads a hardware address stored either as 6 raw octets or, in walk
// files produced with MIBs loaded, as text such as "0:1b:21:3c:4d:5e".
func pduMAC(p gosnmp.SnmpPDU) (string, bool) {
	b := pduBytes(p)
	if len(b) == 6 {
		return hygiene.MACFromBytes(b)
	}
	return looseMAC(string(b))
}

// looseMAC parses colon/dash separated MACs whose octets may have a single
// hex digit, as net-snmp prints them.
func looseMAC(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 11 || len(s) > 17 {
		return "", false
	}
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' || r == ' ' })
	if len(parts) != 6 {
		return hygiene.CanonMAC(s)
	}
	raw := make([]byte, 6)
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 16, 8)
		if err != nil || len(part) > 2 {
			return "", false
		}
		raw[i] = byte(n)
	}
	return hygiene.MACFromBytes(raw)
}

// macFromIndex reads 6 index components as a MAC address.
func macFromIndex(idx []uint32) (string, bool) {
	if len(idx) != 6 {
		return "", false
	}
	raw := make([]byte, 6)
	for i, c := range idx {
		if c > 255 {
			return "", false
		}
		raw[i] = byte(c)
	}
	return hygiene.MACFromBytes(raw)
}

// addrFromIndex reads an InetAddress encoded in an index: either the bare
// octets (4 or 16) or a length-prefixed form.
func addrFromIndex(idx []uint32) (netip.Addr, bool) {
	if len(idx) == 5 && idx[0] == 4 || len(idx) == 17 && idx[0] == 16 {
		idx = idx[1:]
	}
	if len(idx) != 4 && len(idx) != 16 {
		return netip.Addr{}, false
	}
	raw := make([]byte, len(idx))
	for i, c := range idx {
		if c > 255 {
			return netip.Addr{}, false
		}
		raw[i] = byte(c)
	}
	a, ok := netip.AddrFromSlice(raw)
	return a.Unmap(), ok
}

// --- recorded walks ----------------------------------------------------------

// FileWalker replays a recorded walk. It implements Walker.
type FileWalker struct {
	pdus []filePDU // sorted by OID
}

type filePDU struct {
	oid []uint32
	pdu gosnmp.SnmpPDU
}

func compareOID(a, b []uint32) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return len(a) - len(b)
}

// Walk implements Walker.
func (f *FileWalker) Walk(ctx context.Context, root string, fn func(gosnmp.SnmpPDU) error) error {
	rootOID, ok := parseOID(root)
	if !ok {
		return fmt.Errorf("bad oid %q", root)
	}
	start := sort.Search(len(f.pdus), func(i int) bool { return compareOID(f.pdus[i].oid, rootOID) >= 0 })
	for i := start; i < len(f.pdus); i++ {
		if !hasPrefix(f.pdus[i].oid, rootOID) {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(f.pdus[i].pdu); err != nil {
			return err
		}
	}
	return nil
}

// Len is the number of PDUs in the recording.
func (f *FileWalker) Len() int { return len(f.pdus) }

// ParseWalk reads the text printed by `snmpwalk -On` (numeric OIDs), e.g.
//
//	.1.3.6.1.2.1.1.5.0 = STRING: "sw-core-01"
//	.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 00 1B 21 3C 4D 5E
//	.1.3.6.1.2.1.2.2.1.8.1 = INTEGER: up(1)
//
// Lines that are not understood are skipped and counted, so a partly damaged
// capture is still usable. Hex-STRING and quoted STRING values may continue
// on following lines.
func ParseWalk(r io.Reader, maxPDUs int) (*FileWalker, int, error) {
	if maxPDUs <= 0 {
		maxPDUs = DefaultLimits.MaxRowsTotal
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxWalkFileLine)
	fw := &FileWalker{}
	skipped := 0

	var (
		curOID  []uint32
		curName string
		curType string
		curVal  strings.Builder
		have    bool
	)
	flush := func() {
		if !have {
			return
		}
		have = false
		pdu, ok := decodeWalkValue(curType, curVal.String())
		if !ok {
			skipped++
			return
		}
		pdu.Name = curName
		if len(fw.pdus) < maxPDUs {
			fw.pdus = append(fw.pdus, filePDU{oid: curOID, pdu: pdu})
		}
	}

	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.HasPrefix(line, ".") || (len(line) > 0 && line[0] >= '0' && line[0] <= '9' && strings.Contains(line, " = ")) {
			name, rest, found := strings.Cut(line, " = ")
			if oid, ok := parseOID(name); ok && (found || strings.HasSuffix(line, " =")) {
				flush()
				curOID, curName = oid, "."+oidString(oid)
				curType, curVal = "", strings.Builder{}
				rest = strings.TrimSpace(rest)
				if typ, val, hasType := strings.Cut(rest, ": "); hasType && isWalkType(typ) {
					curType = typ
					curVal.WriteString(val)
				} else if t := strings.TrimSuffix(rest, ":"); isWalkType(t) {
					curType = t // "STRING:" with an empty value
				} else {
					curType = "RAW"
					curVal.WriteString(rest)
				}
				have = true
				continue
			}
		}
		// Continuation of a multi-line value.
		if have && (curType == "Hex-STRING" || curType == "STRING") && curVal.Len() < maxValueBytes*4 {
			curVal.WriteByte('\n')
			curVal.WriteString(line)
			continue
		}
		if strings.TrimSpace(line) != "" {
			skipped++
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return fw, skipped, fmt.Errorf("snmp walk file: %w", err)
	}
	sort.SliceStable(fw.pdus, func(i, j int) bool { return compareOID(fw.pdus[i].oid, fw.pdus[j].oid) < 0 })
	if len(fw.pdus) == 0 {
		return fw, skipped, errors.New("snmp walk file: no usable lines (expected `snmpwalk -On` output)")
	}
	return fw, skipped, nil
}

func isWalkType(t string) bool {
	switch t {
	case "STRING", "Hex-STRING", "INTEGER", "OID", "Timeticks", "Gauge32", "Counter32",
		"Counter64", "IpAddress", "Network Address", "BITS", "Opaque", "Unsigned32", "UInteger32":
		return true
	}
	return false
}

func decodeWalkValue(typ, val string) (gosnmp.SnmpPDU, bool) {
	switch typ {
	case "STRING":
		return gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte(unquoteWalk(val))}, true
	case "Hex-STRING", "BITS":
		// BITS prints as hex octets followed by bit names; keep the hex part.
		fields := strings.Fields(val)
		raw := make([]byte, 0, len(fields))
		for _, f := range fields {
			if len(f) != 2 {
				break
			}
			b, err := hex.DecodeString(f)
			if err != nil {
				break
			}
			raw = append(raw, b[0])
		}
		return gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: raw}, true
	case "INTEGER":
		n, ok := walkInt(val)
		if !ok {
			return gosnmp.SnmpPDU{}, false
		}
		return gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: int(n)}, true
	case "Gauge32", "Unsigned32", "UInteger32":
		n, ok := walkInt(val)
		if !ok || n < 0 {
			return gosnmp.SnmpPDU{}, false
		}
		return gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(n)}, true
	case "Counter32":
		n, ok := walkInt(val)
		if !ok || n < 0 {
			return gosnmp.SnmpPDU{}, false
		}
		return gosnmp.SnmpPDU{Type: gosnmp.Counter32, Value: uint(n)}, true
	case "Counter64":
		n, err := strconv.ParseUint(strings.TrimSpace(val), 10, 64)
		if err != nil {
			return gosnmp.SnmpPDU{}, false
		}
		return gosnmp.SnmpPDU{Type: gosnmp.Counter64, Value: n}, true
	case "Timeticks":
		// "(12345) 0:02:03.45"
		s := strings.TrimSpace(val)
		if i := strings.IndexByte(s, ')'); strings.HasPrefix(s, "(") && i > 0 {
			s = s[1:i]
		}
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return gosnmp.SnmpPDU{}, false
		}
		return gosnmp.SnmpPDU{Type: gosnmp.TimeTicks, Value: uint32(n)}, true
	case "OID":
		oid, ok := parseOID(val)
		if !ok {
			return gosnmp.SnmpPDU{}, false
		}
		return gosnmp.SnmpPDU{Type: gosnmp.ObjectIdentifier, Value: "." + oidString(oid)}, true
	case "IpAddress", "Network Address":
		a, err := netip.ParseAddr(strings.TrimSpace(val))
		if err != nil {
			return gosnmp.SnmpPDU{}, false
		}
		return gosnmp.SnmpPDU{Type: gosnmp.IPAddress, Value: a.String()}, true
	case "RAW":
		v := strings.TrimSpace(val)
		if v == `""` || v == "" {
			return gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte{}}, true
		}
		if strings.HasPrefix(v, "No Such") || strings.HasPrefix(v, "No more variables") {
			return gosnmp.SnmpPDU{}, false
		}
		if strings.HasPrefix(v, `"`) {
			return gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte(unquoteWalk(v))}, true
		}
		return gosnmp.SnmpPDU{}, false
	}
	return gosnmp.SnmpPDU{}, false
}

// walkInt parses "6", "up(1)" and "1000 milliseconds".
func walkInt(val string) (int64, bool) {
	s := strings.TrimSpace(val)
	if open := strings.LastIndexByte(s, '('); open >= 0 && strings.HasSuffix(s, ")") {
		s = s[open+1 : len(s)-1]
	} else if sp := strings.IndexByte(s, ' '); sp > 0 {
		s = s[:sp]
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > 1<<32 || n < -(1<<31) {
		return 0, false
	}
	return n, true
}

// unquoteWalk removes the surrounding quotes net-snmp adds and undoes its
// two escapes (\" and \\).
func unquoteWalk(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
		s = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(s)
	}
	return s
}
