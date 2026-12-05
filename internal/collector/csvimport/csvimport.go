// Package csvimport turns two documented CSV layouts into observations.
//
// # Devices CSV
//
// One device per row. The first row is the header; column names are
// case-insensitive, and spaces or dashes in them are read as underscores.
// The separator may be a comma, a semicolon or a tab (detected from the
// header). A UTF-8 byte order mark is ignored.
//
//	ip        one or more addresses, separated by space, ';' or '|'
//	mac       one or more MAC addresses (any common spelling)
//	hostname  host name or FQDN (alias: name, fqdn)
//	serial    serial number (alias: serial_number, sn)
//	agent_id  scanit agent id
//	zone      zone the device belongs to (default: the --zone flag, else the
//	          collector's own zone)
//	vendor, model, os_family, os_version, firmware, description, location,
//	contact   well-known attributes; contact names a person and is only
//	          imported with --snmp-collect-contact (off by default)
//	kind      device kind: server, workstation, switch, router, firewall,
//	          access_point, printer, iot, plc, hmi, rtu, engineering_station,
//	          historian, mobile, hypervisor (alias: device_kind, type)
//
// Any other column becomes an attribute named after the column. A row needs
// at least one valid identifier (ip, mac, hostname, serial or agent_id);
// rows without one are counted and skipped.
//
// # Links CSV
//
// One physical link per row, between endpoint "a" and endpoint "b":
//
//	a_ip, a_mac, a_hostname, a_serial, a_interface   endpoint a
//	b_ip, b_mac, b_hostname, b_serial, b_interface   endpoint b
//	kind   lldp, cdp, mac_table, manual (default) or inferred
//	vlan   VLAN id, optional
//	zone   optional
//
// Each endpoint needs at least one valid identifier. Unknown columns are
// ignored for links (a link sighting carries no attributes).
package csvimport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
)

const (
	maxRows          = 1_000_000
	maxColumns       = 256
	maxFileBytes     = 512 << 20
	maxLineBytes     = 4 << 20 // one record; encoding/csv buffers it whole
	importConfidence = 70      // a hand-maintained inventory: good, not gospel
	maxListValues    = 32
)

// Adapter implements adapter.Adapter for the CSV layouts.
type Adapter struct {
	Now func() time.Time
	// CollectContact keeps a "contact" column. It names a person, so it is
	// dropped by default, under the same switch as SNMP sysContact
	// (--snmp-collect-contact).
	CollectContact bool
}

// New returns a CSV import adapter.
func New() *Adapter { return &Adapter{Now: time.Now} }

// Name implements adapter.Adapter.
func (*Adapter) Name() string { return "csv" }

// JobKinds implements adapter.Adapter: CSV import is never a server job.
func (*Adapter) JobKinds() []scanitv1.JobKind { return nil }

// FileTypes implements adapter.Adapter.
func (*Adapter) FileTypes() []string {
	return []string{adapter.FileDevicesCSV, adapter.FileLinksCSV}
}

// Run implements adapter.Adapter. There is nothing to run live.
func (*Adapter) Run(context.Context, *adapter.JobRequest, adapter.Sink) error {
	return fmt.Errorf("csv: live execution: %w", adapter.ErrNotSupported)
}

// Stats summarises one import.
type Stats struct {
	Rows    int
	Emitted int
	Skipped int
	// Problems holds the first few row-level messages, for the operator.
	Problems []string
}

func (s *Stats) problem(line int, msg string) {
	s.Skipped++
	if len(s.Problems) < 20 {
		s.Problems = append(s.Problems, fmt.Sprintf("line %d: %s", line, msg))
	}
}

// Import implements adapter.Adapter.
func (a *Adapter) Import(ctx context.Context, in *adapter.FileInput, sink adapter.Sink) error {
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	var stats Stats
	var err error
	var contactsDropped int
	if !a.CollectContact {
		next := sink
		sink = adapter.SinkFunc(func(ctx context.Context, o *scanitv1.Observation) error {
			if d := o.GetDevice(); d != nil {
				kept := d.Attributes[:0]
				for _, at := range d.GetAttributes() {
					if at.GetKey() == "contact" {
						contactsDropped++
						continue
					}
					kept = append(kept, at)
				}
				d.Attributes = kept
			}
			return next.Emit(ctx, o)
		})
	}
	switch in.Type {
	case adapter.FileDevicesCSV:
		stats, err = ImportDevices(ctx, in.R, in.Zone, now(), sink)
	case adapter.FileLinksCSV:
		stats, err = ImportLinks(ctx, in.R, in.Zone, now(), sink)
	default:
		return fmt.Errorf("csv: file type %q: %w", in.Type, adapter.ErrNotSupported)
	}
	log := adapter.Logger(in.Log)
	log.Info("csv imported", "file", in.Name, "type", in.Type, "rows", stats.Rows, "emitted", stats.Emitted, "skipped", stats.Skipped)
	if contactsDropped > 0 {
		log.Info("csv contact column not imported (it names a person; enable with --snmp-collect-contact)", "file", in.Name, "values", contactsDropped)
	}
	for _, p := range stats.Problems {
		log.Warn("csv row skipped", "file", in.Name, "problem", p)
	}
	return err
}

// open prepares a CSV reader: strips the BOM, detects the separator and
// returns the normalised header.
func open(r io.Reader) (*csv.Reader, []string, error) {
	br := bufio.NewReaderSize(adapter.LimitInput(r, maxFileBytes, maxLineBytes), 64<<10)
	if bom, err := br.Peek(3); err == nil && bytes.Equal(bom, []byte{0xEF, 0xBB, 0xBF}) {
		_, _ = br.Discard(3)
	}
	// Peek at the header line to pick the separator.
	peek, _ := br.Peek(8 << 10)
	if i := bytes.IndexAny(peek, "\r\n"); i >= 0 {
		peek = peek[:i]
	}
	sep := ','
	best := bytes.Count(peek, []byte{','})
	for _, c := range []rune{';', '\t'} {
		if n := bytes.Count(peek, []byte(string(c))); n > best {
			sep, best = c, n
		}
	}
	cr := csv.NewReader(br)
	cr.Comma = sep
	cr.FieldsPerRecord = -1 // ragged rows are tolerated
	cr.LazyQuotes = true
	cr.TrimLeadingSpace = true
	cr.ReuseRecord = true

	rec, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return nil, nil, errors.New("csv: file is empty")
	}
	if err != nil {
		return nil, nil, fmt.Errorf("csv: header: %w", err)
	}
	if len(rec) > maxColumns {
		return nil, nil, fmt.Errorf("csv: too many columns (%d)", len(rec))
	}
	header := make([]string, len(rec))
	for i, h := range rec {
		header[i] = hygiene.AttrKey(h)
	}
	return cr, header, nil
}

// splitList splits a cell holding several values.
func splitList(s string) []string {
	out := strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == '|' || r == ' ' || r == ',' || r == '\n' || r == '\t' })
	if len(out) > maxListValues {
		out = out[:maxListValues]
	}
	return out
}

var deviceAliases = map[string]string{
	"name": "hostname", "fqdn": "hostname", "host": "hostname", "dns_name": "hostname",
	"ip_address": "ip", "ips": "ip", "ipv4": "ip", "ipv6": "ip", "address": "ip",
	"mac_address": "mac", "macs": "mac",
	"serial_number": "serial", "sn": "serial",
	"device_kind": "kind", "type": "kind", "device_type": "kind",
	"manufacturer":  "vendor",
	"os":            "os_family",
	"site_location": "location",
}

// ImportDevices reads a devices CSV.
func ImportDevices(ctx context.Context, r io.Reader, zone string, now time.Time, sink adapter.Sink) (Stats, error) {
	var stats Stats
	cr, header, err := open(r)
	if err != nil {
		return stats, err
	}
	for i, h := range header {
		if alias, ok := deviceAliases[h]; ok {
			header[i] = alias
		}
	}
	ts := timestamppb.New(now)
	for {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return stats, nil
		}
		line := 0
		if err == nil && len(rec) > 0 {
			line, _ = cr.FieldPos(0)
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				stats.Rows++
				stats.problem(pe.Line, "unreadable row")
				continue
			}
			return stats, fmt.Errorf("csv: %w", err)
		}
		if blank(rec) {
			continue
		}
		stats.Rows++
		if stats.Rows > maxRows {
			return stats, fmt.Errorf("csv: more than %d rows", maxRows)
		}

		dev := &scanitv1.DeviceSighting{}
		rowZone := zone
		var bad []string
		for i, cell := range rec {
			if i >= len(header) || header[i] == "" {
				continue
			}
			cell = strings.TrimSpace(cell)
			if cell == "" {
				continue
			}
			switch key := header[i]; key {
			case "ip":
				for _, v := range splitList(cell) {
					// "10.0.0.1/24" is accepted; the prefix is dropped.
					addr, _, _ := strings.Cut(v, "/")
					if c, ok := hygiene.CanonIP(addr); ok {
						dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: c})
					} else {
						bad = append(bad, "ip")
					}
				}
			case "mac":
				for _, v := range splitList(cell) {
					if c, ok := hygiene.CanonMAC(v); ok {
						dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: c})
					} else {
						bad = append(bad, "mac")
					}
				}
			case "hostname":
				if c, ok := hygiene.CanonHostname(cell); ok {
					dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: hygiene.HostnameKind(c), Value: c})
				} else {
					bad = append(bad, "hostname")
				}
			case "serial":
				if c, ok := hygiene.CanonIdentifier(scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, cell); ok {
					dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, Value: c})
				} else {
					bad = append(bad, "serial")
				}
			case "agent_id":
				if c, ok := hygiene.CanonIdentifier(scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID, cell); ok {
					dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID, Value: c})
				} else {
					bad = append(bad, "agent_id")
				}
			case "zone":
				rowZone = hygiene.CleanString(cell, hygiene.MaxName)
			case "kind":
				if k := hygiene.ParseDeviceKind(cell); k != scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED {
					dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: "device_kind", Value: hygiene.DeviceKindValue(k), Confidence: importConfidence})
				} else {
					bad = append(bad, "kind")
				}
			default:
				if v := hygiene.CleanString(cell, hygiene.MaxAttrValue); v != "" {
					dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: key, Value: v, Confidence: importConfidence})
				}
			}
		}
		dev.Identifiers = hygiene.Identifiers(dev.Identifiers)
		if len(dev.Identifiers) == 0 {
			stats.problem(line, "no valid identifier (ip, mac, hostname, serial or agent_id)")
			continue
		}
		if len(bad) > 0 && len(stats.Problems) < 20 {
			stats.Problems = append(stats.Problems, fmt.Sprintf("line %d: ignored invalid value in column(s) %s", line, strings.Join(bad, ", ")))
		}
		if err := sink.Emit(ctx, &scanitv1.Observation{
			Source:     scanitv1.Source_SOURCE_IMPORT,
			ObservedAt: ts,
			Zone:       rowZone,
			Kind:       &scanitv1.Observation_Device{Device: dev},
		}); err != nil {
			return stats, err
		}
		stats.Emitted++
	}
}

func blank(rec []string) bool {
	for _, c := range rec {
		if strings.TrimSpace(c) != "" {
			return false
		}
	}
	return true
}

var linkKinds = map[string]scanitv1.LinkKind{
	"":          scanitv1.LinkKind_LINK_KIND_MANUAL,
	"manual":    scanitv1.LinkKind_LINK_KIND_MANUAL,
	"lldp":      scanitv1.LinkKind_LINK_KIND_LLDP,
	"cdp":       scanitv1.LinkKind_LINK_KIND_CDP,
	"mac_table": scanitv1.LinkKind_LINK_KIND_MAC_TABLE,
	"inferred":  scanitv1.LinkKind_LINK_KIND_INFERRED,
}

// ImportLinks reads a links CSV.
func ImportLinks(ctx context.Context, r io.Reader, zone string, now time.Time, sink adapter.Sink) (Stats, error) {
	var stats Stats
	cr, header, err := open(r)
	if err != nil {
		return stats, err
	}
	hasA, hasB := false, false
	for _, h := range header {
		hasA = hasA || strings.HasPrefix(h, "a_")
		hasB = hasB || strings.HasPrefix(h, "b_")
	}
	if !hasA || !hasB {
		return stats, errors.New("csv: a links file needs a_* and b_* columns (a_ip, a_mac, a_hostname, a_serial, a_interface, b_...)")
	}
	ts := timestamppb.New(now)
	for {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return stats, nil
		}
		line := 0
		if err == nil && len(rec) > 0 {
			line, _ = cr.FieldPos(0)
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				stats.Rows++
				stats.problem(pe.Line, "unreadable row")
				continue
			}
			return stats, fmt.Errorf("csv: %w", err)
		}
		if blank(rec) {
			continue
		}
		stats.Rows++
		if stats.Rows > maxRows {
			return stats, fmt.Errorf("csv: more than %d rows", maxRows)
		}

		link := &scanitv1.LinkSighting{A: &scanitv1.Endpoint{}, B: &scanitv1.Endpoint{}, Kind: scanitv1.LinkKind_LINK_KIND_MANUAL}
		rowZone := zone
		problem := ""
		for i, cell := range rec {
			if i >= len(header) {
				break
			}
			cell = strings.TrimSpace(cell)
			if cell == "" {
				continue
			}
			key := header[i]
			switch key {
			case "kind":
				k, ok := linkKinds[strings.ToLower(strings.NewReplacer("-", "_", " ", "_").Replace(cell))]
				if !ok {
					problem = "unknown link kind"
				}
				link.Kind = k
				continue
			case "vlan":
				n, err := strconv.ParseUint(cell, 10, 16)
				if err != nil || n > 4094 {
					problem = "invalid vlan"
				}
				link.Vlan = uint32(n)
				continue
			case "zone":
				rowZone = hygiene.CleanString(cell, hygiene.MaxName)
				continue
			}
			var ep *scanitv1.Endpoint
			switch {
			case strings.HasPrefix(key, "a_"):
				ep = link.A
			case strings.HasPrefix(key, "b_"):
				ep = link.B
			default:
				continue
			}
			switch key[2:] {
			case "ip":
				ep.Identifiers = append(ep.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: cell})
			case "mac":
				ep.Identifiers = append(ep.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: cell})
			case "hostname", "name", "fqdn":
				ep.Identifiers = append(ep.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME, Value: cell})
			case "serial":
				ep.Identifiers = append(ep.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, Value: cell})
			case "interface", "port", "if":
				ep.InterfaceName = hygiene.CleanString(cell, hygiene.MaxName)
			}
		}
		link.A.Identifiers = hygiene.Identifiers(link.A.Identifiers)
		link.B.Identifiers = hygiene.Identifiers(link.B.Identifiers)
		switch {
		case problem != "":
			stats.problem(line, problem)
			continue
		case len(link.A.Identifiers) == 0 || len(link.B.Identifiers) == 0:
			stats.problem(line, "each endpoint needs at least one valid identifier")
			continue
		}
		if err := sink.Emit(ctx, &scanitv1.Observation{
			Source:     scanitv1.Source_SOURCE_IMPORT,
			ObservedAt: ts,
			Zone:       rowZone,
			Kind:       &scanitv1.Observation_Link{Link: link},
		}); err != nil {
			return stats, err
		}
		stats.Emitted++
	}
}
