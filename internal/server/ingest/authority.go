package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"scanit.local/scanit/internal/server/ident"
)

// MaxRemotePlaceholdersPerHour bounds the seen_from_outside devices one
// collector may create in other zones from traffic between two other zones
// (F-20).
const MaxRemotePlaceholdersPerHour = 50

// sourceModes lists the collector modes allowed to push each source (F-28),
// the same mapping the collector enforces. A source missing here is refused
// from collectors whose modes are known. File imports may carry what an
// engine produced (nmap XML, SNMP dumps, flow and Zeek logs); agent
// sightings need the agent mode, since a bundle's origin cannot be told.
var sourceModes = map[string][]string{
	"nmap":      {"scan", "import"},
	"snmp":      {"netgear", "import"},
	"lldp":      {"netgear", "import"},
	"cdp":       {"netgear", "import"},
	"mac_table": {"netgear", "import"},
	"arp":       {"netgear", "import"},
	"flow":      {"flow", "import"},
	"zeek":      {"sensor", "import"},
	"agent":     {"agent"},
	"import":    {"import"},
	// "manual" is refused from collectors: manual facts come from people (F-34)
	"dns_log":      {"import"},
	"firewall_log": {"import"},
	"vpn_log":      {"import"},
}

// allowedModes returns the modes of a collector, nil when unrestricted.
func (c Collector) allowedModes() []string {
	if c.Modes == nil {
		return nil
	}
	if len(c.Modes) == 0 { // nothing recorded: the narrow default (F-34)
		return DefaultModes
	}
	return c.Modes
}

// mayPush reports whether the collector's modes allow a source (F-28).
func (c Collector) mayPush(source string) bool {
	modes := c.allowedModes()
	if modes == nil {
		return true
	}
	for _, m := range sourceModes[source] {
		if slices.Contains(modes, m) {
			return true
		}
	}
	return false
}

// seesTransit reports whether the collector observes traffic that passes by
// (flow export, a passive sensor), and may therefore report conversations
// between two other zones (F-20).
func (c Collector) seesTransit() bool {
	modes := c.allowedModes()
	return modes == nil || slices.Contains(modes, "flow") || slices.Contains(modes, "sensor")
}

// ownEnd reports whether an endpoint of a link or conversation belongs to
// the zone of a zone-bound collector: an address inside a zone CIDR decides;
// otherwise a known device decides by its zone; an unknown endpoint would be
// created in the collector's own zone. Site-wide collectors own every end.
func (b *batch) ownEnd(ctx context.Context, ids []ident.ID, obsZone *zoneInfo) (bool, error) {
	if b.col.ZoneID == "" {
		return true, nil
	}
	own := b.site.byID[b.col.ZoneID]
	for _, id := range ids {
		if id.Kind != ident.IP {
			continue
		}
		addr, err := netip.ParseAddr(id.Value)
		if err != nil {
			continue
		}
		if z, inside := b.site.zoneForIP(addr, own); inside {
			return z != nil && z.id == b.col.ZoneID, nil
		}
	}
	scoped, _ := b.scope(ids, obsZone)
	matches, err := b.lookup(ctx, scoped)
	if err != nil {
		return false, err
	}
	if len(matches) == 0 {
		return true, nil
	}
	devices := make([]string, 0, len(matches))
	for _, m := range matches {
		devices = append(devices, m.device)
	}
	var own2 bool
	if err := b.tx.QueryRow(ctx, // an unplaced device (F-19) belongs to no zone yet: naming it is
		// allowed, placing it is not
		"select exists (select 1 from devices where id = any($1::uuid[]) and (zone_id = $2 or unplaced))",
		devices, b.col.ZoneID).Scan(&own2); err != nil {
		return false, fmt.Errorf("check endpoint zone: %w", err)
	}
	return own2, nil
}

// remotePlaceholderBudget counts a seen_from_outside device created from
// transit traffic and refuses it past the hourly budget (F-20).
func (i *Ingester) remotePlaceholderBudget(col Collector) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	now := i.Now()
	key := "remote:" + col.ID
	bud := i.budgets[key]
	if bud == nil || now.Sub(bud.start) >= time.Hour || now.Before(bud.start) {
		if i.budgets == nil || len(i.budgets) > 10000 {
			i.budgets = map[string]*deviceBudget{}
		}
		bud = &deviceBudget{start: now}
		i.budgets[key] = bud
	}
	bud.created++
	if bud.created > MaxRemotePlaceholdersPerHour {
		return rejectf("this collector may place at most %d devices per hour in other zones from traffic between other zones", MaxRemotePlaceholdersPerHour)
	}
	return nil
}

// missingModes names the modes that would allow a source, for the error.
func missingModes(source string) string {
	if m := sourceModes[source]; len(m) > 0 {
		return strings.Join(m, " or ")
	}
	if source == "manual" {
		return "none: manual facts are not accepted from collectors"
	}
	return "none (unknown source)"
}

// DefaultModes are the modes of a collector whose enrolment named none, and
// what an enrolment token without modes allows (F-34): polling network
// equipment and active scanning, the phase-one collection. Flow export, the
// passive sensor, file imports and host agents must be granted explicitly.
var DefaultModes = []string{"netgear", "scan"}

// Trust classes of facts, best first (F-34, F-40). They are assigned here
// from the collector's enrolled modes and the kind of evidence, never from
// the source a collector claims alone: SNMP data pushed by an import
// collector is a file import, not live SNMP.
const (
	TrustAgent    = 1 // the host's own agent (or a person, through the user API)
	TrustDevice   = 2 // what a device says about itself over SNMP, LLDP, CDP, polled live
	TrustDecoded  = 3 // identity decoded from traffic by the passive sensor
	TrustScan     = 4 // live active scan
	TrustImport   = 5 // file imports
	TrustGuess    = 6 // ARP, flow export, logs: guesses
	TrustMigrated = 7 // values migrated without provenance
)

// trust is the trust class of a fact a collector reports with a source.
func (c Collector) trust(source string) int16 {
	modes := c.allowedModes()
	live := func(mode string) bool { return modes == nil || slices.Contains(modes, mode) }
	engine := false
	switch source {
	case "agent":
		engine = true
		if live("agent") {
			return TrustAgent
		}
	case "snmp", "lldp", "cdp", "mac_table":
		engine = true
		if live("netgear") {
			return TrustDevice
		}
	case "zeek":
		engine = true
		if live("sensor") {
			return TrustDecoded
		}
	case "nmap":
		engine = true
		if live("scan") {
			return TrustScan
		}
	case "import":
		return TrustImport
	case "manual":
		return TrustAgent
	}
	if engine { // engine output that arrived as a file
		return TrustImport
	}
	return TrustGuess
}
