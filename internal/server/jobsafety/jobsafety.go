// Package jobsafety decides whether an active job may exist. It is the
// server half of the OT safety rule (docs/ARCHITECTURE.md, core rule 6): a
// zone marked passive_only can never be the target of an active job, and
// active scanning is opt-in per subnet. The collector enforces the same rule
// again on its side.
//
// The package is pure so the rule can be tested exhaustively. Job specs are
// hostile input: only literal addresses and CIDRs, a strict port-list
// grammar and a strict credential reference pattern are accepted.
package jobsafety

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/window"
)

// Limits on a job spec.
const (
	MaxTargets     = 256
	MaxPortsLength = 512
	MinIPv4Bits    = 16  // nothing wider than a /16 in one job
	MinIPv6Bits    = 112 // nothing wider than 65536 addresses
	MaxTiming      = 5
	// DefaultMaxTiming applies when a zone sets no maximum (nmap "normal").
	DefaultMaxTiming = 3
)

// Zone is the part of a zone the rule needs.
type Zone struct {
	ID          string
	Name        string
	PassiveOnly bool
	CIDRs       []netip.Prefix
	Allowed     []netip.Prefix // subnets opted in to active scanning
	Denied      []netip.Prefix // always wins over Allowed
	MaxTiming   uint32         // highest nmap timing template allowed; 0 = DefaultMaxTiming
	// Intrusive nmap probes, refused unless the zone allows them.
	AllowServiceDetection bool
	AllowOSDetection      bool
	// Maintenance windows: when RequiresWindow is set, an active job needs
	// one of Windows (the zone's and the site-wide ones) to be open.
	RequiresWindow bool
	Windows        []window.Window
}

// Error is a refusal; Safety is true when the OT safety rule (not just the
// syntax of the spec) is the reason.
type Error struct {
	Safety bool
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

func invalid(format string, args ...any) *Error {
	return &Error{Msg: fmt.Sprintf(format, args...)}
}

func unsafe(format string, args ...any) *Error {
	return &Error{Safety: true, Msg: fmt.Sprintf(format, args...)}
}

// Active reports whether a job kind sends packets to devices.
func Active(kind scanitv1.JobKind) bool {
	return kind == scanitv1.JobKind_JOB_KIND_NMAP_SCAN || kind == scanitv1.JobKind_JOB_KIND_SNMP_WALK
}

// ParseTargets accepts literal addresses and CIDRs only: no host names, no
// nmap ranges, no IPv6 zones, nothing that a tool could interpret as an option.
func ParseTargets(targets []string) ([]netip.Prefix, error) {
	if len(targets) == 0 {
		return nil, invalid("at least one target is required")
	}
	if len(targets) > MaxTargets {
		return nil, invalid("more than %d targets", MaxTargets)
	}
	out := make([]netip.Prefix, 0, len(targets))
	for _, t := range targets {
		var p netip.Prefix
		if strings.ContainsRune(t, '/') {
			parsed, err := netip.ParsePrefix(t)
			if err != nil {
				return nil, invalid("target %q is not a literal address or CIDR", t)
			}
			p = parsed
		} else {
			a, err := netip.ParseAddr(t)
			if err != nil || a.Zone() != "" {
				return nil, invalid("target %q is not a literal address or CIDR", t)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return nil, invalid("target %q is not a plain IPv4 or IPv6 address", t)
		}
		if p.String() != t && netip.PrefixFrom(p.Addr(), p.Addr().BitLen()).Addr().String() != t {
			return nil, invalid("target %q is not in canonical form", t)
		}
		minBits := MinIPv4Bits
		if p.Addr().Is6() {
			minBits = MinIPv6Bits
		}
		if p.Bits() < minBits {
			return nil, invalid("target %q is too wide (minimum prefix length /%d)", t, minBits)
		}
		a := p.Addr()
		if a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
			return nil, invalid("target %q is not a scannable address", t)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// ValidatePorts checks the nmap port list grammar:
//
//	ports = item { "," item } .
//	item  = [ "T:" | "U:" ] number [ "-" number ] .
//
// Numbers are 0..65535 and a range must not be reversed. Empty means the
// engine's default.
func ValidatePorts(ports string) error {
	if ports == "" {
		return nil
	}
	if len(ports) > MaxPortsLength {
		return invalid("ports list is longer than %d characters", MaxPortsLength)
	}
	for _, item := range strings.Split(ports, ",") {
		spec := item
		if strings.HasPrefix(spec, "T:") || strings.HasPrefix(spec, "U:") {
			spec = spec[2:]
		}
		lo, hi, isRange := strings.Cut(spec, "-")
		a, ok := portNumber(lo)
		if !ok {
			return invalid("invalid port list item %q", item)
		}
		if isRange {
			b, ok := portNumber(hi)
			if !ok || b < a {
				return invalid("invalid port range %q", item)
			}
		}
	}
	return nil
}

func portNumber(s string) (int, bool) {
	if s == "" || len(s) > 5 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n <= 65535
}

// ValidateCredentialRef checks the name of a credential stored on the
// collector: [a-z0-9_-]{1,64}. The secret itself never reaches the server.
func ValidateCredentialRef(ref string) error {
	if ref == "" || len(ref) > 64 {
		return invalid("credential_ref must be 1 to 64 characters of [a-z0-9_-]")
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return invalid("credential_ref must be 1 to 64 characters of [a-z0-9_-]")
		}
	}
	return nil
}

// ValidateSpec checks the syntax of a job and returns its targets (none for
// a job that is not active).
func ValidateSpec(job *scanitv1.Job) ([]netip.Prefix, error) {
	if job == nil {
		return nil, invalid("job is missing")
	}
	switch job.GetKind() {
	case scanitv1.JobKind_JOB_KIND_NMAP_SCAN:
		spec := job.GetNmapScan()
		if spec == nil {
			return nil, invalid("an nmap scan job needs an nmap_scan spec")
		}
		if spec.GetTiming() > MaxTiming {
			return nil, invalid("timing must be between 0 and %d", MaxTiming)
		}
		if err := ValidatePorts(spec.GetPorts()); err != nil {
			return nil, err
		}
		return ParseTargets(spec.GetTargets())
	case scanitv1.JobKind_JOB_KIND_SNMP_WALK:
		spec := job.GetSnmpWalk()
		if spec == nil {
			return nil, invalid("an SNMP walk job needs an snmp_walk spec")
		}
		if err := ValidateCredentialRef(spec.GetCredentialRef()); err != nil {
			return nil, err
		}
		return ParseTargets(spec.GetTargets())
	case scanitv1.JobKind_JOB_KIND_HOST_INVENTORY:
		if job.GetNmapScan() != nil || job.GetSnmpWalk() != nil {
			return nil, invalid("a host inventory job takes no scan spec")
		}
		return nil, nil
	}
	return nil, invalid("unknown job kind")
}

func within(t netip.Prefix, set []netip.Prefix) bool {
	for _, p := range set {
		if p.Bits() <= t.Bits() && p.Contains(t.Addr()) {
			return true
		}
	}
	return false
}

// CheckTargets applies the safety rule to the targets of an active job for a
// collector bound to zone own (nil when it has none). site lists every zone
// of the site, own included. There is no override.
func CheckTargets(targets []netip.Prefix, own *Zone, site []Zone) error {
	if own == nil {
		return unsafe("the collector is not bound to a zone; active jobs need one")
	}
	if own.PassiveOnly {
		return unsafe("zone %q is passive only: no active job may target it", own.Name)
	}
	for _, t := range targets {
		// A passive-only zone is off limits whoever asks, including when
		// another zone reuses or contains its range.
		for _, z := range site {
			if !z.PassiveOnly {
				continue
			}
			for _, c := range z.CIDRs {
				if c.Overlaps(t) {
					return unsafe("target %s overlaps passive-only zone %q", t, z.Name)
				}
			}
		}
		// Denied subnets of every zone apply, not only the collector's own:
		// a zone that contains another cannot reach into its denied ranges.
		for _, d := range own.Denied {
			if d.Overlaps(t) {
				return unsafe("target %s overlaps denied subnet %s of zone %q", t, d, own.Name)
			}
		}
		for _, z := range site {
			for _, d := range z.Denied {
				if d.Overlaps(t) {
					return unsafe("target %s overlaps denied subnet %s of zone %q", t, d, z.Name)
				}
			}
		}
		if !within(t, own.CIDRs) {
			return unsafe("target %s is outside the subnets of the collector's zone %q", t, own.Name)
		}
		if !within(t, own.Allowed) {
			return unsafe("target %s is not inside a subnet opted in to active scanning in zone %q", t, own.Name)
		}
		// Another zone's range is opted in by that zone only (F-62): the
		// part of the target inside it must be inside its own opt-in.
		for _, z := range site {
			if z.ID == own.ID {
				continue
			}
			for _, c := range z.CIDRs {
				if !c.Overlaps(t) {
					continue
				}
				inter := t
				if c.Bits() > t.Bits() {
					inter = c
				}
				if !within(inter, z.Allowed) {
					return unsafe("target %s reaches %s, which is not opted in to active scanning by zone %q", t, inter, z.Name)
				}
			}
		}
	}
	return nil
}

// OverlappingZones lists the other zones of the site, not passive only,
// whose ranges overlap the subnets own opts in to active scanning: the
// collector receives them with their own opt-in and applies the same rule
// (F-62). Passive-only zones already reach it as denied ranges.
func OverlappingZones(own *Zone, site []Zone) []*Zone {
	if own == nil {
		return nil
	}
	var out []*Zone
	for i := range site {
		z := &site[i]
		if z.ID == own.ID || z.PassiveOnly {
			continue
		}
		if overlapsAny(z.CIDRs, own.Allowed) {
			out = append(out, z)
		}
	}
	return out
}

// Check validates a job and, when it is active, applies the safety rule.
func Check(job *scanitv1.Job, own *Zone, site []Zone) error {
	targets, err := ValidateSpec(job)
	if err != nil {
		return err
	}
	if !Active(job.GetKind()) {
		return nil
	}
	if err := CheckTargets(targets, own, site); err != nil {
		return err
	}
	// The zone caps how aggressive a scan may be.
	limit := own.MaxTiming
	if limit == 0 {
		limit = DefaultMaxTiming
	}
	if t := job.GetNmapScan().GetTiming(); t > limit {
		return unsafe("nmap timing %d exceeds the maximum %d allowed in zone %q", t, limit, own.Name)
	}
	// Version probing (-sV) and OS fingerprinting (-O) send unusual packets
	// that fragile devices dislike: opt-in per zone.
	if job.GetNmapScan().GetServiceDetection() && !own.AllowServiceDetection {
		return unsafe("service detection (-sV) is not allowed in zone %q", own.Name)
	}
	if job.GetNmapScan().GetOsDetection() && !own.AllowOSDetection {
		return unsafe("OS detection (-O) is not allowed in zone %q", own.Name)
	}
	return nil
}

func overlapsAny(set []netip.Prefix, targets []netip.Prefix) bool {
	for _, c := range set {
		for _, t := range targets {
			if c.Overlaps(t) {
				return true
			}
		}
	}
	return false
}

// windowZones lists the zones whose window rule applies to targets: own
// when it requires a window, and every other zone of the site that requires
// one and whose ranges overlap a target.
func windowZones(targets []netip.Prefix, own *Zone, site []Zone) []*Zone {
	var out []*Zone
	if own != nil && own.RequiresWindow {
		out = append(out, own)
	}
	for i := range site {
		z := &site[i]
		if !z.RequiresWindow || (own != nil && z.ID == own.ID) {
			continue
		}
		if overlapsAny(z.CIDRs, targets) {
			out = append(out, z)
		}
	}
	return out
}

// WindowedZones lists the other zones of the site that require a window and
// whose ranges overlap the subnets own opts in to active scanning: the
// collector receives them so it applies the same rule (F-55).
func WindowedZones(own *Zone, site []Zone) []*Zone {
	if own == nil {
		return nil
	}
	var out []*Zone
	for _, z := range windowZones(own.Allowed, nil, site) {
		if z.ID != own.ID {
			out = append(out, z)
		}
	}
	return out
}

// CheckWindow applies the maintenance-window rule to an active job with
// targets for a collector bound to zone own at time now. Every zone whose
// rule applies (own, and any zone of site overlapping a target, see
// windowZones) must have a window open, shrunk by window.Margin at both
// ends; the effective window is their intersection (open at now exactly
// when each is, since each zone's occurrences are merged). A zone nested in
// another cannot be scanned outside its windows through the outer zone's
// collector. It is checked when the job is created and again when it is
// handed out.
func CheckWindow(targets []netip.Prefix, own *Zone, site []Zone, now time.Time) error {
	for _, z := range windowZones(targets, own, site) {
		prefix := fmt.Sprintf("zone %q requires a maintenance window for active jobs", z.Name)
		if z != own {
			prefix = fmt.Sprintf("a target overlaps zone %q, which requires a maintenance window for active jobs,", z.Name)
		}
		if len(z.Windows) == 0 {
			return unsafe("%s and no maintenance window is defined", prefix)
		}
		occ := window.Expand(z.Windows, now, now.Add(window.Horizon))
		if _, ok := window.OpenAt(occ, now, window.Margin); !ok {
			msg := prefix + " and no maintenance window is open now"
			if next, ok := window.Next(z.Windows, now); ok {
				msg += fmt.Sprintf(" (next: %s to %s UTC)", next.Start.UTC().Format("Mon 2006-01-02 15:04"), next.End.UTC().Format("15:04"))
			}
			return unsafe("%s", msg)
		}
	}
	return nil
}
