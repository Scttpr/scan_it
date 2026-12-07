// Package policy is the collector's independent safety check. It combines the
// policy sent by the server with a local policy file that only the site
// operator can edit; the result is never looser than either of them. Job
// targets are parsed and expanded here, and engines only ever receive the
// values this package produced.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/window"
)

// Defaults applied when neither policy gives a value.
const (
	DefaultMaxRate        = 100   // packets per second
	DefaultMaxTiming      = 3     // nmap -T3
	DefaultMaxTargetAddrs = 65536 // addresses per job

	// Hard maxima: no policy, local or from the server, can exceed them.
	HardMaxRate        = 10000   // packets per second
	HardMaxTargetAddrs = 1 << 24 // addresses per job (a /8)

	MaxTargetEntries       = 4096 // target strings per job
	maxTargetStringLen     = 100
	hardMaxTiming          = 5
	maxPolicyFileBytes     = 1 << 20
	maxPolicyCIDRs         = 10000
	DefaultMaxSNMPAddrs    = 1024
	nmapPortsMaxLen        = 2048
	nmapPortsMaxComponents = 512
)

// Local is the on-disk policy written by the site operator. When a local
// policy is loaded its allow list is authoritative: an empty list means no
// active job at all. To defer entirely to the server, list 0.0.0.0/0 and ::/0
// explicitly.
type Local struct {
	PassiveOnly         bool     `json:"passive_only"`
	AllowedCIDRs        []string `json:"allowed_cidrs"`
	DeniedCIDRs         []string `json:"denied_cidrs"`
	MaxPacketsPerSecond uint32   `json:"max_packets_per_second"`
	// MaxNmapTiming caps the nmap timing template (0..5). Absent means 3.
	MaxNmapTiming *uint32 `json:"max_nmap_timing"`
	// MaxTargetAddresses caps how many addresses one job may cover.
	MaxTargetAddresses uint64 `json:"max_target_addresses"`
	// Privacy: both the server policy and these switches must be on.
	AllowProcessArgs bool `json:"allow_process_args"`
	AllowUsernames   bool `json:"allow_usernames"`
	// Service and OS detection are off unless allowed here and by the
	// server.
	AllowServiceDetection bool `json:"allow_service_detection"`
	AllowOSDetection      bool `json:"allow_os_detection"`
	// ActiveWindows, when present, restricts active jobs to these
	// maintenance windows, on top of any the server requires. Present but
	// empty means no active job at all.
	ActiveWindows []LocalWindow `json:"active_windows"`
}

// LoadLocal reads and strictly validates a local policy file. Unknown fields
// and malformed CIDRs are errors: a typo must not silently loosen the policy.
func LoadLocal(path string) (*Local, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the policy path is chosen by the local operator
	if err != nil {
		return nil, fmt.Errorf("read local policy: %w", err)
	}
	return ParseLocal(raw)
}

// ParseLocal parses the JSON form of a local policy.
func ParseLocal(raw []byte) (*Local, error) {
	if len(raw) > maxPolicyFileBytes {
		return nil, errors.New("local policy: file too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var l Local
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("local policy: %w", err)
	}
	if dec.More() {
		return nil, errors.New("local policy: trailing data after the JSON object")
	}
	if _, err := parseCIDRList(l.AllowedCIDRs); err != nil {
		return nil, fmt.Errorf("local policy: allowed_cidrs: %w", err)
	}
	if _, err := parseCIDRList(l.DeniedCIDRs); err != nil {
		return nil, fmt.Errorf("local policy: denied_cidrs: %w", err)
	}
	if l.MaxPacketsPerSecond > HardMaxRate {
		return nil, fmt.Errorf("local policy: max_packets_per_second %d is above the hard maximum of %d", l.MaxPacketsPerSecond, HardMaxRate)
	}
	if l.MaxTargetAddresses > HardMaxTargetAddrs {
		return nil, fmt.Errorf("local policy: max_target_addresses %d is above the hard maximum of %d", l.MaxTargetAddresses, HardMaxTargetAddrs)
	}
	if l.MaxNmapTiming != nil && *l.MaxNmapTiming > hardMaxTiming {
		return nil, fmt.Errorf("local policy: max_nmap_timing %d is out of range 0..5", *l.MaxNmapTiming)
	}
	if _, err := parseLocalWindows(l.ActiveWindows); err != nil {
		return nil, fmt.Errorf("local policy: %w", err)
	}
	return &l, nil
}

// Range is an inclusive address range within one address family.
type Range struct {
	First, Last netip.Addr
}

func (r Range) String() string {
	if r.First == r.Last {
		return r.First.String()
	}
	return r.First.String() + "-" + r.Last.String()
}

func (r Range) overlaps(o Range) bool {
	if r.First.Is4() != o.First.Is4() {
		return false
	}
	return r.First.Compare(o.Last) <= 0 && o.First.Compare(r.Last) <= 0
}

// intersect returns the common part of two overlapping ranges.
func (r Range) intersect(o Range) Range {
	out := r
	if o.First.Compare(out.First) > 0 {
		out.First = o.First
	}
	if o.Last.Compare(out.Last) < 0 {
		out.Last = o.Last
	}
	return out
}

func (r Range) contains(o Range) bool {
	if r.First.Is4() != o.First.Is4() {
		return false
	}
	return r.First.Compare(o.First) <= 0 && o.Last.Compare(r.Last) <= 0
}

// Effective is the policy actually enforced: the intersection of what the
// server and the local file allow.
type Effective struct {
	PassiveOnly bool
	// Every layer must contain a target. One layer per policy source.
	allowLayers [][]Range
	denied      []Range
	// invalid is set when a policy could not be understood; every active job
	// is then refused.
	invalid string

	MaxRate            uint32
	MaxTiming          uint32
	MaxTargetAddresses uint64

	// Service (-sV) and OS (-O) detection send probes that are far more
	// intrusive than a port scan; each needs the server policy and the
	// local policy file to allow it.
	AllowServiceDetection bool
	AllowOSDetection      bool

	CollectProcessArgs bool
	CollectUsernames   bool
	// CollectSNMPContact is the server half of the sysContact switch; the
	// local half is the collector's --snmp-collect-contact flag.
	CollectSNMPContact bool
	// CollectDomains is the server half of the domain switch (DNS and TLS
	// names on conversations); the local half is --sensor-collect-domains.
	CollectDomains bool
	// CollectAccessAccounts is the server half of the access-account switch;
	// the local half is --collect-access-accounts.
	CollectAccessAccounts bool

	HasLocal bool

	// Maintenance windows: each layer that requires one must be open.
	serverWindowed bool
	serverWindows  []window.Interval
	localWindowed  bool
	localWindows   []window.Window
	// Ranges of other zones that require a window (F-55): a target
	// touching one also needs that zone's window open.
	windowedRanges []windowedRange
	// Ranges of other zones with their own opt-in (F-62): the part of a
	// target inside one must be inside that zone's allowed CIDRs too.
	overlapRanges []overlapRange

	// ClockSkew is this collector's clock minus the server's, measured at
	// the last poll. Beyond window.Margin, active jobs a window applies to
	// are refused: the margin is what absorbs skew.
	ClockSkew time.Duration
}

type windowedRange struct {
	zone    string
	ranges  []Range
	windows []window.Interval
}

type overlapRange struct {
	zone    string
	ranges  []Range
	allowed []Range // merged
}

// maxOverlapRanges bounds the overlap ranges a server may send.
const maxOverlapRanges = 256

// Combine merges the server policy (nil when the server sent none) with the
// local policy (nil when no file is configured). Restrictions add up:
// passive_only is OR-ed, allow lists are intersected, deny lists are united,
// rates take the lowest value.
func Combine(server *scanitv1.Policy, local *Local) *Effective {
	e := &Effective{
		MaxRate:            DefaultMaxRate,
		MaxTiming:          DefaultMaxTiming,
		MaxTargetAddresses: DefaultMaxTargetAddrs,
		HasLocal:           local != nil,
	}

	// Server layer. A missing server policy allows nothing.
	e.PassiveOnly = server.GetPassiveOnly()
	serverAllowed, skipped := parseCIDRListLenient(server.GetAllowedCidrs())
	_ = skipped // a malformed allow entry only narrows the policy
	e.allowLayers = append(e.allowLayers, mergeRanges(serverAllowed))
	serverDenied, err := parseCIDRList(server.GetDeniedCidrs())
	if err != nil {
		// A deny entry we cannot read might have covered anything.
		e.invalid = "server policy has an unreadable denied CIDR: " + err.Error()
	}
	e.denied = append(e.denied, serverDenied...)
	e.CollectProcessArgs = server.GetCollectProcessArgs()
	e.CollectUsernames = server.GetCollectUsernames()
	e.CollectSNMPContact = server.GetCollectSnmpContact()
	e.CollectDomains = server.GetCollectDomains()
	e.CollectAccessAccounts = server.GetCollectAccessAccounts()
	if server.GetActiveRequiresWindow() {
		e.serverWindowed = true
		e.serverWindows = windowsFromServer(server)
	}
	for i, wr := range server.GetWindowedRanges() {
		if i >= maxWindowedRanges {
			e.invalid = "server policy has too many windowed ranges"
			break
		}
		rs, err := parseCIDRList(wr.GetCidrs())
		if err != nil {
			// A range we cannot read might have covered anything.
			e.invalid = "server policy has an unreadable windowed range: " + err.Error()
			continue
		}
		e.windowedRanges = append(e.windowedRanges, windowedRange{
			zone: clip(wr.GetZoneName(), 64), ranges: rs, windows: intervalsFromServer(wr.GetActiveWindows()),
		})
	}
	for i, or := range server.GetOverlapRanges() {
		if i >= maxOverlapRanges {
			e.invalid = "server policy has too many overlap ranges"
			break
		}
		rs, err := parseCIDRList(or.GetCidrs())
		if err != nil {
			// A range we cannot read might have covered anything.
			e.invalid = "server policy has an unreadable overlap range: " + err.Error()
			continue
		}
		allowed, err := parseCIDRList(or.GetAllowedCidrs())
		if err != nil {
			e.invalid = "server policy has an unreadable opt-in in an overlap range: " + err.Error()
			continue
		}
		e.overlapRanges = append(e.overlapRanges, overlapRange{
			zone: clip(or.GetZoneName(), 64), ranges: rs, allowed: mergeRanges(allowed),
		})
	}

	// Numeric limits. Each side's value defaults to the collector default
	// when it gives none, the stricter of the two applies, and nothing
	// exceeds the hard maximum. A server that names an enormous rate, with
	// no local value to contain it, therefore gets the default and no more.
	serverRate, localRate := uint32(DefaultMaxRate), uint32(DefaultMaxRate)
	serverTiming, localTiming := uint32(DefaultMaxTiming), uint32(DefaultMaxTiming)
	if r := server.GetMaxPacketsPerSecond(); r > 0 {
		serverRate = r
	}
	if t := server.GetMaxNmapTiming(); t > 0 {
		serverTiming = t
	}
	e.AllowServiceDetection = server.GetAllowServiceDetection()
	e.AllowOSDetection = server.GetAllowOsDetection()

	if local != nil {
		e.PassiveOnly = e.PassiveOnly || local.PassiveOnly
		localAllowed, err := parseCIDRList(local.AllowedCIDRs)
		if err != nil {
			e.invalid = "local policy: " + err.Error()
		}
		e.allowLayers = append(e.allowLayers, mergeRanges(localAllowed))
		localDenied, err := parseCIDRList(local.DeniedCIDRs)
		if err != nil {
			e.invalid = "local policy: " + err.Error()
		}
		e.denied = append(e.denied, localDenied...)
		if local.MaxPacketsPerSecond > 0 {
			localRate = local.MaxPacketsPerSecond
		}
		if local.MaxNmapTiming != nil {
			localTiming = *local.MaxNmapTiming
		}
		if local.MaxTargetAddresses > 0 {
			e.MaxTargetAddresses = min(local.MaxTargetAddresses, HardMaxTargetAddrs)
		}
		e.AllowServiceDetection = e.AllowServiceDetection && local.AllowServiceDetection
		e.AllowOSDetection = e.AllowOSDetection && local.AllowOSDetection
		e.CollectProcessArgs = e.CollectProcessArgs && local.AllowProcessArgs
		e.CollectUsernames = e.CollectUsernames && local.AllowUsernames
		if local.ActiveWindows != nil {
			e.localWindowed = true
			ws, err := parseLocalWindows(local.ActiveWindows)
			if err != nil {
				e.invalid = "local policy: " + err.Error()
			}
			e.localWindows = ws
		}
	}
	if local == nil {
		e.AllowServiceDetection, e.AllowOSDetection = false, false
	}
	e.MaxRate = min(serverRate, localRate, HardMaxRate)
	e.MaxTiming = min(serverTiming, localTiming, hardMaxTiming)
	e.denied = mergeRanges(e.denied)
	return e
}

// Offline builds the policy for work done without a server (bundles). There
// the local file is the only authority, so active work requires one.
func Offline(local *Local) *Effective {
	if local == nil {
		e := Combine(nil, nil)
		e.invalid = "no local policy file: active collection without a server needs --policy"
		return e
	}
	everything := &scanitv1.Policy{
		AllowedCidrs:          []string{"0.0.0.0/0", "::/0"},
		CollectProcessArgs:    true,
		CollectUsernames:      true,
		CollectSnmpContact:    true,
		CollectDomains:        true,
		CollectAccessAccounts: true,
		// Offline the local file is the only authority: the "server" half
		// is wide open and the local values (or the defaults) decide.
		MaxPacketsPerSecond:   HardMaxRate,
		MaxNmapTiming:         hardMaxTiming,
		AllowServiceDetection: true,
		AllowOsDetection:      true,
	}
	return Combine(everything, local)
}

// Timing returns the nmap timing template to use for a requested value.
// Zero is the proto default and means "not set".
func (e *Effective) Timing(requested uint32) uint32 {
	if requested == 0 {
		requested = DefaultMaxTiming
	}
	return min(requested, e.MaxTiming, hardMaxTiming)
}

// Decision is the outcome of checking one job.
type Decision struct {
	Allowed bool
	// Reason is set when the job is refused; it is reported to the server.
	Reason string
	// Targets are the validated, canonical targets (CIDR form), IPv4 first.
	// Empty for jobs that send nothing on the network.
	Targets []netip.Prefix
	// WindowEnd, when set, is when an allowed active job must stop: the end
	// of the open maintenance window minus the clock-skew margin.
	WindowEnd time.Time
}

func reject(format string, args ...any) Decision {
	return Decision{Reason: fmt.Sprintf(format, args...)}
}

// CheckJob decides whether a job may run. Jobs that send packets to devices
// (nmap, SNMP) are active; host inventory only reads the local machine.
func (e *Effective) CheckJob(job *scanitv1.Job) Decision {
	switch job.GetKind() {
	case scanitv1.JobKind_JOB_KIND_NMAP_SCAN:
		spec := job.GetNmapScan()
		if spec == nil {
			return reject("nmap job without an nmap_scan spec")
		}
		if spec.GetPorts() != "" {
			if err := ValidateNmapPorts(spec.GetPorts()); err != nil {
				return reject("%v", err)
			}
		}
		if spec.GetServiceDetection() && !e.AllowServiceDetection {
			return reject("service detection (-sV) is not allowed: it needs allow_service_detection in both the server policy and the local policy file")
		}
		if spec.GetOsDetection() && !e.AllowOSDetection {
			return reject("OS detection (-O) is not allowed: it needs allow_os_detection in both the server policy and the local policy file")
		}
		if spec.GetTiming() > hardMaxTiming {
			return reject("nmap timing %d is out of range 0..5", spec.GetTiming())
		}
		return e.CheckActive(spec.GetTargets(), e.MaxTargetAddresses)
	case scanitv1.JobKind_JOB_KIND_SNMP_WALK:
		spec := job.GetSnmpWalk()
		if spec == nil {
			return reject("snmp job without an snmp_walk spec")
		}
		if err := ValidateCredentialRef(spec.GetCredentialRef()); err != nil {
			return reject("%v", err)
		}
		return e.CheckActive(spec.GetTargets(), min(e.MaxTargetAddresses, DefaultMaxSNMPAddrs))
	case scanitv1.JobKind_JOB_KIND_HOST_INVENTORY:
		return Decision{Allowed: true}
	default:
		return reject("unknown job kind %d", int32(job.GetKind()))
	}
}

// CheckActive validates the targets of a job that sends packets.
func (e *Effective) CheckActive(rawTargets []string, maxAddrs uint64) Decision {
	if e.PassiveOnly {
		return reject("zone is passive_only: active jobs are refused")
	}
	if !e.HasLocal {
		return reject("this collector has no local policy file: active jobs are refused (the site operator must allow subnets with --policy)")
	}
	if e.invalid != "" {
		return reject("policy cannot be enforced safely: %s", e.invalid)
	}
	if len(rawTargets) == 0 {
		return reject("job has no targets")
	}
	if len(rawTargets) > MaxTargetEntries {
		return reject("job has %d targets, more than the limit of %d", len(rawTargets), MaxTargetEntries)
	}
	ranges := make([]Range, 0, len(rawTargets))
	for _, raw := range rawTargets {
		r, err := ParseTarget(raw)
		if err != nil {
			return reject("%v", err)
		}
		ranges = append(ranges, r)
	}
	windowEnd, reason := e.checkWindow(now(), ranges)
	if reason != "" {
		return reject("%s", reason)
	}
	for _, r := range ranges {
		for _, d := range e.denied {
			if d.overlaps(r) {
				return reject("target %s touches denied range %s", r, d)
			}
		}
		for i, layer := range e.allowLayers {
			if !containedIn(layer, r) {
				who := "server"
				if i > 0 {
					who = "local"
				}
				return reject("target %s is not fully inside the %s policy's allowed CIDRs", r, who)
			}
		}
		for _, or := range e.overlapRanges {
			for _, z := range or.ranges {
				if !z.overlaps(r) {
					continue
				}
				if inter := z.intersect(r); !containedIn(or.allowed, inter) {
					return reject("target %s reaches %s, which is not opted in to active scanning by zone %q", r, inter, or.zone)
				}
			}
		}
	}
	// Merge overlapping targets so no address is scanned twice, then bound
	// the total size.
	merged := mergeRanges(ranges)
	var total uint64
	for _, r := range merged {
		total = satAdd(total, rangeSize(r))
	}
	if total > maxAddrs {
		return reject("job covers %s addresses, more than the limit of %d", sizeString(total), maxAddrs)
	}
	var prefixes []netip.Prefix
	for _, r := range merged {
		prefixes = append(prefixes, rangeToPrefixes(r)...)
	}
	return Decision{Allowed: true, Targets: prefixes, WindowEnd: windowEnd}
}

func sizeString(n uint64) string {
	if n == ^uint64(0) {
		return "more than 2^64"
	}
	return fmt.Sprintf("%d", n)
}

// ParseTarget accepts exactly a literal IP address or a CIDR. Host names,
// ranges ("a-b"), IPv6 zones, IPv4-mapped IPv6, wildcards and anything else
// are refused: the collector never resolves names for a target, because DNS
// could point a permitted name at a forbidden address. A CIDR with host bits
// set ("10.0.0.5/24") means the whole network, as it does for nmap, and is
// checked as such.
func ParseTarget(raw string) (Range, error) {
	s := raw
	if s == "" {
		return Range{}, errors.New("empty target")
	}
	if len(s) > maxTargetStringLen {
		return Range{}, fmt.Errorf("target too long (%d bytes)", len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ||
			c == '.' || c == ':' || c == '/' || c == '-'
		if !ok {
			return Range{}, fmt.Errorf("target %q is not a literal IP address or CIDR (host names are refused)", raw)
		}
	}
	switch {
	case strings.Contains(s, "/"):
		if strings.Contains(s, "-") {
			return Range{}, fmt.Errorf("target %q mixes a range and a prefix", raw)
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return Range{}, fmt.Errorf("target %q is not a valid CIDR", raw)
		}
		if err := checkFamily(p.Addr(), raw); err != nil {
			return Range{}, err
		}
		p = p.Masked()
		return checkSpecial(Range{First: p.Addr(), Last: lastAddr(p)}, raw)
	case strings.Contains(s, "-"):
		return Range{}, fmt.Errorf("target %q is a range; only literal IP addresses and CIDRs are accepted", raw)
	default:
		a, err := netip.ParseAddr(s)
		if err != nil {
			return Range{}, fmt.Errorf("target %q is not a literal IP address or CIDR (host names are refused)", raw)
		}
		if err := checkFamily(a, raw); err != nil {
			return Range{}, err
		}
		return checkSpecial(Range{First: a, Last: a}, raw)
	}
}

func checkFamily(a netip.Addr, raw string) error {
	if a.Zone() != "" {
		return fmt.Errorf("target %q has an IPv6 zone, which is refused", raw)
	}
	if a.Is4In6() {
		return fmt.Errorf("target %q is an IPv4-mapped IPv6 address, which is refused; use the IPv4 form", raw)
	}
	return nil
}

// parseCIDR reads one policy entry: a CIDR whose host bits are zero, or a
// single address.
func parseCIDR(s string) (Range, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Range{}, errors.New("empty CIDR")
	}
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.Is4In6() {
			return Range{}, fmt.Errorf("%q is not a CIDR or address", s)
		}
		return Range{First: a, Last: a}, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return Range{}, fmt.Errorf("%q is not a valid CIDR", s)
	}
	if p != p.Masked() {
		return Range{}, fmt.Errorf("%q has host bits set; did you mean %s?", s, p.Masked())
	}
	return Range{First: p.Addr(), Last: lastAddr(p)}, nil
}

func parseCIDRList(in []string) ([]Range, error) {
	if len(in) > maxPolicyCIDRs {
		return nil, fmt.Errorf("too many CIDRs (%d)", len(in))
	}
	out := make([]Range, 0, len(in))
	for _, s := range in {
		r, err := parseCIDR(s)
		if err != nil {
			return out, err
		}
		out = append(out, r)
	}
	return out, nil
}

// parseCIDRListLenient skips entries it cannot read; only safe for allow
// lists, where a skipped entry narrows the policy.
func parseCIDRListLenient(in []string) (out []Range, skipped int) {
	for i, s := range in {
		if i >= maxPolicyCIDRs {
			skipped += len(in) - i
			break
		}
		r, err := parseCIDR(s)
		if err != nil {
			skipped++
			continue
		}
		out = append(out, r)
	}
	return out, skipped
}

// lastAddr returns the highest address of a prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	if p.Addr().Is4() {
		b := p.Addr().As4()
		setHostBits(b[:], p.Bits())
		return netip.AddrFrom4(b)
	}
	b := p.Addr().As16()
	setHostBits(b[:], p.Bits())
	return netip.AddrFrom16(b)
}

func setHostBits(b []byte, prefixBits int) {
	for i := prefixBits; i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - uint(i%8))
	}
}

// mergeRanges sorts ranges and merges the ones that overlap or touch.
func mergeRanges(in []Range) []Range {
	if len(in) == 0 {
		return nil
	}
	rs := slices.Clone(in)
	slices.SortFunc(rs, func(a, b Range) int {
		if c := a.First.Compare(b.First); c != 0 {
			return c
		}
		return a.Last.Compare(b.Last)
	})
	out := []Range{rs[0]}
	for _, r := range rs[1:] {
		cur := &out[len(out)-1]
		sameFamily := cur.First.Is4() == r.First.Is4()
		next := cur.Last.Next() // invalid when cur.Last is the highest address
		if sameFamily && (r.First.Compare(cur.Last) <= 0 || (next.IsValid() && r.First == next)) {
			if r.Last.Compare(cur.Last) > 0 {
				cur.Last = r.Last
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// containedIn reports whether r lies entirely inside one of the merged
// ranges. Because the ranges are merged, a target spanning two adjacent
// allowed CIDRs is correctly accepted.
func containedIn(merged []Range, r Range) bool {
	for _, m := range merged {
		if m.contains(r) {
			return true
		}
	}
	return false
}

// rangeSize returns the number of addresses in a range, saturating.
func rangeSize(r Range) uint64 {
	if r.First.Is4() {
		a, b := r.First.As4(), r.Last.As4()
		return uint64(be32(b[:])) - uint64(be32(a[:])) + 1
	}
	a, b := r.First.As16(), r.Last.As16()
	if be64(a[:8]) != be64(b[:8]) {
		return ^uint64(0)
	}
	d := be64(b[8:]) - be64(a[8:])
	if d == ^uint64(0) {
		return d
	}
	return d + 1
}

func be32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func be64(b []byte) uint64 {
	return uint64(be32(b[:4]))<<32 | uint64(be32(b[4:8]))
}

func satAdd(a, b uint64) uint64 {
	if a+b < a {
		return ^uint64(0)
	}
	return a + b
}

// rangeToPrefixes covers a range exactly with the fewest CIDR blocks.
func rangeToPrefixes(r Range) []netip.Prefix {
	var out []netip.Prefix
	first := r.First
	bitLen := first.BitLen()
	for first.IsValid() && first.Compare(r.Last) <= 0 {
		emitted := false
		for bits := 0; bits <= bitLen; bits++ {
			p := netip.PrefixFrom(first, bits)
			if p.Masked().Addr() != first {
				continue
			}
			last := lastAddr(p)
			if last.Compare(r.Last) > 0 {
				continue
			}
			out = append(out, p)
			first = last.Next()
			emitted = true
			break
		}
		if !emitted {
			break // unreachable: bits == bitLen always fits
		}
	}
	return out
}

// ExpandAddrs lists the individual addresses of validated targets, up to
// limit. Used by adapters that talk to one device at a time.
func ExpandAddrs(prefixes []netip.Prefix, limit int) []netip.Addr {
	var out []netip.Addr
	for _, p := range prefixes {
		last := lastAddr(p)
		for a := p.Masked().Addr(); a.IsValid() && a.Compare(last) <= 0; a = a.Next() {
			if len(out) >= limit {
				return out
			}
			out = append(out, a)
		}
	}
	return out
}

var nmapPortsRe = regexp.MustCompile(`^(?:[TU]:)?\d{1,5}(?:-\d{1,5})?(?:,(?:[TU]:)?\d{1,5}(?:-\d{1,5})?)*$`)

var credentialRefRe = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// ValidateCredentialRef checks the name of a locally stored credential. The
// name comes from the server and is treated as hostile.
func ValidateCredentialRef(s string) error {
	if !credentialRefRe.MatchString(s) {
		return errors.New("credential_ref must match [a-z0-9_-]{1,64}")
	}
	return nil
}

// ValidateNmapPorts accepts the numeric subset of nmap's -p syntax:
// "22,80,443", "1-1024", "T:80,U:161". Service names, wildcards and anything
// that could be read as an option are refused.
func ValidateNmapPorts(s string) error {
	if len(s) > nmapPortsMaxLen {
		return errors.New("ports specification too long")
	}
	if !nmapPortsRe.MatchString(s) {
		return fmt.Errorf("ports %q: only numeric ports and ranges are accepted (e.g. 22,80,1000-2000,U:161)", clip(s, 60))
	}
	parts := strings.Split(s, ",")
	if len(parts) > nmapPortsMaxComponents {
		return errors.New("ports specification has too many components")
	}
	for _, part := range parts {
		if len(part) > 2 && part[1] == ':' {
			part = part[2:]
		}
		lo, hi, isRange := strings.Cut(part, "-")
		l, h := atoiPort(lo), atoiPort(hi)
		if l < 0 || l > 65535 || (isRange && (h < 0 || h > 65535 || h < l)) {
			return fmt.Errorf("ports %q: port out of range", clip(s, 60))
		}
	}
	return nil
}

func atoiPort(s string) int {
	if s == "" {
		return -1
	}
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// special lists address ranges that are never a legitimate scan target,
// whatever the policies say. Some are simply not devices (loopback,
// multicast, broadcast, unspecified, link-local, which also needs a zone).
// The others are IPv6 spellings of IPv4 destinations: through a translator
// or a tunnel they reach an IPv4 address that the IPv4 deny list was meant
// to protect, so allowing them would be a way around it.
var special = []struct {
	prefix netip.Prefix
	what   string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "the unspecified network"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved or broadcast"},
	{netip.MustParsePrefix("::/96"), "unspecified, loopback or IPv4-compatible IPv6"},
	{netip.MustParsePrefix("64:ff9b::/96"), "NAT64"},
	{netip.MustParsePrefix("64:ff9b:1::/48"), "NAT64"},
	{netip.MustParsePrefix("2002::/16"), "6to4"},
	{netip.MustParsePrefix("2001::/32"), "Teredo"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
	{netip.MustParsePrefix("ff00::/8"), "multicast"},
}

func checkSpecial(r Range, raw string) (Range, error) {
	for _, s := range special {
		sr := Range{First: s.prefix.Addr(), Last: lastAddr(s.prefix)}
		if sr.overlaps(r) {
			return Range{}, fmt.Errorf("target %q is refused: it is or contains %s addresses (%s)", raw, s.what, s.prefix)
		}
	}
	return r, nil
}

// LocalAllowed renders the local layer of allowed ranges ("(none)" when
// there is no local file).
func (e *Effective) LocalAllowed() string {
	if len(e.allowLayers) < 2 {
		return "(none: no local policy file)"
	}
	return rangesString(e.allowLayers[1])
}

// DeniedString renders the denied ranges of both layers.
func (e *Effective) DeniedString() string { return rangesString(e.denied) }

func rangesString(rs []Range) string {
	if len(rs) == 0 {
		return "(none)"
	}
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		parts = append(parts, r.String())
	}
	return strings.Join(parts, ",")
}
