package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

func u32(n uint32) *uint32 { return &n }

func nmapJob(targets ...string) *scanitv1.Job {
	return &scanitv1.Job{
		Id: "j", Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN,
		Spec: &scanitv1.Job_NmapScan{NmapScan: &scanitv1.NmapScanSpec{Targets: targets}},
	}
}

func snmpJob(ref string, targets ...string) *scanitv1.Job {
	return &scanitv1.Job{
		Id: "j", Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK,
		Spec: &scanitv1.Job_SnmpWalk{SnmpWalk: &scanitv1.SnmpWalkSpec{Targets: targets, CredentialRef: ref}},
	}
}

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in          string
		first, last string
		errContains string
	}{
		{in: "10.0.0.1", first: "10.0.0.1", last: "10.0.0.1"},
		{in: "10.0.0.0/24", first: "10.0.0.0", last: "10.0.0.255"},
		{in: "10.0.0.77/24", first: "10.0.0.0", last: "10.0.0.255"}, // host bits: the whole network
		{in: "10.0.0.1/32", first: "10.0.0.1", last: "10.0.0.1"},
		{in: "0.0.0.0/0", errContains: "is refused"},
		{in: "2001:db8::1", first: "2001:db8::1", last: "2001:db8::1"},
		{in: "2001:DB8::/64", first: "2001:db8::", last: "2001:db8::ffff:ffff:ffff:ffff"},
		{in: "::/0", errContains: "is refused"},

		// Refused.
		{in: "", errContains: "empty"},
		{in: "plc1.plant.example", errContains: "host names are refused"},
		{in: "localhost", errContains: "host names are refused"},
		{in: "cafe", errContains: "host names are refused"}, // hex letters only, still a name
		{in: "10.0.0.1-10.0.0.9", errContains: "range"},
		{in: "10.0.0.1-9", errContains: "range"},
		{in: "10.0.0-5.1", errContains: "range"},
		{in: "10.0.0.0-255/24", errContains: "range"},
		{in: "10.0.0.*", errContains: "refused"},
		{in: "10.0.0.1,10.0.0.2", errContains: "refused"},
		{in: "10.0.0.1 10.0.0.2", errContains: "refused"},
		{in: " 10.0.0.1", errContains: "refused"},
		{in: "10.0.0.1\n", errContains: "refused"},
		{in: "-iL", errContains: "refused"},
		{in: "--script=vuln", errContains: "refused"},
		{in: "-oN/tmp/x", errContains: "refused"},
		{in: "10.0.0.256", errContains: "refused"},
		{in: "10.0.0", errContains: "refused"},
		{in: "010.0.0.1", errContains: "refused"},
		{in: "10.0.0.0/33", errContains: "not a valid CIDR"},
		{in: "10.0.0.0/", errContains: "not a valid CIDR"},
		{in: "/24", errContains: "not a valid CIDR"},
		{in: "10.0.0.0/24/24", errContains: "not a valid CIDR"},
		{in: "fe80::1%eth0", errContains: "refused"},
		{in: "::ffff:10.0.0.1", errContains: "IPv4-mapped"},
		{in: "::ffff:10.0.0.0/120", errContains: "IPv4-mapped"},
		{in: "2001:db8::/129", errContains: "not a valid CIDR"},
		{in: "0x0a000001", errContains: "refused"},
		{in: "167772161", errContains: "refused"}, // decimal integer form of 10.0.0.1
		{in: strings.Repeat("1", 200), errContains: "too long"},
		{in: "10.0.0.1\x00", errContains: "refused"},
		{in: "１０.0.0.1", errContains: "refused"}, // full-width digits
	}
	for _, tt := range tests {
		r, err := ParseTarget(tt.in)
		if tt.errContains != "" {
			if err == nil {
				t.Errorf("ParseTarget(%q) = %v, want an error containing %q", tt.in, r, tt.errContains)
			} else if !strings.Contains(err.Error(), tt.errContains) {
				t.Errorf("ParseTarget(%q) error = %q, want it to contain %q", tt.in, err, tt.errContains)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseTarget(%q): %v", tt.in, err)
			continue
		}
		if r.First.String() != tt.first || r.Last.String() != tt.last {
			t.Errorf("ParseTarget(%q) = %s..%s, want %s..%s", tt.in, r.First, r.Last, tt.first, tt.last)
		}
	}
}

func TestCheckJob(t *testing.T) {
	type tc struct {
		name   string
		server *scanitv1.Policy
		local  *Local
		job    *scanitv1.Job
		// allowed targets expected, or the rejection reason substring
		want   []netip.Prefix
		reject string
	}
	srv := func(allowed []string, denied ...string) *scanitv1.Policy {
		return &scanitv1.Policy{AllowedCidrs: allowed, DeniedCidrs: denied}
	}
	loc := func(allowed []string, denied ...string) *Local {
		return &Local{AllowedCIDRs: allowed, DeniedCIDRs: denied}
	}
	all := []string{"0.0.0.0/0", "::/0"}
	big := &Local{AllowedCIDRs: all, MaxTargetAddresses: 1 << 40}

	tests := []tc{
		// --- the basic rule ---
		{
			name: "inside both allow lists", server: srv([]string{"10.1.0.0/16"}), local: loc([]string{"10.1.2.0/24"}),
			job: nmapJob("10.1.2.0/25"), want: prefixes("10.1.2.0/25"),
		},
		{
			name: "single address", server: srv([]string{"10.1.0.0/16"}), local: loc([]string{"10.1.0.0/16"}),
			job: nmapJob("10.1.2.3"), want: prefixes("10.1.2.3/32"),
		},
		{
			name: "exactly the allowed cidr", server: srv([]string{"10.1.2.0/24"}), local: loc([]string{"10.1.2.0/24"}),
			job: nmapJob("10.1.2.0/24"), want: prefixes("10.1.2.0/24"),
		},
		{
			name: "host bits set means the whole network", server: srv([]string{"10.1.2.0/24"}), local: loc([]string{"10.1.2.0/24"}),
			job: nmapJob("10.1.2.99/24"), want: prefixes("10.1.2.0/24"),
		},
		{
			name: "host bits set, network wider than allowed", server: srv(all), local: loc([]string{"10.1.2.0/25"}),
			job: nmapJob("10.1.2.5/24"), reject: "not fully inside the local",
		},

		// --- fail closed without a local policy ---
		{
			name: "no local policy: nmap refused even if the server allows everything", server: srv(all), local: nil,
			job: nmapJob("10.1.2.3"), reject: "no local policy file",
		},
		{
			name: "no local policy: snmp refused", server: srv(all), local: nil,
			job: snmpJob("core", "10.1.2.3"), reject: "no local policy file",
		},
		{
			name: "no local policy: host inventory still allowed", server: srv(nil), local: nil,
			job: &scanitv1.Job{Id: "j", Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY}, want: nil,
		},
		{
			name: "no local and no server policy", server: nil, local: nil,
			job: nmapJob("10.1.2.3"), reject: "no local policy file",
		},
		{
			name: "local policy with an empty allow list allows nothing", server: srv(all), local: &Local{},
			job: nmapJob("10.1.2.3"), reject: "not fully inside the local",
		},

		// --- the server cannot loosen the local policy ---
		{
			name: "server allows more than local", server: srv(all), local: loc([]string{"10.1.2.0/24"}),
			job: nmapJob("10.1.3.1"), reject: "not fully inside the local",
		},
		{
			name: "target wider than local allow", server: srv(all), local: loc([]string{"10.1.2.0/24"}),
			job: nmapJob("10.1.0.0/16"), reject: "not fully inside the local",
		},
		{
			name: "local allows more than server", server: srv([]string{"10.1.2.0/24"}), local: loc(all),
			job: nmapJob("10.1.3.1"), reject: "not fully inside the server",
		},
		{
			name: "server sent no policy at all", server: nil, local: loc(all),
			job: nmapJob("10.1.2.3"), reject: "not fully inside the server",
		},
		{
			name: "server allow list empty", server: srv(nil), local: loc(all),
			job: nmapJob("10.1.2.3"), reject: "not fully inside the server",
		},
		{
			name: "one target of several outside", server: srv(all), local: loc([]string{"10.1.2.0/24"}),
			job: nmapJob("10.1.2.1", "10.1.2.2", "192.168.0.1"), reject: "192.168.0.1",
		},

		// --- deny always wins ---
		{
			name: "local deny inside the target", server: srv(all), local: loc(all, "10.1.2.200"),
			job: nmapJob("10.1.2.0/24"), reject: "touches denied",
		},
		{
			name: "server deny inside the target", server: srv(all, "10.1.2.128/25"), local: loc(all),
			job: nmapJob("10.1.2.0/24"), reject: "touches denied",
		},
		{
			name: "target inside a denied range", server: srv(all), local: loc(all, "10.0.0.0/8"),
			job: nmapJob("10.1.2.3"), reject: "touches denied",
		},
		{
			name: "deny equal to allow", server: srv([]string{"10.1.2.0/24"}), local: loc([]string{"10.1.2.0/24"}, "10.1.2.0/24"),
			job: nmapJob("10.1.2.7"), reject: "touches denied",
		},
		{
			name: "deny next to the target does not block it", server: srv(all), local: loc(all, "10.1.3.0/24"),
			job: nmapJob("10.1.2.0/24"), want: prefixes("10.1.2.0/24"),
		},
		{
			name: "deny at the first address of the target", server: srv(all), local: loc(all, "10.1.2.0"),
			job: nmapJob("10.1.2.0/24"), reject: "touches denied",
		},
		{
			name: "deny at the last address of the target", server: srv(all), local: loc(all, "10.1.2.255"),
			job: nmapJob("10.1.2.0/24"), reject: "touches denied",
		},
		{
			name: "ipv4 deny does not block ipv6", server: srv(all), local: loc(all, "0.0.0.0/0"),
			job: nmapJob("2001:db8::1"), want: prefixes("2001:db8::1/128"),
		},
		{
			name: "deny everything", server: srv(all), local: loc(all, "0.0.0.0/0", "::/0"),
			job: nmapJob("10.1.2.3"), reject: "touches denied",
		},

		// --- passive_only ---
		{
			name: "server passive_only", server: &scanitv1.Policy{PassiveOnly: true, AllowedCidrs: all}, local: loc(all),
			job: nmapJob("10.1.2.3"), reject: "passive_only",
		},
		{
			name: "local passive_only", server: srv(all), local: &Local{PassiveOnly: true, AllowedCIDRs: all},
			job: nmapJob("10.1.2.3"), reject: "passive_only",
		},
		{
			name: "passive_only refuses snmp too", server: srv(all), local: &Local{PassiveOnly: true, AllowedCIDRs: all},
			job: snmpJob("core", "10.1.2.3"), reject: "passive_only",
		},
		{
			name: "passive_only allows host inventory", server: &scanitv1.Policy{PassiveOnly: true}, local: &Local{PassiveOnly: true},
			job: &scanitv1.Job{Id: "j", Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY}, want: nil,
		},

		// --- overlaps and unions ---
		{
			name: "target spanning two adjacent allowed cidrs", server: srv(all), local: loc([]string{"10.1.2.0/24", "10.1.3.0/24"}),
			job: nmapJob("10.1.2.0/23"), want: prefixes("10.1.2.0/23"),
		},
		{
			name: "target spanning two allowed cidrs with a gap", server: srv(all), local: loc([]string{"10.1.2.0/24", "10.1.4.0/24"}),
			job: nmapJob("10.1.2.0/22"), reject: "not fully inside the local",
		},
		{
			name: "overlapping allowed cidrs", server: srv(all), local: loc([]string{"10.1.0.0/16", "10.1.2.0/24", "10.1.2.128/25"}),
			job: nmapJob("10.1.2.0/24"), want: prefixes("10.1.2.0/24"),
		},
		{
			name: "overlapping targets are merged", server: srv(all), local: loc(all),
			job: nmapJob("10.1.2.0/24", "10.1.2.128/25", "10.1.2.5"), want: prefixes("10.1.2.0/24"),
		},
		{
			name: "adjacent targets are merged", server: srv(all), local: loc(all),
			job: nmapJob("10.1.3.0/24", "10.1.2.0/24"), want: prefixes("10.1.2.0/23"),
		},
		{
			name: "duplicate targets", server: srv(all), local: loc(all),
			job: nmapJob("10.1.2.3", "10.1.2.3"), want: prefixes("10.1.2.3/32"),
		},
		{
			name: "ipv4 and ipv6 targets, ipv4 first", server: srv(all), local: loc(all),
			job: nmapJob("2001:db8::1", "10.1.2.3"), want: prefixes("10.1.2.3/32", "2001:db8::1/128"),
		},

		// --- IPv6 ---
		{
			name: "ipv6 inside", server: srv([]string{"2001:db8:1::/48"}), local: loc([]string{"2001:db8:1:2::/64"}),
			job: nmapJob("2001:db8:1:2::/120"), want: prefixes("2001:db8:1:2::/120"),
		},
		{
			name: "ipv6 outside", server: srv(all), local: loc([]string{"2001:db8:1:2::/64"}),
			job: nmapJob("2001:db8:1:3::1"), reject: "not fully inside the local",
		},
		{
			name: "ipv6 not covered by an ipv4-only allow list", server: srv(all), local: loc([]string{"0.0.0.0/0"}),
			job: nmapJob("2001:db8::1"), reject: "not fully inside the local",
		},
		{
			name: "ipv6 /64 is too many addresses", server: srv(all), local: loc(all),
			job: nmapJob("2001:db8::/64"), reject: "more than the limit",
		},
		{
			name: "ipv4-mapped ipv6 cannot dodge an ipv4 deny", server: srv(all), local: loc(all, "10.0.0.0/8"),
			job: nmapJob("::ffff:10.1.2.3"), reject: "IPv4-mapped",
		},

		// --- /0 and size limits ---
		{
			name: "/0 against a narrower allow list", server: srv(all), local: loc([]string{"10.0.0.0/8"}),
			job: nmapJob("0.0.0.0/0"), reject: "is refused",
		},
		{
			name: "/0 allowed by lists but over the size limit", server: srv(all), local: loc(all),
			job: nmapJob("0.0.0.0/0"), reject: "is refused",
		},
		{
			name: "::/0 allowed by lists but over the size limit", server: srv(all), local: big,
			job: nmapJob("::/0"), reject: "is refused",
		},
		{
			name: "/16 is the default ceiling", server: srv(all), local: loc(all),
			job: nmapJob("10.1.0.0/16"), want: prefixes("10.1.0.0/16"),
		},
		{
			name: "/15 is over the default ceiling", server: srv(all), local: loc(all),
			job: nmapJob("10.0.0.0/15"), reject: "more than the limit",
		},
		{
			name: "many small targets add up", server: srv(all), local: &Local{AllowedCIDRs: all, MaxTargetAddresses: 300},
			job: nmapJob("10.1.2.0/24", "10.1.4.0/24"), reject: "more than the limit",
		},
		{
			name: "local limit raised", server: srv(all), local: big,
			job: nmapJob("10.0.0.0/8"), want: prefixes("10.0.0.0/8"),
		},

		// --- hostile specs ---
		{name: "no targets", server: srv(all), local: loc(all), job: nmapJob(), reject: "no targets"},
		{name: "empty target", server: srv(all), local: loc(all), job: nmapJob(""), reject: "empty target"},
		{name: "hostname", server: srv(all), local: loc(all), job: nmapJob("scanme.example.org"), reject: "host names are refused"},
		{name: "range", server: srv(all), local: loc(all), job: nmapJob("10.1.2.1-50"), reject: "range"},
		{name: "option injection in targets", server: srv(all), local: loc(all), job: nmapJob("--script=default"), reject: "refused"},
		{name: "option injection in a later target", server: srv(all), local: loc(all), job: nmapJob("10.1.2.3", "-iL/etc/passwd"), reject: "refused"},
		{
			name: "missing spec", server: srv(all), local: loc(all),
			job: &scanitv1.Job{Id: "j", Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN}, reject: "without an nmap_scan spec",
		},
		{
			name: "kind and spec disagree", server: srv(all), local: loc(all),
			job: &scanitv1.Job{Id: "j", Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK, Spec: nmapJob("10.1.2.3").Spec}, reject: "without an snmp_walk spec",
		},
		{
			name: "unknown kind", server: srv(all), local: loc(all),
			job: &scanitv1.Job{Id: "j", Kind: scanitv1.JobKind(99)}, reject: "unknown job kind",
		},
		{
			name: "unspecified kind", server: srv(all), local: loc(all),
			job: &scanitv1.Job{Id: "j"}, reject: "unknown job kind",
		},
		{
			name: "bad ports", server: srv(all), local: loc(all),
			job:    &scanitv1.Job{Id: "j", Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN, Spec: &scanitv1.Job_NmapScan{NmapScan: &scanitv1.NmapScanSpec{Targets: []string{"10.1.2.3"}, Ports: "80 --script vuln"}}},
			reject: "only numeric ports",
		},
		{
			name: "timing out of range", server: srv(all), local: loc(all),
			job:    &scanitv1.Job{Id: "j", Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN, Spec: &scanitv1.Job_NmapScan{NmapScan: &scanitv1.NmapScanSpec{Targets: []string{"10.1.2.3"}, Timing: 6}}},
			reject: "timing",
		},

		// --- snmp specifics ---
		{
			name: "snmp ok", server: srv(all), local: loc([]string{"10.1.2.0/24"}),
			job: snmpJob("core-switches_v3", "10.1.2.1", "10.1.2.2"), want: prefixes("10.1.2.1/32", "10.1.2.2/32"),
		},
		{
			name: "snmp outside", server: srv(all), local: loc([]string{"10.1.2.0/24"}),
			job: snmpJob("core", "10.1.9.1"), reject: "not fully inside the local",
		},
		{name: "snmp empty credential_ref", server: srv(all), local: loc(all), job: snmpJob("", "10.1.2.1"), reject: "credential_ref"},
		{name: "snmp credential_ref path traversal", server: srv(all), local: loc(all), job: snmpJob("../../etc/shadow", "10.1.2.1"), reject: "credential_ref"},
		{name: "snmp credential_ref upper case", server: srv(all), local: loc(all), job: snmpJob("Core", "10.1.2.1"), reject: "credential_ref"},
		{name: "snmp credential_ref too long", server: srv(all), local: loc(all), job: snmpJob(strings.Repeat("a", 65), "10.1.2.1"), reject: "credential_ref"},
		{name: "snmp too many addresses", server: srv(all), local: loc(all), job: snmpJob("core", "10.1.0.0/20"), reject: "more than the limit"},

		// --- unreadable policies fail closed ---
		{
			name: "server denied entry unreadable", server: srv(all, "not-a-cidr"), local: loc(all),
			job: nmapJob("10.1.2.3"), reject: "cannot be enforced safely",
		},
		{
			name: "server denied entry with host bits", server: srv(all, "10.1.2.3/24"), local: loc(all),
			job: nmapJob("192.168.1.1"), reject: "cannot be enforced safely",
		},
		{
			name: "server allowed entry unreadable is skipped", server: srv([]string{"bogus", "10.1.2.0/24"}), local: loc(all),
			job: nmapJob("10.1.2.3"), want: prefixes("10.1.2.3/32"),
		},
		{
			name: "server allowed entry with host bits is skipped, not widened", server: srv([]string{"10.1.2.3/16"}), local: loc(all),
			job: nmapJob("10.1.9.9"), reject: "not fully inside the server",
		},
		{
			name: "local policy built in code with a bad cidr", server: srv(all), local: loc([]string{"10.1.2.0/24"}, "garbage"),
			job: nmapJob("10.1.2.3"), reject: "cannot be enforced safely",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Combine(tt.server, tt.local).CheckJob(tt.job)
			if tt.reject != "" {
				if d.Allowed {
					t.Fatalf("job allowed with targets %v; want a rejection containing %q", d.Targets, tt.reject)
				}
				if !strings.Contains(d.Reason, tt.reject) {
					t.Fatalf("reason = %q, want it to contain %q", d.Reason, tt.reject)
				}
				if len(d.Targets) != 0 {
					t.Fatalf("a rejected job must carry no targets, got %v", d.Targets)
				}
				return
			}
			if !d.Allowed {
				t.Fatalf("job rejected: %s", d.Reason)
			}
			if fmt.Sprint(d.Targets) != fmt.Sprint(tt.want) {
				t.Fatalf("targets = %v, want %v", d.Targets, tt.want)
			}
		})
	}
}

func TestCombineLimits(t *testing.T) {
	all := []string{"0.0.0.0/0"}
	tests := []struct {
		name       string
		server     *scanitv1.Policy
		local      *Local
		wantRate   uint32
		wantTiming uint32 // for a requested timing of 5
		wantUsers  bool
	}{
		{"defaults", &scanitv1.Policy{}, &Local{AllowedCIDRs: all}, DefaultMaxRate, 3, false},
		{"server rate above the default needs a local value too", &scanitv1.Policy{MaxPacketsPerSecond: 500}, &Local{AllowedCIDRs: all}, DefaultMaxRate, 3, false},
		{"server rate below the default applies", &scanitv1.Policy{MaxPacketsPerSecond: 30}, &Local{AllowedCIDRs: all}, 30, 3, false},
		{"both raise the rate", &scanitv1.Policy{MaxPacketsPerSecond: 500}, &Local{MaxPacketsPerSecond: 800}, 500, 3, false},
		{"local rate lower than server", &scanitv1.Policy{MaxPacketsPerSecond: 500}, &Local{MaxPacketsPerSecond: 50}, 50, 3, false},
		{"local rate higher than server cannot raise it", &scanitv1.Policy{MaxPacketsPerSecond: 50}, &Local{MaxPacketsPerSecond: 5000}, 50, 3, false},
		{"local rate alone", &scanitv1.Policy{}, &Local{MaxPacketsPerSecond: 20}, 20, 3, false},
		{"local timing cap", &scanitv1.Policy{}, &Local{MaxNmapTiming: u32(2)}, DefaultMaxRate, 2, false},
		{"local timing 4 alone does not raise the cap", &scanitv1.Policy{}, &Local{MaxNmapTiming: u32(4)}, DefaultMaxRate, 3, false},
		{"local timing cap zero", &scanitv1.Policy{}, &Local{MaxNmapTiming: u32(0)}, DefaultMaxRate, 0, false},
		{"usernames need both switches: server only", &scanitv1.Policy{CollectUsernames: true}, &Local{}, DefaultMaxRate, 3, false},
		{"usernames need both switches: local only", &scanitv1.Policy{}, &Local{AllowUsernames: true}, DefaultMaxRate, 3, false},
		{"usernames with both", &scanitv1.Policy{CollectUsernames: true}, &Local{AllowUsernames: true}, DefaultMaxRate, 3, true},
	}
	for _, tt := range tests {
		e := Combine(tt.server, tt.local)
		if e.MaxRate != tt.wantRate {
			t.Errorf("%s: MaxRate = %d, want %d", tt.name, e.MaxRate, tt.wantRate)
		}
		if got := e.Timing(5); got != tt.wantTiming {
			t.Errorf("%s: Timing(5) = %d, want %d", tt.name, got, tt.wantTiming)
		}
		if e.CollectUsernames != tt.wantUsers {
			t.Errorf("%s: CollectUsernames = %v", tt.name, e.CollectUsernames)
		}
	}
	e := Combine(&scanitv1.Policy{MaxNmapTiming: 4}, &Local{MaxNmapTiming: u32(4)})
	for req, want := range map[uint32]uint32{0: 3, 1: 1, 2: 2, 4: 4, 5: 4} {
		if got := e.Timing(req); got != want {
			t.Errorf("Timing(%d) = %d, want %d", req, got, want)
		}
	}
}

func TestOffline(t *testing.T) {
	if d := Offline(nil).CheckJob(nmapJob("10.9.9.1")); d.Allowed || !strings.Contains(d.Reason, "no local policy") {
		t.Fatalf("offline without a local policy must refuse active work: %+v", d)
	}
	if d := Offline(nil).CheckJob(&scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY}); !d.Allowed {
		t.Fatalf("host inventory should not need a policy: %s", d.Reason)
	}
	e := Offline(&Local{AllowedCIDRs: []string{"10.9.9.1/32"}})
	if d := e.CheckJob(nmapJob("10.9.9.1")); !d.Allowed {
		t.Fatalf("rejected: %s", d.Reason)
	}
	if d := e.CheckJob(nmapJob("10.9.9.2")); d.Allowed {
		t.Fatal("10.9.9.2 should be outside the local policy")
	}
}

func TestParseLocal(t *testing.T) {
	good := `{
	  "passive_only": false,
	  "allowed_cidrs": ["10.1.2.0/24", "2001:db8::/64", "192.168.1.7"],
	  "denied_cidrs": ["10.1.2.250/32"],
	  "max_packets_per_second": 50,
	  "max_nmap_timing": 2,
	  "max_target_addresses": 512,
	  "allow_usernames": true
	}`
	l, err := ParseLocal([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.AllowedCIDRs) != 3 || l.MaxPacketsPerSecond != 50 || *l.MaxNmapTiming != 2 || !l.AllowUsernames {
		t.Fatalf("parsed = %+v", l)
	}
	bad := map[string]string{
		"unknown field (typo)": `{"allowed_cidr": ["10.0.0.0/8"]}`,
		"host bits in allowed": `{"allowed_cidrs": ["10.1.2.3/24"]}`,
		"host bits in denied":  `{"denied_cidrs": ["10.1.2.3/24"]}`,
		"hostname":             `{"allowed_cidrs": ["plant.example"]}`,
		"range":                `{"allowed_cidrs": ["10.0.0.1-10.0.0.9"]}`,
		"timing out of range":  `{"max_nmap_timing": 9}`,
		"not json":             `allowed_cidrs = 10.0.0.0/8`,
		"trailing data":        `{} {}`,
		"wrong type":           `{"passive_only": "no"}`,
		"empty":                ``,
		"zone":                 `{"allowed_cidrs": ["fe80::1%eth0"]}`,
		"ipv4-mapped":          `{"allowed_cidrs": ["::ffff:10.0.0.0/104"]}`,
		"empty cidr":           `{"denied_cidrs": [""]}`,
		"negative rate":        `{"max_packets_per_second": -1}`,
	}
	for name, raw := range bad {
		if _, err := ParseLocal([]byte(raw)); err == nil {
			t.Errorf("%s: accepted %s", name, raw)
		}
	}
}

func TestValidateNmapPorts(t *testing.T) {
	good := []string{"22", "22,80,443", "1-1024", "T:80,U:161", "U:53,T:21-25,80", "0", "65535", "1-65535"}
	bad := []string{
		"", " ", "22 ", "22,", ",22", "22,,80", "-", "1-", "-1024", "http", "ssh,22", "65536", "99999", "100000",
		"80-22", "T:", "S:9", "t:80", "22;id", "22 --script vuln", "--top-ports 10", "-p-", "*", "[1-1024]",
		"22\n80", "T:80,U:", "1-2-3", "22,T:U:80", "２２",
	}
	for _, s := range good {
		if err := ValidateNmapPorts(s); err != nil {
			t.Errorf("ValidateNmapPorts(%q): %v", s, err)
		}
	}
	for _, s := range bad {
		if err := ValidateNmapPorts(s); err == nil {
			t.Errorf("ValidateNmapPorts(%q) accepted", s)
		}
	}
	if err := ValidateNmapPorts(strings.Repeat("1,", 2000) + "1"); err == nil {
		t.Error("oversized ports accepted")
	}
}

func TestValidateCredentialRef(t *testing.T) {
	for _, s := range []string{"a", "core-switches", "ot_v3", "0", strings.Repeat("x", 64)} {
		if err := ValidateCredentialRef(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "Core", "a b", "a/b", "..", "a.b", strings.Repeat("x", 65), "é", "a\n", "public;id"} {
		if err := ValidateCredentialRef(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestRangeToPrefixes(t *testing.T) {
	a := netip.MustParseAddr
	tests := []struct {
		first, last string
		want        []netip.Prefix
	}{
		{"10.0.0.0", "10.0.0.255", prefixes("10.0.0.0/24")},
		{"10.0.0.1", "10.0.0.1", prefixes("10.0.0.1/32")},
		{"10.0.0.1", "10.0.0.6", prefixes("10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32")},
		{"0.0.0.0", "255.255.255.255", prefixes("0.0.0.0/0")},
		{"255.255.255.254", "255.255.255.255", prefixes("255.255.255.254/31")},
		{"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", prefixes("::/0")},
		{"2001:db8::", "2001:db8::1ff", prefixes("2001:db8::/119")},
	}
	for _, tt := range tests {
		got := rangeToPrefixes(Range{First: a(tt.first), Last: a(tt.last)})
		if fmt.Sprint(got) != fmt.Sprint(tt.want) {
			t.Errorf("rangeToPrefixes(%s-%s) = %v, want %v", tt.first, tt.last, got, tt.want)
		}
	}
}

func TestExpandAddrs(t *testing.T) {
	got := ExpandAddrs(prefixes("10.0.0.254/31", "10.0.1.0/30"), 5)
	want := "[10.0.0.254 10.0.0.255 10.0.1.0 10.0.1.1 10.0.1.2]"
	if fmt.Sprint(got) != want {
		t.Errorf("ExpandAddrs = %v, want %s", got, want)
	}
	if got := ExpandAddrs(prefixes("255.255.255.255/32"), 10); len(got) != 1 {
		t.Errorf("top address: %v", got)
	}
}

func FuzzCheckActive(f *testing.F) {
	for _, s := range []string{"10.0.0.1", "10.0.0.0/8", "::/0", "a-b", "--script", "10.0.0.1/33", "\x00", "fe80::1%lo"} {
		f.Add(s)
	}
	e := Combine(&scanitv1.Policy{AllowedCidrs: []string{"10.0.0.0/8", "2001:db8::/32"}, DeniedCidrs: []string{"10.9.0.0/16"}},
		&Local{AllowedCIDRs: []string{"10.0.0.0/9", "2001:db8::/48"}, DeniedCIDRs: []string{"10.1.1.1"}})
	allowed := netip.MustParsePrefix("10.0.0.0/9")
	allowed6 := netip.MustParsePrefix("2001:db8::/48")
	f.Fuzz(func(t *testing.T, s string) {
		d := e.CheckActive([]string{s}, DefaultMaxTargetAddrs)
		if !d.Allowed {
			if len(d.Targets) != 0 {
				t.Fatal("rejected with targets")
			}
			return
		}
		// Whatever is accepted must lie inside the allow lists, outside
		// the deny lists, and be printable as plain CIDRs.
		for _, p := range d.Targets {
			in4 := allowed.Contains(p.Addr()) && p.Bits() >= 9
			in6 := allowed6.Contains(p.Addr()) && p.Bits() >= 48
			if !in4 && !in6 {
				t.Fatalf("%q produced target %v outside the allow list", s, p)
			}
			if p.Contains(netip.MustParseAddr("10.1.1.1")) || netip.MustParsePrefix("10.9.0.0/16").Overlaps(p) {
				t.Fatalf("%q produced target %v touching a denied range", s, p)
			}
			if strings.HasPrefix(p.String(), "-") {
				t.Fatalf("target %v looks like an option", p)
			}
		}
	})
}

func TestServerTimingAndContact(t *testing.T) {
	tests := []struct {
		name   string
		server uint32
		local  *uint32
		want   uint32 // cap, read through Timing(5)
	}{
		{"neither set: default 3", 0, nil, 3},
		{"server only: the collector default still caps it", 4, nil, 3},
		{"server lower than default", 1, nil, 1},
		{"local only", 0, u32(2), 2},
		{"local stricter", 4, u32(2), 2},
		{"server stricter", 2, u32(5), 2},
		{"equal", 4, u32(4), 4},
		{"server out of range is clamped", 9, u32(5), 5},
		{"local zero is the strictest", 5, u32(0), 0},
	}
	for _, tt := range tests {
		e := Combine(&scanitv1.Policy{MaxNmapTiming: tt.server}, &Local{MaxNmapTiming: tt.local})
		if got := e.Timing(5); got != tt.want {
			t.Errorf("%s: cap = %d, want %d", tt.name, got, tt.want)
		}
		// A spec timing of 0 means "the policy default": 3, or the cap when lower.
		if got, want := e.Timing(0), min(uint32(3), tt.want); got != want {
			t.Errorf("%s: Timing(0) = %d, want %d", tt.name, got, want)
		}
	}
	if Combine(&scanitv1.Policy{}, &Local{}).CollectSNMPContact {
		t.Error("contact allowed by default")
	}
	if !Combine(&scanitv1.Policy{CollectSnmpContact: true}, &Local{}).CollectSNMPContact {
		t.Error("server switch not carried")
	}
	if e := Offline(&Local{}); !e.CollectSNMPContact || e.Timing(5) != 3 {
		t.Errorf("offline: contact=%v timing=%d", e.CollectSNMPContact, e.Timing(5))
	}
}

// F-03: no numeric limit may be dictated by the server alone, and none may
// exceed its hard maximum.
func TestNumericLimitsAreBounded(t *testing.T) {
	all := []string{"10.0.0.0/8"}
	tests := []struct {
		name   string
		server uint32
		local  uint32
		want   uint32
	}{
		{"server asks for 4 billion pps, local silent: collector default", 4_000_000_000, 0, DefaultMaxRate},
		{"server asks for 4 billion pps, local 250: local", 4_000_000_000, 250, 250},
		{"both absurd: hard maximum", 4_000_000_000, 4_000_000_000, HardMaxRate},
		{"local absurd, server silent: collector default", 0, 4_000_000_000, DefaultMaxRate},
		{"neither set", 0, 0, DefaultMaxRate},
		{"server lower", 10, 5000, 10},
		{"local lower", 5000, 10, 10},
	}
	for _, tt := range tests {
		e := Combine(&scanitv1.Policy{AllowedCidrs: all, MaxPacketsPerSecond: tt.server}, &Local{AllowedCIDRs: all, MaxPacketsPerSecond: tt.local})
		if e.MaxRate != tt.want {
			t.Errorf("%s: MaxRate = %d, want %d", tt.name, e.MaxRate, tt.want)
		}
		if e.MaxRate == 0 || e.MaxRate > HardMaxRate {
			t.Errorf("%s: MaxRate %d out of bounds", tt.name, e.MaxRate)
		}
	}
	// Timing: every combination stays within 0..5 and never above what
	// either side asked for (or the default 3 when it asked for nothing).
	for server := uint32(0); server < 12; server++ {
		for _, local := range []*uint32{nil, u32(0), u32(1), u32(3), u32(5), u32(4_000_000_000)} {
			e := Combine(&scanitv1.Policy{MaxNmapTiming: server}, &Local{MaxNmapTiming: local})
			limit := uint32(DefaultMaxTiming)
			if server > 0 {
				limit = min(server, 5)
			}
			if local != nil {
				limit = min(limit, *local)
			} else {
				limit = min(limit, DefaultMaxTiming)
			}
			for req := uint32(0); req <= 5; req++ {
				if got := e.Timing(req); got > limit || got > 5 {
					t.Errorf("server=%d local=%v: Timing(%d) = %d, limit %d", server, local, req, got, limit)
				}
			}
		}
	}
	// Target count: a local value above the hard maximum is clamped in
	// code and refused in a file.
	if e := Combine(&scanitv1.Policy{}, &Local{MaxTargetAddresses: 1 << 60}); e.MaxTargetAddresses != HardMaxTargetAddrs {
		t.Errorf("MaxTargetAddresses = %d", e.MaxTargetAddresses)
	}
	for _, raw := range []string{`{"max_packets_per_second": 10001}`, `{"max_target_addresses": 16777217}`, `{"max_nmap_timing": 6}`} {
		if _, err := ParseLocal([]byte(raw)); err == nil || !strings.Contains(err.Error(), "local policy") {
			t.Errorf("%s: %v", raw, err)
		}
	}
	// Offline (no server) the local file alone decides, within the same bounds.
	if e := Offline(&Local{MaxPacketsPerSecond: 2000, MaxNmapTiming: u32(5)}); e.MaxRate != 2000 || e.Timing(5) != 5 {
		t.Errorf("offline: rate %d timing %d", e.MaxRate, e.Timing(5))
	}
	if e := Offline(&Local{}); e.MaxRate != DefaultMaxRate || e.Timing(5) != 3 {
		t.Errorf("offline defaults: rate %d timing %d", e.MaxRate, e.Timing(5))
	}
}

// F-09: -sV and -O need both policies.
func TestDetectionNeedsBothPolicies(t *testing.T) {
	all := []string{"10.0.0.0/8"}
	job := func(sv, os bool) *scanitv1.Job {
		return &scanitv1.Job{Id: "j", Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN, Spec: &scanitv1.Job_NmapScan{NmapScan: &scanitv1.NmapScanSpec{
			Targets: []string{"10.1.2.3"}, ServiceDetection: sv, OsDetection: os,
		}}}
	}
	for _, tc := range []struct {
		serverSV, localSV, serverOS, localOS bool
	}{
		{false, false, false, false},
		{true, false, true, false},
		{false, true, false, true},
		{true, true, false, false},
		{false, false, true, true},
		{true, true, true, true},
		{true, false, false, true},
	} {
		e := Combine(
			&scanitv1.Policy{AllowedCidrs: all, AllowServiceDetection: tc.serverSV, AllowOsDetection: tc.serverOS},
			&Local{AllowedCIDRs: all, AllowServiceDetection: tc.localSV, AllowOSDetection: tc.localOS})
		sv, os := tc.serverSV && tc.localSV, tc.serverOS && tc.localOS
		if d := e.CheckJob(job(false, false)); !d.Allowed {
			t.Errorf("%+v: a plain scan must not need the switches: %s", tc, d.Reason)
		}
		if d := e.CheckJob(job(true, false)); d.Allowed != sv || (!sv && !strings.Contains(d.Reason, "allow_service_detection")) {
			t.Errorf("%+v: -sV allowed=%v reason=%q", tc, d.Allowed, d.Reason)
		}
		if d := e.CheckJob(job(false, true)); d.Allowed != os || (!os && !strings.Contains(d.Reason, "allow_os_detection")) {
			t.Errorf("%+v: -O allowed=%v reason=%q", tc, d.Allowed, d.Reason)
		}
		if d := e.CheckJob(job(true, true)); d.Allowed != (sv && os) {
			t.Errorf("%+v: -sV -O allowed=%v", tc, d.Allowed)
		}
	}
	// A local policy file is silent by default: both off.
	l, err := ParseLocal([]byte(`{"allowed_cidrs": ["10.0.0.0/8"]}`))
	if err != nil || l.AllowServiceDetection || l.AllowOSDetection {
		t.Fatalf("defaults: %+v %v", l, err)
	}
	l, err = ParseLocal([]byte(`{"allow_service_detection": true, "allow_os_detection": true}`))
	if err != nil || !l.AllowServiceDetection || !l.AllowOSDetection {
		t.Fatalf("switches: %+v %v", l, err)
	}
	// Offline the local file alone decides.
	if d := Offline(&Local{AllowedCIDRs: all}).CheckJob(job(true, false)); d.Allowed {
		t.Error("offline -sV without the local switch")
	}
	if d := Offline(&Local{AllowedCIDRs: all, AllowServiceDetection: true}).CheckJob(job(true, false)); !d.Allowed {
		t.Errorf("offline -sV with the local switch: %s", d.Reason)
	}
}

// F-12: special-purpose targets are refused whatever the policies allow.
func TestSpecialPurposeTargetsRefused(t *testing.T) {
	everything := []string{"0.0.0.0/0", "::/0"}
	e := Combine(&scanitv1.Policy{AllowedCidrs: everything}, &Local{AllowedCIDRs: everything, MaxTargetAddresses: HardMaxTargetAddrs})
	refused := map[string]string{
		"127.0.0.1":           "loopback",
		"127.8.9.10":          "loopback",
		"127.0.0.0/8":         "loopback",
		"126.0.0.0/7":         "loopback", // contains 127/8
		"0.0.0.0":             "unspecified",
		"0.1.2.3":             "unspecified",
		"169.254.10.10":       "link-local",
		"169.254.0.0/16":      "link-local",
		"224.0.0.251":         "multicast",
		"239.255.255.250":     "multicast",
		"255.255.255.255":     "broadcast",
		"240.0.0.1":           "reserved",
		"::1":                 "loopback",
		"::":                  "unspecified",
		"::10.1.2.3":          "IPv4-compatible",
		"::a01:203":           "IPv4-compatible", // the same address in hex
		"::/96":               "IPv4-compatible",
		"64:ff9b::10.1.2.3":   "NAT64",
		"64:ff9b::a01:203":    "NAT64",
		"64:ff9b::/96":        "NAT64",
		"64:ff9b:1::10.1.2.3": "NAT64",
		"2002:a01:203::1":     "6to4", // 6to4 for 10.1.2.3
		"2002::/16":           "6to4",
		"2001:0:a01:203::1":   "Teredo",
		"fe80::1":             "link-local",
		"febf::1":             "link-local",
		"ff02::1":             "multicast",
		"ff00::/8":            "multicast",
		"::ffff:10.1.2.3":     "IPv4-mapped",
		"::/0":                "is refused",
		"0.0.0.0/0":           "is refused",
		"2000::/3":            "is refused", // contains 2002::/16 and Teredo
		"192.0.0.0/2":         "is refused", // contains multicast
	}
	for target, why := range refused {
		d := e.CheckJob(nmapJob(target))
		if d.Allowed {
			t.Errorf("%s was allowed (targets %v)", target, d.Targets)
		} else if !strings.Contains(d.Reason, why) {
			t.Errorf("%s: reason %q does not mention %q", target, d.Reason, why)
		}
	}
	// Neighbours of the special ranges are ordinary addresses.
	for _, target := range []string{
		"1.0.0.1", "126.255.255.255", "128.0.0.1", "169.253.1.1", "169.255.1.1", "223.255.255.254",
		"2001:db8::1", "2001:1::1", "2003::1", "64:ff9a::1", "fec0::1", "fd00::1", "::1:0:0:1",
	} {
		if d := e.CheckJob(nmapJob(target)); !d.Allowed {
			t.Errorf("%s refused: %s", target, d.Reason)
		}
	}
}

// F-62: another zone overlapping this zone's opt-in arrives as an overlap
// range with its own opt-in; the part of a target inside it must be inside
// that opt-in too.
func TestOverlapRangeOptIn(t *testing.T) {
	server := func(cidr string, allowed ...string) *scanitv1.Policy {
		return &scanitv1.Policy{
			AllowedCidrs:  []string{"10.0.0.0/8"},
			OverlapRanges: []*scanitv1.OverlapRange{{ZoneName: "lab", Cidrs: []string{cidr}, AllowedCidrs: allowed}},
		}
	}
	cases := []struct {
		name   string
		server *scanitv1.Policy
		target string
		want   string
	}{
		{"target outside the range", server("10.1.0.0/16"), "10.2.0.1", ""},
		{"no opt-in in the range", server("10.1.0.0/16"), "10.1.2.3", `zone "lab"`},
		{"inside the range's opt-in", server("10.1.0.0/16", "10.1.2.0/24"), "10.1.2.3", ""},
		{"outside the range's opt-in", server("10.1.0.0/16", "10.1.2.0/24"), "10.1.3.3", `zone "lab"`},
		{"wide target covering a small range", server("10.3.4.0/28"), "10.3.0.0/21", `zone "lab"`},
		{"wide target covering an opted-in range", server("10.3.4.0/28", "10.3.4.0/28"), "10.3.4.0/24", ""},
		{"opt-in split in two still covers", server("10.1.2.0/24", "10.1.2.0/25", "10.1.2.128/25"), "10.1.2.0/24", ""},
		{"unreadable range refuses everything", server("10.1.0.0/99"), "10.2.0.1", "cannot be enforced"},
		{"unreadable opt-in refuses everything", server("10.1.0.0/16", "nope"), "10.2.0.1", "cannot be enforced"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := Combine(tc.server, openLocal).CheckJob(nmapJob(tc.target))
			if tc.want == "" {
				if !d.Allowed {
					t.Fatalf("refused: %s", d.Reason)
				}
				return
			}
			if d.Allowed || !strings.Contains(d.Reason, tc.want) {
				t.Fatalf("got allowed=%v %q, want a refusal with %q", d.Allowed, d.Reason, tc.want)
			}
		})
	}
}
