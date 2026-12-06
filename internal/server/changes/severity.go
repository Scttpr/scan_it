// Package changes records the change feed (docs/design/change-history.md):
// change_events, the device_history state record, digests and the event
// backfill. Severity is rule-based and explainable: the rules are the table
// in this file, evaluated in order, first match wins.
package changes

import "slices"

// Severity is stored in change_events.severity. The contract's
// ChangeSeverity is this value plus one.
type Severity int16

// Severities, lowest first.
const (
	Info Severity = iota
	Notice
	Warning
	Critical
)

// Subject is what a rule looks at: the subject of the event (the device, or
// the source of a conversation) and its peer.
type Subject struct {
	ZoneKind       string // zones.kind of the subject: it, ot, dmz, guest, or "" when unplaced
	PeerZoneKind   string
	FromZoneKind   string // identity.moved of a zone: the zone the device left
	DeviceKind     string // devices.kind of the subject (plc, server, ...)
	PeerDeviceKind string
	FlowClass      string // internal, internet, third_party
	External       bool   // the peer is outside the site
	Inbound        bool   // the external end initiated
	Writes         bool   // writes_observed
	RemoteTool     string
	Manual         bool // decided by a person, not by ingest
	Field          string
	NewValue       string
}

type rule struct {
	kinds   []string // empty = every kind
	when    func(s Subject) bool
	sev     Severity
	explain string
}

func anyOT(s Subject) bool  { return s.ZoneKind == "ot" || s.PeerZoneKind == "ot" }
func anyDMZ(s Subject) bool { return s.ZoneKind == "dmz" || s.PeerZoneKind == "dmz" }

// controller reports a device kind that drives a process (§10).
func controller(kind string) bool { return kind == "plc" || kind == "rtu" || kind == "hmi" }

// Personal reports a device kind that is a person's machine
// (api.personalKindsSQL).
func Personal(kind string) bool { return kind == "workstation" || kind == "mobile" }

func serverKind(kind string) bool { return kind == "server" || kind == "hypervisor" }

func always(Subject) bool { return true }

// rules is the severity table (§10), for the kinds produced so far. Order
// matters: the first rule whose kind and condition match decides.
var rules = []rule{
	// conversation.appeared
	{
		[]string{"conversation.appeared"},
		func(s Subject) bool { return s.Writes && controller(s.PeerDeviceKind) },
		Critical, "Write commands toward a PLC, RTU or HMI on a new conversation.",
	},
	{
		[]string{"conversation.appeared"},
		func(s Subject) bool { return s.FlowClass == "third_party" && anyOT(s) },
		Critical, "New third-party access path into an OT zone.",
	},
	{
		[]string{"conversation.appeared", "external.appeared"},
		func(s Subject) bool { return s.External && s.ZoneKind == "ot" },
		Critical, "New internet peer for a device in an OT zone.",
	},
	{
		[]string{"conversation.appeared"},
		func(s Subject) bool { return s.RemoteTool != "" },
		Warning, "New conversation using a remote-access tool.",
	},
	{
		[]string{"conversation.appeared", "external.appeared"},
		func(s Subject) bool { return s.FlowClass == "third_party" },
		Warning, "New third-party access path.",
	},
	{
		[]string{"conversation.appeared"},
		func(s Subject) bool { return s.Writes },
		Warning, "Write commands seen on a new conversation.",
	},
	{
		[]string{"conversation.appeared"},
		func(s Subject) bool { return anyOT(s) || anyDMZ(s) },
		Notice, "New conversation touching an OT or DMZ zone.",
	},
	{
		[]string{"conversation.appeared", "external.appeared"},
		func(s Subject) bool { return s.External && serverKind(s.DeviceKind) },
		Notice, "New external peer for a server.",
	},
	{
		[]string{"external.appeared"},
		func(s Subject) bool { return s.External && s.ZoneKind == "dmz" },
		Notice, "New external peer for a device in a DMZ.",
	},

	// device.appeared
	{
		[]string{"device.appeared"},
		func(s Subject) bool { return s.ZoneKind == "ot" || s.ZoneKind == "dmz" },
		Warning, "New device in an OT or DMZ zone.",
	},

	// link.appeared
	{[]string{"link.appeared"}, anyOT, Notice, "New cabling in an OT zone."},

	// identity.*
	{
		[]string{"identity.merged", "identity.split"},
		func(s Subject) bool { return s.ZoneKind == "ot" },
		Warning, "Identity change on a device in an OT zone.",
	},
	{
		[]string{"identity.merged", "identity.split"},
		func(s Subject) bool { return s.Manual },
		Notice, "Manual merge or split.",
	},
	{
		[]string{"identity.moved"},
		func(s Subject) bool { return s.Field == "zone" && s.ZoneKind == "ot" },
		Warning, "A device known only from another zone's switch tables was moved into this OT zone.",
	},
	{
		[]string{"identity.moved"},
		func(s Subject) bool { return s.Field == "zone" && s.FromZoneKind == "ot" },
		Warning, "A device was moved out of an OT zone.",
	},
	{
		[]string{"identity.moved"},
		func(s Subject) bool { return s.Field == "zone" },
		Info, "A device known only from another zone's switch tables was placed in its own zone.",
	},
	{
		[]string{"identity.moved"},
		func(s Subject) bool { return s.ZoneKind == "ot" },
		Notice, "An address moved between devices in an OT zone.",
	},
	{[]string{"identity.moved"}, always, Info, "An address moved to another device (DHCP)."},

	// zone.policy_changed (backfilled from the audit log so far)
	{
		[]string{"zone.policy_changed"},
		func(s Subject) bool { return s.Field == "passive_only" && s.NewValue == "false" },
		Critical, "passive_only was cleared: active jobs may now target this zone.",
	},

	{[]string{"digest"}, always, Info, "Counted, not listed one by one."},
}

// Rate returns the severity of an event and the sentence explaining it.
func Rate(kind string, s Subject) (Severity, string) {
	for _, r := range rules {
		if len(r.kinds) > 0 && !slices.Contains(r.kinds, kind) {
			continue
		}
		if r.when(s) {
			return r.sev, r.explain
		}
	}
	return Info, "No rule ranks this change above information."
}

// Materialise reports whether a new conversation gets its own
// conversation.appeared event (§5, owner decision 5); every other new
// conversation is only counted in an hourly digest. New IT-to-internet
// conversations are digest-only.
func Materialise(s Subject) bool {
	switch {
	case s.Writes, s.FlowClass == "third_party", anyOT(s), anyDMZ(s):
		return true
	case s.External && s.Inbound && !Personal(s.DeviceKind):
		// internet to an internal device: an exposed service
		return true
	}
	return false
}
