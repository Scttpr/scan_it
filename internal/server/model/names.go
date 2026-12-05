// Package model maps the protobuf enums of the contract to the lower-case
// names stored in the database ("SOURCE_MAC_TABLE" <-> "mac_table").
package model

import (
	"strings"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/ident"
)

func name(full, prefix string) string {
	if !strings.HasPrefix(full, prefix) {
		return "" // unknown numeric value: String() returns the number
	}
	s := strings.ToLower(full[len(prefix):])
	if s == "unspecified" {
		return ""
	}
	return s
}

func parse(values map[string]int32, prefix, s string) int32 {
	return values[prefix+strings.ToUpper(strings.TrimSpace(s))]
}

// SourceName returns the stored name of a source, "" when unspecified.
func SourceName(s scanitv1.Source) string { return name(s.String(), "SOURCE_") }

// ParseSource is the inverse of SourceName.
func ParseSource(s string) scanitv1.Source {
	return scanitv1.Source(parse(scanitv1.Source_value, "SOURCE_", s))
}

// ParseSources converts a stored text array.
func ParseSources(in []string) []scanitv1.Source {
	out := make([]scanitv1.Source, 0, len(in))
	for _, s := range in {
		if v := ParseSource(s); v != scanitv1.Source_SOURCE_UNSPECIFIED {
			out = append(out, v)
		}
	}
	return out
}

// DeviceKindName returns the stored name of a device kind ("unspecified" for zero).
func DeviceKindName(k scanitv1.DeviceKind) string {
	if n := name(k.String(), "DEVICE_KIND_"); n != "" {
		return n
	}
	return "unspecified"
}

// ParseDeviceKind accepts "plc", "PLC" or "DEVICE_KIND_PLC".
func ParseDeviceKind(s string) scanitv1.DeviceKind {
	s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "DEVICE_KIND_")
	s = strings.NewReplacer(" ", "_", "-", "_").Replace(s)
	return scanitv1.DeviceKind(scanitv1.DeviceKind_value["DEVICE_KIND_"+s])
}

// TransportName returns the stored transport; unspecified maps to "other".
func TransportName(t scanitv1.Transport) string {
	if n := name(t.String(), "TRANSPORT_"); n != "" {
		return n
	}
	return "other"
}

// ParseTransport is the inverse of TransportName.
func ParseTransport(s string) scanitv1.Transport {
	return scanitv1.Transport(parse(scanitv1.Transport_value, "TRANSPORT_", s))
}

// LinkKindName returns the stored link kind, "" when unspecified.
func LinkKindName(k scanitv1.LinkKind) string { return name(k.String(), "LINK_KIND_") }

// ParseLinkKind is the inverse of LinkKindName.
func ParseLinkKind(s string) scanitv1.LinkKind {
	return scanitv1.LinkKind(parse(scanitv1.LinkKind_value, "LINK_KIND_", s))
}

// FlowClassName returns the stored flow class, "" when unspecified.
func FlowClassName(c scanitv1.FlowClass) string { return name(c.String(), "FLOW_CLASS_") }

// ParseFlowClass is the inverse of FlowClassName.
func ParseFlowClass(s string) scanitv1.FlowClass {
	return scanitv1.FlowClass(parse(scanitv1.FlowClass_value, "FLOW_CLASS_", s))
}

// ZoneKindName returns the stored zone kind; unspecified maps to "it".
func ZoneKindName(k scanitv1.ZoneKind) string {
	if n := name(k.String(), "ZONE_KIND_"); n != "" {
		return n
	}
	return "it"
}

// ParseZoneKind is the inverse of ZoneKindName.
func ParseZoneKind(s string) scanitv1.ZoneKind {
	return scanitv1.ZoneKind(parse(scanitv1.ZoneKind_value, "ZONE_KIND_", s))
}

// ModeName returns the stored collector mode, "" when unspecified.
func ModeName(m scanitv1.CollectorMode) string { return name(m.String(), "COLLECTOR_MODE_") }

// ParseMode is the inverse of ModeName.
func ParseMode(s string) scanitv1.CollectorMode {
	return scanitv1.CollectorMode(parse(scanitv1.CollectorMode_value, "COLLECTOR_MODE_", s))
}

// JobKindName returns the stored job kind, "" when unspecified.
func JobKindName(k scanitv1.JobKind) string { return name(k.String(), "JOB_KIND_") }

// ParseJobKind is the inverse of JobKindName.
func ParseJobKind(s string) scanitv1.JobKind {
	return scanitv1.JobKind(parse(scanitv1.JobKind_value, "JOB_KIND_", s))
}

// JobStatusName returns the stored job status, "" when unspecified.
func JobStatusName(s scanitv1.JobStatus) string { return name(s.String(), "JOB_STATUS_") }

// ParseJobStatus is the inverse of JobStatusName.
func ParseJobStatus(s string) scanitv1.JobStatus {
	return scanitv1.JobStatus(parse(scanitv1.JobStatus_value, "JOB_STATUS_", s))
}

// IdentKind converts the contract's identifier kind; ok is false when unspecified.
func IdentKind(k scanitv1.IdentifierKind) (ident.Kind, bool) {
	n := ident.Kind(name(k.String(), "IDENTIFIER_KIND_"))
	return n, n.Valid()
}

// ParseIdentKind is the inverse of IdentKind.
func ParseIdentKind(s string) scanitv1.IdentifierKind {
	if s == string(ident.PassiveSerial) { // a serial decoded from traffic: shown as a serial
		return scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL
	}
	return scanitv1.IdentifierKind(parse(scanitv1.IdentifierKind_value, "IDENTIFIER_KIND_", s))
}
