package model

import (
	"testing"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

func TestRoundTrips(t *testing.T) {
	for n := range scanitv1.Source_name {
		s := scanitv1.Source(n)
		if got := ParseSource(SourceName(s)); got != s {
			t.Errorf("source %v -> %q -> %v", s, SourceName(s), got)
		}
	}
	for n := range scanitv1.DeviceKind_name {
		k := scanitv1.DeviceKind(n)
		if got := ParseDeviceKind(DeviceKindName(k)); got != k {
			t.Errorf("kind %v -> %q -> %v", k, DeviceKindName(k), got)
		}
	}
	for n := range scanitv1.IdentifierKind_name {
		k := scanitv1.IdentifierKind(n)
		name, ok := IdentKind(k)
		if ok != (n != 0) || (ok && ParseIdentKind(string(name)) != k) {
			t.Errorf("identifier kind %v -> %q %v", k, name, ok)
		}
	}
	if SourceName(scanitv1.Source(999)) != "" || TransportName(scanitv1.Transport(77)) != "other" {
		t.Error("unknown enum numbers must not produce names")
	}
	if ParseDeviceKind("Engineering Station") != scanitv1.DeviceKind_DEVICE_KIND_ENGINEERING_STATION ||
		ParseDeviceKind("DEVICE_KIND_PLC") != scanitv1.DeviceKind_DEVICE_KIND_PLC ||
		ParseDeviceKind("toaster") != 0 {
		t.Error("ParseDeviceKind")
	}
	if SourceName(scanitv1.Source_SOURCE_MAC_TABLE) != "mac_table" || TransportName(0) != "other" ||
		ZoneKindName(0) != "it" || FlowClassName(scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY) != "third_party" {
		t.Error("names")
	}
}
