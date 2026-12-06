package changes

import "testing"

func TestRate(t *testing.T) {
	cases := []struct {
		name string
		kind string
		s    Subject
		want Severity
	}{
		{"writes to a PLC", "conversation.appeared", Subject{ZoneKind: "ot", PeerZoneKind: "ot", PeerDeviceKind: "plc", Writes: true}, Critical},
		{"writes to an RTU from IT", "conversation.appeared", Subject{ZoneKind: "it", PeerDeviceKind: "rtu", Writes: true}, Critical},
		{"writes to a historian", "conversation.appeared", Subject{ZoneKind: "ot", PeerDeviceKind: "historian", Writes: true}, Warning},
		{"third party into OT", "conversation.appeared", Subject{ZoneKind: "ot", FlowClass: "third_party", External: true}, Critical},
		{"third party into IT", "conversation.appeared", Subject{ZoneKind: "it", FlowClass: "third_party", External: true}, Warning},
		{"internet from OT", "conversation.appeared", Subject{ZoneKind: "ot", FlowClass: "internet", External: true}, Critical},
		{"inbound to OT", "conversation.appeared", Subject{ZoneKind: "ot", FlowClass: "internet", External: true, Inbound: true}, Critical},
		{"remote tool", "conversation.appeared", Subject{ZoneKind: "it", FlowClass: "internet", External: true, RemoteTool: "teamviewer"}, Warning},
		{"IT to OT", "conversation.appeared", Subject{ZoneKind: "it", PeerZoneKind: "ot", FlowClass: "internal"}, Notice},
		{"DMZ internal", "conversation.appeared", Subject{ZoneKind: "dmz", PeerZoneKind: "it", FlowClass: "internal"}, Notice},
		{"server to internet", "conversation.appeared", Subject{ZoneKind: "it", DeviceKind: "server", FlowClass: "internet", External: true, Inbound: true}, Notice},
		{"workstation to internet", "conversation.appeared", Subject{ZoneKind: "it", DeviceKind: "workstation", FlowClass: "internet", External: true}, Info},
		{"IT internal", "conversation.appeared", Subject{ZoneKind: "it", PeerZoneKind: "it", FlowClass: "internal"}, Info},

		{"external from OT", "external.appeared", Subject{ZoneKind: "ot", External: true}, Critical},
		{"external third party", "external.appeared", Subject{ZoneKind: "it", External: true, FlowClass: "third_party"}, Warning},
		{"external from server", "external.appeared", Subject{ZoneKind: "it", DeviceKind: "server", External: true}, Notice},
		{"external from DMZ", "external.appeared", Subject{ZoneKind: "dmz", DeviceKind: "printer", External: true}, Notice},
		{"external from laptop", "external.appeared", Subject{ZoneKind: "it", DeviceKind: "workstation", External: true}, Info},

		{"device in OT", "device.appeared", Subject{ZoneKind: "ot", DeviceKind: "plc"}, Warning},
		{"device in DMZ", "device.appeared", Subject{ZoneKind: "dmz"}, Warning},
		{"device in IT", "device.appeared", Subject{ZoneKind: "it", DeviceKind: "server"}, Info},
		{"unplaced device", "device.appeared", Subject{}, Info},

		{"link in OT", "link.appeared", Subject{ZoneKind: "it", PeerZoneKind: "ot"}, Notice},
		{"link in IT", "link.appeared", Subject{ZoneKind: "it", PeerZoneKind: "it"}, Info},

		{"merge in OT", "identity.merged", Subject{ZoneKind: "ot"}, Warning},
		{"manual merge", "identity.merged", Subject{ZoneKind: "it", Manual: true}, Notice},
		{"auto merge", "identity.merged", Subject{ZoneKind: "it"}, Info},
		{"manual split", "identity.split", Subject{Manual: true}, Notice},
		{"move in OT", "identity.moved", Subject{ZoneKind: "ot"}, Notice},
		{"DHCP move", "identity.moved", Subject{ZoneKind: "it"}, Info},
		{"zone move into OT", "identity.moved", Subject{ZoneKind: "ot", Field: "zone"}, Warning},
		{"zone move", "identity.moved", Subject{ZoneKind: "it", Field: "zone"}, Info},
		{"zone move out of OT", "identity.moved", Subject{ZoneKind: "it", FromZoneKind: "ot", Field: "zone"}, Warning},

		{"passive_only cleared", "zone.policy_changed", Subject{Field: "passive_only", NewValue: "false"}, Critical},
		{"passive_only set", "zone.policy_changed", Subject{Field: "passive_only", NewValue: "true"}, Info},
		{"digest", "digest", Subject{ZoneKind: "ot"}, Info},
		{"unknown kind", "coverage.restored", Subject{ZoneKind: "ot"}, Info},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, why := Rate(c.kind, c.s)
			if got != c.want {
				t.Fatalf("Rate(%s, %+v) = %d (%s), want %d", c.kind, c.s, got, why, c.want)
			}
			if why == "" {
				t.Fatal("no explanation")
			}
		})
	}
}

func TestMaterialise(t *testing.T) {
	cases := []struct {
		name string
		s    Subject
		want bool
	}{
		{"IT to internet is digest-only", Subject{ZoneKind: "it", DeviceKind: "server", FlowClass: "internet", External: true}, false},
		{"guest to internet", Subject{ZoneKind: "guest", FlowClass: "internet", External: true}, false},
		{"inbound to a server", Subject{ZoneKind: "it", DeviceKind: "server", FlowClass: "internet", External: true, Inbound: true}, true},
		{"inbound to a laptop", Subject{ZoneKind: "it", DeviceKind: "workstation", FlowClass: "internet", External: true, Inbound: true}, false},
		{"OT to internet", Subject{ZoneKind: "ot", FlowClass: "internet", External: true}, true},
		{"DMZ end", Subject{ZoneKind: "it", PeerZoneKind: "dmz", FlowClass: "internal"}, true},
		{"third party", Subject{ZoneKind: "it", FlowClass: "third_party", External: true}, true},
		{"writes", Subject{ZoneKind: "it", PeerZoneKind: "it", Writes: true}, true},
		{"IT internal", Subject{ZoneKind: "it", PeerZoneKind: "it", FlowClass: "internal"}, false},
		{"unplaced internal", Subject{FlowClass: "internal"}, false},
	}
	for _, c := range cases {
		if got := Materialise(c.s); got != c.want {
			t.Errorf("%s: Materialise = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCapText(t *testing.T) {
	long := ""
	for len(long) < 300 {
		long += "é"
	}
	got := capText(long)
	if got == nil || len(*got) > maxValue || len(*got) < maxValue-1 {
		t.Fatalf("capped to %d bytes", len(*got))
	}
	if capText("") != nil {
		t.Fatal("empty should be null")
	}
}
