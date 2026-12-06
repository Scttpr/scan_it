package api

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// A serial both reported by the device (serial) and decoded from its
// traffic (s7.serial, kept as passive_serial) is one serial to the reader
// (QA: "Serial SI2728424" listed twice on plc-01).
func TestDeviceSerialListedOnce(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	o := snmpDevice("00:1b:1b:00:00:07", "192.168.10.7", "plc", "plc-7")
	o.GetDevice().Attributes = append(o.GetDevice().Attributes,
		&scanitv1.Attribute{Key: "serial", Value: "SI2728424", Confidence: 90},
		&scanitv1.Attribute{Key: "s7.serial", Value: "SI2728424", Confidence: 85})
	h.pushAs(site.id, site.cell, o)
	var id string
	if err := h.pool.QueryRow(ctx, "select device_id::text from identifiers where kind = 'mac' and value = '00:1b:1b:00:00:07'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if h.count("identifiers where device_id = $1 and value = 'SI2728424'", id) != 2 {
		t.Fatal("setup: the serial is stored as serial and passive_serial")
	}
	r, err := admin.Query.GetDevice(ctx, connect.NewRequest(&scanitv1.GetDeviceRequest{Id: id}))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, i := range r.Msg.GetDevice().GetIdentifiers() {
		if i.GetValue() == "SI2728424" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("serial listed %d times", n)
	}
}
