package ingest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/store"
)

func external(e *scanitv1.ExternalSighting) *scanitv1.Observation {
	return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_IMPORT, Kind: &scanitv1.Observation_External{External: e}}
}

func TestExternalSighting(t *testing.T) {
	e := newEnv(t)
	e.push("office", external(&scanitv1.ExternalSighting{Ip: "13.107.42.14", Domain: "Teams.Microsoft.com.", Asn: 8075, AsOrg: "Microsoft\x00 Corporation", Country: "us", Category: "Cloud"}))
	if e.count(`external_endpoints where ip = '13.107.42.14' and asn = 8075 and as_org = 'Microsoft Corporation'
		and country = 'US' and category = 'cloud' and domain = 'teams.microsoft.com'`) != 1 {
		t.Fatal("external sighting not stored")
	}
	if e.liveDevices() != 0 || e.count("observations where kind = 'external'") != 1 {
		t.Fatal("an external sighting never creates a device, and is kept as evidence")
	}
	// a later, partial sighting does not erase what is known
	e.push("office", external(&scanitv1.ExternalSighting{Ip: "13.107.42.14", Category: "saas"}))
	if e.count("external_endpoints where ip = '13.107.42.14' and asn = 8075 and country = 'US' and category = 'saas'") != 1 {
		t.Fatal("a partial sighting must only update what it carries")
	}
	// the conversation that follows uses the same row
	e.push("office", e.conv("10.10.5.1", "13.107.42.14", 443, "tls", e.now.Add(-time.Minute), 1))
	if e.count("external_endpoints") != 1 || e.count("conversations where dst_external is not null") != 1 {
		t.Fatal("conversation should attach to the enriched endpoint")
	}
	for name, bad := range map[string]*scanitv1.ExternalSighting{
		"internal address": {Ip: "10.10.5.1"},
		"private address":  {Ip: "10.77.0.1"},
		"known device":     {Ip: "10.10.5.1", Asn: 1},
		"no address":       {Domain: "x.example"},
		"bad address":      {Ip: "999.1.1.1"},
		"unspecified":      {Ip: "0.0.0.0"},
		"bad country":      {Ip: "198.51.100.9", Country: "USA"},
		"nil":              nil,
	} {
		if res := e.pushRes("office", external(bad)); res.Rejected != 1 {
			t.Errorf("external sighting with %s accepted", name)
		}
	}
}

func TestSNMPContactAndTLSFlag(t *testing.T) {
	e := newEnv(t)
	sighting := func(src scanitv1.Source) *scanitv1.Observation {
		o := withAttrs(dev(src, ip("10.10.6.1"), mac("aa:00:00:00:0d:01")), attr("contact", "Jane Doe <jane@example.org>", 80), attr("location", "rack 2", 80))
		o.GetDevice().Services = []*scanitv1.ServiceSighting{
			{Ip: "10.10.6.1", Transport: scanitv1.Transport_TRANSPORT_TCP, Port: 443, Name: "https", Tls: true},
			{Ip: "10.10.6.1", Transport: scanitv1.Transport_TRANSPORT_TCP, Port: 80, Name: "http"},
		}
		return o
	}
	e.push("office", sighting(snmp))
	if e.count("attributes where key = 'contact'") != 0 || e.count("attributes where key = 'location'") != 1 {
		t.Fatal("the SNMP contact must be dropped unless the zone opted in; the location is kept")
	}
	if e.count("services where port = 443 and tls") != 1 || e.count("services where port = 80 and not tls") != 1 {
		t.Fatal("TLS flag of services not stored")
	}
	if e.count("observations where payload::text like '%Jane Doe%'") != 0 {
		t.Fatal("the dropped contact must not survive in the stored evidence")
	}
	e.push("office", sighting(scanitv1.Source_SOURCE_IMPORT)) // a contact entered by hand in an import is not SNMP
	if e.count("attributes where key = 'contact' and source = 'import'") != 1 {
		t.Fatal("only SNMP contacts are covered by the switch")
	}
	if _, err := e.pool.Exec(context.Background(), "update zones set collect_snmp_contact = true where id = $1", e.zones["office"]); err != nil {
		t.Fatal(err)
	}
	e.push("office", sighting(snmp))
	if e.count("attributes where key = 'contact' and source = 'snmp'") != 1 {
		t.Fatal("the SNMP contact should be kept once the zone opted in")
	}
	// a later sighting without TLS does not clear the flag
	plain := sighting(snmp)
	plain.GetDevice().Services[0].Tls = false
	e.push("office", plain)
	if e.count("services where port = 443 and tls") != 1 {
		t.Fatal("TLS flag lost")
	}
}

func TestUndoMerge(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.push("office", withAttrs(dev(arp, mac("aa:00:00:00:0e:01"), ip("10.10.7.1"), host("alpha")), attr("vendor", "Dell", 50)))
	e.push("office", withAttrs(dev(arp, mac("aa:00:00:00:0e:02"), ip("10.10.7.2"), host("beta")), attr("vendor", "HP", 60)))
	keep, gone := e.device("hostname", "alpha"), e.device("hostname", "beta")
	inTx := func(fn func(tx pgx.Tx) error) error { return store.InTx(ctx, e.pool, fn) }
	if err := inTx(func(tx pgx.Tx) error {
		if err := MergeDevices(ctx, tx, keep, gone, "local:op", "mistake", nil); err != nil {
			return err
		}
		return RefreshDevices(ctx, tx, []string{keep})
	}); err != nil {
		t.Fatal(err)
	}
	if e.liveDevices() != 1 || e.count("identifiers where device_id = $1", keep) != 6 {
		t.Fatal("setup: merge failed")
	}
	var decision int64
	if err := e.pool.QueryRow(ctx, "select id from merge_decisions where action = 'merge'").Scan(&decision); err != nil {
		t.Fatal(err)
	}
	if err := inTx(func(tx pgx.Tx) error {
		k, g, err := UndoMerge(ctx, tx, decision, "local:op", "they are two machines")
		if err == nil && (k != keep || g != gone) {
			t.Errorf("undo returned %s, %s", k, g)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if e.liveDevices() != 2 || e.device("hostname", "beta") != gone || e.device("mac", "aa:00:00:00:0e:02") != gone || e.device("ip", "10.10.7.1") != keep {
		t.Fatal("identifiers did not go back to the revived device")
	}
	if e.str("select display_name || '/' || host(primary_ip) || '/' || provisional::text from devices where id = $1", gone) != "beta/10.10.7.2/false" {
		t.Fatalf("revived device not refreshed: %s", e.str("select display_name from devices where id = $1", gone))
	}
	if e.count("merge_decisions where action = 'split' and (detail->>'undo_of')::bigint = $1 and decided_by = 'local:op'", decision) != 1 {
		t.Fatal("the undo must be recorded")
	}
	// the pair is pinned: a sighting tying them together does not merge or queue them
	e.push("office", dev(arp, mac("aa:00:00:00:0e:01"), mac("aa:00:00:00:0e:02")))
	if e.liveDevices() != 2 || e.count("merge_candidates where status = 'open'") != 0 {
		t.Fatal("an undone merge must not be redone automatically")
	}
	// undoing twice, or a decision that is not a merge, is refused without side effects
	for _, id := range []int64{decision, decision + 1, 999999} {
		err := inTx(func(tx pgx.Tx) error {
			_, _, err := UndoMerge(ctx, tx, id, "local:op", "")
			return err
		})
		if !errors.Is(err, ErrCannotUndo) {
			t.Errorf("undo of decision %d: %v", id, err)
		}
	}
	// documented limit: facts folded into the survivor stay there
	if e.str("select vendor from devices where id = $1", keep) != "HP" || e.count("attributes where device_id = $1", gone) != 0 {
		t.Fatal("expected the folded facts to stay on the survivor (the merge does not record their origin)")
	}
}
