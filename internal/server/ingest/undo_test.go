package ingest

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/store"
)

// An undone merge gives each device back what it had: its facts, its
// inventory, its evidence and the edges that were not folded, and the pair
// goes back to the review queue (QA: nas-01 came back as "Unknown").
func TestUndoMergeRestoresFacts(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tcp := scanitv1.Transport_TRANSPORT_TCP
	nas := withAttrs(dev(nmap, mac("aa:00:00:00:0f:01"), ip("10.10.8.1"), host("nas-01")),
		attr("vendor", "Synology", 80), attr("model", "DS920+", 80))
	nas.GetDevice().Services = []*scanitv1.ServiceSighting{
		{Ip: "10.10.8.1", Transport: tcp, Port: 445, Name: "smb"},
		{Ip: "10.10.8.1", Transport: tcp, Port: 22, Name: "ssh"},
	}
	nas.GetDevice().Interfaces = []*scanitv1.InterfaceSighting{{Name: "eth0", Mac: "aa:00:00:00:0f:01", Ips: []string{"10.10.8.1"}}}
	nas.GetDevice().Software = []*scanitv1.SoftwareSighting{{Vendor: "synology", Product: "dsm", Version: "7.2"}}
	bmc := withAttrs(dev(nmap, mac("aa:00:00:00:0f:02"), ip("10.10.8.2"), host("nas-01-ipmi")), attr("vendor", "Supermicro", 40))
	bmc.GetDevice().Services = []*scanitv1.ServiceSighting{{Ip: "10.10.8.2", Transport: tcp, Port: 443, Name: "https"}}
	e.push("office", nas, bmc, dev(arp, mac("aa:00:00:00:0f:09"), ip("10.10.8.9"), host("backup")))
	bucket := e.now.Add(-time.Hour)
	e.push("office",
		e.conv("10.10.8.1", "10.10.8.9", 873, "rsync", bucket, 100), // only the NAS talks to backup on 873: moves
		e.conv("10.10.8.1", "10.10.8.9", 22, "ssh", bucket, 10),     // both talk ssh to backup: folded
		e.conv("10.10.8.2", "10.10.8.9", 22, "ssh", bucket, 20),
		link(ep(mac("aa:00:00:00:0f:01")), ep(mac("aa:00:00:00:0f:09")), scanitv1.LinkKind_LINK_KIND_LLDP))
	keep, gone := e.device("hostname", "nas-01-ipmi"), e.device("hostname", "nas-01")
	if keep == "" || gone == "" || keep == gone {
		t.Fatal("setup: two devices expected")
	}
	state := func(id string) string {
		return e.str(`select concat_ws('|', vendor, model, display_name,
			(select count(*) from attributes where device_id = d.id), (select count(*) from services where device_id = d.id),
			(select count(*) from interfaces where device_id = d.id), (select count(*) from software where device_id = d.id),
			(select count(*) from observations where device_id = d.id), (select count(*) from identifiers where device_id = d.id),
			(select count(*) from physical_links where a_device = d.id or b_device = d.id),
			(select count(*) from conversations where src_device = d.id or dst_device = d.id))
			from devices d where id = $1`, id)
	}
	keepBefore, goneBefore := state(keep), state(gone)
	inTx := func(fn func(tx pgx.Tx) error) {
		t.Helper()
		if err := store.InTx(ctx, e.pool, fn); err != nil {
			t.Fatal(err)
		}
	}
	merge := func() int64 {
		var decision int64
		inTx(func(tx pgx.Tx) error {
			if err := MergeDevices(ctx, tx, keep, gone, "local:op", "same box", nil); err != nil {
				return err
			}
			if err := RefreshDevices(ctx, tx, []string{keep}); err != nil {
				return err
			}
			return tx.QueryRow(ctx, "select max(id) from merge_decisions where action = 'merge'").Scan(&decision)
		})
		return decision
	}
	undo := func(decision int64) {
		inTx(func(tx pgx.Tx) error {
			_, _, err := UndoMerge(ctx, tx, decision, "local:op", "two machines")
			return err
		})
	}
	decision := merge()
	if e.str("select vendor from devices where id = $1", keep) != "Synology" {
		t.Fatal("setup: the merged device should carry the NAS facts")
	}
	undo(decision)
	// the folded ssh conversation stays on the survivor (documented limit)
	keepAfter, goneAfter := state(keep), state(gone)
	if goneAfter != goneBefore[:len(goneBefore)-1]+"1" {
		t.Errorf("revived device:\n got  %s\n want %s (minus the folded conversation)", goneAfter, goneBefore)
	}
	if keepAfter != keepBefore {
		t.Errorf("survivor:\n got  %s\n want %s", keepAfter, keepBefore)
	}
	if e.count("conversations where src_device = $1 and dst_port = 873", gone) != 1 {
		t.Error("the conversation that moved must move back")
	}
	if e.count("merge_candidates where status = 'open' and reason = 'merge_undone'") != 1 {
		t.Error("the undone pair must go back to the review queue")
	}
	// a sighting tying them together does not merge them again automatically
	e.push("office", dev(nmap, mac("aa:00:00:00:0f:01"), mac("aa:00:00:00:0f:02")))
	if e.liveDevices() != 3 {
		t.Fatal("an undone merge must not be redone automatically")
	}
	keepAfter, goneAfter = state(keep), state(gone)
	// merging again from the queue and undoing again round-trips too
	decision = merge()
	if e.count("merge_candidates where status = 'merged'") != 1 {
		t.Error("the queued pair should be resolved by the new merge")
	}
	undo(decision)
	if state(gone) != goneAfter || state(keep) != keepAfter {
		t.Errorf("second round trip differs: %s / %s", state(gone), state(keep))
	}
}
