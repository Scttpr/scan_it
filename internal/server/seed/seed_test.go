package seed

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scanit.local/scanit/internal/server/pki"
	"scanit.local/scanit/internal/server/testdb"
)

func TestSeedDemo(t *testing.T) {
	if testing.Short() {
		t.Skip("seeding takes a while")
	}
	pool := testdb.New(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "live")
	opt := Options{Seed: 7, Days: 2, Now: time.Now(), Scale: 2, LiveCollector: true, LiveState: state, CA: ca}
	sum, err := Run(ctx, pool, log, opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v", *sum)
	if sum.Rejected != 0 {
		t.Fatalf("%d demo observations were rejected", sum.Rejected)
	}
	if sum.Devices < 450 || sum.Devices > 600 || sum.Conversations < 1500 || sum.Links < 250 || sum.Externals < 50 {
		t.Fatalf("unexpected size: %+v", *sum)
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, "select count(*) from "+q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	// the two cells reuse one range and stay apart
	if count("identifiers where kind = 'ip' and value = '192.168.10.10'") != 2 {
		t.Fatal("the PLC address should exist once per cell")
	}
	if count("devices d join zones z on z.id = d.zone_id where z.name = 'cell-a' and d.kind = 'plc' and d.merged_into is null") != 8 ||
		count("devices d join zones z on z.id = d.zone_id where z.name = 'cell-b' and d.kind = 'plc' and d.merged_into is null") != 8 {
		t.Fatal("want 8 PLCs per cell")
	}
	checks := map[string]int{
		"flow_stats_default":   0,
		"observations_default": 0,
		"devices where merged_into is null and display_name = ''":                        0,
		"devices where merged_into is null and zone_id is null and not conflict_pending": 0,
	}
	for q, want := range checks {
		if got := count(q); got != want {
			t.Errorf("%s = %d, want %d", q, got, want)
		}
	}
	for _, q := range []string{
		"conversations where flow_class = 'third_party' and dst_external is not null",
		"conversations where flow_class = 'third_party' and dst_device is not null",
		"conversations where flow_class = 'internet'",
		"conversations where inbound",
		"conversations where inbound and flow_class = 'third_party'",
		"observations where kind = 'external'",
		"collectors where name = 'demo-office-live' and revoked_at is null",
		"zones where name = 'office-b001'",
		"devices d join zones z on z.id = d.zone_id where z.name = 'office-b001' and d.kind = 'workstation'",
		"collectors where revoked_at is not null",
		"conversations where app_proto = 's7comm'",
		"conversations where app_proto = 'modbus'",
		"conversations where app_proto = 'ethernet-ip'",
		"physical_links where kind = 'lldp'",
		"physical_links where kind = 'mac_table'",
		"external_endpoints where asn is not null and country <> '' and domain <> ''",
		"flow_stats where granularity = 3600",
		"flow_stats where granularity = 86400",
		"devices where provisional and merged_into is null",
		"devices where kind = 'engineering_station'",
		"software",
	} {
		if count(q) == 0 {
			t.Errorf("demo data has no %s", q)
		}
	}
	// review queues: a shared-serial pair, an address / host name conflict,
	// three quarantined sightings (one seen three times) and a conflicting-
	// authority pair (two claims, one group)
	if sum.MergeCandidates != 2 || count("merge_candidates where reason = 'shared_anchor_identifier'") != 1 ||
		count("merge_candidates where reason = 'weak_identifiers_point_to_two_devices'") != 1 {
		t.Errorf("merge candidates: %d", sum.MergeCandidates)
	}
	if sum.Quarantined != 5 || count("quarantined_sightings where seen_count = 3 and device_id is not null") != 1 ||
		count("quarantined_sightings q join collectors c on c.id = q.collector_id where c.name = 'demo-office-live' and c.revoked_at is null") != 3 ||
		count("quarantined_sightings where observation is not null and content_hash is not null") != 5 ||
		count("(select conflict_group from quarantined_sightings where conflict_kind = 'conflicting_authority' group by 1 having count(*) = 2) x") != 1 ||
		count("devices where conflict_pending and provisional") != 1 {
		t.Errorf("quarantined sightings: %d", sum.Quarantined)
	}
	// flow export guesses, the sensor decodes: one edge, both sources
	if count("conversations where app_proto = 's7comm' and app_proto_decoded and sampled and sources @> '{flow,zeek}'") == 0 ||
		count("conversations where app_proto in ('opcua-tcp', 'tiepie')") != 0 ||
		count("conversations where 'flow' = any(sources) and not 'zeek' = any(sources) and app_proto_decoded") != 0 {
		t.Error("decoded OT edges must carry both sources and the decoded name; flow-only edges stay guessed")
	}
	if count("attributes where key = 'ot.protocols'") == 0 || count("identifiers i join devices d on d.id = i.device_id where i.kind = 'serial' and d.kind = 'plc'") < 16 {
		t.Error("the sensor's PLC sightings carry ot.protocols and serials")
	}
	// round 4: process-level edges from host agents, third-party sessions with
	// tool and account, live collector health, one agent collector per host
	for q, min := range map[string]int{
		"conversations where src_processes <> '{}' and 'agent' = any(sources)":                                             5,
		"conversations where dst_processes <> '{}' and 'agent' = any(sources)":                                             5,
		"conversations where flow_class = 'third_party' and remote_access_tool <> '' and remote_access_account <> ''":      4,
		"conversations where remote_access_tool = 'teamviewer'":                                                            1,
		"conversations where writes_observed":                                                                              1,
		"collectors where name = 'demo-office-live' and jsonb_array_length(components) = 2 and cert_not_after is not null": 1,
		"collectors where name like 'demo-agent-%' and agent_id is not null":                                               3,
		// round 5 (UI requests): a third-party path with OT writes, serials the
		// sensor decoded (good hints), a shared account joining a vendor tunnel
		// and the VPN pool, every live component healthy, a degraded collector
		// whose certificate expires soon
		"conversations where writes_observed and flow_class = 'third_party'":                                                                                          1,
		"identifiers where kind = 'passive_serial'":                                                                                                                   8,
		"(select remote_access_account from conversations where remote_access_account <> '' group by 1 having count(*) > 1) x":                                        1,
		"collectors where name = 'demo-office-live' and not components @> '[{\"healthy\": false}]'":                                                                   1,
		"collectors where name = 'demo-dmz-sensor' and revoked_at is null and cert_not_after < now() + interval '10 days' and components @> '[{\"healthy\": false}]'": 1,
		"flow_stats_src where source_class = 1":                                                                                                                       100,
		"flow_stats_src where source_class = 3":                                                                                                                       10,
	} {
		if got := count(q); got < min {
			t.Errorf("%s: %d, want at least %d", q, got, min)
		}
	}
	if count("(select agent_id from collectors where agent_id is not null group by agent_id having count(*) > 1) x") != 0 {
		t.Error("an agent_id is bound to one collector")
	}
	// the live collector holds a real certificate for its row
	certPEM, err := os.ReadFile(filepath.Join(state, "collector-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(state, "collector-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	if count("collectors where name = 'demo-office-live' and revoked_at is null and cert_fingerprint = '\\x"+hex.EncodeToString(pki.Fingerprint(leaf))+"'") != 1 {
		t.Fatal("the live collector's row must match the written certificate")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("the certificate must be signed by the server CA: %v", err)
	}
	var st struct {
		CollectorID string `json:"collector_id"`
		Server      string `json:"server"`
		Pin         string `json:"pin"`
	}
	raw, _ := os.ReadFile(filepath.Join(state, "state.json"))
	if err := json.Unmarshal(raw, &st); err != nil || st.Server != "https://127.0.0.1:8443" || st.Pin != ca.FingerprintHex() ||
		count("collectors where id = '"+st.CollectorID+"' and name = 'demo-office-live'") != 1 {
		t.Fatalf("state.json: %s %v", raw, err)
	}
	for name, want := range map[string]os.FileMode{state: 0o700, filepath.Join(state, "collector-key.pem"): 0o600} {
		if fi, err := os.Stat(name); err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", name, fi.Mode(), err)
		}
	}
	opt.LiveState = "" // the reset below does not rewrite it
	// deterministic for a seed, and --reset replaces the site
	if _, err := Run(ctx, pool, log, opt); err == nil {
		t.Fatal("seeding twice without reset should fail")
	}
	opt.Reset = true
	again, err := Run(ctx, pool, log, opt)
	if err != nil {
		t.Fatal(err)
	}
	if again.Devices != sum.Devices || again.Conversations != sum.Conversations || again.Buckets != sum.Buckets || again.Observations != sum.Observations {
		t.Fatalf("not deterministic: %+v vs %+v", *again, *sum)
	}
	if count("sites") != 1 {
		t.Fatal("reset left the old site behind")
	}
}

// F-36: the live collector state goes only into an absent or empty 0700
// directory; links and existing files are refused, never followed.
func TestLiveStateDirectoryIsSafe(t *testing.T) {
	base := t.TempDir()
	if err := prepareStateDir(filepath.Join(base, "new")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(base, "new")); fi.Mode().Perm() != 0o700 {
		t.Fatalf("created with %v", fi.Mode())
	}
	wide := filepath.Join(base, "wide")
	_ = os.Mkdir(wide, 0o755)
	_ = os.Chmod(wide, 0o755)
	full := filepath.Join(base, "full")
	_ = os.Mkdir(full, 0o700)
	_ = os.WriteFile(filepath.Join(full, "x"), []byte("x"), 0o600)
	link := filepath.Join(base, "link")
	_ = os.Symlink(filepath.Join(base, "new"), link)
	for name, dir := range map[string]string{"wide": wide, "full": full, "link": link} {
		if err := prepareStateDir(dir); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if fi, _ := os.Stat(wide); fi.Mode().Perm() != 0o755 {
		t.Fatal("a refused directory must not be changed")
	}
	target := filepath.Join(base, "target")
	_ = os.WriteFile(target, []byte("ca"), 0o644)
	planted := filepath.Join(base, "new", "server-ca.pem")
	_ = os.Symlink(target, planted)
	if err := writeNew(planted, []byte("evil")); err == nil {
		t.Fatal("a planted link must not be followed")
	}
	if data, _ := os.ReadFile(target); string(data) != "ca" {
		t.Fatal("the link target was written")
	}
	if err := writeNew(filepath.Join(base, "new", "k"), []byte("k")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(base, "new", "k")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", fi.Mode())
	}
	if err := writeNew(filepath.Join(base, "new", "k"), []byte("again")); err == nil {
		t.Fatal("an existing file must not be overwritten")
	}
}
