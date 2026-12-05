package sensor

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/hygiene"
)

// collect is a sink that applies hygiene like the real pushers do.
type collect struct {
	mu  sync.Mutex
	now time.Time
	obs []*scanitv1.Observation
}

func (c *collect) Emit(_ context.Context, o *scanitv1.Observation) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now
	if now.IsZero() {
		now = time.Now()
	}
	if hygiene.Sanitize(o, now) {
		c.obs = append(c.obs, o)
	}
	return nil
}

func (c *collect) convs() []*scanitv1.ConversationSighting {
	var out []*scanitv1.ConversationSighting
	for _, o := range c.obs {
		if cv := o.GetConversation(); cv != nil {
			if o.GetSource() != scanitv1.Source_SOURCE_ZEEK {
				panic("conversation not stamped SOURCE_ZEEK")
			}
			out = append(out, cv)
		}
	}
	return out
}

func ip(e *scanitv1.Endpoint) string {
	for _, id := range e.GetIdentifiers() {
		if id.GetKind() == scanitv1.IdentifierKind_IDENTIFIER_KIND_IP {
			return id.GetValue()
		}
	}
	return ""
}

func mac(e *scanitv1.Endpoint) string {
	for _, id := range e.GetIdentifiers() {
		if id.GetKind() == scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC {
			return id.GetValue()
		}
	}
	return ""
}

// device returns the attributes (merged over all sightings) and the
// identifiers of the device with the given IP.
func (c *collect) device(addr string) (map[string]string, map[string]bool, []*scanitv1.ServiceSighting) {
	attrs, ids := map[string]string{}, map[string]bool{}
	var svcs []*scanitv1.ServiceSighting
	for _, o := range c.obs {
		d := o.GetDevice()
		if d == nil {
			continue
		}
		match := false
		for _, id := range d.GetIdentifiers() {
			if id.GetKind() == scanitv1.IdentifierKind_IDENTIFIER_KIND_IP && id.GetValue() == addr {
				match = true
			}
		}
		if !match {
			continue
		}
		if o.GetSource() != scanitv1.Source_SOURCE_ZEEK {
			panic("device not stamped SOURCE_ZEEK")
		}
		for _, id := range d.GetIdentifiers() {
			ids[id.GetKind().String()+"="+id.GetValue()] = true
		}
		for _, a := range d.GetAttributes() {
			attrs[a.GetKey()] = a.GetValue()
		}
		svcs = append(svcs, d.GetServices()...)
	}
	return attrs, ids, svcs
}

func importDir(t *testing.T, name string, cfg Config, shift bool) (*collect, ImportStats) {
	t.Helper()
	sink := &collect{}
	if cfg.Now != nil {
		sink.now = cfg.Now()
	}
	st, err := ImportDir(context.Background(), filepath.Join("testdata", "zeek", name), ImportOptions{Mapper: cfg, ShiftToNow: shift}, sink)
	if err != nil {
		t.Fatal(err)
	}
	return sink, st
}

func fixedNow(s string) func() time.Time {
	ts, _ := time.Parse(time.RFC3339, s)
	return func() time.Time { return ts }
}

// Recorded logs of a real Zeek on the synthetic Modbus capture.
func TestModbusFromRealZeek(t *testing.T) {
	cfg := Config{Now: fixedNow("2026-11-02T09:00:00Z"), LocalSubnets: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	c, st := importDir(t, "modbus_synthetic", cfg, false)
	if st.Mapper.BadLines != 0 {
		t.Errorf("bad lines = %d", st.Mapper.BadLines)
	}
	convs := c.convs()
	if len(convs) != 2 {
		t.Fatalf("conversations = %d, want 2", len(convs))
	}
	var hmi *scanitv1.ConversationSighting
	for _, cv := range convs {
		if cv.GetAppProto() != "modbus" || !cv.GetAppProtoDecoded() || cv.GetSampled() || cv.GetDstPort() != 502 {
			t.Errorf("conversation %v: want decoded modbus on 502", cv)
		}
		if ip(cv.GetDst()) != "192.0.2.10" {
			t.Errorf("responder = %s: Zeek's direction must be kept", ip(cv.GetDst()))
		}
		if ip(cv.GetSrc()) == "192.0.2.20" {
			hmi = cv
		}
	}
	if hmi == nil {
		t.Fatal("no HMI conversation")
	}
	if hmi.GetBytesOut() == 0 || hmi.GetBytesIn() == 0 || hmi.GetPackets() == 0 || hmi.GetFlows() != 1 {
		t.Errorf("counters: out %d in %d packets %d flows %d", hmi.GetBytesOut(), hmi.GetBytesIn(), hmi.GetPackets(), hmi.GetFlows())
	}
	if mac(hmi.GetSrc()) != "02:00:00:00:00:20" || mac(hmi.GetDst()) != "02:00:00:00:00:10" {
		t.Errorf("MACs on the local segment: %q %q", mac(hmi.GetSrc()), mac(hmi.GetDst()))
	}
	if hmi.GetBucketSeconds() != 60 || hmi.GetBucketStart().AsTime().Unix()%60 != 0 {
		t.Errorf("bucket %v/%d", hmi.GetBucketStart().AsTime(), hmi.GetBucketSeconds())
	}

	plc, _, svcs := c.device("192.0.2.10")
	want := map[string]string{
		"modbus.vendor": "Example Automation", "modbus.product_code": "EA-PLC-200", "modbus.revision": "V3.1",
		"modbus.product_name": "EA Controller 200", "modbus.model_name": "PLC-200/24DC",
		"vendor": "Example Automation", "model": "PLC-200/24DC", "firmware": "V3.1",
		"device_kind": "plc", "ot.protocols": "modbus", "ot.roles": "modbus.server",
		"modbus.unit_ids": "1,2",
	}
	for k, v := range want {
		if plc[k] != v {
			t.Errorf("PLC %s = %q, want %q", k, plc[k], v)
		}
	}
	if len(svcs) == 0 || svcs[0].GetPort() != 502 || svcs[0].GetName() != "modbus" {
		t.Errorf("PLC services = %v", svcs)
	}
	h, _, _ := c.device("192.0.2.20")
	if !c.writes("192.0.2.20", "192.0.2.10") || h["device_kind"] != "hmi" || h["ot.roles"] != "modbus.client" {
		t.Errorf("HMI = %v", h)
	}
	hist, _, _ := c.device("192.0.2.30")
	if c.writes("192.0.2.30", "192.0.2.10") {
		t.Error("the reading client must not be reported as writing")
	}
	for _, o := range c.obs {
		for _, a := range o.GetDevice().GetAttributes() {
			if strings.Contains(a.GetKey(), ".writes_") {
				t.Errorf("deprecated attribute %s still sent", a.GetKey())
			}
		}
	}
	_ = hist

	// Without local subnets no MAC is attached.
	c2, _ := importDir(t, "modbus_synthetic", Config{Now: cfg.Now}, false)
	for _, cv := range c2.convs() {
		if mac(cv.GetSrc()) != "" || mac(cv.GetDst()) != "" {
			t.Error("MAC attached outside --sensor-local-subnets")
		}
	}
}

func TestDomainsArePrivacyGated(t *testing.T) {
	now := fixedNow("2014-04-24T19:00:00Z")
	off, _ := importDir(t, "tls_chrome34", Config{Now: now}, false)
	for _, o := range off.obs {
		if o.GetExternal() != nil || o.GetConversation().GetDstDomain() != "" {
			t.Fatalf("domain collected while off: %v", o)
		}
	}
	on, st := importDir(t, "tls_chrome34", Config{Now: now, CollectDomains: true}, false)
	var tls *scanitv1.ConversationSighting
	for _, cv := range on.convs() {
		if cv.GetDstPort() == 443 {
			tls = cv
		}
	}
	if tls == nil || tls.GetDstDomain() != "google.de" || tls.GetAppProto() != "tls" || !tls.GetAppProtoDecoded() {
		t.Fatalf("TLS conversation = %v", tls)
	}
	ext := 0
	for _, o := range on.obs {
		if e := o.GetExternal(); e != nil {
			ext++
			if e.GetIp() != "74.125.239.152" || e.GetDomain() != "google.de" {
				t.Errorf("external = %v", e)
			}
		}
	}
	if ext != 1 || st.Mapper.Lines["ssl"] == 0 {
		t.Errorf("externals = %d, ssl lines = %d", ext, st.Mapper.Lines["ssl"])
	}

	dns, _ := importDir(t, "dns53", Config{Now: fixedNow("2000-07-30T10:40:00Z"), CollectDomains: true}, false)
	_ = dns // dns53 only resolves; what matters is that it maps without error
}

func TestDHCPAndDNP3(t *testing.T) {
	c, _ := importDir(t, "dhcp", Config{Now: fixedNow("2013-06-02T19:20:00Z")}, false)
	_, ids, _ := c.device("128.2.6.189")
	if !ids["IDENTIFIER_KIND_MAC=90:b1:1c:99:49:29"] || !ids["IDENTIFIER_KIND_FQDN=btest.is.cool"] {
		t.Errorf("DHCP device identifiers = %v", ids)
	}

	d, _ := importDir(t, "dnp3_analog_output", Config{Now: fixedNow("2023-11-14T22:20:00Z")}, false)
	out, _, _ := d.device("192.0.2.2")
	if out["device_kind"] != "rtu" || out["ot.roles"] != "dnp3.outstation" || !d.writes("192.0.2.1", "192.0.2.2") {
		t.Errorf("outstation = %v", out)
	}
	m, _, _ := d.device("192.0.2.1")
	if m["ot.roles"] != "dnp3.master" {
		t.Errorf("master = %v", m)
	}
	for _, cv := range d.convs() {
		if cv.GetAppProto() != "dnp3" || !cv.GetAppProtoDecoded() {
			t.Errorf("DNP3 conversation %v", cv)
		}
	}
}

func TestICSNPPMappingFromDocumentedSchema(t *testing.T) {
	c, st := importDir(t, "icsnpp_synthetic", Config{Now: fixedNow("2026-11-02T09:00:00Z")}, false)
	if st.Mapper.BadLines != 0 {
		t.Errorf("bad lines = %d", st.Mapper.BadLines)
	}
	plc, ids, _ := c.device("192.0.2.61")
	for k, v := range map[string]string{
		"enip.vendor_id": "1", "enip.vendor": "Rockwell Automation/Allen-Bradley", "enip.product_code": "55",
		"enip.product_name": "1756-L61/B LOGIX5561", "enip.revision": "20.11", "enip.serial": "0x00c0ffee",
		"enip.device_type": "Programmable Logic Controller", "device_kind": "plc", "vendor": "Rockwell Automation/Allen-Bradley",
		"ot.protocols": "ethernet-ip",
	} {
		if plc[k] != v {
			t.Errorf("CIP device %s = %q, want %q", k, plc[k], v)
		}
	}
	for id := range ids {
		if strings.HasPrefix(id, "IDENTIFIER_KIND_SERIAL") {
			t.Errorf("a serial decoded from traffic was sent as an identifier: %s", id)
		}
	}

	s7, _, _ := c.device("192.0.2.60")
	if !c.writes("192.0.2.50", "192.0.2.60") || !c.writes("192.0.2.51", "192.0.2.61") || s7["s7comm.program_transfer_from"] != "192.0.2.50" || s7["device_kind"] != "plc" {
		t.Errorf("S7 PLC = %v", s7)
	}
	ews, _, _ := c.device("192.0.2.50")
	if ews["device_kind"] != "engineering_station" || ews["s7comm.program_transfer_to"] != "192.0.2.60" {
		t.Errorf("S7 client = %v", ews)
	}

	bac, _, _ := c.device("192.0.2.62")
	if bac["bacnet.device_instance"] != "260001" || bac["bacnet.vendor"] != "Example Controls" || bac["bacnet.model_name"] != "EC-BOS-8" {
		t.Errorf("BACnet device = %v", bac)
	}
	if !c.writes("192.0.2.52", "192.0.2.62") {
		t.Error("BACnet write not reported on the conversation")
	}
	for k, v := range bac {
		if strings.Contains(v, "PWNED") || strings.Contains(v, "21.5") {
			t.Errorf("a written or process value leaked into %s = %q", k, v)
		}
	}

	ctrl, _, _ := c.device("192.0.2.53")
	if ctrl["ot.roles"] != "profinet.controller" || ctrl["device_kind"] != "plc" {
		t.Errorf("PROFINET controller = %v", ctrl)
	}
	io, _, _ := c.device("192.0.2.63")
	if io["ot.roles"] != "profinet.device" {
		t.Errorf("PROFINET device = %v", io)
	}

	mb, _, _ := c.device("192.0.2.64")
	if mb["modbus.vendor"] != "Other Vendor" {
		t.Errorf("ICSNPP Modbus identification = %v", mb)
	}

	protos := map[string]bool{}
	for _, cv := range c.convs() {
		if cv.GetAppProtoDecoded() {
			protos[cv.GetAppProto()] = true
		}
	}
	for _, p := range []string{"s7comm", "ethernet-ip", "bacnet", "profinet"} {
		if !protos[p] {
			t.Errorf("no decoded %s conversation (got %v)", p, protos)
		}
	}
}

func TestHostileLogs(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"conn.log", "modbus.log", "scanit_modbus_ident.log"} {
		b, err := os.ReadFile(filepath.Join("testdata", "zeek", "hostile", n))
		if err != nil {
			t.Fatal(err)
		}
		if n == "conn.log" {
			// An over-long line, then a good one: the good one must survive.
			long := `{"ts":1793606400.6,"pad":"` + strings.Repeat("A", MaxLine+10) + "\"}\n"
			b = append([]byte(long), b...)
		}
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sink := &collect{now: time.Unix(1793606500, 0)}
	st, err := ImportDir(context.Background(), dir, ImportOptions{Mapper: Config{Now: func() time.Time { return sink.now }}}, sink)
	if err != nil {
		t.Fatal(err)
	}
	if st.Overlong != 1 || st.Mapper.BadLines < 4 {
		t.Errorf("overlong = %d, bad lines = %d", st.Overlong, st.Mapper.BadLines)
	}
	var sawSat bool
	for _, cv := range sink.convs() {
		if strings.ContainsAny(cv.GetAppProto(), "<>\x00\u202e ") {
			t.Errorf("hostile app_proto passed: %q", cv.GetAppProto())
		}
		if cv.GetDstPort() == 82 && cv.GetBytesOut() == ^uint64(0) {
			sawSat = true
		}
	}
	if !sawSat {
		t.Error("maximal counters must saturate, not wrap or be dropped")
	}
	d, _, _ := sink.device("192.0.2.71")
	if d["modbus.unit_ids"] != "7" {
		t.Errorf("unit ids = %q (999 is not a unit id)", d["modbus.unit_ids"])
	}
	if v := d["modbus.vendor"]; strings.ContainsAny(v, "\a\n\x1b") || !strings.HasPrefix(v, "Evil") {
		t.Errorf("vendor not cleaned: %q", v)
	}
}

func TestShiftToNow(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	c, st := importDir(t, "dnp3_analog_output", Config{Now: func() time.Time { return now }}, true)
	if st.Shift <= 0 {
		t.Fatalf("shift = %v", st.Shift)
	}
	convs := c.convs()
	if len(convs) == 0 {
		t.Fatal("an old capture shifted to now must not be dropped as too old")
	}
	for _, cv := range convs {
		if b := cv.GetBucketStart().AsTime(); b.After(now) || now.Sub(b) > time.Hour {
			t.Errorf("bucket %v not near now", b)
		}
	}
}

func TestServiceName(t *testing.T) {
	for in, want := range map[string]string{
		"ssl": "tls", "ssl,http": "http", "gssapi,smb,ntlm": "smb", "MODBUS": "modbus", "http,modbus": "modbus",
		"-": "", "": "", "DNP3_TCP": "dnp3", "enip,cip": "ethernet-ip", "s7comm_plus": "s7comm-plus", "<x>": "",
		"-http": "", "ntlm": "ntlm",
	} {
		got, _ := ServiceName(in)
		if got != want {
			t.Errorf("ServiceName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The interim reports of a long connection and its final record add up to
// the totals once.
func TestLongConnectionAccounting(t *testing.T) {
	m := NewMapper(Config{UseRecordTime: true, Now: fixedNow("2026-11-02T10:05:00Z")})
	base := `"uid":"CL","id.orig_h":"192.0.2.1","id.orig_p":40000,"id.resp_h":"192.0.2.2","id.resp_p":502,"proto":"tcp"`
	m.Line("scanit_conn_interim", []byte(`{"ts":1793613660,`+base+`,"service":"MODBUS","orig_ip_bytes":1000,"resp_ip_bytes":2000,"orig_pkts":10,"resp_pkts":20}`))
	m.Line("scanit_conn_interim", []byte(`{"ts":1793613720,`+base+`,"service":"MODBUS","orig_ip_bytes":100,"resp_ip_bytes":200,"orig_pkts":1,"resp_pkts":2}`))
	m.Line("conn", []byte(`{"ts":1793613600,`+base+`,"service":"modbus","duration":150,"orig_ip_bytes":1150,"resp_ip_bytes":2250,"orig_pkts":12,"resp_pkts":23,`+
		`"scanit_rep_orig_ip_bytes":1100,"scanit_rep_resp_ip_bytes":2200,"scanit_rep_orig_pkts":11,"scanit_rep_resp_pkts":22}`))
	sink := &collect{now: time.Date(2026, 11, 2, 10, 5, 0, 0, time.UTC)}
	if err := m.Flush(context.Background(), true, sink); err != nil {
		t.Fatal(err)
	}
	var out, in, pkts, flows uint64
	buckets := map[int64]bool{}
	for _, cv := range sink.convs() {
		out, in, pkts, flows = out+cv.GetBytesOut(), in+cv.GetBytesIn(), pkts+cv.GetPackets(), flows+cv.GetFlows()
		buckets[cv.GetBucketStart().AsTime().Unix()] = true
	}
	if out != 1150 || in != 2250 || pkts != 35 || flows != 1 {
		t.Errorf("totals out %d in %d packets %d flows %d; want 1150 2250 35 1", out, in, pkts, flows)
	}
	if len(buckets) < 2 {
		t.Errorf("a long connection must spread over its minutes, got %d bucket(s)", len(buckets))
	}
}

func TestPolicy(t *testing.T) {
	p, err := Policy(PolicyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"extract-all-files", "Files::ANALYZER_EXTRACT", "default_extract = T", "Broker::listen", "NetControl", "\"dns\",", "\"ssl\",", "\"http\",", "\"files\","} {
		if strings.Contains(p, bad) {
			t.Errorf("policy contains %q", bad)
		}
	}
	for _, good := range []string{"use_json = T", "default_extract = F", "Log::disable_stream", "log_stream_policy", "\"conn\","} {
		if !strings.Contains(p, good) {
			t.Errorf("policy lacks %q", good)
		}
	}
	if strings.Contains(p, "default_rotation_interval") {
		t.Error("rotation in a capture-file policy")
	}
	p, _ = Policy(PolicyOptions{Domains: true, MACs: true, Live: true, ExtraLoads: []string{"/opt/zeek/icsnpp/s7comm"}})
	for _, good := range []string{"\"dns\",", "\"ssl\",", "mac-logging", "default_rotation_interval = 600 sec", "@load /opt/zeek/icsnpp/s7comm"} {
		if !strings.Contains(p, good) {
			t.Errorf("policy lacks %q", good)
		}
	}
	for _, bad := range []string{"relative/path", "/x\n@load evil", "/x\"y", "/a b", "/a\tb", "/a\\b"} {
		if _, err := Policy(PolicyOptions{ExtraLoads: []string{bad}}); err == nil {
			t.Errorf("load path %q accepted", bad)
		}
	}
}

func TestValidateInterface(t *testing.T) {
	for _, ok := range []string{"eth0", "enp3s0f1", "af_packet::eth1", "br-ot.10", "mon@1"} {
		if ValidateInterface(ok) != nil {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "-r", "--help", "eth0 -w x", "a/b", strings.Repeat("a", 65), "eth0\n"} {
		if ValidateInterface(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Every device fact is a wire-controlled string: a flood of addresses,
// peers, unit ids, software names and host names stays within the byte
// budget, refusals are counted, and the real heap agrees.
func TestDeviceTableFloodIsBounded(t *testing.T) {
	const budget = 4 << 20
	m := NewMapper(Config{MaxDeviceBytes: budget, UseRecordTime: true, Now: fixedNow("2026-11-02T09:00:00Z")})
	long := strings.Repeat("x", 200)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 200000; i++ {
		a := fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff)
		b := fmt.Sprintf("10.%d.%d.%d", 100+i%50, i>>8&0xff, i&0xff)
		m.Line("modbus", []byte(fmt.Sprintf(`{"ts":1793606400,"id.orig_h":%q,"id.orig_p":1,"id.resp_h":"10.200.0.1","id.resp_p":502,"unit":%d,"func":"WRITE_SINGLE_COIL"}`, a, i%256)))
		m.Line("software", []byte(fmt.Sprintf(`{"ts":1793606400,"host":%q,"software_type":"HTTP::SERVER","name":"%s%d","unparsed_version":"%s"}`, b, long, i, long)))
		m.Line("dhcp", []byte(fmt.Sprintf(`{"ts":1793606400,"assigned_addr":%q,"mac":"02:00:00:%02x:%02x:%02x","host_name":"%s%d"}`, b, i>>16&0xff, i>>8&0xff, i&0xff, long[:60], i)))
	}
	if m.dev.bytes > budget {
		t.Fatalf("device bytes %d over the budget %d", m.dev.bytes, budget)
	}
	plc := m.dev.m[netip.MustParseAddr("10.200.0.1")]
	if plc == nil || len(plc.sets["modbus.unit_ids"]) > maxSetItems || len(m.writers) > maxDomainEntries {
		t.Errorf("lists must be capped (unit ids %d, writer pairs %d)", len(plc.sets["modbus.unit_ids"]), len(m.writers))
	}
	if st := m.Stats(); st.DevicesDropped == 0 {
		t.Error("refused facts are not counted")
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	grown := int64(after.HeapInuse) - int64(before.HeapInuse)
	t.Logf("devices %d, estimated %.1f MiB, heap grew %.1f MiB, dropped %d", len(m.dev.m), float64(m.dev.bytes)/(1<<20), float64(grown)/(1<<20), m.Stats().DevicesDropped)
	if grown > 6*budget {
		t.Errorf("heap grew %d MiB for a %d MiB budget", grown>>20, budget>>20)
	}
	runtime.KeepAlive(m)
}

func TestExternalsKeepAccepting(t *testing.T) {
	m := NewMapper(Config{CollectDomains: true, UseRecordTime: true, Now: fixedNow("2026-11-02T09:05:00Z")})
	for i := 0; i < maxDomainEntries; i++ {
		m.externals[netip.AddrFrom4([4]byte{8, byte(i >> 16), byte(i >> 8), byte(i)})] = extState{domain: "old.example", sent: true}
	}
	m.Line("ssl", []byte(`{"ts":1793606400,"uid":"Cx","id.orig_h":"10.0.0.1","id.orig_p":5000,"id.resp_h":"9.9.9.9","id.resp_p":443,"server_name":"new.example"}`))
	m.Line("conn", []byte(`{"ts":1793606400,"uid":"Cx","id.orig_h":"10.0.0.1","id.orig_p":5000,"id.resp_h":"9.9.9.9","id.resp_p":443,"proto":"tcp","service":"ssl","orig_ip_bytes":10,"resp_ip_bytes":10}`))
	if e, ok := m.externals[netip.MustParseAddr("9.9.9.9")]; !ok || e.domain != "new.example" || len(m.externals) > maxDomainEntries {
		t.Errorf("a full externals table must still accept new names: %v %d", e, len(m.externals))
	}
}

// The import of finished logs is bounded per file: past the line bound it
// stops with an error, after delivering what was read.
func TestImportLogBound(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	line := `{"ts":1793606400,"host":"10.0.0.%d"}` + "\n"
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, line, i+1)
	}
	if err := os.WriteFile(filepath.Join(dir, "known_hosts.log"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	old := MaxImportLogLines
	MaxImportLogLines = 4
	defer func() { MaxImportLogLines = old }()
	sink := &collect{now: time.Unix(1793606500, 0)}
	_, err := ImportDir(context.Background(), dir, ImportOptions{Mapper: Config{Now: func() time.Time { return sink.now }}}, sink)
	if err == nil || !strings.Contains(err.Error(), "more than 4 lines") || len(sink.obs) != 4 {
		t.Errorf("err %v, %d observations delivered", err, len(sink.obs))
	}
}

// Round 4: writes_observed on the writing pair's conversations only, and
// domains only with the server switch as well as the local flag.
func TestWritesObservedAndDomainSwitch(t *testing.T) {
	c, _ := importDir(t, "modbus_synthetic", Config{Now: fixedNow("2026-11-02T09:00:00Z")}, false)
	for _, cv := range c.convs() {
		writer := ip(cv.GetSrc()) == "192.0.2.20"
		if cv.GetWritesObserved() != writer {
			t.Errorf("%s -> %s: writes_observed = %v", ip(cv.GetSrc()), ip(cv.GetDst()), cv.GetWritesObserved())
		}
	}
	now := fixedNow("2014-04-24T19:00:00Z")
	serverOff, _ := importDir(t, "tls_chrome34", Config{Now: now, CollectDomains: true, DomainsAllowed: func() bool { return false }}, false)
	for _, o := range serverOff.obs {
		if o.GetExternal() != nil || o.GetConversation().GetDstDomain() != "" {
			t.Fatalf("domain collected while the server policy forbids it: %v", o)
		}
	}
	serverOn, _ := importDir(t, "tls_chrome34", Config{Now: now, CollectDomains: true, DomainsAllowed: func() bool { return true }}, false)
	found := false
	for _, cv := range serverOn.convs() {
		found = found || cv.GetDstDomain() == "google.de"
	}
	if !found {
		t.Error("domain missing with both switches on")
	}
}

// writes reports whether a conversation from src to dst carries
// writes_observed.
func (c *collect) writes(src, dst string) bool {
	for _, cv := range c.convs() {
		if ip(cv.GetSrc()) == src && ip(cv.GetDst()) == dst && cv.GetWritesObserved() {
			return true
		}
	}
	return false
}

// writes_observed belongs to the written service only: another
// conversation between the same two hosts (a scan of another port) does
// not carry it. Found by the namespace proof.
func TestWritesObservedOnlyOnTheWrittenPort(t *testing.T) {
	m := NewMapper(Config{UseRecordTime: true, Now: fixedNow("2026-11-02T10:05:00Z")})
	m.Line("modbus", []byte(`{"ts":1793613600,"id.orig_h":"192.0.2.1","id.orig_p":40000,"id.resp_h":"192.0.2.2","id.resp_p":502,"func":"WRITE_SINGLE_REGISTER","pdu_type":"REQ"}`))
	for _, p := range []string{"502", "5020"} {
		m.Line("conn", []byte(`{"ts":1793613600,"uid":"C`+p+`","id.orig_h":"192.0.2.1","id.orig_p":40001,"id.resp_h":"192.0.2.2","id.resp_p":`+p+`,"proto":"tcp","orig_ip_bytes":10,"resp_ip_bytes":10}`))
	}
	sink := &collect{now: time.Date(2026, 11, 2, 10, 5, 0, 0, time.UTC)}
	_ = m.Flush(context.Background(), true, sink)
	for _, cv := range sink.convs() {
		if cv.GetWritesObserved() != (cv.GetDstPort() == 502) {
			t.Errorf("port %d: writes_observed = %v", cv.GetDstPort(), cv.GetWritesObserved())
		}
	}
}
