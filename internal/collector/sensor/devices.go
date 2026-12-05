package sensor

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
)

// Bounds of the device table: memory stays bounded whatever the traffic.
const (
	DefaultMaxDevices = 65536
	// DefaultMaxDeviceBytes bounds the estimated memory of all device facts:
	// every fact is a wire-controlled string, so the count bounds alone
	// (devices x keys x items) would still allow gigabytes.
	DefaultMaxDeviceBytes = 64 << 20
	deviceOverhead        = 768 // measured: a device with its maps
	factOverhead          = 96
	maxSetItems           = 32
	maxDevAttrs           = 64
	maxDevServices        = 256
	maxDevSoftware        = 64
	maxDevSerials         = 4
	maxAttrValue          = 256
)

type attrVal struct {
	value string
	conf  uint32
}

type svcKey struct {
	transport scanitv1.Transport
	port      uint32
}

type device struct {
	tab      *deviceTable
	ip       netip.Addr
	mac      string
	hostname string
	serials  []string
	attrs    map[string]attrVal
	sets     map[string][]string // sorted, bounded
	services map[svcKey]string   // service name
	software map[string]*scanitv1.SoftwareSighting
	lastSeen time.Time
	dirty    bool
}

// deviceTable accumulates what is learnt about each address.
type deviceTable struct {
	m        map[netip.Addr]*device
	max      int
	maxBytes int
	bytes    int
	dropped  uint64 // facts about new devices refused because the table is full
	emitted  uint64
}

func newDeviceTable(maxDevices, maxBytes int) *deviceTable {
	if maxDevices <= 0 {
		maxDevices = DefaultMaxDevices
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDeviceBytes
	}
	return &deviceTable{m: map[netip.Addr]*device{}, max: maxDevices, maxBytes: maxBytes}
}

// charge reserves n more bytes of estimated memory; false (counted as a
// dropped fact) when the budget is spent. A negative n gives bytes back.
func (t *deviceTable) charge(n int) bool {
	if n > 0 && t.bytes+n > t.maxBytes {
		t.dropped++
		return false
	}
	t.bytes += n
	return true
}

// keys is the number of attribute and list keys of a device.
func (d *device) keys() int { return len(d.attrs) + len(d.sets) }

// get returns the device for ip, creating it; nil when ip identifies no
// device or the table is full.
func (t *deviceTable) get(ip netip.Addr, at time.Time) *device {
	if !hygiene.Usable(ip) {
		return nil
	}
	d, ok := t.m[ip]
	if !ok {
		if len(t.m) >= t.max {
			t.dropped++
			return nil
		}
		if !t.charge(deviceOverhead) {
			return nil
		}
		d = &device{tab: t, ip: ip, attrs: map[string]attrVal{}, sets: map[string][]string{}, dirty: true}
		t.m[ip] = d
	}
	if at.After(d.lastSeen) {
		d.lastSeen = at
	}
	return d
}

func (d *device) setAttr(key, value string, conf uint32) {
	if d == nil {
		return
	}
	value = hygiene.CleanString(value, maxAttrValue)
	if value == "" {
		return
	}
	cur, ok := d.attrs[key]
	if ok && (cur.conf > conf || cur.value == value && cur.conf == conf) {
		return
	}
	if !ok && d.keys() >= maxDevAttrs {
		d.tab.dropped++
		return
	}
	cost := len(value) - len(cur.value)
	if !ok {
		cost = len(key) + len(value) + factOverhead
	}
	if !d.tab.charge(cost) {
		return
	}
	d.attrs[key] = attrVal{value, conf}
	d.dirty = true
}

// setKind proposes a device kind; the most confident proposal wins.
func (d *device) setKind(k scanitv1.DeviceKind, conf uint32) {
	d.setAttr("device_kind", hygiene.DeviceKindValue(k), conf)
}

func (d *device) addToSet(key, item string) {
	if d == nil {
		return
	}
	item = hygiene.CleanString(item, 64)
	if item == "" || strings.Contains(item, ",") {
		return
	}
	s := d.sets[key]
	i, found := slices.BinarySearch(s, item)
	if found {
		return
	}
	if len(s) >= maxSetItems {
		d.tab.dropped++
		return
	}
	cost := len(item) + 24
	if _, exists := d.sets[key]; !exists {
		if d.keys() >= maxDevAttrs {
			d.tab.dropped++
			return
		}
		cost += len(key) + factOverhead
	}
	if !d.tab.charge(cost) {
		return
	}
	d.sets[key] = slices.Insert(s, i, item)
	d.dirty = true
}

func (d *device) addService(t scanitv1.Transport, port uint32, name string) {
	if d == nil || port == 0 || port > 65535 {
		return
	}
	if d.services == nil {
		d.services = map[svcKey]string{}
	}
	k := svcKey{t, port}
	name = strings.ToLower(hygiene.CleanString(name, 64))
	if cur, ok := d.services[k]; ok && (cur == name || name == "") {
		return
	}
	cur, had := d.services[k]
	if !had && len(d.services) >= maxDevServices {
		d.tab.dropped++
		return
	}
	cost := len(name) - len(cur)
	if !had {
		cost = len(name) + factOverhead
	}
	if !d.tab.charge(cost) {
		return
	}
	d.services[k] = name
	d.dirty = true
}

func (d *device) addSoftware(product, version string) {
	if d == nil {
		return
	}
	product = hygiene.CleanString(product, 128)
	version = hygiene.CleanString(version, 64)
	if product == "" {
		return
	}
	if d.software == nil {
		d.software = map[string]*scanitv1.SoftwareSighting{}
	}
	key := strings.ToLower(product)
	if cur, ok := d.software[key]; ok && (cur.GetVersion() == version || version == "") {
		return
	}
	cur, had := d.software[key]
	if !had && len(d.software) >= maxDevSoftware {
		d.tab.dropped++
		return
	}
	cost := len(version) - len(cur.GetVersion())
	if !had {
		cost = 2*len(product) + len(version) + 2*factOverhead
	}
	if !d.tab.charge(cost) {
		return
	}
	d.software[key] = &scanitv1.SoftwareSighting{Product: product, Version: version}
	d.dirty = true
}

func (d *device) setMAC(mac string) {
	if d == nil {
		return
	}
	if m, ok := hygiene.CanonMAC(mac); ok && m != d.mac {
		d.mac, d.dirty = m, true
	}
}

func (d *device) setHostname(name string) {
	if d == nil {
		return
	}
	if h, ok := hygiene.CanonHostname(name); ok && h != d.hostname && d.tab.charge(len(h)-len(d.hostname)) {
		d.hostname, d.dirty = h, true
	}
}

// flush emits every device that learnt something since its last emission.
func (t *deviceTable) flush(ctx context.Context, zone string, sink adapter.Sink) error {
	ips := make([]netip.Addr, 0, len(t.m))
	for ip, d := range t.m {
		if d.dirty {
			ips = append(ips, ip)
		}
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	for _, ip := range ips {
		d := t.m[ip]
		if err := sink.Emit(ctx, d.observation(zone)); err != nil {
			return err
		}
		d.dirty = false
		t.emitted++
	}
	return nil
}

func (d *device) observation(zone string) *scanitv1.Observation {
	ids := []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: d.ip.String()}}
	if d.mac != "" {
		ids = append(ids, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: d.mac})
	}
	if d.hostname != "" {
		ids = append(ids, &scanitv1.Identifier{Kind: hygiene.HostnameKind(d.hostname), Value: d.hostname})
	}
	for _, s := range d.serials {
		ids = append(ids, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, Value: s})
	}
	ds := &scanitv1.DeviceSighting{Identifiers: ids}
	keys := make([]string, 0, len(d.attrs))
	for k := range d.attrs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		a := d.attrs[k]
		ds.Attributes = append(ds.Attributes, &scanitv1.Attribute{Key: k, Value: a.value, Confidence: a.conf})
	}
	keys = keys[:0]
	for k := range d.sets {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		ds.Attributes = append(ds.Attributes, &scanitv1.Attribute{Key: k, Value: strings.Join(d.sets[k], ","), Confidence: 90})
	}
	svcs := make([]svcKey, 0, len(d.services))
	for k := range d.services {
		svcs = append(svcs, k)
	}
	slices.SortFunc(svcs, func(a, b svcKey) int {
		if a.transport != b.transport {
			return int(a.transport) - int(b.transport)
		}
		return int(a.port) - int(b.port)
	})
	for _, k := range svcs {
		ds.Services = append(ds.Services, &scanitv1.ServiceSighting{Ip: d.ip.String(), Transport: k.transport, Port: k.port, Name: d.services[k]})
	}
	sw := make([]string, 0, len(d.software))
	for k := range d.software {
		sw = append(sw, k)
	}
	slices.Sort(sw)
	for _, k := range sw {
		s := d.software[k]
		ds.Software = append(ds.Software, &scanitv1.SoftwareSighting{Product: s.GetProduct(), Version: s.GetVersion()})
	}
	at := d.lastSeen
	if at.IsZero() {
		at = time.Now()
	}
	return &scanitv1.Observation{
		Source:     scanitv1.Source_SOURCE_ZEEK,
		ObservedAt: timestamppb.New(at),
		Zone:       zone,
		Kind:       &scanitv1.Observation_Device{Device: ds},
	}
}
