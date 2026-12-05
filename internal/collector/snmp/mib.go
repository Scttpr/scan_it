package snmp

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/hygiene"
)

// Columns walked on every device. Individual columns are walked rather than
// whole tables so that counters and other bulky data are never fetched.
const (
	// The system group is fetched object by object so that sysContact
	// (personal data) is not even requested unless it is allowed.
	oidSysDescr    = "1.3.6.1.2.1.1.1"
	oidSysObjectID = "1.3.6.1.2.1.1.2"
	oidSysContact  = "1.3.6.1.2.1.1.4"
	oidSysName     = "1.3.6.1.2.1.1.5"
	oidSysLocation = "1.3.6.1.2.1.1.6"

	oidIfDescr      = "1.3.6.1.2.1.2.2.1.2"
	oidIfSpeed      = "1.3.6.1.2.1.2.2.1.5"
	oidIfPhysAddr   = "1.3.6.1.2.1.2.2.1.6"
	oidIfOperStatus = "1.3.6.1.2.1.2.2.1.8"
	oidIfName       = "1.3.6.1.2.1.31.1.1.1.1"
	oidIfHighSpeed  = "1.3.6.1.2.1.31.1.1.1.15"
	oidIfAlias      = "1.3.6.1.2.1.31.1.1.1.18"

	oidIPAdEntIfIndex   = "1.3.6.1.2.1.4.20.1.2"
	oidIPAdEntNetMask   = "1.3.6.1.2.1.4.20.1.3"
	oidIPAddressIfIndex = "1.3.6.1.2.1.4.34.1.3"
	oidIPAddressPrefix  = "1.3.6.1.2.1.4.34.1.5"
	oidIPForwarding     = "1.3.6.1.2.1.4.1"

	oidEntClass    = "1.3.6.1.2.1.47.1.1.1.1.5"
	oidEntFirmware = "1.3.6.1.2.1.47.1.1.1.1.9"
	oidEntSoftware = "1.3.6.1.2.1.47.1.1.1.1.10"
	oidEntSerial   = "1.3.6.1.2.1.47.1.1.1.1.11"
	oidEntMfg      = "1.3.6.1.2.1.47.1.1.1.1.12"
	oidEntModel    = "1.3.6.1.2.1.47.1.1.1.1.13"

	oidBridgeAddress   = "1.3.6.1.2.1.17.1.1"
	oidBasePortIfIndex = "1.3.6.1.2.1.17.1.4.1.2"
	oidD1dFdbPort      = "1.3.6.1.2.1.17.4.3.1.2"
	oidD1dFdbStatus    = "1.3.6.1.2.1.17.4.3.1.3"
	oidD1qFdbPort      = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	oidD1qFdbStatus    = "1.3.6.1.2.1.17.7.1.2.2.1.3"
	oidD1qVlanFdbID    = "1.3.6.1.2.1.17.7.1.4.2.1.3"

	oidLldpLocPortSubtype = "1.0.8802.1.1.2.1.3.7.1.2"
	oidLldpLocPortID      = "1.0.8802.1.1.2.1.3.7.1.3"
	oidLldpLocPortDesc    = "1.0.8802.1.1.2.1.3.7.1.4"
	oidLldpRemEntry       = "1.0.8802.1.1.2.1.4.1.1"
	oidLldpRemManAddr     = "1.0.8802.1.1.2.1.4.2.1.3"

	oidArpPhys     = "1.3.6.1.2.1.4.22.1.2"
	oidArpType     = "1.3.6.1.2.1.4.22.1.4"
	oidNetPhysPhys = "1.3.6.1.2.1.4.35.1.4"
	oidNetPhysType = "1.3.6.1.2.1.4.35.1.6"
)

// Roots lists the subtrees collected by default (no sysContact), system
// group first. See WalkRoots.
var Roots = []string{
	oidSysDescr, oidSysObjectID, oidSysName, oidSysLocation,
	oidIfDescr, oidIfSpeed, oidIfPhysAddr, oidIfOperStatus, oidIfName, oidIfHighSpeed, oidIfAlias,
	oidIPForwarding, oidIPAdEntIfIndex, oidIPAdEntNetMask, oidIPAddressIfIndex, oidIPAddressPrefix,
	oidEntClass, oidEntFirmware, oidEntSoftware, oidEntSerial, oidEntMfg, oidEntModel,
	oidBridgeAddress, oidBasePortIfIndex,
	oidLldpLocPortSubtype, oidLldpLocPortID, oidLldpLocPortDesc, oidLldpRemEntry, oidLldpRemManAddr,
	oidD1qVlanFdbID, oidD1qFdbPort, oidD1qFdbStatus, oidD1dFdbPort, oidD1dFdbStatus,
	oidArpPhys, oidArpType, oidNetPhysPhys, oidNetPhysType,
}

// Confidence levels for SNMP-derived attributes: the device describes itself.
const (
	confSelfReported = 85
	confParsed       = 75
	confKindGuess    = 50
	confNeighbour    = 60
)

// DecodeOptions tune how a collected data set becomes observations.
type DecodeOptions struct {
	// Target is the address the device was queried on (may be invalid for a
	// file import without a known address).
	Target netip.Addr
	Zone   string
	Now    time.Time
	// UplinkMACThreshold: a port that learned more MAC addresses than this
	// is treated as an uplink and yields no per-MAC links. Zero means 4.
	UplinkMACThreshold int
	// MaxLinks and MaxARP bound the output. Zero means 20000 each.
	MaxLinks int
	MaxARP   int
	// CollectContact includes sysContact (personal data) in the output.
	CollectContact bool
}

// DecodeStats summarises a decode.
type DecodeStats struct {
	Interfaces    int
	LLDPNeighbors int
	AccessLinks   int
	UplinkPorts   int
	ARPEntries    int
	ARPOffLink    int // ARP entries dropped: not on a connected subnet
}

type decoder struct {
	d    *Data
	opt  DecodeOptions
	ts   *timestamppb.Timestamp
	out  []*scanitv1.Observation
	self []*scanitv1.Identifier

	ifNames  map[uint32]string // ifIndex -> display name
	nameToIf map[string]uint32 // lower-case ifName / ifDescr -> ifIndex
	ownMACs  map[string]struct{}
	subnets  map[uint32][]netip.Prefix // ifIndex -> directly connected subnets
	stats    DecodeStats
}

// Decode converts collected SNMP data into observations: one device sighting
// for the device itself, then LLDP links and neighbours, MAC-table links for
// access ports, and ARP pairs. ok is false when the device could not be
// identified at all.
func Decode(d *Data, opt DecodeOptions) (obs []*scanitv1.Observation, stats DecodeStats, ok bool) {
	if opt.UplinkMACThreshold <= 0 {
		opt.UplinkMACThreshold = 4
	}
	if opt.MaxLinks <= 0 {
		opt.MaxLinks = 20000
	}
	if opt.MaxARP <= 0 {
		opt.MaxARP = 20000
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	dec := &decoder{
		d: d, opt: opt, ts: timestamppb.New(opt.Now),
		ifNames: map[uint32]string{}, nameToIf: map[string]uint32{}, ownMACs: map[string]struct{}{}, subnets: map[uint32][]netip.Prefix{},
	}
	if !dec.device() {
		return nil, dec.stats, false
	}
	uplinks := dec.lldp()
	dec.fdb(uplinks)
	dec.arp()
	return dec.out, dec.stats, true
}

func (dec *decoder) emit(src scanitv1.Source, o *scanitv1.Observation) {
	o.Source = src
	o.ObservedAt = dec.ts
	o.Zone = dec.opt.Zone
	dec.out = append(dec.out, o)
}

func ident(kind scanitv1.IdentifierKind, v string) *scanitv1.Identifier {
	return &scanitv1.Identifier{Kind: kind, Value: v}
}

func attr(key, value string, conf uint32) *scanitv1.Attribute {
	return &scanitv1.Attribute{Key: key, Value: value, Confidence: conf}
}

// device builds the sighting of the queried device itself.
func (dec *decoder) device() bool {
	d := dec.d
	dev := &scanitv1.DeviceSighting{}

	scalarString := func(root string) string {
		if p, ok := d.scalar(root); ok {
			return pduString(p, hygiene.MaxAttrValue)
		}
		return ""
	}
	var sysObjectID string
	if p, ok := d.scalar(oidSysObjectID); ok {
		sysObjectID = pduOID(p)
	}
	// sysContact is only present when the walk was allowed to fetch it.
	sysDescr, sysContact, sysName, sysLocation := scalarString(oidSysDescr), scalarString(oidSysContact), scalarString(oidSysName), scalarString(oidSysLocation)

	// Interfaces.
	type ifc struct {
		s *scanitv1.InterfaceSighting
	}
	ifaces := map[uint32]*ifc{}
	get := func(idx []uint32) *ifc {
		if len(idx) != 1 {
			return nil
		}
		i, ok := ifaces[idx[0]]
		if !ok {
			if len(ifaces) >= hygiene.MaxInterfaces {
				return nil
			}
			i = &ifc{s: &scanitv1.InterfaceSighting{}}
			ifaces[idx[0]] = i
		}
		return i
	}
	for _, r := range d.col(oidIfDescr) {
		if i := get(r.index); i != nil {
			i.s.Description = pduString(r.pdu, hygiene.MaxName)
		}
	}
	for _, r := range d.col(oidIfName) {
		if i := get(r.index); i != nil {
			i.s.Name = pduString(r.pdu, hygiene.MaxName)
		}
	}
	for _, r := range d.col(oidIfAlias) {
		if i := get(r.index); i != nil {
			if alias := pduString(r.pdu, hygiene.MaxName); alias != "" {
				// The operator-set alias is the more useful description.
				if i.s.Name == "" {
					i.s.Name = i.s.Description
				}
				i.s.Description = alias
			}
		}
	}
	for _, r := range d.col(oidIfPhysAddr) {
		if i := get(r.index); i != nil {
			if mac, ok := pduMAC(r.pdu); ok {
				i.s.Mac = mac
				dec.ownMACs[mac] = struct{}{}
			}
		}
	}
	for _, r := range d.col(oidIfOperStatus) {
		if i := get(r.index); i != nil {
			n, _ := pduInt(r.pdu)
			i.s.Up = n == 1
		}
	}
	for _, r := range d.col(oidIfSpeed) {
		if i := get(r.index); i != nil {
			if n, ok := pduInt(r.pdu); ok && n > 0 && n < 4294967295 {
				i.s.SpeedBps = uint64(n)
			}
		}
	}
	for _, r := range d.col(oidIfHighSpeed) {
		if i := get(r.index); i != nil {
			if n, ok := pduInt(r.pdu); ok && n > 0 && n < 1e9 {
				i.s.SpeedBps = uint64(n) * 1_000_000
			}
		}
	}
	// Addresses, IPv4 table then the address-family independent table.
	masks := map[string]int{}
	for _, r := range d.col(oidIPAdEntNetMask) {
		if a, ok := addrFromIndex(r.index); ok {
			if m, ok := r.pdu.Value.(string); ok {
				if bits, ok := maskBits(m); ok {
					masks[a.String()] = bits
				}
			}
		}
	}
	seenIP := map[string]struct{}{}
	addIP := func(ifIndex int64, a netip.Addr, bits int) {
		if !hygiene.Usable(a) || ifIndex <= 0 || ifIndex > 1<<31 {
			return
		}
		i, ok := ifaces[uint32(ifIndex)]
		if !ok || len(i.s.Ips) >= hygiene.MaxInterfaceIP {
			return
		}
		if _, dup := seenIP[a.String()]; dup {
			return
		}
		seenIP[a.String()] = struct{}{}
		s := a.String()
		if bits > 0 && bits <= a.BitLen() {
			s += "/" + strconv.Itoa(bits)
			dec.subnets[uint32(ifIndex)] = append(dec.subnets[uint32(ifIndex)], netip.PrefixFrom(a, bits).Masked())
		}
		i.s.Ips = append(i.s.Ips, s)
	}
	for _, r := range d.col(oidIPAdEntIfIndex) {
		if a, ok := addrFromIndex(r.index); ok {
			n, _ := pduInt(r.pdu)
			addIP(n, a, masks[a.String()])
		}
	}
	prefixLen := map[string]int{}
	for _, r := range d.col(oidIPAddressPrefix) {
		// The value points at an ipAddressPrefixTable row whose last index
		// component is the prefix length.
		if oid, ok := parseOID(pduOID(r.pdu)); ok && len(oid) > 10 {
			prefixLen[oidString(r.index)] = int(oid[len(oid)-1])
		}
	}
	for _, r := range d.col(oidIPAddressIfIndex) {
		if len(r.index) < 3 {
			continue
		}
		if a, ok := addrFromIndex(r.index[1:]); ok {
			n, _ := pduInt(r.pdu)
			addIP(n, a, prefixLen[oidString(r.index)])
		}
	}

	ifIdx := make([]uint32, 0, len(ifaces))
	for i := range ifaces {
		ifIdx = append(ifIdx, i)
	}
	sort.Slice(ifIdx, func(a, b int) bool { return ifIdx[a] < ifIdx[b] })
	for _, i := range ifIdx {
		s := ifaces[i].s
		if s.Name == "" {
			s.Name = s.Description
			s.Description = ""
		}
		if s.Name == "" {
			s.Name = "if" + strconv.FormatUint(uint64(i), 10)
		}
		dec.ifNames[i] = s.Name
		dec.nameToIf[strings.ToLower(s.Name)] = i
		if s.Description != "" {
			if _, taken := dec.nameToIf[strings.ToLower(s.Description)]; !taken {
				dec.nameToIf[strings.ToLower(s.Description)] = i
			}
		}
		dev.Interfaces = append(dev.Interfaces, s)
	}
	dec.stats.Interfaces = len(dev.Interfaces)

	// Identifiers, strongest first.
	ent := dec.entity()
	if ent.serial != "" {
		if v, ok := hygiene.CanonIdentifier(scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, ent.serial); ok {
			dev.Identifiers = append(dev.Identifiers, ident(scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, v))
		}
	}
	if p, ok := d.scalar(oidBridgeAddress); ok {
		if mac, ok := pduMAC(p); ok {
			dec.ownMACs[mac] = struct{}{}
			dev.Identifiers = append(dev.Identifiers, ident(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, mac))
		}
	}
	if hygiene.Usable(dec.opt.Target) {
		dev.Identifiers = append(dev.Identifiers, ident(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, dec.opt.Target.String()))
	}
	// These identify the device as one end of every link it reports.
	dec.self = append(dec.self, dev.Identifiers...)
	if name, ok := hygiene.CanonHostname(sysName); ok {
		dev.Identifiers = append(dev.Identifiers, ident(hygiene.HostnameKind(name), name))
		if len(dec.self) == 0 {
			dec.self = append(dec.self, ident(hygiene.HostnameKind(name), name))
		}
	}
	if len(dev.Identifiers) == 0 {
		return false
	}

	// Attributes.
	add := func(key, value string, conf uint32) {
		if value != "" {
			dev.Attributes = append(dev.Attributes, attr(key, value, conf))
		}
	}
	add("description", sysDescr, confSelfReported)
	add("location", sysLocation, confSelfReported)
	if dec.opt.CollectContact {
		// sysContact usually names a person; it is only sent when the
		// operator asked for it.
		add("contact", sysContact, confSelfReported)
	}
	add("sys_name", sysName, confSelfReported)
	add("sys_object_id", sysObjectID, confSelfReported)

	info := ParseSysDescr(sysDescr, sysObjectID)
	vendor, model, firmware := info.Vendor, info.Model, info.Firmware
	if vendor == "" {
		vendor = ent.mfg
	}
	if ent.model != "" {
		model = ent.model
	}
	if firmware == "" {
		firmware = firstNonEmpty(ent.software, ent.firmware)
	}
	conf := uint32(confParsed)
	add("vendor", vendor, conf)
	add("model", model, conf)
	add("os_family", info.OSFamily, conf)
	add("os_version", info.OSVersion, conf)
	add("firmware", firmware, conf)
	for _, kv := range info.Extra {
		add(kv[0], kv[1], conf)
	}

	kind := info.Kind
	if kind == scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED {
		hasFdb := len(d.col(oidD1dFdbPort)) > 0 || len(d.col(oidD1qFdbPort)) > 0 || len(d.col(oidBasePortIfIndex)) > 1
		forwarding := false
		if p, ok := d.scalar(oidIPForwarding); ok {
			n, _ := pduInt(p)
			forwarding = n == 1
		}
		switch {
		case hasFdb:
			kind = scanitv1.DeviceKind_DEVICE_KIND_SWITCH
		case forwarding && len(dev.Interfaces) > 2:
			kind = scanitv1.DeviceKind_DEVICE_KIND_ROUTER
		}
	}
	add("device_kind", hygiene.DeviceKindValue(kind), confKindGuess)

	dec.emit(scanitv1.Source_SOURCE_SNMP, &scanitv1.Observation{Kind: &scanitv1.Observation_Device{Device: dev}})
	return true
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func maskBits(mask string) (int, bool) {
	a, err := netip.ParseAddr(mask)
	if err != nil || !a.Is4() {
		return 0, false
	}
	b := a.As4()
	bits := 0
	seenZero := false
	for _, octet := range b {
		for i := 7; i >= 0; i-- {
			if octet&(1<<uint(i)) != 0 {
				if seenZero {
					return 0, false
				}
				bits++
			} else {
				seenZero = true
			}
		}
	}
	return bits, true
}

type entityInfo struct {
	serial, mfg, model, software, firmware string
}

// entity picks the chassis row of ENTITY-MIB (class 3), or failing that the
// first row with a serial number.
func (dec *decoder) entity() entityInfo {
	d := dec.d
	col := func(root string) map[uint32]string {
		m := map[uint32]string{}
		for _, r := range d.col(root) {
			if len(r.index) == 1 {
				m[r.index[0]] = pduString(r.pdu, hygiene.MaxName)
			}
		}
		return m
	}
	serials := col(oidEntSerial)
	if len(serials) == 0 {
		return entityInfo{}
	}
	class := map[uint32]int64{}
	for _, r := range d.col(oidEntClass) {
		if len(r.index) == 1 {
			class[r.index[0]], _ = pduInt(r.pdu)
		}
	}
	idx := make([]uint32, 0, len(serials))
	for i, s := range serials {
		if s != "" {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return entityInfo{}
	}
	sort.Slice(idx, func(a, b int) bool {
		ca, cb := class[idx[a]] == 3, class[idx[b]] == 3
		if ca != cb {
			return ca
		}
		return idx[a] < idx[b]
	})
	best := idx[0]
	return entityInfo{
		serial:   serials[best],
		mfg:      col(oidEntMfg)[best],
		model:    col(oidEntModel)[best],
		software: col(oidEntSoftware)[best],
		firmware: col(oidEntFirmware)[best],
	}
}

func (dec *decoder) selfEndpoint(ifName string) *scanitv1.Endpoint {
	ids := make([]*scanitv1.Identifier, len(dec.self))
	for i, id := range dec.self {
		ids[i] = ident(id.GetKind(), id.GetValue())
	}
	return &scanitv1.Endpoint{Identifiers: ids, InterfaceName: ifName}
}

// localPort resolves an LLDP local port number to an interface name.
func (dec *decoder) lldpLocalPorts() map[uint32]string {
	d := dec.d
	subtype := map[uint32]int64{}
	for _, r := range d.col(oidLldpLocPortSubtype) {
		if len(r.index) == 1 {
			subtype[r.index[0]], _ = pduInt(r.pdu)
		}
	}
	desc := map[uint32]string{}
	for _, r := range d.col(oidLldpLocPortDesc) {
		if len(r.index) == 1 {
			desc[r.index[0]] = pduString(r.pdu, hygiene.MaxName)
		}
	}
	out := map[uint32]string{}
	resolve := func(name string) (string, bool) {
		if name == "" {
			return "", false
		}
		if i, ok := dec.nameToIf[strings.ToLower(name)]; ok {
			return dec.ifNames[i], true
		}
		return "", false
	}
	for _, r := range d.col(oidLldpLocPortID) {
		if len(r.index) != 1 {
			continue
		}
		num := r.index[0]
		id := pduString(r.pdu, hygiene.MaxName)
		switch subtype[num] {
		case 5, 1: // interfaceName, interfaceAlias
			if n, ok := resolve(id); ok {
				out[num] = n
			} else if id != "" {
				out[num] = id
			}
		case 7: // local: often the ifIndex in decimal
			if n, err := strconv.ParseUint(id, 10, 32); err == nil {
				if name, ok := dec.ifNames[uint32(n)]; ok {
					out[num] = name
				}
			} else if n, ok := resolve(id); ok {
				out[num] = n
			}
		}
	}
	for num, dsc := range desc {
		if _, done := out[num]; done {
			continue
		}
		if n, ok := resolve(dsc); ok {
			out[num] = n
		}
	}
	return out
}

func (dec *decoder) lldpPortName(ports map[uint32]string, num uint32) string {
	if n, ok := ports[num]; ok {
		return n
	}
	// Most agents use the ifIndex (or the bridge port, usually the same) as
	// the LLDP port number.
	if n, ok := dec.ifNames[num]; ok {
		return n
	}
	return "port" + strconv.FormatUint(uint64(num), 10)
}

type lldpNeighbour struct {
	localPort                   uint32
	chassisSubtype, portSubtype int64
	chassisID, portID           []byte
	portDesc, sysName, sysDesc  string
	caps                        []byte
	mgmt                        []netip.Addr
}

// lldp emits one link and one neighbour sighting per LLDP remote entry and
// returns the set of local interface names that have a neighbour.
func (dec *decoder) lldp() map[string]struct{} {
	d := dec.d
	uplinks := map[string]struct{}{}
	type key struct{ port, idx uint32 }
	neigh := map[key]*lldpNeighbour{}
	var order []key
	for _, r := range d.col(oidLldpRemEntry) {
		// column . timeMark . localPortNum . remIndex
		if len(r.index) != 4 {
			continue
		}
		k := key{r.index[2], r.index[3]}
		n, ok := neigh[k]
		if !ok {
			if len(neigh) >= 4096 {
				continue
			}
			n = &lldpNeighbour{localPort: k.port}
			neigh[k] = n
			order = append(order, k)
		}
		switch r.index[0] {
		case 4:
			n.chassisSubtype, _ = pduInt(r.pdu)
		case 5:
			n.chassisID = pduBytes(r.pdu)
		case 6:
			n.portSubtype, _ = pduInt(r.pdu)
		case 7:
			n.portID = pduBytes(r.pdu)
		case 8:
			n.portDesc = pduString(r.pdu, hygiene.MaxName)
		case 9:
			n.sysName = pduString(r.pdu, hygiene.MaxName)
		case 10:
			n.sysDesc = pduString(r.pdu, hygiene.MaxAttrValue)
		case 12:
			n.caps = pduBytes(r.pdu)
		}
	}
	for _, r := range d.col(oidLldpRemManAddr) {
		// timeMark . localPortNum . remIndex . addrSubtype . [len .] addr
		if len(r.index) < 8 {
			continue
		}
		n, ok := neigh[key{r.index[1], r.index[2]}]
		if !ok || len(n.mgmt) >= 4 {
			continue
		}
		if sub := r.index[3]; sub != 1 && sub != 2 {
			continue
		}
		if a, ok := addrFromIndex(r.index[4:]); ok && hygiene.Usable(a) {
			n.mgmt = append(n.mgmt, a)
		}
	}
	sort.Slice(order, func(a, b int) bool {
		if order[a].port != order[b].port {
			return order[a].port < order[b].port
		}
		return order[a].idx < order[b].idx
	})

	ports := dec.lldpLocalPorts()
	for _, k := range order {
		n := neigh[k]
		localName := dec.lldpPortName(ports, n.localPort)
		uplinks[localName] = struct{}{}

		var ids []*scanitv1.Identifier
		switch n.chassisSubtype {
		case 4: // macAddress
			if mac, ok := pduMAC(gosnmpBytes(n.chassisID)); ok {
				ids = append(ids, ident(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, mac))
			}
		case 5: // networkAddress: IANA family octet + address
			if len(n.chassisID) == 5 && n.chassisID[0] == 1 || len(n.chassisID) == 17 && n.chassisID[0] == 2 {
				if a, ok := netip.AddrFromSlice(n.chassisID[1:]); ok && hygiene.Usable(a.Unmap()) {
					ids = append(ids, ident(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, a.Unmap().String()))
				}
			}
		}
		for _, a := range n.mgmt {
			ids = append(ids, ident(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, a.String()))
		}
		if name, ok := hygiene.CanonHostname(n.sysName); ok {
			ids = append(ids, ident(hygiene.HostnameKind(name), name))
		}
		ids = hygiene.Identifiers(ids)
		if len(ids) == 0 {
			continue
		}
		dec.stats.LLDPNeighbors++

		remotePort := ""
		switch n.portSubtype {
		case 3: // macAddress: not a name; prefer the description
			remotePort = n.portDesc
			if remotePort == "" {
				remotePort, _ = pduMAC(gosnmpBytes(n.portID))
			}
		default:
			remotePort = hygiene.CleanString(string(n.portID), hygiene.MaxName)
			if remotePort == "" {
				remotePort = n.portDesc
			}
		}

		dec.emit(scanitv1.Source_SOURCE_LLDP, &scanitv1.Observation{Kind: &scanitv1.Observation_Link{Link: &scanitv1.LinkSighting{
			A:    dec.selfEndpoint(localName),
			B:    &scanitv1.Endpoint{Identifiers: cloneIDs(ids), InterfaceName: remotePort},
			Kind: scanitv1.LinkKind_LINK_KIND_LLDP,
		}}})

		nd := &scanitv1.DeviceSighting{Identifiers: cloneIDs(ids)}
		if n.sysDesc != "" {
			nd.Attributes = append(nd.Attributes, attr("description", n.sysDesc, confNeighbour))
			info := ParseSysDescr(n.sysDesc, "")
			for _, kv := range [][2]string{{"vendor", info.Vendor}, {"model", info.Model}, {"os_family", info.OSFamily}, {"os_version", info.OSVersion}, {"firmware", info.Firmware}} {
				if kv[1] != "" {
					nd.Attributes = append(nd.Attributes, attr(kv[0], kv[1], confNeighbour-10))
				}
			}
		}
		if n.sysName != "" {
			nd.Attributes = append(nd.Attributes, attr("sys_name", n.sysName, confNeighbour))
		}
		if kind := kindFromLLDPCaps(n.caps); kind != scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED {
			nd.Attributes = append(nd.Attributes, attr("device_kind", hygiene.DeviceKindValue(kind), confKindGuess))
		}
		dec.emit(scanitv1.Source_SOURCE_LLDP, &scanitv1.Observation{Kind: &scanitv1.Observation_Device{Device: nd}})
	}
	return uplinks
}

func gosnmpBytes(b []byte) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: b}
}

func cloneIDs(in []*scanitv1.Identifier) []*scanitv1.Identifier {
	out := make([]*scanitv1.Identifier, len(in))
	for i, id := range in {
		out[i] = ident(id.GetKind(), id.GetValue())
	}
	return out
}

// kindFromLLDPCaps reads the enabled-capabilities bitmap (bit 0 is the most
// significant bit of the first octet).
func kindFromLLDPCaps(caps []byte) scanitv1.DeviceKind {
	if len(caps) == 0 {
		return scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED
	}
	const (
		bridge = 0x20
		wlanAP = 0x10
		router = 0x08
	)
	c := caps[0]
	switch {
	case c&wlanAP != 0:
		return scanitv1.DeviceKind_DEVICE_KIND_ACCESS_POINT
	case c&bridge != 0:
		return scanitv1.DeviceKind_DEVICE_KIND_SWITCH
	case c&router != 0:
		return scanitv1.DeviceKind_DEVICE_KIND_ROUTER
	}
	return scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED
}

type fdbEntry struct {
	mac  string
	vlan uint32
	port uint32 // bridge port
}

// fdb emits MAC-table links for end devices on access ports. A port with an
// LLDP neighbour, or one that learned more MACs than the threshold, leads to
// another switch: emitting a link per MAC there would wrongly cable every
// downstream device to this port.
func (dec *decoder) fdb(uplinks map[string]struct{}) {
	d := dec.d
	bridgeToIf := map[uint32]uint32{}
	for _, r := range d.col(oidBasePortIfIndex) {
		if len(r.index) == 1 {
			if n, ok := pduInt(r.pdu); ok && n > 0 && n < 1<<31 {
				bridgeToIf[r.index[0]] = uint32(n)
			}
		}
	}
	portName := func(bridgePort uint32) string {
		if i, ok := bridgeToIf[bridgePort]; ok {
			if n, ok := dec.ifNames[i]; ok {
				return n
			}
		}
		if n, ok := dec.ifNames[bridgePort]; ok && len(bridgeToIf) == 0 {
			return n
		}
		return "port" + strconv.FormatUint(uint64(bridgePort), 10)
	}

	var entries []fdbEntry
	// Q-BRIDGE first: it knows the VLAN.
	fdbToVlan := map[uint32]uint32{}
	for _, r := range d.col(oidD1qVlanFdbID) {
		if len(r.index) == 2 {
			if n, ok := pduInt(r.pdu); ok && n >= 0 && n <= 1<<31 && r.index[1] <= 4094 {
				fdbToVlan[uint32(n)] = r.index[1]
			}
		}
	}
	status := map[string]int64{}
	for _, r := range d.col(oidD1qFdbStatus) {
		status[oidString(r.index)], _ = pduInt(r.pdu)
	}
	for _, r := range d.col(oidD1qFdbPort) {
		if len(r.index) != 7 {
			continue
		}
		if st, ok := status[oidString(r.index)]; ok && st != 3 { // learned only
			continue
		}
		mac, ok := macFromIndex(r.index[1:])
		port, _ := pduInt(r.pdu)
		if !ok || port <= 0 || port > 1<<31 {
			continue
		}
		vlan, known := fdbToVlan[r.index[0]]
		if !known && r.index[0] <= 4094 {
			vlan = r.index[0] // FDB id equals the VLAN id on most devices
		}
		entries = append(entries, fdbEntry{mac: mac, vlan: vlan, port: uint32(port)})
	}
	if len(entries) == 0 {
		status = map[string]int64{}
		for _, r := range d.col(oidD1dFdbStatus) {
			status[oidString(r.index)], _ = pduInt(r.pdu)
		}
		for _, r := range d.col(oidD1dFdbPort) {
			if st, ok := status[oidString(r.index)]; ok && st != 3 {
				continue
			}
			mac, ok := macFromIndex(r.index)
			port, _ := pduInt(r.pdu)
			if !ok || port <= 0 || port > 1<<31 {
				continue
			}
			entries = append(entries, fdbEntry{mac: mac, port: uint32(port)})
		}
	}

	// Count distinct MACs per port.
	perPort := map[uint32]map[string]struct{}{}
	for _, e := range entries {
		if _, own := dec.ownMACs[e.mac]; own {
			continue
		}
		if perPort[e.port] == nil {
			perPort[e.port] = map[string]struct{}{}
		}
		perPort[e.port][e.mac] = struct{}{}
	}
	uplinkPorts := map[uint32]bool{}
	for port, macs := range perPort {
		_, lldp := uplinks[portName(port)]
		if lldp || len(macs) > dec.opt.UplinkMACThreshold {
			uplinkPorts[port] = true
		}
	}
	dec.stats.UplinkPorts = len(uplinkPorts)

	seen := map[fdbEntry]struct{}{}
	for _, e := range entries {
		if _, own := dec.ownMACs[e.mac]; own || uplinkPorts[e.port] {
			continue
		}
		if _, dup := seen[e]; dup {
			continue
		}
		seen[e] = struct{}{}
		if dec.stats.AccessLinks >= dec.opt.MaxLinks {
			break
		}
		dec.stats.AccessLinks++
		dec.emit(scanitv1.Source_SOURCE_MAC_TABLE, &scanitv1.Observation{Kind: &scanitv1.Observation_Link{Link: &scanitv1.LinkSighting{
			A:    dec.selfEndpoint(portName(e.port)),
			B:    &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{ident(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, e.mac)}},
			Kind: scanitv1.LinkKind_LINK_KIND_MAC_TABLE,
			Vlan: e.vlan,
		}}})
	}
}

// arp emits one device sighting per usable IP/MAC pair from the ARP and
// neighbour tables.
func (dec *decoder) arp() {
	d := dec.d
	seen := map[string]struct{}{}
	emit := func(ifIndex uint32, a netip.Addr, mac string) {
		if !hygiene.Usable(a) || dec.stats.ARPEntries >= dec.opt.MaxARP {
			return
		}
		// Only neighbours on a subnet configured on the entry's own interface
		// are real IP/MAC pairs. Anything else (a remote address resolved to
		// the gateway by proxy ARP, a stale or static entry) would attach an
		// IP to the wrong device, so it is dropped; so is every entry of an
		// interface whose subnets are unknown.
		if !dec.onLink(ifIndex, a) {
			dec.stats.ARPOffLink++
			return
		}
		if _, own := dec.ownMACs[mac]; own {
			return
		}
		k := a.String() + "|" + mac
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		dec.stats.ARPEntries++
		dec.emit(scanitv1.Source_SOURCE_ARP, &scanitv1.Observation{Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
			Identifiers: []*scanitv1.Identifier{
				ident(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, mac),
				ident(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, a.String()),
			},
			Interfaces: []*scanitv1.InterfaceSighting{{Mac: mac, Ips: []string{a.String()}}},
		}}})
	}

	invalid := map[string]bool{}
	for _, r := range d.col(oidArpType) {
		n, _ := pduInt(r.pdu)
		invalid[oidString(r.index)] = n == 2
	}
	for _, r := range d.col(oidArpPhys) {
		// ifIndex . a.b.c.d
		if len(r.index) != 5 || invalid[oidString(r.index)] {
			continue
		}
		a, ok := addrFromIndex(r.index[1:])
		mac, okMAC := pduMAC(r.pdu)
		if ok && okMAC {
			emit(r.index[0], a, mac)
		}
	}
	invalid = map[string]bool{}
	for _, r := range d.col(oidNetPhysType) {
		n, _ := pduInt(r.pdu)
		invalid[oidString(r.index)] = n == 2
	}
	for _, r := range d.col(oidNetPhysPhys) {
		// ifIndex . addrType . len . addr...
		if len(r.index) < 6 || invalid[oidString(r.index)] {
			continue
		}
		a, ok := addrFromIndex(r.index[2:])
		mac, okMAC := pduMAC(r.pdu)
		if ok && okMAC {
			emit(r.index[0], a, mac)
		}
	}
}

// onLink reports whether a is inside a subnet configured on the interface.
func (dec *decoder) onLink(ifIndex uint32, a netip.Addr) bool {
	for _, p := range dec.subnets[ifIndex] {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// WalkRoots lists the subtrees to collect. sysContact is requested only when
// contact is true: when it is not allowed it never leaves the device.
func WalkRoots(contact bool) []string {
	if !contact {
		return Roots
	}
	out := make([]string, 0, len(Roots)+1)
	out = append(out, Roots[:4]...)
	out = append(out, oidSysContact)
	return append(out, Roots[4:]...)
}
