package nmap

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
)

// Bounds on what one XML document may make the parser hold.
const (
	maxHostBytes     = 16 << 20 // one <host> element
	maxPortsPerHost  = hygiene.MaxServices
	maxHostnames     = 16
	maxAddresses     = 16
	maxOSMatches     = 16
	maxOSClasses     = 16
	maxScriptsPerEl  = 32
	osConfidenceMax  = 40 // nmap OS guesses stay modest
	kindConfidence   = 30
	vendorConfidence = 60
)

type xmlHost struct {
	StartTime string        `xml:"starttime,attr"`
	EndTime   string        `xml:"endtime,attr"`
	Status    xmlStatus     `xml:"status"`
	Addresses []xmlAddress  `xml:"address"`
	Hostnames []xmlHostname `xml:"hostnames>hostname"`
	Ports     []xmlPort     `xml:"ports>port"`
	OSMatches []xmlOSMatch  `xml:"os>osmatch"`
}

type xmlStatus struct {
	State string `xml:"state,attr"`
}

type xmlAddress struct {
	Addr   string `xml:"addr,attr"`
	Type   string `xml:"addrtype,attr"`
	Vendor string `xml:"vendor,attr"`
}

type xmlHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type xmlPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   string      `xml:"portid,attr"`
	State    xmlStatus   `xml:"state"`
	Service  xmlService  `xml:"service"`
	Scripts  []xmlScript `xml:"script"`
}

type xmlService struct {
	Name      string `xml:"name,attr"`
	Product   string `xml:"product,attr"`
	Version   string `xml:"version,attr"`
	ExtraInfo string `xml:"extrainfo,attr"`
	Tunnel    string `xml:"tunnel,attr"`
}

type xmlScript struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

type xmlOSMatch struct {
	Name     string       `xml:"name,attr"`
	Accuracy string       `xml:"accuracy,attr"`
	Classes  []xmlOSClass `xml:"osclass"`
}

type xmlOSClass struct {
	Type     string `xml:"type,attr"`
	Vendor   string `xml:"vendor,attr"`
	Family   string `xml:"osfamily,attr"`
	Gen      string `xml:"osgen,attr"`
	Accuracy string `xml:"accuracy,attr"`
}

// budgetReader fails once more than limit bytes were read since the last
// reset, which bounds the memory one XML element can pin.
type budgetReader struct {
	r     io.Reader
	used  int64
	limit int64
}

var errElementTooLarge = errors.New("nmap xml: a single host element exceeds the size limit")

func (b *budgetReader) Read(p []byte) (int, error) {
	if b.used > b.limit {
		return 0, errElementTooLarge
	}
	n, err := b.r.Read(p)
	b.used += int64(n)
	return n, err
}

// ParseStats summarises one parsed document.
type ParseStats struct {
	HostsUp   int
	HostsDown int
	Emitted   int
	// Truncated counts child elements (ports, scripts, host names,
	// addresses, OS matches) skipped because a host reached a cap.
	Truncated int
}

// ParseXML reads nmap XML (-oX) from r and emits one device sighting per host
// that is up. It streams: memory use is bounded by the largest host element.
// Malformed input returns an error after emitting the hosts read so far.
func ParseXML(ctx context.Context, r io.Reader, zone string, now time.Time, sink adapter.Sink) (ParseStats, error) {
	var stats ParseStats
	br := &budgetReader{r: r, limit: maxHostBytes}
	dec := xml.NewDecoder(br)
	dec.Strict = true
	// Only UTF-8 (and its ASCII subset) is accepted; nmap always writes UTF-8.
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		switch strings.ToLower(charset) {
		case "utf-8", "utf8", "us-ascii", "ascii":
			return input, nil
		}
		return nil, fmt.Errorf("nmap xml: unsupported charset %q", hygiene.CleanString(charset, 32))
	}

	runStart := now
	sawRoot := false
	depth := 0
	for {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return stats, fmt.Errorf("nmap xml: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			switch {
			case depth == 1:
				if t.Name.Local != "nmaprun" {
					return stats, fmt.Errorf("nmap xml: root element is %q, expected nmaprun", hygiene.CleanString(t.Name.Local, 32))
				}
				sawRoot = true
				for _, a := range t.Attr {
					if a.Name.Local == "start" {
						if ts, ok := unixTime(a.Value, now); ok {
							runStart = ts
						}
					}
				}
			case depth == 2 && t.Name.Local == "host":
				br.used = 0
				h, err := parseHost(dec, t, &stats)
				if err != nil {
					return stats, fmt.Errorf("nmap xml: host: %w", err)
				}
				depth--
				if h.Status.State != "up" {
					stats.HostsDown++
					continue
				}
				stats.HostsUp++
				obs := hostToObservation(h, zone, runStart, now)
				if obs == nil {
					continue
				}
				if err := sink.Emit(ctx, obs); err != nil {
					return stats, err
				}
				stats.Emitted++
			default:
				// Skip everything else (scaninfo, runstats, hosthint, ...)
				// without building it in memory.
				br.used = 0
				if err := dec.Skip(); err != nil {
					return stats, fmt.Errorf("nmap xml: %w", err)
				}
				depth--
			}
		case xml.EndElement:
			depth--
		}
		br.used = 0
	}
	if !sawRoot {
		return stats, errors.New("nmap xml: no nmaprun element found")
	}
	return stats, nil
}

func unixTime(s string, now time.Time) (time.Time, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 946684800 { // before 2000: not a real scan time
		return time.Time{}, false
	}
	t := time.Unix(n, 0).UTC()
	if t.After(now.Add(24 * time.Hour)) {
		return time.Time{}, false
	}
	return t, true
}

func hostToObservation(h *xmlHost, zone string, runStart, now time.Time) *scanitv1.Observation {
	dev := &scanitv1.DeviceSighting{}
	var primaryIP, mac string
	var ips []string

	for i, a := range h.Addresses {
		if i == maxAddresses {
			break
		}
		switch a.Type {
		case "ipv4", "ipv6":
			// Loopback and friends are kept here so that the sighting is
			// still described faithfully; the outgoing hygiene pass drops
			// identifiers that cannot name a device.
			addr, ok := hygiene.ParseAddr(a.Addr)
			if !ok {
				continue
			}
			ip := addr.String()
			if primaryIP == "" {
				primaryIP = ip
			}
			ips = append(ips, ip)
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{
				Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: ip,
			})
		case "mac":
			m, ok := hygiene.CanonMAC(a.Addr)
			if !ok {
				continue
			}
			mac = m
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{
				Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: m,
			})
			if v := hygiene.CleanString(a.Vendor, hygiene.MaxAttrValue); v != "" {
				dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: "vendor", Value: v, Confidence: vendorConfidence})
			}
		}
	}
	if len(dev.Identifiers) == 0 {
		return nil
	}

	for i, hn := range h.Hostnames {
		if i == maxHostnames {
			break
		}
		name, ok := hygiene.CanonHostname(hn.Name)
		if !ok {
			continue
		}
		dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: hygiene.HostnameKind(name), Value: name})
	}

	if mac != "" {
		dev.Interfaces = append(dev.Interfaces, &scanitv1.InterfaceSighting{Mac: mac, Ips: ips, Up: true})
	}

	addOS(dev, h.OSMatches)

	for i, p := range h.Ports {
		if i == maxPortsPerHost {
			break
		}
		if p.State.State != "open" {
			continue
		}
		port, err := strconv.ParseUint(strings.TrimSpace(p.PortID), 10, 16)
		if err != nil {
			continue
		}
		svc := &scanitv1.ServiceSighting{
			Ip:        primaryIP,
			Transport: transport(p.Protocol),
			Port:      uint32(port),
			Name:      strings.ToLower(hygiene.CleanString(p.Service.Name, hygiene.MaxName)),
			Tls:       p.Service.Tunnel == "ssl",
			Product:   hygiene.CleanString(p.Service.Product, hygiene.MaxName),
			Version:   hygiene.CleanString(p.Service.Version, hygiene.MaxName),
			Banner:    banner(&p),
		}
		dev.Services = append(dev.Services, svc)
	}

	at := runStart
	if t, ok := unixTime(h.EndTime, now); ok {
		at = t
	} else if t, ok := unixTime(h.StartTime, now); ok {
		at = t
	}
	return &scanitv1.Observation{
		Source:     scanitv1.Source_SOURCE_NMAP,
		ObservedAt: timestamppb.New(at),
		Zone:       zone,
		Kind:       &scanitv1.Observation_Device{Device: dev},
	}
}

func transport(proto string) scanitv1.Transport {
	switch strings.ToLower(proto) {
	case "tcp":
		return scanitv1.Transport_TRANSPORT_TCP
	case "udp":
		return scanitv1.Transport_TRANSPORT_UDP
	default:
		return scanitv1.Transport_TRANSPORT_OTHER
	}
}

// banner prefers a real banner grabbed by the "banner" script (present in
// imported files; the collector itself never runs scripts) and falls back to
// nmap's extra information for the service.
func banner(p *xmlPort) string {
	for i, s := range p.Scripts {
		if i == maxScriptsPerEl {
			break
		}
		if s.ID == "banner" {
			if b := hygiene.CleanString(s.Output, hygiene.MaxBanner); b != "" {
				return b
			}
		}
	}
	return hygiene.CleanString(p.Service.ExtraInfo, hygiene.MaxBanner)
}

func accuracy(s string) uint32 {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	if err != nil {
		return 0
	}
	return uint32(min(n, 100))
}

// addOS records the best OS match. nmap's accuracy (0..100) is scaled so
// that even a "100%" fingerprint match stays a modest-confidence guess.
func addOS(dev *scanitv1.DeviceSighting, matches []xmlOSMatch) {
	var best *xmlOSMatch
	var bestAcc uint32
	for i := range matches {
		if i == maxOSMatches {
			break
		}
		if acc := accuracy(matches[i].Accuracy); best == nil || acc > bestAcc {
			best, bestAcc = &matches[i], acc
		}
	}
	if best == nil || bestAcc == 0 {
		return
	}
	conf := max(bestAcc*osConfidenceMax/100, 1)
	name := hygiene.CleanString(best.Name, hygiene.MaxAttrValue)
	if name != "" {
		dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: "os_name", Value: name, Confidence: conf})
	}

	var class *xmlOSClass
	var classAcc uint32
	for i := range best.Classes {
		if i == maxOSClasses {
			break
		}
		if acc := accuracy(best.Classes[i].Accuracy); class == nil || acc > classAcc {
			class, classAcc = &best.Classes[i], acc
		}
	}
	if class == nil {
		if name != "" {
			dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: "os_version", Value: name, Confidence: conf})
		}
		return
	}
	if fam := hygiene.CleanString(class.Family, hygiene.MaxAttrValue); fam != "" {
		dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: "os_family", Value: fam, Confidence: conf})
	}
	version := hygiene.CleanString(class.Gen, hygiene.MaxAttrValue)
	if version == "" {
		version = name
	}
	if version != "" {
		dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: "os_version", Value: version, Confidence: conf})
	}
	if kind := kindFromOSClass(class.Type); kind != scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED {
		dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{
			Key:        "device_kind",
			Value:      hygiene.DeviceKindValue(kind),
			Confidence: max(bestAcc*kindConfidence/100, 1),
		})
	}
}

// kindFromOSClass maps nmap's osclass "type" vocabulary to a device kind.
// "general purpose" says nothing about server versus workstation, so it maps
// to nothing.
func kindFromOSClass(t string) scanitv1.DeviceKind {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "router", "broadband router":
		return scanitv1.DeviceKind_DEVICE_KIND_ROUTER
	case "switch", "bridge", "hub":
		return scanitv1.DeviceKind_DEVICE_KIND_SWITCH
	case "firewall":
		return scanitv1.DeviceKind_DEVICE_KIND_FIREWALL
	case "wap":
		return scanitv1.DeviceKind_DEVICE_KIND_ACCESS_POINT
	case "printer", "print server":
		return scanitv1.DeviceKind_DEVICE_KIND_PRINTER
	case "phone", "pda":
		return scanitv1.DeviceKind_DEVICE_KIND_MOBILE
	case "webcam", "media device", "game console", "power-device", "voip phone", "voip adapter":
		return scanitv1.DeviceKind_DEVICE_KIND_IOT
	case "storage-misc":
		return scanitv1.DeviceKind_DEVICE_KIND_SERVER
	default:
		return scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED
	}
}

// Value bounds applied while streaming: nothing longer is kept from an
// attribute, whatever the document holds.
const (
	maxKeptAttr   = 4 * hygiene.MaxAttrValue
	maxKeptOutput = 4 * hygiene.MaxBanner
)

func attr(t xml.StartElement, name string, limit int) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return hygiene.Truncate(a.Value, limit)
		}
	}
	return ""
}

// children calls fn for every child element of the element just opened;
// fn must consume the child (dec.Skip or its own children call). It returns
// at the end of the element.
func children(dec *xml.Decoder, fn func(xml.StartElement) error) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := fn(t); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		}
	}
}

// parseHost streams one <host> element (already opened): every repeated
// child is read one at a time and kept only up to its cap, so a huge host
// element costs time but not memory.
func parseHost(dec *xml.Decoder, start xml.StartElement, st *ParseStats) (*xmlHost, error) {
	h := &xmlHost{StartTime: attr(start, "starttime", 32), EndTime: attr(start, "endtime", 32)}
	skip := func() error { return dec.Skip() }
	truncated := func() error { st.Truncated++; return dec.Skip() }
	err := children(dec, func(t xml.StartElement) error {
		switch t.Name.Local {
		case "status":
			h.Status.State = attr(t, "state", 32)
			return skip()
		case "address":
			if len(h.Addresses) >= maxAddresses {
				return truncated()
			}
			h.Addresses = append(h.Addresses, xmlAddress{Addr: attr(t, "addr", 128), Type: attr(t, "addrtype", 16), Vendor: attr(t, "vendor", maxKeptAttr)})
			return skip()
		case "hostnames":
			return children(dec, func(c xml.StartElement) error {
				if c.Name.Local != "hostname" {
					return skip()
				}
				if len(h.Hostnames) >= maxHostnames {
					return truncated()
				}
				h.Hostnames = append(h.Hostnames, xmlHostname{Name: attr(c, "name", 512), Type: attr(c, "type", 32)})
				return skip()
			})
		case "ports":
			return children(dec, func(c xml.StartElement) error {
				if c.Name.Local != "port" {
					return skip()
				}
				if len(h.Ports) >= maxPortsPerHost {
					return truncated()
				}
				p, err := parsePort(dec, c, st)
				if err != nil {
					return err
				}
				h.Ports = append(h.Ports, p)
				return nil
			})
		case "os":
			return children(dec, func(c xml.StartElement) error {
				if c.Name.Local != "osmatch" {
					return skip()
				}
				if len(h.OSMatches) >= maxOSMatches {
					return truncated()
				}
				m := xmlOSMatch{Name: attr(c, "name", maxKeptAttr), Accuracy: attr(c, "accuracy", 8)}
				err := children(dec, func(k xml.StartElement) error {
					if k.Name.Local != "osclass" {
						return skip()
					}
					if len(m.Classes) >= maxOSClasses {
						return truncated()
					}
					m.Classes = append(m.Classes, xmlOSClass{
						Type: attr(k, "type", 64), Vendor: attr(k, "vendor", maxKeptAttr), Family: attr(k, "osfamily", maxKeptAttr),
						Gen: attr(k, "osgen", maxKeptAttr), Accuracy: attr(k, "accuracy", 8),
					})
					return skip()
				})
				if err != nil {
					return err
				}
				h.OSMatches = append(h.OSMatches, m)
				return nil
			})
		}
		return skip()
	})
	return h, err
}

func parsePort(dec *xml.Decoder, t xml.StartElement, st *ParseStats) (xmlPort, error) {
	p := xmlPort{Protocol: attr(t, "protocol", 16), PortID: attr(t, "portid", 16)}
	err := children(dec, func(c xml.StartElement) error {
		switch c.Name.Local {
		case "state":
			p.State.State = attr(c, "state", 32)
		case "service":
			p.Service = xmlService{
				Name: attr(c, "name", maxKeptAttr), Product: attr(c, "product", maxKeptAttr), Version: attr(c, "version", maxKeptAttr),
				ExtraInfo: attr(c, "extrainfo", maxKeptOutput), Tunnel: attr(c, "tunnel", 16),
			}
		case "script":
			if len(p.Scripts) >= maxScriptsPerEl {
				st.Truncated++
				return dec.Skip()
			}
			p.Scripts = append(p.Scripts, xmlScript{ID: attr(c, "id", 64), Output: attr(c, "output", maxKeptOutput)})
		}
		return dec.Skip()
	})
	return p, err
}
