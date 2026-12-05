package ingest

import (
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// clean makes a collector-supplied string safe to store and display: valid
// UTF-8, no control characters (PostgreSQL rejects NUL), trimmed, bounded.
func clean(s string, maxLen int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	dirty := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			dirty = true
			break
		}
	}
	if dirty {
		s = strings.Map(func(r rune) rune {
			switch {
			case r == '\t' || r == '\n' || r == '\r':
				return ' '
			case r < 0x20 || r == 0x7f:
				return -1
			}
			return r
		}, s)
	}
	s = strings.TrimSpace(s)
	if len(s) > maxLen {
		cut := maxLen
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = strings.TrimSpace(s[:cut])
	}
	return s
}

func cleanIdentifiers(ids []*scanitv1.Identifier, what string) error {
	if len(ids) > maxIdentifiers {
		return rejectf("%s has more than %d identifiers", what, maxIdentifiers)
	}
	for _, id := range ids {
		if id == nil {
			return rejectf("%s has an empty identifier", what)
		}
		id.Value = clean(id.GetValue(), 255)
	}
	return nil
}

func cleanDevice(d *scanitv1.DeviceSighting) error {
	if d == nil {
		return rejectf("empty device sighting")
	}
	switch {
	case len(d.GetAttributes()) > maxAttributes:
		return rejectf("more than %d attributes", maxAttributes)
	case len(d.GetInterfaces()) > maxInterfaces:
		return rejectf("more than %d interfaces", maxInterfaces)
	case len(d.GetServices()) > maxServices:
		return rejectf("more than %d services", maxServices)
	case len(d.GetSoftware()) > maxSoftware:
		return rejectf("more than %d software entries", maxSoftware)
	case len(d.GetProcesses()) > maxProcesses:
		return rejectf("more than %d processes", maxProcesses)
	}
	if err := cleanIdentifiers(d.GetIdentifiers(), "device"); err != nil {
		return err
	}
	for _, a := range d.GetAttributes() {
		if a == nil {
			return rejectf("empty attribute")
		}
		a.Key = strings.ToLower(clean(a.GetKey(), 64))
		a.Value = clean(a.GetValue(), 1024)
		if a.GetKey() == AttrOTProtocols {
			a.Value = normaliseProtocols(a.GetValue())
		}
		if a.GetConfidence() > 100 {
			a.Confidence = 100
		}
	}
	for _, in := range d.GetInterfaces() {
		if in == nil {
			return rejectf("empty interface")
		}
		if len(in.GetIps()) > maxIPsPerIface {
			return rejectf("interface with more than %d addresses", maxIPsPerIface)
		}
		in.Name = clean(in.GetName(), 128)
		in.Mac = clean(in.GetMac(), 32)
		in.Description = clean(in.GetDescription(), 256)
		for n, ip := range in.GetIps() {
			in.Ips[n] = clean(ip, 64)
		}
	}
	for _, s := range d.GetServices() {
		if s == nil {
			return rejectf("empty service")
		}
		if s.GetPort() > 65535 {
			return rejectf("service port %d out of range", s.GetPort())
		}
		s.Ip = clean(s.GetIp(), 64)
		s.Name = strings.ToLower(clean(s.GetName(), 64))
		s.Product = clean(s.GetProduct(), 128)
		s.Version = clean(s.GetVersion(), 128)
		s.Banner = clean(s.GetBanner(), 512)
	}
	for _, s := range d.GetSoftware() {
		if s == nil {
			return rejectf("empty software entry")
		}
		s.Vendor = strings.ToLower(clean(s.GetVendor(), 128))
		s.Product = strings.ToLower(clean(s.GetProduct(), 256))
		s.Version = clean(s.GetVersion(), 128)
		s.Cpe = clean(s.GetCpe(), 256)
		s.Purl = clean(s.GetPurl(), 512)
	}
	for _, p := range d.GetProcesses() {
		if p == nil {
			return rejectf("empty process")
		}
		if len(p.GetListening()) > maxListening {
			return rejectf("process with more than %d listening sockets", maxListening)
		}
		p.Name = clean(p.GetName(), 256)
		p.Path = clean(p.GetPath(), 1024)
		p.User = clean(p.GetUser(), 128)
		for _, l := range p.GetListening() {
			if l == nil || l.GetPort() > 65535 {
				return rejectf("invalid listening socket")
			}
			l.Ip = clean(l.GetIp(), 64)
		}
	}
	return nil
}

func cleanEndpoint(e *scanitv1.Endpoint, what string) error {
	if e == nil {
		return rejectf("%s endpoint is missing", what)
	}
	e.InterfaceName = clean(e.GetInterfaceName(), 128)
	return cleanIdentifiers(e.GetIdentifiers(), what)
}

func cleanLink(l *scanitv1.LinkSighting) error {
	if l == nil {
		return rejectf("empty link sighting")
	}
	if err := cleanEndpoint(l.GetA(), "a"); err != nil {
		return err
	}
	return cleanEndpoint(l.GetB(), "b")
}

func cleanConversation(c *scanitv1.ConversationSighting, now time.Time) error {
	if c == nil {
		return rejectf("empty conversation sighting")
	}
	if err := cleanEndpoint(c.GetSrc(), "src"); err != nil {
		return err
	}
	if err := cleanEndpoint(c.GetDst(), "dst"); err != nil {
		return err
	}
	if c.GetDstPort() > 65535 {
		return rejectf("dst_port %d out of range", c.GetDstPort())
	}
	ts := c.GetBucketStart()
	if ts == nil || ts.CheckValid() != nil {
		return rejectf("bucket_start is missing or invalid")
	}
	at := ts.AsTime()
	if at.After(now.Add(5*time.Minute)) || at.Before(now.AddDate(0, 0, -400)) {
		return rejectf("bucket_start is in the future or older than 400 days")
	}
	if c.GetBucketSeconds() > 86400 {
		return rejectf("bucket_seconds %d out of range", c.GetBucketSeconds())
	}
	if c.GetBytesOut() > maxCounter || c.GetBytesIn() > maxCounter || c.GetPackets() > maxCounter || c.GetFlows() > maxCounter {
		return rejectf("counter out of range")
	}
	c.AppProto = strings.ToLower(clean(c.GetAppProto(), 32))
	c.DstDomain = clean(c.GetDstDomain(), 253)
	c.SrcProcess = clean(c.GetSrcProcess(), 128)
	c.DstProcess = clean(c.GetDstProcess(), 128)
	c.RemoteAccessTool = strings.ToLower(clean(c.GetRemoteAccessTool(), 64))
	c.RemoteAccessAccount = clean(c.GetRemoteAccessAccount(), 128)
	return nil
}

func cleanExternal(e *scanitv1.ExternalSighting) error {
	if e == nil {
		return rejectf("empty external sighting")
	}
	e.Ip = clean(e.GetIp(), 64)
	e.Domain = clean(e.GetDomain(), 253)
	e.AsOrg = clean(e.GetAsOrg(), 128)
	e.Country = clean(e.GetCountry(), 8)
	e.Category = clean(e.GetCategory(), 32)
	return nil
}

// scrubPrivate removes what the zone's privacy switches do not allow:
// account names of processes (collect_usernames) and the SNMP contact
// (collect_snmp_contact), and the account name inside process paths when
// user names are off. It runs before anything is stored.
func scrubPrivate(d *scanitv1.DeviceSighting, zone *zoneInfo, source string) {
	if zone == nil || !zone.collectUsernames {
		for _, p := range d.GetProcesses() {
			p.User = ""
			p.Path = redactProfile(p.GetPath())
		}
	}
	if source == "snmp" && (zone == nil || !zone.collectSNMPContact) {
		kept := d.Attributes[:0]
		for _, a := range d.GetAttributes() {
			if a.GetKey() != "contact" {
				kept = append(kept, a)
			}
		}
		d.Attributes = kept
	}
}

// profileDirs matches the profile directory of a user in a path: /home/x,
// /Users/x, C:\Users\x (any case, either separator), /var/home/x.
var profileDirs = regexp.MustCompile(`(?i)((?:^|[\\/])(?:home|users)[\\/])([^\\/]+)`)

// redactProfile replaces the account name in a profile directory with "*"
// (privacy notes of the round-three review: the path keeps the user name
// even when user names are switched off).
func redactProfile(path string) string {
	return profileDirs.ReplaceAllString(path, "${1}*")
}
