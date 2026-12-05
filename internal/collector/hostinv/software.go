package hostinv

import (
	"bufio"
	"encoding/xml"
	"io"
	"net/url"
	"strings"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/hygiene"
)

// Bounds on package databases.
const (
	maxPackageDBBytes = 256 << 20
	maxPackageLine    = 1 << 20
)

// Software is one installed package, normalised.
type Software struct {
	Vendor, Product, Version, Purl string
}

func (s Software) sighting() *scanitv1.SoftwareSighting {
	return &scanitv1.SoftwareSighting{Vendor: s.Vendor, Product: s.Product, Version: s.Version, Purl: s.Purl}
}

func purl(typ, namespace, name, version, arch string) string {
	if name == "" || version == "" {
		return ""
	}
	p := "pkg:" + typ + "/"
	if namespace != "" {
		p += url.PathEscape(strings.ToLower(namespace)) + "/"
	}
	p += url.PathEscape(name) + "@" + url.PathEscape(version)
	if arch != "" {
		p += "?arch=" + url.QueryEscape(arch)
	}
	return p
}

func clean(s string) string { return hygiene.CleanString(s, hygiene.MaxName) }

// stanzas reads RFC 822-like stanzas separated by blank lines (dpkg status,
// apk installed), calling fn with each stanza's fields. Continuation lines
// (starting with a space) are ignored: no field used here spans lines.
func stanzas(r io.Reader, sep byte, fn func(map[string]string) bool) {
	sc := bufio.NewScanner(io.LimitReader(r, maxPackageDBBytes))
	sc.Buffer(make([]byte, 0, 64<<10), maxPackageLine)
	cur := map[string]string{}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			if len(cur) > 0 && !fn(cur) {
				return
			}
			cur = map[string]string{}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		k, v, ok := strings.Cut(line, string(sep))
		if ok && len(cur) < 64 {
			cur[k] = strings.TrimSpace(v)
		}
	}
	if len(cur) > 0 {
		fn(cur)
	}
}

// ParseDpkgStatus reads /var/lib/dpkg/status: installed packages only.
func ParseDpkgStatus(r io.Reader, distro string) []Software {
	var out []Software
	stanzas(r, ':', func(f map[string]string) bool {
		if !strings.HasSuffix(f["Status"], " installed") {
			return true
		}
		name, ver := clean(f["Package"]), clean(f["Version"])
		if name == "" {
			return true
		}
		out = append(out, Software{Vendor: clean(distro), Product: name, Version: ver, Purl: purl("deb", distro, name, ver, clean(f["Architecture"]))})
		return len(out) < hygiene.MaxSoftware
	})
	return out
}

// ParseApkInstalled reads /lib/apk/db/installed (P: name, V: version,
// A: architecture).
func ParseApkInstalled(r io.Reader, distro string) []Software {
	var out []Software
	stanzas(r, ':', func(f map[string]string) bool {
		name, ver := clean(f["P"]), clean(f["V"])
		if name == "" {
			return true
		}
		out = append(out, Software{Vendor: clean(distro), Product: name, Version: ver, Purl: purl("apk", distro, name, ver, clean(f["A"]))})
		return len(out) < hygiene.MaxSoftware
	})
	return out
}

// RPMQueryFormat is the --queryformat given to rpm -qa.
const RPMQueryFormat = "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\n"

// ParseRPMQuery reads the output of rpm -qa --queryformat RPMQueryFormat.
func ParseRPMQuery(r io.Reader, distro string) []Software {
	var out []Software
	sc := bufio.NewScanner(io.LimitReader(r, maxPackageDBBytes))
	sc.Buffer(make([]byte, 0, 64<<10), maxPackageLine)
	for sc.Scan() && len(out) < hygiene.MaxSoftware {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 4 {
			continue
		}
		name, ver, arch, vendor := clean(f[0]), clean(f[1]), clean(f[2]), clean(f[3])
		if name == "" || name == "gpg-pubkey" {
			continue
		}
		if vendor == "(none)" || vendor == "" {
			vendor = clean(distro)
		}
		if arch == "(none)" {
			arch = ""
		}
		out = append(out, Software{Vendor: vendor, Product: name, Version: ver, Purl: purl("rpm", distro, name, ver, arch)})
	}
	return out
}

// UninstallEntry builds the software of one Windows uninstall registry key
// from its values; ok is false for entries that are not user-visible
// products (system components, updates of another product, no name).
func UninstallEntry(v map[string]string) (Software, bool) {
	if v["SystemComponent"] == "1" || v["ParentKeyName"] != "" || v["ReleaseType"] == "Update" || v["ReleaseType"] == "Hotfix" {
		return Software{}, false
	}
	name := clean(v["DisplayName"])
	if name == "" {
		return Software{}, false
	}
	return Software{Vendor: clean(v["Publisher"]), Product: name, Version: clean(v["DisplayVersion"])}, true
}

// InfoPlist reads the identity of a macOS application bundle from its
// Info.plist in XML form (binary plists are converted by the caller).
func InfoPlist(r io.Reader) (Software, bool) {
	dec := xml.NewDecoder(io.LimitReader(r, 4<<20))
	dec.Strict = false
	vals := map[string]string{}
	key := ""
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > 3 { // only the top-level dictionary
				_ = dec.Skip()
				depth--
				continue
			}
			var text string
			if t.Name.Local == "key" || t.Name.Local == "string" {
				if err := dec.DecodeElement(&text, &t); err != nil {
					return Software{}, false
				}
				depth--
				if t.Name.Local == "key" {
					key = text
				} else if key != "" {
					vals[key], key = text, ""
				}
			}
		case xml.EndElement:
			depth--
		}
		if len(vals) > 256 {
			break
		}
	}
	name := clean(firstNonEmpty(vals["CFBundleName"], vals["CFBundleDisplayName"]))
	if name == "" {
		return Software{}, false
	}
	vendor := ""
	if id := vals["CFBundleIdentifier"]; id != "" {
		// com.vendor.product: the reverse-DNS vendor part.
		if parts := strings.Split(id, "."); len(parts) >= 2 {
			vendor = clean(parts[1])
		}
	}
	return Software{Vendor: vendor, Product: name, Version: clean(firstNonEmpty(vals["CFBundleShortVersionString"], vals["CFBundleVersion"]))}, true
}

// KeyValues parses "key: value" or "key = value" lines (sw_vers, the
// ioreg "key" = "value" form with quotes).
func KeyValues(raw string, sep string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, sep)
		if !ok {
			continue
		}
		k = strings.Trim(strings.TrimSpace(strings.TrimLeft(k, " |+-o")), `"`)
		v = strings.Trim(strings.TrimSpace(v), `"<>`)
		if k != "" && len(out) < 512 {
			out[k] = v
		}
	}
	return out
}
