//go:build darwin

package hostinv

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/hygiene"
)

// Fixed tool paths on macOS.
const (
	swVersPath  = "/usr/bin/sw_vers"
	sysctlPath  = "/usr/sbin/sysctl"
	ioregPath   = "/usr/sbin/ioreg"
	plutilPath  = "/usr/bin/plutil"
	pkgutilPath = "/usr/sbin/pkgutil"
	maxApps     = 2000
	maxPkgs     = 2000
)

// collectPlatform inventories a macOS host with the system's own tools,
// all usable without root.
func (a *Adapter) collectPlatform(ctx context.Context, usernames bool, notes *[]string) (*scanitv1.DeviceSighting, error) {
	dev := &scanitv1.DeviceSighting{}
	add := func(key, value string) {
		if value = hygiene.CleanString(value, hygiene.MaxAttrValue); value != "" {
			dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: key, Value: value, Confidence: confAgent})
		}
	}
	uuid := ""
	// ioreg: the platform UUID (identity, hashed) and serial number are
	// readable without root.
	if out, err := runTool(ctx, ioregPath, "-rd1", "-c", "IOPlatformExpertDevice"); err == nil {
		kv := KeyValues(string(out), "=")
		uuid = kv["IOPlatformUUID"]
		if s, ok := hygiene.CanonIdentifier(scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, kv["IOPlatformSerialNumber"]); ok {
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, Value: s})
		}
	}
	if a.cfg.EmitAgentID {
		if id, ok := a.agentID(uuid, "IOPlatformUUID", notes); ok {
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID, Value: id})
		}
	}
	if h, err := a.cfg.Hostname(); err == nil {
		if name, ok := hygiene.CanonHostname(h); ok {
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: hygiene.HostnameKind(name), Value: name})
		}
	}
	add("os_family", "macOS")
	if out, err := runTool(ctx, swVersPath); err == nil {
		kv := KeyValues(string(out), ":")
		add("os_name", kv["ProductName"])
		add("os_version", strings.TrimSpace(kv["ProductVersion"]+" "+kv["BuildVersion"]))
	}
	add("vendor", "Apple")
	if out, err := runTool(ctx, sysctlPath, "-n", "hw.model"); err == nil {
		add("model", strings.TrimSpace(string(out)))
	}
	add("architecture", a.arch())
	if err := a.network(ctx, dev, usernames, notes); err != nil {
		return nil, err
	}
	// Applications in the machine-wide folder (not the users' own).
	apps, _ := filepath.Glob("/Applications/*.app/Contents/Info.plist")
	for i, p := range apps {
		if i >= maxApps || ctx.Err() != nil {
			break
		}
		// Bounded before reading: an oversized plist is skipped, not loaded.
		if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() || fi.Size() > 4<<20 {
			continue
		}
		raw, err := os.ReadFile(p) //nolint:gosec // G304: an application bundle's Info.plist, size checked
		if err != nil || len(raw) > 4<<20 {
			continue
		}
		if bytes.HasPrefix(raw, []byte("bplist")) {
			if raw, err = runTool(ctx, plutilPath, "-convert", "xml1", "-o", "-", p); err != nil {
				continue
			}
		}
		if s, ok := InfoPlist(bytes.NewReader(raw)); ok {
			dev.Software = append(dev.Software, s.sighting())
		}
	}
	if out, err := runTool(ctx, pkgutilPath, "--pkgs"); err == nil {
		for i, id := range strings.Fields(string(out)) {
			if i >= maxPkgs {
				break
			}
			// Receipt ids are reverse-DNS names (com.vendor.pkg); their
			// versions need one pkgutil call each and are not read.
			if s := hygiene.CleanString(id, hygiene.MaxName); s != "" && len(dev.Software) < hygiene.MaxSoftware {
				dev.Software = append(dev.Software, &scanitv1.SoftwareSighting{Product: s})
			}
		}
	}
	if len(dev.Identifiers) == 0 {
		return nil, errors.New("host inventory: nothing identifies this host")
	}
	return dev, nil
}
