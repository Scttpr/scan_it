//go:build windows

package hostinv

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/hygiene"
)

const maxUninstallKeys = 20000

func regString(k registry.Key, name string) string {
	v, _, err := k.GetStringValue(name)
	if err != nil {
		if n, _, err := k.GetIntegerValue(name); err == nil {
			return strconv.FormatUint(n, 10)
		}
		return ""
	}
	return v
}

// collectPlatform inventories a Windows host from the registry and the IP
// helper socket tables. Everything here is readable by an ordinary user;
// the image paths of other accounts' processes need LocalSystem.
func (a *Adapter) collectPlatform(ctx context.Context, usernames bool, notes *[]string) (*scanitv1.DeviceSighting, error) {
	dev := &scanitv1.DeviceSighting{}
	add := func(key, value string) {
		if value = hygiene.CleanString(value, hygiene.MaxAttrValue); value != "" {
			dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: key, Value: value, Confidence: confAgent})
		}
	}
	guid := ""
	// Identity: a keyed hash of MachineGuid (set at installation; not secret,
	// but it is not sent as such).
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		guid = regString(k, "MachineGuid")
		_ = k.Close()
	}
	if a.cfg.EmitAgentID {
		if id, ok := a.agentID(guid, "MachineGuid", notes); ok {
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID, Value: id})
		}
	}
	if h, err := a.cfg.Hostname(); err == nil {
		if name, ok := hygiene.CanonHostname(h); ok {
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: hygiene.HostnameKind(name), Value: name})
		}
	}
	add("os_family", "Windows")
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		add("os_name", regString(k, "ProductName"))
		ver := regString(k, "DisplayVersion")
		build := regString(k, "CurrentBuild")
		if ubr := regString(k, "UBR"); build != "" && ubr != "" {
			build += "." + ubr
		}
		add("os_version", strings.TrimSpace(ver+" "+build))
		_ = k.Close()
	}
	add("architecture", a.arch())
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE); err == nil {
		add("vendor", regString(k, "SystemManufacturer"))
		add("model", regString(k, "SystemProductName"))
		add("firmware", regString(k, "BIOSVersion"))
		_ = k.Close()
	}
	*notes = append(*notes, "hardware serial number: not in the registry; reading it needs WMI (COM), which is not used without cgo")
	if err := a.network(ctx, dev, usernames, notes); err != nil {
		return nil, err
	}
	// Machine-wide installed software only: HKEY_CURRENT_USER would describe
	// the account the agent runs as, not the host.
	seen := map[string]bool{}
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.ENUMERATE_SUB_KEYS|view)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(maxUninstallKeys)
		_ = k.Close()
		for _, n := range names {
			if ctx.Err() != nil || len(dev.Software) >= hygiene.MaxSoftware {
				break
			}
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`+n, registry.QUERY_VALUE|view)
			if err != nil {
				continue
			}
			v := map[string]string{}
			for _, name := range []string{"DisplayName", "DisplayVersion", "Publisher", "SystemComponent", "ParentKeyName", "ReleaseType"} {
				v[name] = regString(sk, name)
			}
			_ = sk.Close()
			if s, ok := UninstallEntry(v); ok && !seen[s.Product+"\x00"+s.Version] {
				seen[s.Product+"\x00"+s.Version] = true
				dev.Software = append(dev.Software, s.sighting())
			}
		}
	}
	if len(dev.Identifiers) == 0 {
		return nil, errors.New("host inventory: nothing identifies this host")
	}
	return dev, nil
}
