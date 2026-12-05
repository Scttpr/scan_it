package snmp

import (
	"regexp"
	"strconv"
	"strings"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/hygiene"
)

// SysInfo is what could be read out of a sysDescr string.
type SysInfo struct {
	Vendor    string
	Model     string
	OSFamily  string
	OSVersion string
	Firmware  string
	Kind      scanitv1.DeviceKind
	Extra     [][2]string // additional free-form attributes
}

// enterprises maps IANA private enterprise numbers (the arc after
// 1.3.6.1.4.1 in sysObjectID) to vendor names.
var enterprises = map[uint32]string{
	9:     "Cisco",
	11:    "HP",
	43:    "3Com",
	171:   "D-Link",
	248:   "Hirschmann",
	311:   "Microsoft",
	318:   "APC",
	674:   "Dell",
	890:   "Zyxel",
	1916:  "Extreme Networks",
	1991:  "Brocade",
	2011:  "Huawei",
	2636:  "Juniper",
	4329:  "Siemens",
	4526:  "NETGEAR",
	6486:  "Alcatel-Lucent",
	6876:  "VMware",
	8072:  "net-snmp",
	11863: "TP-Link",
	12356: "Fortinet",
	14823: "Aruba",
	14988: "MikroTik",
	25506: "H3C",
	30065: "Arista",
	41112: "Ubiquiti",
}

const enterprisePrefix = "1.3.6.1.4.1."

// EnterpriseVendor returns the vendor for a sysObjectID, or "".
func EnterpriseVendor(sysObjectID string) string {
	rest, ok := strings.CutPrefix(strings.TrimPrefix(sysObjectID, "."), enterprisePrefix)
	if !ok {
		return ""
	}
	num, _, _ := strings.Cut(rest, ".")
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return ""
	}
	v := enterprises[uint32(n)]
	if v == "net-snmp" {
		return "" // a software agent, not a hardware vendor
	}
	return v
}

var (
	reCiscoVersion = regexp.MustCompile(`Version ([^\s,]+)`)
	reCiscoSW      = regexp.MustCompile(`\(([A-Za-z0-9_\-]+)\)`)
	reHP           = regexp.MustCompile(`^(HP|HPE|Aruba|ProCurve|Hewlett[- ]Packard(?: Company)?)\s+(J[0-9A-Z]{4,6})\s+(.*?),\s*revision\s+([^\s,]+)`)
	reJuniper      = regexp.MustCompile(`(?i)^Juniper Networks, Inc\.\s+(\S+)\s.*?JUNOS\s+([^\s,]+)`)
	reLinux        = regexp.MustCompile(`^Linux\s+\S+\s+(\S+)`)
	reWindows      = regexp.MustCompile(`Windows Version (\S+) \(Build (\d+)`)
	reDottedVer    = regexp.MustCompile(`^[A-Za-z]?\d+(\.\d+){1,5}[A-Za-z0-9.\-]*$`)
	reSiemensFW    = regexp.MustCompile(`FW:\s*(V?[0-9][^\s,]*)`)
	reSiemensHW    = regexp.MustCompile(`HW:\s*([^\s,]+)`)
)

// ParseSysDescr extracts vendor, model and software details from sysDescr for
// common vendors. Anything it does not recognise yields at most a vendor from
// the enterprise number. The input is untrusted text.
func ParseSysDescr(descr, sysObjectID string) SysInfo {
	descr = hygiene.CleanString(descr, hygiene.MaxAttrValue)
	info := SysInfo{Vendor: EnterpriseVendor(sysObjectID)}
	lower := strings.ToLower(descr)

	switch {
	case strings.Contains(lower, "cisco"):
		info.Vendor = "Cisco"
		switch {
		case strings.Contains(lower, "nx-os"):
			info.OSFamily = "NX-OS"
		case strings.Contains(lower, "ios-xe") || strings.Contains(lower, "iosxe") || strings.Contains(lower, "ios xe"):
			info.OSFamily = "IOS XE"
		case strings.Contains(lower, "ios xr") || strings.Contains(lower, "ios-xr"):
			info.OSFamily = "IOS XR"
		case strings.Contains(lower, "adaptive security appliance"):
			info.OSFamily = "ASA"
			info.Kind = scanitv1.DeviceKind_DEVICE_KIND_FIREWALL
		case strings.Contains(lower, "ios"):
			info.OSFamily = "IOS"
		}
		if m := reCiscoVersion.FindStringSubmatch(descr); m != nil {
			info.OSVersion = m[1]
		}
		if m := reCiscoSW.FindStringSubmatch(descr); m != nil {
			info.Extra = append(info.Extra, [2]string{"software_image", m[1]})
		}

	case strings.HasPrefix(lower, "siemens"):
		// "Siemens, SIMATIC NET, SCALANCE X208, 6GK5 208-0BA10-2AA3, HW: 7, FW: V5.2.6"
		info.Vendor = "Siemens"
		fields := splitTrim(descr, ",")
		if len(fields) >= 3 {
			info.Model = fields[2]
		}
		if len(fields) >= 4 && !strings.Contains(fields[3], ":") {
			info.Extra = append(info.Extra, [2]string{"order_number", fields[3]})
		}
		if m := reSiemensFW.FindStringSubmatch(descr); m != nil {
			info.Firmware = strings.TrimRight(m[1], ".")
		}
		if m := reSiemensHW.FindStringSubmatch(descr); m != nil {
			info.Extra = append(info.Extra, [2]string{"hardware_revision", m[1]})
		}
		switch {
		case strings.Contains(lower, "scalance x"):
			info.Kind = scanitv1.DeviceKind_DEVICE_KIND_SWITCH
		case strings.Contains(lower, "scalance w"):
			info.Kind = scanitv1.DeviceKind_DEVICE_KIND_ACCESS_POINT
		case strings.Contains(lower, "scalance s"), strings.Contains(lower, "scalance m"):
			info.Kind = scanitv1.DeviceKind_DEVICE_KIND_ROUTER
		case strings.Contains(lower, "simatic s7"), strings.Contains(lower, "cpu"):
			info.Kind = scanitv1.DeviceKind_DEVICE_KIND_PLC
		case strings.Contains(lower, "simatic hmi"):
			info.Kind = scanitv1.DeviceKind_DEVICE_KIND_HMI
		}

	case reHP.MatchString(descr):
		m := reHP.FindStringSubmatch(descr)
		info.Vendor = "HP"
		if m[1] == "Aruba" {
			info.Vendor = "Aruba"
		}
		info.Model = strings.TrimSpace(m[2] + " " + m[3])
		info.Firmware = m[4]
		if strings.Contains(strings.ToLower(m[3]), "switch") {
			info.Kind = scanitv1.DeviceKind_DEVICE_KIND_SWITCH
		}

	case reJuniper.MatchString(descr):
		m := reJuniper.FindStringSubmatch(descr)
		info.Vendor = "Juniper"
		info.Model = m[1]
		info.OSFamily = "Junos"
		info.OSVersion = m[2]

	case strings.HasPrefix(descr, "RouterOS"):
		info.Vendor = "MikroTik"
		info.OSFamily = "RouterOS"
		info.Model = strings.TrimSpace(strings.TrimPrefix(descr, "RouterOS"))

	case reLinux.MatchString(descr):
		info.OSFamily = "Linux"
		info.OSVersion = reLinux.FindStringSubmatch(descr)[1]

	case reWindows.MatchString(descr):
		m := reWindows.FindStringSubmatch(descr)
		info.Vendor = "Microsoft"
		info.OSFamily = "Windows"
		info.OSVersion = m[1] + " build " + m[2]

	case info.Vendor == "NETGEAR" || strings.Contains(lower, "netgear") || strings.Contains(lower, "prosafe"):
		// "GS724Tv4 ProSafe 24-port Gigabit Ethernet Smart Switch, 6.3.1.19, B1.0.0.4"
		// "NETGEAR M4300-28G ProSAFE 24-port 1G and ..., 12.0.11.8, 1.0.0.9"
		info.Vendor = "NETGEAR"
		fields := splitTrim(descr, ",")
		if len(fields) > 0 {
			words := strings.Fields(fields[0])
			if len(words) > 1 && strings.EqualFold(words[0], "netgear") {
				words = words[1:]
			}
			if len(words) > 0 && strings.ContainsAny(words[0], "0123456789") {
				info.Model = words[0]
			}
		}
		for _, f := range fields[min(1, len(fields)):] {
			if reDottedVer.MatchString(f) {
				info.Firmware = f
				break
			}
		}
		if strings.Contains(lower, "switch") || strings.Contains(lower, "-port") {
			info.Kind = scanitv1.DeviceKind_DEVICE_KIND_SWITCH
		}
	}
	return info
}

func splitTrim(s, sep string) []string {
	parts := strings.Split(s, sep)
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
