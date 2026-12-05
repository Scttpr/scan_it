package hostinv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
)

// Collect inventories this host. notes lists what could not be read and
// why (missing privileges, unsupported pieces), for the log and the
// component status; they never contain collected values.
func (a *Adapter) Collect(ctx context.Context, usernames bool) (*scanitv1.DeviceSighting, []string, error) {
	var notes []string
	var dev *scanitv1.DeviceSighting
	var err error
	switch a.cfg.GOOS {
	case "linux":
		dev, err = a.collect(ctx, usernames, &notes)
	case "windows", "darwin":
		dev, err = a.collectPlatform(ctx, usernames, &notes)
	default:
		return nil, nil, fmt.Errorf("host inventory on %s is not supported: %w", a.cfg.GOOS, adapter.ErrNotSupported)
	}
	return dev, notes, err
}

// hardware reads the DMI identity from sysfs. Vendor and model are world
// readable; the serial number is readable by root only.
func (a *Adapter) hardware(dev *scanitv1.DeviceSighting, add func(string, string), notes *[]string) {
	dmi := filepath.Join(a.cfg.SysRoot, "class/dmi/id")
	read := func(name string) (string, error) {
		s, err := a.readSmall(filepath.Join(dmi, name))
		return strings.TrimSpace(s), err
	}
	if v, err := read("sys_vendor"); err == nil {
		add("vendor", v)
	}
	if v, err := read("product_name"); err == nil {
		add("model", v)
	}
	if v, err := read("product_version"); err == nil {
		add("hardware_version", v)
	}
	if v, err := read("bios_version"); err == nil {
		add("firmware", v)
	}
	serial, err := read("product_serial")
	switch {
	case err == nil:
		if v, ok := hygiene.CanonIdentifier(scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, serial); ok {
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, Value: v})
		}
	case errors.Is(err, fs.ErrPermission):
		*notes = append(*notes, "hardware serial number: /sys/class/dmi/id/product_serial is readable by root only")
	}
}

// linuxSoftware reads the package databases present: dpkg and apk directly,
// rpm through its query command (its database format is not stable).
func (a *Adapter) linuxSoftware(ctx context.Context, distro string, notes *[]string) []*scanitv1.SoftwareSighting {
	var sw []Software
	if f, err := os.Open(filepath.Join(a.cfg.VarRoot, "lib/dpkg/status")); err == nil { //nolint:gosec // fixed name under the var root
		sw = append(sw, ParseDpkgStatus(f, distro)...)
		_ = f.Close()
	}
	if f, err := os.Open(filepath.Join(a.cfg.LibRoot, "apk/db/installed")); err == nil { //nolint:gosec // fixed name under the lib root
		sw = append(sw, ParseApkInstalled(f, distro)...)
		_ = f.Close()
	}
	if a.cfg.RPMPath != "" {
		if st, err := os.Stat(a.cfg.RPMPath); err == nil && st.Mode().IsRegular() {
			out, err := runTool(ctx, a.cfg.RPMPath, "-qa", "--queryformat", RPMQueryFormat)
			if err != nil {
				*notes = append(*notes, "rpm query failed: "+hygiene.CleanString(err.Error(), 200))
			}
			sw = append(sw, ParseRPMQuery(bytes.NewReader(out), distro)...)
		}
	}
	if len(sw) == 0 {
		*notes = append(*notes, "installed software: no dpkg, apk or rpm database found (other package managers, such as Nix, are not read)")
	}
	out := make([]*scanitv1.SoftwareSighting, 0, min(len(sw), hygiene.MaxSoftware))
	for _, s := range sw[:min(len(sw), hygiene.MaxSoftware)] {
		out = append(out, s.sighting())
	}
	return out
}

// maxToolOutput bounds what a package or system tool may print.
const maxToolOutput = 64 << 20

// runTool runs a system tool by absolute path with a fixed argument vector
// and a minimal environment, and returns its (bounded) standard output.
func runTool(ctx context.Context, path string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s: not an absolute path", path)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // G204: fixed absolute path and argument vector
	cmd.Env = []string{"PATH=", "LC_ALL=C", "LANG=C"}
	if root := os.Getenv("SystemRoot"); root != "" {
		cmd.Env = append(cmd.Env, "SystemRoot="+root)
	}
	cmd.Dir = string(filepath.Separator)
	var out bytes.Buffer
	cmd.Stdout = &capped{b: &out, n: maxToolOutput}
	err := cmd.Run()
	return out.Bytes(), err
}

type capped struct {
	b *bytes.Buffer
	n int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.n - c.b.Len(); room > 0 {
		c.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// agentID derives the agent id from the platform's machine identity, or,
// when there is none (containers), from --agent-id-file. ok is false (and a
// note says why) when neither is usable.
func (a *Adapter) agentID(machine, source string, notes *[]string) (string, bool) {
	if len(machine) >= 16 {
		return AgentID(machine), true
	}
	if a.cfg.AgentIDFile == "" {
		*notes = append(*notes, "no machine identity ("+source+" is missing or empty, as in most containers): no agent_id is sent, so the server will refuse "+
			"this host inventory; give --agent-id-file <file> with a stable value of at least 16 characters (for example the container host's machine id)")
		return "", false
	}
	raw, err := a.readSmall(a.cfg.AgentIDFile)
	if err != nil {
		*notes = append(*notes, "--agent-id-file: "+hygiene.CleanString(err.Error(), 200))
		return "", false
	}
	v := strings.TrimSpace(raw)
	if len(v) < 16 {
		*notes = append(*notes, "--agent-id-file: the value must have at least 16 characters")
		return "", false
	}
	return AgentID(v), true
}

// virtualPrefixes are interface name prefixes of virtual, tunnel and
// container interfaces on Linux, macOS and Windows. Their addresses repeat
// across hosts (docker0 is 172.17.0.1 everywhere) or belong to guests, so
// they never identify this host.
var virtualPrefixes = []string{
	"lo", "docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "tun", "tap", "wg", "tailscale", "zt", "vnet", "dummy", "bond", "kube",
	"utun", "awdl", "llw", "bridge", "gif", "stf", "anpi", "ap1", "vethernet", "vmware", "virtualbox", "hyper-v", "loopback", "teredo", "isatap", "wsl",
}

// VirtualInterface reports whether an interface name is a virtual,
// tunnel or container interface (by name: used where sysfs is not
// available).
func VirtualInterface(name string) bool {
	l := strings.ToLower(name)
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return strings.Contains(l, "hyper-v") || strings.Contains(l, "virtualbox") || strings.Contains(l, "vmware")
}
