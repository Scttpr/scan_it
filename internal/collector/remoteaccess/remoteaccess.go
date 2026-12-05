// Package remoteaccess recognises remote-access tools in conversations the
// collector already has: flow export and sensor conversations by port and,
// when domains are collected, by domain suffix; host agent conversations by
// process name. A match sets remote_access_tool and class_hint THIRD_PARTY.
// These are hints: a port can be reused by something else, and a relay
// domain says a tool was reachable, not who used it.
//
// The built-in table (signatures.json) is deliberately small: TeamViewer,
// AnyDesk, RustDesk, ConnectWise ScreenConnect, Splashtop, HMS eWON Talk2M,
// Secomea, TOSIBOX and VNC, with the ports and relay domains their vendors
// document. Extend it with --remote-access-signatures <file> in the same
// JSON form; entries add to the built-in ones:
//
//	{"signatures": [{"tool": "acme-remote", "ports": ["tcp/7777", "udp/7000-7010"],
//	                 "domain_suffixes": ["remote.acme.example"], "processes": ["AcmeRemote.exe"]}]}
//
// Precedence: a process name (seen on the host) beats a domain suffix,
// which beats a port.
package remoteaccess

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

//go:embed signatures.json
var builtin []byte

// Bounds on a signature file.
const (
	maxFileBytes   = 1 << 20
	maxSignatures  = 256
	maxEntries     = 256 // ports, suffixes or processes per signature
	maxPortSpan    = 1024
	maxToolNameLen = 64
)

// Signature is one tool.
type Signature struct {
	Tool      string   `json:"tool"`
	Ports     []string `json:"ports"`
	Domains   []string `json:"domain_suffixes"`
	Processes []string `json:"processes"`
}

type file struct {
	Signatures []Signature `json:"signatures"`
}

type portKey struct {
	transport scanitv1.Transport
	port      uint32
}

// Table is a compiled signature table.
type Table struct {
	ports   map[portKey]string
	domains map[string]string // suffix -> tool
	procs   map[string]string // lower-case name -> tool
}

// Default returns the built-in table.
func Default() *Table {
	t, err := parse(builtin, &Table{ports: map[portKey]string{}, domains: map[string]string{}, procs: map[string]string{}})
	if err != nil {
		panic("remoteaccess: built-in table: " + err.Error())
	}
	return t
}

// Load returns the built-in table extended with a file.
func Load(path string) (*Table, error) {
	t := Default()
	if path == "" {
		return t, nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: the operator's signature file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFileBytes {
		return nil, errors.New("remote-access signatures: file too large")
	}
	return parse(raw, t)
}

func parse(raw []byte, t *Table) (*Table, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f file
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("remote-access signatures: %w", err)
	}
	if len(f.Signatures) > maxSignatures {
		return nil, errors.New("remote-access signatures: too many entries")
	}
	for _, s := range f.Signatures {
		tool := strings.ToLower(strings.TrimSpace(s.Tool))
		if tool == "" || len(tool) > maxToolNameLen || strings.ContainsFunc(tool, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' && r != '.'
		}) {
			return nil, fmt.Errorf("remote-access signatures: tool name %q must be lower-case letters, digits, '-', '_' or '.'", s.Tool)
		}
		if len(s.Ports) > maxEntries || len(s.Domains) > maxEntries || len(s.Processes) > maxEntries {
			return nil, fmt.Errorf("remote-access signatures: %s: too many entries", tool)
		}
		for _, p := range s.Ports {
			tr, lo, hi, err := parsePort(p)
			if err != nil {
				return nil, fmt.Errorf("remote-access signatures: %s: %w", tool, err)
			}
			for port := lo; port <= hi; port++ {
				t.ports[portKey{tr, port}] = tool
			}
		}
		for _, d := range s.Domains {
			d = strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
			if d == "" || !strings.Contains(d, ".") || len(d) > 253 {
				return nil, fmt.Errorf("remote-access signatures: %s: domain suffix %q", tool, d)
			}
			t.domains[d] = tool
		}
		for _, p := range s.Processes {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" && len(p) <= 255 {
				t.procs[p] = tool
			}
		}
	}
	return t, nil
}

func parsePort(s string) (scanitv1.Transport, uint32, uint32, error) {
	proto, ports, ok := strings.Cut(strings.ToLower(strings.TrimSpace(s)), "/")
	var tr scanitv1.Transport
	switch proto {
	case "tcp":
		tr = scanitv1.Transport_TRANSPORT_TCP
	case "udp":
		tr = scanitv1.Transport_TRANSPORT_UDP
	default:
		ok = false
	}
	if !ok {
		return 0, 0, 0, fmt.Errorf("port %q: expected tcp/<port> or udp/<from>-<to>", s)
	}
	a, b, isRange := strings.Cut(ports, "-")
	lo, err1 := strconv.ParseUint(a, 10, 16)
	hi := lo
	var err2 error
	if isRange {
		hi, err2 = strconv.ParseUint(b, 10, 16)
	}
	if err1 != nil || err2 != nil || lo == 0 || hi < lo || hi-lo > maxPortSpan {
		return 0, 0, 0, fmt.Errorf("port %q is not a port or a short range", s)
	}
	return tr, uint32(lo), uint32(hi), nil
}

// ToolFor names the tool a process belongs to ("" when none).
func (t *Table) ToolFor(process string) string {
	return t.procs[strings.ToLower(strings.TrimSpace(process))]
}

// DomainTool names the tool whose relay domain covers name.
func (t *Table) DomainTool(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for i := 0; i < 16 && name != ""; i++ {
		if tool, ok := t.domains[name]; ok {
			return tool
		}
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			break
		}
		name = rest
	}
	return ""
}

// Annotate marks a conversation that matches a signature. A conversation
// that already names a tool (from an access log) is left alone.
func (t *Table) Annotate(c *scanitv1.ConversationSighting) {
	if t == nil || c.GetRemoteAccessTool() != "" {
		return
	}
	ev := scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PROCESS
	tool := t.ToolFor(c.GetSrcProcess())
	if tool == "" {
		tool = t.ToolFor(c.GetDstProcess())
	}
	if tool == "" && c.GetDstDomain() != "" {
		tool, ev = t.DomainTool(c.GetDstDomain()), scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_DOMAIN
	}
	if tool == "" {
		tool, ev = t.ports[portKey{c.GetTransport(), c.GetDstPort()}], scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PORT
	}
	if tool == "" {
		return
	}
	c.RemoteAccessTool, c.RemoteAccessEvidence = tool, ev
	if c.GetClassHint() == scanitv1.FlowClass_FLOW_CLASS_UNSPECIFIED {
		c.ClassHint = scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY
	}
}
