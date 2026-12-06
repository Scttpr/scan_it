// Package filter implements the scanit filter language: a parser producing a
// small AST and a compiler producing a parameterised SQL WHERE fragment.
// User-supplied values only ever travel as bind arguments, never as SQL text.
//
// # Grammar
//
//	query    = { term } .                      terms are separated by spaces and ANDed
//	term     = [ "!" | "-" ] ( key ":" values | values ) .
//	values   = value { "," value } .           comma means OR within one term
//	value    = [ "*" ] word [ "*" ] | quoted [ "*" ] .
//	quoted   = '"' { any character, \" and \\ are escapes } '"' .
//	word     = any run of characters without space, comma or double quote .
//
// A term without a key is a free-text search over names, vendor, model, OS
// and identifiers. A bare word that is itself a MAC or IP address (which
// contain colons) is free text, not a key. A trailing "*" asks for a prefix
// match and a leading "*" for a suffix match; without them text keys match
// the whole value, case-insensitively. "!" or "-" in front negates the term.
//
// # Device keys (ListDevices and GetGraph)
//
//	zone:ot,dmz        zone name or zone kind (it, ot, dmz, guest); zone:none
//	                   is a device without a zone (unplaced, pending review)
//	kind:plc           device kind (plc, hmi, switch, server, ...)
//	vendor:siemens     also model: and os:
//	ip:10.1.0.0/16     address or CIDR; ip:10.1.* is a textual prefix
//	mac:00:1b:1b*      full MAC in any notation, or a prefix
//	name:plc-*         display name or any hostname / FQDN identifier
//	source:nmap        a source that contributed to the device
//	provisional:true   only weak identifiers known
//	seen:<7d           seen in the last 7 days; seen:>30d not seen for 30 days
//	                   (units s, m, h, d, w; no operator means "<")
//	new:<7d            first seen in the last 7 days; new:>30d first seen more
//	                   than 30 days ago (same durations as seen:). In graph and
//	                   conversation filters it is a flow term: the
//	                   conversation's first sighting
//	software:openssl   installed software, by product or "vendor product"
//	speaks:modbus      takes part in a conversation with that application
//	                   protocol, or lists it in its ot.protocols attribute
//
// # Flow keys (GetGraph only)
//
//	proto:modbus       transport (tcp, udp, icmp, other) or application protocol
//	port:502           destination port, or a range port:1-1024
//	class:internet     internal | internet | third_party
//	external:true      destination is outside every zone
//	country:us         ISO 3166-1 alpha-2 of the external endpoint
//	asn:15169          AS number of the external endpoint ("AS15169" works too)
//	domain:*.example.com   destination domain; exact, prefix* or *suffix
//	device:<uuid>      conversations with this device at either end (in a
//	                   device list: the device itself)
//	endpoint:<uuid>    conversations with this external endpoint
//	process:sshd       either end's process (host agent); for viewers, never a
//	                   conversation of a workstation or mobile device
//	tool:teamviewer    remote-access tool of a third-party session (operator+)
//	account:jdoe       remote-access account of a session (operator+)
//
// GetGraphSummary accepts flow keys and the zone key only; a zone term there
// matches a conversation when either end is in the zone.
//
// Unknown keys and malformed values are reported as *Error with the byte
// position of the offending term.
package filter

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/ident"
)

// Limits protecting the server from pathological filters.
const (
	MaxLength = 2000
	MaxTerms  = 32
	MaxValues = 32
)

// Error is a filter syntax or semantic error at a byte position of the input.
type Error struct {
	Pos int
	Msg string
}

func (e *Error) Error() string {
	return fmt.Sprintf("filter: %s at position %d", e.Msg, e.Pos)
}

func errAt(pos int, format string, args ...any) *Error {
	return &Error{Pos: pos, Msg: fmt.Sprintf(format, args...)}
}

// Value is one alternative of a term.
type Value struct {
	Text   string
	Prefix bool // trailing "*": match values starting with Text
	Suffix bool // leading "*": match values ending with Text
	Pos    int
}

// Term is one `key:value[,value]` element, or a free-text term when Key is empty.
type Term struct {
	Key    string
	Values []Value
	Negate bool
	Pos    int
}

// Query is a parsed filter: the conjunction of its terms.
type Query struct {
	Terms []Term
}

type keyClass int

const (
	deviceKey keyClass = iota + 1
	flowKey
)

var keys = map[string]keyClass{
	"zone": deviceKey, "kind": deviceKey, "vendor": deviceKey, "model": deviceKey, "os": deviceKey,
	"ip": deviceKey, "mac": deviceKey, "name": deviceKey, "source": deviceKey,
	"provisional": deviceKey, "seen": deviceKey, "speaks": deviceKey, "software": deviceKey,
	"process": flowKey, "tool": flowKey, "account": flowKey,
	"endpoint": flowKey,
	"proto":    flowKey, "port": flowKey, "class": flowKey, "external": flowKey,
	"country": flowKey, "asn": flowKey, "domain": flowKey,
	// device: selects by id. In a device list it is the device itself; in
	// graph and conversation filters it is a flow term (either end).
	"device": flowKey,
	// new: is the device's first sighting in a device list, the
	// conversation's in graph and conversation filters.
	"new": flowKey,
}

// Parse parses a filter string. An empty string yields an empty query.
func Parse(input string) (*Query, error) {
	if len(input) > MaxLength {
		return nil, errAt(MaxLength, "filter is longer than %d bytes", MaxLength)
	}
	q := &Query{}
	i := 0
	for {
		for i < len(input) && isSpace(input[i]) {
			i++
		}
		if i >= len(input) {
			return q, nil
		}
		if len(q.Terms) >= MaxTerms {
			return nil, errAt(i, "more than %d terms", MaxTerms)
		}
		term := Term{Pos: i}
		if (input[i] == '!' || input[i] == '-') && i+1 < len(input) && !isSpace(input[i+1]) {
			term.Negate = true
			i++
		}
		// A key is a run of letters followed by ':' — unless the whole word
		// is an address, which legitimately contains colons.
		end := i
		for end < len(input) && !isSpace(input[end]) && input[end] != '"' {
			end++
		}
		word := input[i:end]
		if strings.HasPrefix(word, "(") {
			return nil, unsupportedSyntax(term, word)
		}
		if k := strings.IndexByte(word, ':'); k >= 0 && !isAddress(word) {
			key := strings.ToLower(word[:k])
			if !isKeyName(key) {
				return nil, errAt(i, "invalid key %q", word[:k])
			}
			if _, ok := keys[key]; !ok {
				return nil, errAt(i, "unknown key %q", key)
			}
			term.Key = key
			i += k + 1
		}
		if err := unsupportedSyntax(term, input[i:end]); err != nil {
			return nil, err
		}
		var err error
		term.Values, i, err = parseValues(input, i, term.Key == "")
		if err != nil {
			return nil, err
		}
		q.Terms = append(q.Terms, term)
	}
}

// howToCombine is the language's answer to boolean syntax, quoted in errors.
const howToCombine = "exclude with a minus (-kind:plc) and list alternatives with a comma (kind:plc,hmi)"

// unsupportedSyntax refuses boolean operators and parentheses, which would
// otherwise be searched as text and silently match nothing. rest is the
// unquoted text of the term after its key. Quoted text is always literal.
func unsupportedSyntax(t Term, rest string) error {
	if rest == "" || rest[0] == '"' {
		return nil
	}
	if t.Key == "" && !t.Negate {
		switch rest {
		case "AND", "&&":
			return errAt(t.Pos, "%s is not needed: terms are always combined with AND; %s", rest, howToCombine)
		case "OR", "||", "NOT":
			return errAt(t.Pos, "%s is not supported: %s", rest, howToCombine)
		}
	}
	if strings.HasPrefix(rest, "(") || (t.Key == "" && strings.HasSuffix(rest, ")")) {
		return errAt(t.Pos, "parentheses are not supported: %s; quote text that contains them", howToCombine)
	}
	return nil
}

// CheckSyntax refuses, with the same advice as Parse, the boolean operators
// and parentheses in one whitespace-separated word at byte position pos of a
// filter that has its own keys (the change feed). It returns nil otherwise.
func CheckSyntax(word string, pos int) error {
	t := Term{Pos: pos}
	if len(word) > 1 && (word[0] == '!' || word[0] == '-') {
		t.Negate = true
		word = word[1:]
	}
	if k := strings.IndexByte(word, ':'); k >= 0 && !strings.HasPrefix(word, "(") && !strings.HasPrefix(word, `"`) {
		t.Key, word = strings.ToLower(word[:k]), word[k+1:]
	}
	return unsupportedSyntax(t, word)
}

// UnknownZone is the *Error for a zone: value that names no zone and no
// zone kind. known lists the zone names to suggest.
func UnknownZone(v Value, known []string) *Error {
	const show = 8
	hint := strings.Join(known[:min(len(known), show)], ", ")
	if len(known) > show {
		hint += ", …"
	}
	if hint != "" {
		hint = "zones: " + hint + "; "
	}
	return errAt(v.Pos, "unknown zone %q (%sor a kind: it, ot, dmz, guest)", v.Text, hint)
}

// CheckZones returns an *Error for the first exact zone: value that is
// neither a zone kind nor, case-insensitively, one of the zone names.
// Wildcard values are not checked: matching nothing is a fair answer there.
func (q *Query) CheckZones(names []string) error {
	known := make(map[string]bool, len(names))
	for _, n := range names {
		known[strings.ToLower(n)] = true
	}
	for _, t := range q.Terms {
		if t.Key != "zone" {
			continue
		}
		for _, v := range t.Values {
			if v.Prefix || v.Suffix || known[strings.ToLower(v.Text)] || IsNoZone(v) {
				continue
			}
			if _, ok := enumName("ZONE_KIND_", scanitv1.ZoneKind_value, v.Text); ok {
				continue
			}
			return UnknownZone(v, names)
		}
	}
	return nil
}

// NoZone is the zone: value that matches the devices without a zone.
const NoZone = "none"

// IsNoZone reports whether a zone: value asks for the devices without a zone
// (exactly "none", any case, no wildcard). A zone named "none" still matches
// too: the condition is an "or".
func IsNoZone(v Value) bool {
	return !v.Prefix && !v.Suffix && strings.EqualFold(strings.TrimSpace(v.Text), NoZone)
}

// HasNoZoneTerms reports whether a zone: term asks for the devices without a
// zone. Paths that resolve zone terms to zone ids (the in-memory ranking)
// cannot answer it and fall back to SQL.
func (q *Query) HasNoZoneTerms() bool {
	for _, t := range q.Terms {
		if t.Key != "zone" {
			continue
		}
		for _, v := range t.Values {
			if IsNoZone(v) {
				return true
			}
		}
	}
	return false
}

// HasZoneTerms reports whether the query uses the zone key.
func (q *Query) HasZoneTerms() bool {
	for _, t := range q.Terms {
		if t.Key == "zone" {
			return true
		}
	}
	return false
}

func parseValues(input string, i int, freeText bool) ([]Value, int, error) {
	var vals []Value
	for {
		if len(vals) >= MaxValues {
			return nil, i, errAt(i, "more than %d values in one term", MaxValues)
		}
		v := Value{Pos: i}
		switch {
		case i < len(input) && input[i] == '"':
			var b strings.Builder
			j := i + 1
			closed := false
			for j < len(input) {
				c := input[j]
				if c == '\\' && j+1 < len(input) && (input[j+1] == '"' || input[j+1] == '\\') {
					b.WriteByte(input[j+1])
					j += 2
					continue
				}
				if c == '"' {
					closed = true
					j++
					break
				}
				b.WriteByte(c)
				j++
			}
			if !closed {
				return nil, i, errAt(i, "unterminated quote")
			}
			v.Text = b.String()
			if j < len(input) && input[j] == '*' {
				v.Prefix = true
				j++
			}
			if j < len(input) && !isSpace(input[j]) && input[j] != ',' {
				return nil, i, errAt(j, "unexpected character after closing quote")
			}
			i = j
		default:
			j := i
			for j < len(input) && !isSpace(input[j]) && input[j] != ',' {
				if input[j] == '"' {
					return nil, i, errAt(j, "unexpected quote inside a value")
				}
				j++
			}
			text := input[i:j]
			// An address typed as free text keeps its colons; a leading or
			// trailing "*" is a wildcard everywhere.
			if len(text) > 1 && strings.HasSuffix(text, "*") {
				v.Prefix = true
				text = text[:len(text)-1]
			}
			if len(text) > 1 && strings.HasPrefix(text, "*") {
				v.Suffix = true
				text = text[1:]
			}
			v.Text = text
			i = j
		}
		if v.Text == "" || v.Text == "*" {
			if freeText {
				return nil, i, errAt(v.Pos, "empty search term")
			}
			return nil, i, errAt(v.Pos, "empty value")
		}
		vals = append(vals, v)
		if i < len(input) && input[i] == ',' {
			i++
			continue
		}
		return vals, i, nil
	}
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func isKeyName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < 'a' || s[i] > 'z') && s[i] != '_' {
			return false
		}
	}
	return true
}

func isAddress(word string) bool {
	w := strings.TrimSuffix(word, "*")
	if _, err := netip.ParseAddr(w); err == nil {
		return true
	}
	if _, err := ident.CanonicalMAC(w); err == nil && strings.ContainsAny(w, ":") {
		return true
	}
	// A MAC prefix such as "00:1b:1b*" is only free text when it looks like
	// hex pairs; anything else with a colon is a key.
	if strings.HasSuffix(word, "*") {
		return isMACPrefix(w)
	}
	return false
}

func isMACPrefix(w string) bool {
	if w == "" {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(w, ":"), ":") {
		if len(part) != 2 || !isHex(part[0]) || !isHex(part[1]) {
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// HasFlowTerms reports whether the query uses any flow key.
func (q *Query) HasFlowTerms() bool {
	for _, t := range q.Terms {
		if keys[t.Key] == flowKey {
			return true
		}
	}
	return false
}

// HasDeviceTerms reports whether the query uses any device key or free text.
func (q *Query) HasDeviceTerms() bool {
	for _, t := range q.Terms {
		if keys[t.Key] != flowKey {
			return true
		}
	}
	return false
}

// CheckSummary returns an *Error for the first term the aggregated map
// (GetGraphSummary) cannot honour: it groups flows by zone, so only flow
// keys and the zone key make sense there.
func (q *Query) CheckSummary() error {
	for _, t := range q.Terms {
		if keys[t.Key] != flowKey && t.Key != "zone" {
			if t.Key == "" {
				return errAt(t.Pos, "free text is not supported in the zone summary; use flow keys or zone:")
			}
			return errAt(t.Pos, "key %q is not supported in the zone summary; use flow keys or zone:", t.Key)
		}
	}
	return nil
}

// Scope selects which keys a compilation accepts.
type Scope int

const (
	// ScopeDevices accepts device keys only (ListDevices).
	ScopeDevices Scope = iota
	// ScopeGraph accepts device and flow keys (GetGraph).
	ScopeGraph
)

// Options control compilation.
type Options struct {
	// ArgOffset is the number of bind arguments the caller already uses;
	// the first placeholder generated is $(ArgOffset+1).
	ArgOffset int
	// Viewer limits process: to conversations without a person's machine at
	// either end (their process names are withheld from viewers).
	Viewer bool
	// Now is the reference time for `seen:`; zero means time.Now().
	Now time.Time
}

// SQL is a compiled filter. Device is a boolean expression over the devices
// table aliased "d"; Flow is one over the conversations table aliased "c".
// Either is empty when the query has no such terms. Args holds the bind
// arguments for both, numbered from Options.ArgOffset+1.
type SQL struct {
	Device string
	Flow   string
	Args   []any
}

type compiler struct {
	scope  Scope
	viewer bool
	off    int
	now    time.Time
	args   []any
}

func (c *compiler) arg(v any) string {
	c.args = append(c.args, v)
	return "$" + strconv.Itoa(c.off+len(c.args))
}

// Compile turns a parsed query into SQL fragments.
func Compile(q *Query, scope Scope, opt Options) (*SQL, error) {
	c := &compiler{off: opt.ArgOffset, now: opt.Now, scope: scope, viewer: opt.Viewer}
	if c.now.IsZero() {
		c.now = time.Now()
	}
	var dev, flow []string
	for _, t := range q.Terms {
		class := keys[t.Key]
		if (t.Key == "device" || t.Key == "new") && scope == ScopeDevices {
			class = deviceKey
		}
		if class == flowKey && scope != ScopeGraph {
			return nil, errAt(t.Pos, "key %q is only valid in graph filters", t.Key)
		}
		alts := make([]string, 0, len(t.Values))
		for _, v := range t.Values {
			s, err := c.value(t.Key, v)
			if err != nil {
				return nil, err
			}
			alts = append(alts, s)
		}
		expr := alts[0]
		if len(alts) > 1 {
			expr = "(" + strings.Join(alts, " or ") + ")"
		}
		if t.Negate {
			expr = "not " + expr
		}
		if class == flowKey {
			flow = append(flow, expr)
		} else {
			dev = append(dev, expr)
		}
	}
	out := &SQL{Args: c.args}
	if len(dev) > 0 {
		out.Device = "(" + strings.Join(dev, " and ") + ")"
	}
	if len(flow) > 0 {
		out.Flow = "(" + strings.Join(flow, " and ") + ")"
	}
	return out, nil
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// text compiles a case-insensitive match of expr against v.
func (c *compiler) text(expr string, v Value) string {
	val := strings.ToLower(v.Text)
	if !v.Prefix && !v.Suffix {
		return "lower(" + expr + ") = " + c.arg(val)
	}
	pat := likeEscape(val)
	if v.Prefix {
		pat += "%"
	}
	if v.Suffix {
		pat = "%" + pat
	}
	return "lower(" + expr + ") like " + c.arg(pat)
}

func enumName(prefix string, values map[string]int32, text string) (string, bool) {
	name := strings.ToLower(strings.TrimSpace(text))
	n, ok := values[prefix+strings.ToUpper(name)]
	return name, ok && n != 0
}

func parseBool(v Value) (bool, error) {
	switch strings.ToLower(v.Text) {
	case "true", "yes", "1":
		return true, nil
	case "false", "no", "0":
		return false, nil
	}
	return false, errAt(v.Pos, "expected true or false, got %q", v.Text)
}

func noWildcard(key string, v Value) error {
	if v.Prefix || v.Suffix {
		return errAt(v.Pos, "wildcards are not supported for %q", key)
	}
	return nil
}

const identExists = "exists (select 1 from identifiers i where i.device_id = d.id and "

func (c *compiler) value(key string, v Value) (string, error) {
	switch key {
	case "":
		return c.freeText(v), nil
	case "zone":
		in := "d.zone_id in (select z.id from zones z where z.site_id = d.site_id and (" +
			c.text("z.name", v) + " or z.kind = " + c.arg(strings.ToLower(v.Text)) + "))"
		if IsNoZone(v) {
			return "(d.zone_id is null or " + in + ")", nil
		}
		return in, nil
	case "kind":
		if v.Prefix || v.Suffix {
			return c.text("d.kind", v), nil
		}
		name, ok := enumName("DEVICE_KIND_", scanitv1.DeviceKind_value, v.Text)
		if !ok {
			return "", errAt(v.Pos, "unknown device kind %q", v.Text)
		}
		return "d.kind = " + c.arg(name), nil
	case "vendor", "model", "os":
		return c.text("d."+key, v), nil
	case "ip":
		if v.Suffix {
			return "", errAt(v.Pos, "suffix match is not supported for \"ip\"")
		}
		if v.Prefix {
			return identExists + "i.kind = 'ip' and i.value like " +
				c.arg(likeEscape(strings.ToLower(v.Text))+"%") + ")", nil
		}
		var canon string
		if p, err := ident.ParseCIDR(v.Text); err == nil {
			canon = p.String()
		} else if a, err := netip.ParseAddr(v.Text); err == nil {
			canon = a.Unmap().WithZone("").String()
		} else {
			return "", errAt(v.Pos, "invalid IP address or CIDR %q", v.Text)
		}
		return identExists + "i.kind = 'ip' and case when i.kind = 'ip' then i.value::inet end <<= " + c.arg(canon) + "::inet)", nil
	case "mac":
		if v.Suffix {
			return "", errAt(v.Pos, "suffix match is not supported for \"mac\"")
		}
		if v.Prefix {
			p := strings.ToLower(strings.ReplaceAll(v.Text, "-", ":"))
			return identExists + "i.kind = 'mac' and i.value like " + c.arg(likeEscape(p)+"%") + ")", nil
		}
		mac, err := ident.CanonicalMAC(v.Text)
		if err != nil {
			return "", errAt(v.Pos, "invalid MAC address %q", v.Text)
		}
		return identExists + "i.kind = 'mac' and i.value = " + c.arg(mac) + ")", nil
	case "name":
		// identifier values are stored lower-case already
		return "(" + c.text("d.display_name", v) + " or " + identExists +
			"i.kind in ('hostname','fqdn') and " + c.text("i.value", v) + "))", nil
	case "source":
		if err := noWildcard(key, v); err != nil {
			return "", err
		}
		name, ok := enumName("SOURCE_", scanitv1.Source_value, v.Text)
		if !ok {
			return "", errAt(v.Pos, "unknown source %q", v.Text)
		}
		return c.arg(name) + " = any(d.sources)", nil
	case "provisional":
		b, err := parseBool(v)
		if err != nil {
			return "", err
		}
		return "d.provisional = " + c.arg(b), nil
	case "seen":
		return c.seen(v, "d.last_seen")
	case "new":
		if c.scope == ScopeDevices {
			return c.seen(v, "d.first_seen")
		}
		return c.seen(v, "c.first_seen")
	case "device":
		id, err := uuid.Parse(v.Text)
		if err != nil || v.Prefix || v.Suffix {
			return "", errAt(v.Pos, "device must be a device id (UUID), got %q", v.Text)
		}
		p := c.arg(id.String())
		if c.scope == ScopeDevices {
			return "d.id = " + p, nil
		}
		// Two index lookups (source, destination) and null-safe under negation.
		return "c.id in (select x.id from conversations x where x.src_device = " + p +
			" union all select x.id from conversations x where x.dst_device = " + p + ")", nil
	case "endpoint":
		id, err := uuid.Parse(v.Text)
		if err != nil || v.Prefix || v.Suffix {
			return "", errAt(v.Pos, "endpoint must be an external endpoint id (UUID), got %q", v.Text)
		}
		return "c.dst_external = " + c.arg(id.String()) + "::uuid", nil
	case "speaks":
		if err := noWildcard(key, v); err != nil {
			return "", err
		}
		name := strings.ToLower(v.Text)
		if len(name) > 32 || !isProtoName(name) {
			return "", errAt(v.Pos, "invalid protocol name %q", v.Text)
		}
		p := c.arg(name)
		// The passive sensor names its per-protocol attributes after a short
		// form of some protocols (enip.* for ethernet-ip).
		prefix := name
		if short, ok := attrPrefix[name]; ok {
			prefix = short
		}
		pfx := c.arg(likeEscape(prefix) + ".%")
		// Index lookups by either end of a conversation, the protocols the
		// passive sensor saw the device speak (ot.protocols is normalised to
		// a sorted, comma separated, lower-case list on ingest), or an
		// attribute of that protocol (modbus.unit_ids, enip.product_code...).
		return "(exists (select 1 from conversations x where x.src_device = d.id and x.app_proto = " + p + ")" +
			" or exists (select 1 from conversations x where x.dst_device = d.id and x.app_proto = " + p + ")" +
			" or exists (select 1 from attributes a where a.device_id = d.id and (a.key = 'ot.protocols'" +
			" and " + p + " = any(string_to_array(a.value, ',')) or a.key like " + pfx + ")))", nil
	case "process":
		// Either end's process (host agent data), compared case-insensitively.
		expr := "exists (select 1 from unnest(c.src_processes || c.dst_processes) as pr(v) where " + c.text("pr.v", v) + ")"
		if c.viewer {
			// process names of a person's machine are withheld from viewers:
			// their conversations never match (nor reveal a match)
			expr = "(" + expr + " and not exists (select 1 from devices pd where pd.id in (c.src_device, c.dst_device)" +
				" and pd.kind in ('workstation', 'mobile')))"
		}
		return expr, nil
	case "software":
		// installed software by product, or "vendor product"
		return "exists (select 1 from software s where s.device_id = d.id and (" + c.text("s.product", v) + " or " +
			c.text("s.vendor || ' ' || s.product", v) + "))", nil
	case "tool":
		return c.text("c.remote_access_tool", v), nil
	case "account":
		return c.text("c.remote_access_account", v), nil
	case "proto":
		if err := noWildcard(key, v); err != nil {
			return "", err
		}
		p := c.arg(strings.ToLower(v.Text))
		return "(c.transport = " + p + " or c.app_proto = " + p + ")", nil
	case "port":
		return c.port(v)
	case "class":
		name := strings.ToLower(v.Text)
		if name != "internal" && name != "internet" && name != "third_party" {
			return "", errAt(v.Pos, "unknown class %q (internal, internet, third_party)", v.Text)
		}
		return "c.flow_class = " + c.arg(name), nil
	case "external":
		b, err := parseBool(v)
		if err != nil {
			return "", err
		}
		if b {
			return "c.dst_external is not null", nil
		}
		return "c.dst_external is null", nil
	case "country":
		if len(v.Text) != 2 || v.Prefix || v.Suffix {
			return "", errAt(v.Pos, "country must be a two-letter ISO code, got %q", v.Text)
		}
		return "exists (select 1 from external_endpoints e where e.id = c.dst_external and upper(e.country) = " +
			c.arg(strings.ToUpper(v.Text)) + ")", nil
	case "asn":
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(v.Text), "as"), 10, 32)
		if err != nil || v.Prefix || v.Suffix {
			return "", errAt(v.Pos, "invalid AS number %q", v.Text)
		}
		return "exists (select 1 from external_endpoints e where e.id = c.dst_external and e.asn = " +
			c.arg(int64(n)) + ")", nil
	case "domain":
		return "(exists (select 1 from unnest(c.dst_domains) as dd(v) where " + c.text("dd.v", v) +
			") or exists (select 1 from external_endpoints e where e.id = c.dst_external and " +
			c.text("e.domain", v) + "))", nil
	}
	return "", errAt(v.Pos, "unknown key %q", key)
}

func (c *compiler) freeText(v Value) string {
	text := strings.ToLower(v.Text)
	contains := "%" + likeEscape(text) + "%"
	prefix := likeEscape(text) + "%"
	if v.Suffix {
		prefix = "%" + prefix
	}
	if !v.Prefix && !v.Suffix {
		// whole words through the full-text index, plus substring on the
		// name and prefix on identifiers
		return "(d.search @@ plainto_tsquery('simple', " + c.arg(text) + ") or lower(d.display_name) like " +
			c.arg(contains) + " or " + identExists + "i.value like " + c.arg(prefix) + "))"
	}
	p := c.arg(prefix)
	return "(lower(d.display_name) like " + p + " or lower(d.vendor) like " + p + " or lower(d.model) like " + p +
		" or " + identExists + "i.value like " + p + "))"
}

// seen compiles a duration term (seen:, new:) against a timestamp column.
func (c *compiler) seen(v Value, column string) (string, error) {
	if v.Prefix || v.Suffix {
		return "", errAt(v.Pos, "wildcards are not supported for durations")
	}
	text := v.Text
	op := byte('<')
	if text[0] == '<' || text[0] == '>' {
		op = text[0]
		text = text[1:]
	}
	if len(text) < 2 {
		return "", errAt(v.Pos, "invalid duration %q (examples: <7d, >12h)", v.Text)
	}
	n, err := strconv.ParseUint(text[:len(text)-1], 10, 32)
	if err != nil || n > 100000 {
		return "", errAt(v.Pos, "invalid duration %q (examples: <7d, >12h)", v.Text)
	}
	var unit time.Duration
	switch text[len(text)-1] {
	case 's':
		unit = time.Second
	case 'm':
		unit = time.Minute
	case 'h':
		unit = time.Hour
	case 'd':
		unit = 24 * time.Hour
	case 'w':
		unit = 7 * 24 * time.Hour
	default:
		return "", errAt(v.Pos, "invalid duration unit in %q (s, m, h, d, w)", v.Text)
	}
	at := c.now.Add(-time.Duration(n) * unit) //nolint:gosec // n is bounded to 100000 above
	if op == '<' {
		return column + " >= " + c.arg(at), nil
	}
	return column + " < " + c.arg(at), nil
}

func (c *compiler) port(v Value) (string, error) {
	if v.Prefix || v.Suffix {
		return "", errAt(v.Pos, "wildcards are not supported for \"port\"")
	}
	lo, hi, isRange := strings.Cut(v.Text, "-")
	a, err := strconv.ParseUint(lo, 10, 16)
	if err != nil {
		return "", errAt(v.Pos, "invalid port %q", v.Text)
	}
	if !isRange {
		return "c.dst_port = " + c.arg(int32(a)), nil //nolint:gosec // parsed as 16 bits
	}
	b, err := strconv.ParseUint(hi, 10, 16)
	if err != nil || b < a {
		return "", errAt(v.Pos, "invalid port range %q", v.Text)
	}
	return "c.dst_port between " + c.arg(int32(a)) + " and " + c.arg(int32(b)), nil //nolint:gosec // 16 bits
}

// Split separates the device terms (and free text) from the flow terms, so
// each part can be compiled for its own statement with its own arguments.
func (q *Query) Split() (device, flow *Query) {
	device, flow = &Query{}, &Query{}
	for _, t := range q.Terms {
		if keys[t.Key] == flowKey {
			flow.Terms = append(flow.Terms, t)
		} else {
			device.Terms = append(device.Terms, t)
		}
	}
	return device, flow
}

// attrPrefix maps a protocol name to the prefix of the per-protocol
// attributes the passive sensor sends for it, where the two differ.
var attrPrefix = map[string]string{"ethernet-ip": "enip"}

// isProtoName accepts protocol names: lower-case letters, digits, '-' and '_'.
func isProtoName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}
