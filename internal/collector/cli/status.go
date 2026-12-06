package cli

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/agent"
	"scanit.local/scanit/internal/collector/health"
	"scanit.local/scanit/internal/collector/identity"
	"scanit.local/scanit/internal/collector/policy"
	"scanit.local/scanit/internal/collector/sensor"
	"scanit.local/scanit/internal/collector/spool"
)

// Files written by `run` for `status` and `policy check`.
const (
	lastPolicyFile = "last-policy.json"
	statusFile     = "status.json"
	maxStateFile   = 1 << 20
)

type lastPolicy struct {
	ReceivedAt time.Time       `json:"received_at"`
	Policy     json.RawMessage `json:"policy"` // protojson of scanit.v1.Policy
}

type statusSnapshot struct {
	UpdatedAt    time.Time         `json:"updated_at"`
	Components   []json.RawMessage `json:"components"` // protojson of ComponentStatus
	LastPushOK   time.Time         `json:"last_push_ok"`
	SpoolBatches int               `json:"spool_batches"`
	SpoolBytes   int64             `json:"spool_bytes"`
	PID          int               `json:"pid"`
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readJSON(path string, v any) error {
	f, err := os.Open(path) //nolint:gosec // G304: the collector's own state file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxStateFile))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// saveServerPolicy records the policy of the last poll.
func saveServerPolicy(stateDir string, p *scanitv1.Policy) error {
	raw, err := protojson.Marshal(p)
	if err != nil {
		return err
	}
	return writeJSON(filepath.Join(stateDir, lastPolicyFile), lastPolicy{ReceivedAt: time.Now().UTC(), Policy: raw})
}

func loadServerPolicy(stateDir string) (*scanitv1.Policy, time.Time, error) {
	var lp lastPolicy
	if err := readJSON(filepath.Join(stateDir, lastPolicyFile), &lp); err != nil {
		return nil, time.Time{}, err
	}
	p := &scanitv1.Policy{}
	if err := protojson.Unmarshal(lp.Policy, p); err != nil {
		return nil, time.Time{}, err
	}
	return p, lp.ReceivedAt, nil
}

// saveStatus records the running collector's state.
func saveStatus(stateDir string, comps *health.Set, pusher *agent.Pusher, sp *spool.Spool) error {
	s := statusSnapshot{UpdatedAt: time.Now().UTC(), LastPushOK: pusher.LastSuccess(), SpoolBatches: sp.Len(), SpoolBytes: sp.Size(), PID: os.Getpid()}
	for _, c := range comps.Statuses() {
		raw, err := protojson.Marshal(c)
		if err == nil {
			s.Components = append(s.Components, raw)
		}
	}
	return writeJSON(filepath.Join(stateDir, statusFile), s)
}

// dirSize sums the regular files of a directory without opening it as a
// spool (status must not create or lock anything).
func dirSize(dir string) (int, int64) {
	des, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0
	}
	n, total := 0, int64(0)
	for _, de := range des {
		if fi, err := de.Info(); err == nil && fi.Mode().IsRegular() && strings.HasSuffix(de.Name(), ".batch") {
			n++
			total += fi.Size()
		}
	}
	return n, total
}

func when(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return fmt.Sprintf("%s (%s ago)", t.Local().Format(time.RFC3339), time.Since(t).Round(time.Second))
}

func (c *commands) runStatus(ctx context.Context, env Env) error {
	s := &c.status
	stateDir, err := s.resolveStateDir()
	if err != nil {
		return err
	}
	w := env.Stdout
	id, err := identity.Load(stateDir)
	if err != nil {
		return fmt.Errorf("not enrolled (state directory %s): %w", stateDir, err)
	}
	_, _ = fmt.Fprintf(w, "state directory:  %s\ncollector:        %s (id %s)\nserver:           %s\nsite / zone:      %q / %q\nenrolled modes:   %s\n",
		stateDir, id.State.Name, id.State.CollectorID, id.State.Server, id.State.Site, id.State.Zone, strings.Join(id.State.Modes, ","))
	if exp, err := id.CertificateExpiry(); err == nil {
		state := "valid"
		switch left := time.Until(exp); {
		case left < 0:
			state = "EXPIRED: enrol again"
		case id.RenewDue(time.Now()):
			state = "renewal due (the running collector renews it)"
		}
		_, _ = fmt.Fprintf(w, "certificate:      expires %s, %s\n", exp.Local().Format(time.RFC3339), state)
	}

	var local *policy.Local
	if s.policyPath != "" {
		if local, err = policy.LoadLocal(s.policyPath); err != nil {
			return err
		}
	}
	server, received, perr := loadServerPolicy(stateDir)
	_, _ = fmt.Fprintln(w, "\neffective policy (last server policy combined with the local file):")
	if perr != nil {
		_, _ = fmt.Fprintln(w, "  no server policy received yet: active jobs are refused until the first poll")
	} else {
		_, _ = fmt.Fprintf(w, "  server policy received: %s\n", when(received))
	}
	if local == nil {
		_, _ = fmt.Fprintln(w, "  local policy file: none given (--policy): every active job is refused")
	}
	printEffective(w, policy.Combine(server, local), server)

	var st statusSnapshot
	_, _ = fmt.Fprintln(w, "\nrunning collector:")
	if err := readJSON(filepath.Join(stateDir, statusFile), &st); err != nil {
		_, _ = fmt.Fprintln(w, "  no status recorded (has `run` been started with this state directory?)")
	} else {
		_, _ = fmt.Fprintf(w, "  status updated:   %s (pid %d)\n  last push OK:     %s\n", when(st.UpdatedAt), st.PID, when(st.LastPushOK))
		if time.Since(st.UpdatedAt) > 2*time.Minute {
			_, _ = fmt.Fprintln(w, "  (the status is old: the collector may not be running)")
		}
		for _, raw := range st.Components {
			var cs scanitv1.ComponentStatus
			if protojson.Unmarshal(raw, &cs) != nil {
				continue
			}
			h := "healthy"
			if !cs.GetHealthy() {
				h = "UNHEALTHY"
			}
			_, _ = fmt.Fprintf(w, "  %-12s %s since %s, %d observations: %s\n", cs.GetName(), h, when(cs.GetSince().AsTime()), cs.GetObservations(), cs.GetDetail())
		}
	}
	n, size := dirSize(filepath.Join(stateDir, "spool"))
	_, _ = fmt.Fprintf(w, "  spool:            %d batch(es), %d bytes waiting\n", n, size)
	in, isize := dirSize(filepath.Join(stateDir, "import-spool"))
	if in > 0 {
		_, _ = fmt.Fprintf(w, "  import spool:     %d batch(es), %d bytes waiting (scanit-collector import --replay)\n", in, isize)
	}
	if _, err := os.Stat(filepath.Join(stateDir, runningMarker)); err == nil {
		_, _ = fmt.Fprintln(w, "  a run is in progress, or the last one did not stop cleanly")
	}

	if s.online {
		_, _ = fmt.Fprintln(w, "\nserver reachability (TLS handshake with the collector certificate, no request sent):")
		if err := checkOnline(ctx, id, s.server); err != nil {
			_, _ = fmt.Fprintf(w, "  FAILED: %v\n", err)
			return errors.New("server not reachable")
		}
		_, _ = fmt.Fprintln(w, "  OK: the server certificate verified and the client certificate was offered")
	}
	return nil
}

// checkOnline completes a TLS handshake with the collector API, verifying
// the server as every call does. It sends no RPC: PollJobs would hand out
// jobs that this command would then drop.
func checkOnline(ctx context.Context, id *identity.Identity, override string) error {
	server := firstNonEmpty(override, id.State.Server)
	u, err := url.Parse(server)
	if err != nil || u.Host == "" {
		return fmt.Errorf("server URL %q is not usable", server)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	_, hc, err := id.Client(identity.ClientOptions{Server: override})
	if err != nil {
		return err
	}
	tr, ok := hc.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		return errors.New("no TLS configuration")
	}
	cfg := tr.TLSClientConfig.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = u.Hostname()
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: cfg}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return err
	}
	return conn.Close()
}

func printEffective(w io.Writer, e *policy.Effective, server *scanitv1.Policy) {
	_, _ = fmt.Fprintf(w, "  passive only:      %v\n", e.PassiveOnly)
	_, _ = fmt.Fprintf(w, "  allowed CIDRs:     server %s, local %s\n", list(server.GetAllowedCidrs()), e.LocalAllowed())
	_, _ = fmt.Fprintf(w, "  denied CIDRs:      %s\n", e.DeniedString())
	_, _ = fmt.Fprintf(w, "  packet rate:       %d per second at most\n", e.MaxRate)
	_, _ = fmt.Fprintf(w, "  nmap timing:       T%d at most\n", e.MaxTiming)
	_, _ = fmt.Fprintf(w, "  max addresses/job: %d\n", e.MaxTargetAddresses)
	_, _ = fmt.Fprintf(w, "  -sV / -O:          %v / %v\n", e.AllowServiceDetection, e.AllowOSDetection)
	_, _ = fmt.Fprintf(w, "  maint. windows:    %s\n", e.WindowsString())
	_, _ = fmt.Fprintf(w, "  privacy switches:  user names %v, process args %v, SNMP contact %v (server half), domains %v (server half), access accounts %v (server half)\n",
		e.CollectUsernames, e.CollectProcessArgs, e.CollectSNMPContact, e.CollectDomains, e.CollectAccessAccounts)
}

func list(s []string) string {
	if len(s) == 0 {
		return "(none)"
	}
	return strings.Join(s, ",")
}

func (c *commands) runPolicyCheck(env Env) error {
	p := &c.pcheck
	if p.policyPath == "" {
		return errors.New("--policy is required: the local safety policy file to check")
	}
	if len(splitCSV(p.target)) == 0 {
		return errors.New("--target is required: an address, CIDR or range")
	}
	local, err := policy.LoadLocal(p.policyPath)
	if err != nil {
		return err
	}
	w := env.Stdout
	targets := splitCSV(p.target)
	ok := true
	check := func(title string, e *policy.Effective) {
		d := e.CheckActive(targets, e.MaxTargetAddresses)
		if d.Allowed {
			parts := make([]string, 0, len(d.Targets))
			for _, t := range d.Targets {
				parts = append(parts, t.String())
			}
			_, _ = fmt.Fprintf(w, "%s: ALLOWED for %s, at most %d packets per second, nmap timing T%d at most, -sV %v, -O %v\n",
				title, strings.Join(parts, ","), e.MaxRate, e.MaxTiming, e.AllowServiceDetection, e.AllowOSDetection)
		} else {
			ok = false
			_, _ = fmt.Fprintf(w, "%s: REFUSED: %s\n", title, d.Reason)
		}
	}
	check("offline (bundle, local file only)", policy.Offline(local))
	if stateDir, err := p.resolveStateDir(); err == nil {
		if server, received, err := loadServerPolicy(stateDir); err == nil {
			check(fmt.Sprintf("online (with the server policy received %s)", received.Local().Format(time.RFC3339)), policy.Combine(server, local))
		} else {
			_, _ = fmt.Fprintln(w, "online: no server policy recorded in the state directory; a server job would also need the zone's allowed CIDRs and a zone that is not passive-only")
		}
	}
	if !ok {
		return errors.New("an active job against this target would be refused")
	}
	return nil
}

// runningMarker exists while `run` runs; finding it at start means the
// previous run was killed (or the host lost power).
const runningMarker = "running"

// markRunning warns loudly about an unclean previous stop, then creates the
// marker. The returned function removes it on a clean stop.
func markRunning(stateDir string, warn func(msg string, args ...any)) (func(), error) {
	path := filepath.Join(stateDir, runningMarker)
	if raw, err := os.ReadFile(path); err == nil { //nolint:gosec // G304: the collector's own state file
		warn("the previous run did not stop cleanly (killed or power lost): flow and sensor conversations of its last few open minutes were never sent and are lost; "+
			"batches it had queued are in the spool and are delivered now; a followed Zeek log resumes from its last confirmed position, so up to a few minutes of sensor data may be counted twice",
			"previous_run", strings.TrimSpace(string(raw)))
	}
	if err := os.WriteFile(path, []byte(fmt.Sprintf("pid %d started %s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))), 0o600); err != nil {
		return nil, fmt.Errorf("the state directory %s is not writable: %w", stateDir, err)
	}
	return func() { _ = os.Remove(path) }, nil
}

func (c *commands) runPrintPolicy(env Env) error {
	p := &c.pprint
	o := sensor.PolicyOptions{Domains: p.domains, MACs: p.macs}
	for _, l := range splitCSV(p.load) {
		v, err := sensor.ValidateLoad(l)
		if err != nil {
			return fmt.Errorf("--zeek-load: %w", err)
		}
		o.ExtraLoads = append(o.ExtraLoads, v)
	}
	text, err := sensor.Policy(o)
	if err != nil {
		return err
	}
	if p.out == "" {
		_, err = io.WriteString(env.Stdout, text)
		return err
	}
	return os.WriteFile(p.out, []byte(text), 0o644) //nolint:gosec // G306: a script Zeek (another account) must read
}
