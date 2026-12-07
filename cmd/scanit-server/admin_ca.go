package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/internal/server/api"
	"scanit.local/scanit/internal/server/pki"
)

const caUsage = `usage:
  scanit-server admin ca status  [--data-dir DIR]
  scanit-server admin ca rotate  [--data-dir DIR] [--archive-old-key]               planned: both CAs trusted until finish
  scanit-server admin ca rotate  --revoke-old [--data-dir DIR] [--archive-old-key]  emergency: old CAs retired at once
  scanit-server admin ca finish  [--data-dir DIR] [--archive-old-key] [--force]
See docs/operations.md#rotating-the-internal-ca`

// cmdCA rotates the internal CA. The files change under an exclusive lock
// on the data directory; a running server reloads them within seconds.
func cmdCA(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(caUsage)
	}
	if isHelp(args[0]) {
		return showUsage(caUsage)
	}
	switch args[0] {
	case "status":
		return cmdCAStatus(ctx, args[1:])
	case "rotate":
		return cmdCARotate(ctx, args[1:])
	case "finish":
		return cmdCAFinish(ctx, args[1:])
	}
	return fmt.Errorf("unknown ca subcommand %q\n%s", args[0], caUsage)
}

func caFlags(name string) (*common, *string) {
	c := newFlags(name)
	return c, c.fs.String("data-dir", "./data", "the server's data directory (holds the internal CA)")
}

func cmdCAStatus(ctx context.Context, args []string) error {
	c, dataDir := caFlags("admin ca status")
	if err := c.parse(args); err != nil {
		return err
	}
	cas, err := pki.OpenAuthority(*dataDir, false)
	if err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	return printCAStatus(ctx, os.Stdout, pool, cas.Current(), *dataDir)
}

func printCAStatus(ctx context.Context, out io.Writer, pool *pgxpool.Pool, set *pki.Set, dataDir string) error {
	now := time.Now()
	tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CA\tSHA-256\tSUBJECT\tNOT AFTER\tDAYS LEFT\tKEY")
	for _, s := range set.Describe(dataDir) {
		left := int(s.NotAfter.Sub(now).Hours() / 24)
		warn := ""
		if s.Role != "retired" && s.NotAfter.Sub(now) < api.ExpiryWarning {
			warn = " EXPIRES SOON"
		}
		key := s.KeyFile
		if key == "" {
			key = "deleted"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d%s\t%s\n", s.Role, s.Fingerprint, s.Subject, s.NotAfter.Local().Format(time.DateOnly), left, warn, key)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(out, "\nServer CA (signs the server certificate; the --ca-fingerprint for enrolment): %s\n", set.ServerSigner().FingerprintHex())
	if set.Previous == nil {
		fmt.Fprintln(out, "No rotation in progress.")
	} else {
		fmt.Fprintln(out, "Rotation in progress: client certificates of both CAs are accepted, renewals come from the active CA.")
	}
	list, err := api.CollectorsCA(ctx, pool, set)
	if err != nil {
		return err
	}
	fmt.Fprintln(out)
	tw = tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "COLLECTOR\tSITE\tID\tLAST SEEN\tVERSION\tCERTIFICATE FROM\tTRUSTS ACTIVE CA\tCERT EXPIRES\tSTATE")
	blocking := 0
	for _, col := range list {
		state := "moved"
		switch {
		case col.Moved():
		case col.Blocks(now) && col.CertNotAfter == nil:
			state, blocking = "pending, certificate expiry unknown", blocking+1
		case col.Blocks(now):
			state, blocking = "pending", blocking+1
		default:
			state = "pending, certificate expired"
		}
		expires := "unknown"
		if col.CertNotAfter != nil {
			expires = when(col.CertNotAfter)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", col.Name, col.Site, col.ID, when(col.LastSeen), dash(col.Version),
			caRole(set, col.CertCA), trustText(col), expires, state)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if set.Previous != nil {
		if blocking == 0 {
			fmt.Fprintln(out, "\nEvery collector has moved: `admin ca finish` can retire the previous CA.")
		} else {
			fmt.Fprintf(out, "\n%d collector(s) still depend on the previous CA; `admin ca finish` refuses until they moved (or --force).\n", blocking)
		}
	}
	return nil
}

func caRole(set *pki.Set, fp []byte) string {
	if len(fp) == 0 {
		return "unknown (not polled since upgrade)"
	}
	h := hex.EncodeToString(fp)
	switch {
	case h == set.Active.FingerprintHex():
		return "active CA"
	case set.Previous != nil && h == set.Previous.FingerprintHex():
		return "previous CA"
	}
	return "retired CA " + h[:16]
}

func trustText(c api.CollectorCA) string {
	switch {
	case c.TrustsActive:
		return "yes"
	case !c.ReportsTrust:
		return "unknown (collector too old: upgrade it)"
	}
	return "not yet"
}

func when(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Local().Format(time.DateTime)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func cmdCARotate(ctx context.Context, args []string) error {
	c, dataDir := caFlags("admin ca rotate")
	emergency := c.fs.Bool("revoke-old", false, "EMERGENCY (suspected key compromise): stop trusting every existing CA at once; every collector must enrol again")
	archive := c.fs.Bool("archive-old-key", false, "with --revoke-old: keep the retired keys in ca-retired/ (0600) instead of deleting them")
	if err := c.parse(args); err != nil {
		return err
	}
	if *archive && !*emergency {
		return errors.New("--archive-old-key applies to keys retired now (--revoke-old) or at `admin ca finish`")
	}
	before, err := pki.OpenAuthority(*dataDir, false)
	if err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	old := before.Current()
	set, err := pki.Rotate(*dataDir, pki.RotateOptions{Emergency: *emergency, Archive: *archive})
	if err != nil {
		return err
	}
	action, detail := "ca.rotate", map[string]any{"active_ca_sha256": set.Active.FingerprintHex(), "replaced_ca_sha256": old.Active.FingerprintHex()}
	if *emergency {
		action, detail["archived_keys"] = "ca.rotate.emergency", *archive
		if old.Previous != nil {
			detail["also_retired_ca_sha256"] = old.Previous.FingerprintHex()
		}
	}
	if err := audit(ctx, pool, action, set.Active.FingerprintHex(), detail); err != nil {
		return fmt.Errorf("the CA was rotated but the audit record failed: %w", err)
	}
	fmt.Printf("New active CA: %s (%s, valid until %s)\n", set.Active.FingerprintHex(), set.Active.Certificate().Subject.CommonName,
		set.Active.NotAfter().Local().Format(time.DateOnly))
	if *emergency {
		fmt.Printf(`Every earlier CA is retired: their certificates are refused as soon as the server reloads (within 10 s).
Keys of the retired CAs: %s.
Next steps (docs/operations.md#emergency-rotation):
  1. check the server log for "internal CA set reloaded";
  2. for each collector: admin create-token, then on the collector
       scanit-collector enroll --force --token-file <file> --ca-fingerprint %s ...
  3. revoke the old collector rows in the Admin page or leave them to expire;
  4. browsers that trust the internal CA for the user API need the new ca.crt.
`, keyFate(*archive), set.Active.FingerprintHex())
		return nil
	}
	fmt.Printf(`Rotation started. The previous CA %s stays trusted and keeps signing the server certificate.
Collectors receive the new CA at their next poll and renew onto it within minutes.
Follow progress with `+"`admin ca status`"+`, then run `+"`admin ca finish`"+`.
Enrolment tokens created now still pin the previous CA: %s
`, old.Active.FingerprintHex(), set.ServerSigner().FingerprintHex())
	return nil
}

func keyFate(archive bool) string {
	if archive {
		return "archived in ca-retired/ (0600): move them offline"
	}
	return "deleted"
}

func cmdCAFinish(ctx context.Context, args []string) error {
	c, dataDir := caFlags("admin ca finish")
	force := c.fs.Bool("force", false, "finish although collectors still depend on the previous CA (they must enrol again)")
	archive := c.fs.Bool("archive-old-key", false, "keep the previous CA's key in ca-retired/ (0600) instead of deleting it")
	if err := c.parse(args); err != nil {
		return err
	}
	cas, err := pki.OpenAuthority(*dataDir, false)
	if err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	cur := cas.Current()
	if cur.Previous == nil {
		return errors.New("no CA rotation is in progress")
	}
	list, err := api.CollectorsCA(ctx, pool, cur)
	if err != nil {
		return err
	}
	var blocking []string
	for _, col := range list {
		if col.Blocks(time.Now()) {
			blocking = append(blocking, col.Name+" in "+col.Site+" ("+col.ID+")")
		}
	}
	if len(blocking) > 0 && !*force {
		return fmt.Errorf("%d collector(s) still depend on the previous CA and would be cut off: %s\n"+
			"wait for them to poll (`admin ca status`), revoke them, or finish with --force and enrol them again",
			len(blocking), strings.Join(blocking, ", "))
	}
	retired := cur.Previous.FingerprintHex()
	set, err := pki.Finish(*dataDir, *archive)
	if err != nil {
		return err
	}
	if err := audit(ctx, pool, "ca.finish", retired, map[string]any{
		"active_ca_sha256": set.Active.FingerprintHex(), "archived_key": *archive, "forced_past": blocking,
	}); err != nil {
		return fmt.Errorf("the rotation was finished but the audit record failed: %w", err)
	}
	fmt.Printf(`Previous CA %s retired (key %s). The server re-issues its certificate from %s
within 10 s; collectors drop the old CA at their next poll. Enrolment now pins %s.
Browsers that trust the internal CA for the user API need the new ca.crt.
`, retired, keyFate(*archive), set.Active.FingerprintHex(), set.Active.FingerprintHex())
	return nil
}

func audit(ctx context.Context, pool *pgxpool.Pool, action, target string, detail map[string]any) error {
	_, err := pool.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', $1, $2, $3)`, action, target, detail)
	return err
}
