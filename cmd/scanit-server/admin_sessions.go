package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"scanit.local/scanit/internal/server/auth"
	"scanit.local/scanit/internal/server/store"
	"scanit.local/scanit/internal/version"
)

// descriptions are shown by `scanit-server <command> -h` above the flags.
var descriptions = map[string]string{
	"serve": "Run the collector API (mutual TLS) and the user API (session cookie, optional static UI).\n" +
		"Stops gracefully on SIGINT/SIGTERM: requests in flight finish (20 s at most).",
	"migrate":            "Apply the pending database migrations (each logged with its duration), create the\nmonthly partitions and scrub stored evidence the privacy switches no longer allow.",
	"seed-demo":          "Generate a demo site through the ingest path (refuses to replace a site of the same name unless --reset).",
	"healthcheck":        "Exit 0 when the listeners answer and the database is reachable (for container health checks).",
	"admin create-user":  "Create a local account, or update its e-mail, role and password. A changed account loses\nits sessions and known browsers.",
	"admin set-password": "Replace the password of an existing local account (the role is kept). Ends its sessions\nand forgets its known browsers.",
	"admin set-role": "Arguments (before the flags): SUBJECT ROLE.\n\nGive an account a role: approves a single sign-on account waiting for approval\n" +
		"(--oidc-role-source=app) or changes the role of any account, when no admin can sign in. Like\n" +
		"create-user it enables the account again. Ends its sessions and forgets its known browsers;\n" +
		"the last enabled admin cannot be demoted. Audited.",
	"admin list-sessions": "List user sessions (active ones unless --all), most recently used first. The session id\nshown is the first 12 hex digits of the stored hash, enough for revoke-sessions --session.",
	"admin revoke-sessions": "End sessions: every session of --username, one --session (id prefix from list-sessions),\n" +
		"or every session of every user (--everyone). With --username or --everyone the known browsers\nof the accounts are forgotten too, unless --keep-known-devices.",
	"admin create-token":               "Create a one-time collector enrolment token (printed once).",
	"admin zone-policy":                "Show or change the active-scan and privacy policy of a zone; only the flags given change.",
	"admin maintenance-window list":    "List the maintenance windows of a site and whether each zone requires one and has one open.",
	"admin maintenance-window add":     "Add a weekly or one-off maintenance window for active jobs (audited).",
	"admin maintenance-window delete":  "Delete a maintenance window (audited).",
	"admin maintenance-window require": "Set whether active jobs in a zone require an open maintenance window (audited).",
	"admin undo-merge":                 "Undo a recorded device merge.",
	"admin retention list":             "List the retention classes: period, bounds, last run of the retention task and what it removed.",
	"admin retention set":              "Arguments (before the flags): CLASS PERIOD.\n\nChange the retention period of a class, within its bounds (audited). PERIOD is days (400, 400d)\nor weeks (8w). The hourly retention task applies it.",
	"admin purge collector": "Argument (before the flags): the collector id or name.\n\nDelete everything only this collector contributed and derive the facts of the devices it\n" +
		"described again from what remains (docs/operations.md). Dry run unless --yes. The collector\nmust be revoked (or --revoke). Audited.",
	"admin purge device": "Argument (before the flags): the device id.\n\nErase one device with its identifiers, facts, conversations, raw evidence, history and\n" +
		"change events (right to erasure). Dry run unless --yes. Audited.",
	"admin ca status": "List the internal CAs (active, previous during a rotation, retired) with their expiry, and\n" +
		"where each collector stands: certificate from which CA, whether it trusts the active CA.",
	"admin ca rotate": "Create a new internal CA. Planned: the current CA stays trusted and signs the server\n" +
		"certificate until `admin ca finish`; collectors get the new CA and renew onto it by themselves.\n" +
		"With --revoke-old (suspected key compromise): every earlier CA is retired at once and every\n" +
		"collector must enrol again.",
	"admin ca finish": "End a planned rotation: retire the previous CA (key deleted, or archived with\n" +
		"--archive-old-key). Refused while collectors still depend on it, unless --force.",
	"admin zone-summary": "Print the aggregated zone-to-zone flow summary of a site, with timing (diagnostics).",
}

// helpRequested reports whether err is the flag package's -h/-help result.
func helpRequested(err error) bool { return errors.Is(err, flag.ErrHelp) }

// helpOut receives the usage printed for -h, --help and help.
var helpOut io.Writer = os.Stdout

// isHelp reports whether a subcommand argument asks for the usage.
func isHelp(arg string) bool {
	return arg == "-h" || arg == "--help" || arg == "-help" || arg == "help"
}

// showUsage prints a usage text for an explicit help request; main then
// exits 0 without an error message.
func showUsage(text string) error {
	fmt.Fprintln(helpOut, strings.TrimRight(text, "\n"))
	return flag.ErrHelp
}

// parseUUID checks an id given on the command line before it reaches the
// database, so a typo is reported plainly rather than as a SQL error.
func parseUUID(what, s string) (string, error) {
	u, err := uuid.Parse(s)
	if err != nil || len(s) != 36 {
		return "", fmt.Errorf("%s %q is not a valid id (expected a UUID such as 0b5f6c1e-8a43-4d2e-9a77-2f0c9d1e4b6a)", what, s)
	}
	return u.String(), nil
}

func cmdListSessions(ctx context.Context, args []string) error {
	c := newFlags("admin list-sessions")
	username := c.fs.String("username", "", "only the sessions of this local account")
	all := c.fs.Bool("all", false, "include expired and revoked sessions")
	limit := c.fs.Int("limit", 200, "maximum number of sessions listed")
	if err := c.parse(args); err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	rows, err := pool.Query(ctx, `select s.id_hash, u.subject, coalesce(u.role, ''), s.created_at, s.last_used, s.expires_at, s.revoked_at
		from sessions s join users u on u.id = s.user_id
		where ($1 = '' or u.subject = $2) and ($3 or (s.revoked_at is null and s.expires_at > now()))
		order by s.last_used desc limit $4`, *username, auth.Subject(*username), *all, max(*limit, 1))
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SESSION\tUSER\tROLE\tCREATED\tLAST USED\tEXPIRES\tSTATE")
	n := 0
	var id []byte
	var subject, role string
	var created, used, expires time.Time
	var revoked *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &subject, &role, &created, &used, &expires, &revoked}, func() error {
		state := "active"
		switch {
		case revoked != nil:
			state = "revoked " + revoked.Local().Format(time.DateTime)
		case expires.Before(time.Now()):
			state = "expired"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", hex.EncodeToString(id)[:12], subject, role,
			created.Local().Format(time.DateTime), used.Local().Format(time.DateTime), expires.Local().Format(time.DateTime), state)
		n++
		return nil
	}); err != nil {
		return err
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Printf("%d session(s)\n", n)
	return nil
}

func cmdRevokeSessions(ctx context.Context, args []string) error {
	c := newFlags("admin revoke-sessions")
	username := c.fs.String("username", "", "end every session of this local account")
	session := c.fs.String("session", "", "end one session: an id prefix from list-sessions (at least 8 hex digits)")
	everyone := c.fs.Bool("everyone", false, "end every session of every user")
	keep := c.fs.Bool("keep-known-devices", false, "do not forget the known browsers of the accounts concerned")
	if err := c.parse(args); err != nil {
		return err
	}
	given := 0
	for _, b := range []bool{*username != "", *session != "", *everyone} {
		if b {
			given++
		}
	}
	if given != 1 {
		return errors.New("give exactly one of --username, --session or --everyone")
	}
	prefix := strings.ToLower(*session)
	if *session != "" {
		if _, err := hex.DecodeString(prefix + strings.Repeat("0", len(prefix)%2)); err != nil || len(prefix) < 8 || len(prefix) > 64 {
			return errors.New("--session must be 8 to 64 hex digits from list-sessions")
		}
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		subject := ""
		if *username != "" {
			subject = auth.Subject(*username)
		}
		var users []string
		var revoked int64
		rows, err := tx.Query(ctx, `with s as (
				update sessions s set revoked_at = now() from users u
				where u.id = s.user_id and s.revoked_at is null and s.expires_at > now()
					and ($1 or ($2 <> '' and u.subject = $2) or ($3 <> '' and encode(s.id_hash, 'hex') like $3 || '%'))
				returning s.user_id)
			select user_id::text, count(*) from s group by 1`, *everyone, subject, prefix)
		if err != nil {
			return err
		}
		var uid string
		var n int64
		if _, err := pgx.ForEachRow(rows, []any{&uid, &n}, func() error {
			users = append(users, uid)
			revoked += n
			return nil
		}); err != nil {
			return err
		}
		if *session != "" && revoked > 1 {
			return fmt.Errorf("the prefix %s matches %d sessions: give more digits", prefix, revoked)
		}
		if *username != "" && len(users) == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, "select exists (select 1 from users where subject = $1)", auth.Subject(*username)).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return fmt.Errorf("no account %s", auth.Subject(*username))
			}
			if err := tx.QueryRow(ctx, "select array_agg(id::text) from users where subject = $1", auth.Subject(*username)).Scan(&users); err != nil {
				return err
			}
		}
		forgotten := int64(0)
		if !*keep && len(users) > 0 && *session == "" { // one session: the browser stays known
			tag, err := tx.Exec(ctx, "delete from known_devices where user_id = any($1::uuid[])", users)
			if err != nil {
				return err
			}
			forgotten = tag.RowsAffected()
		}
		if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'revoke-sessions', $1, $2)`,
			map[bool]string{true: "*", false: subject + prefix}[*everyone],
			map[string]any{"sessions": revoked, "known_devices": forgotten}); err != nil {
			return err
		}
		fmt.Printf("%d session(s) ended, %d known browser(s) forgotten\n", revoked, forgotten)
		return nil
	})
}

func cmdSetPassword(ctx context.Context, args []string) error {
	c := newFlags("admin set-password")
	username := c.fs.String("username", "", "local account name")
	passwordFile := c.fs.String("password-file", "", "file containing the new password (otherwise SCANIT_PASSWORD or standard input)")
	if err := c.parse(args); err != nil {
		return err
	}
	if *username == "" {
		return errors.New("--username is required")
	}
	password, err := readSecret(*passwordFile, "SCANIT_PASSWORD", fmt.Sprintf("New password for %s (min %d characters, input is echoed): ", *username, auth.MinPasswordLength))
	if err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := auth.SetPassword(ctx, pool, *username, password, "cli"); err != nil {
		if errors.Is(err, auth.ErrNoSuchUser) {
			return fmt.Errorf("no local account %s (create it with admin create-user)", auth.Subject(*username))
		}
		return err
	}
	fmt.Printf("password of %s replaced; its sessions are ended and its known browsers forgotten\n", auth.Subject(*username))
	return nil
}

// printVersion prints the version and what the Go toolchain recorded about
// the build.
func printVersion() {
	fmt.Printf("scanit-server %s\n", version.Version)
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	fmt.Printf("  go          %s\n", info.GoVersion)
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	for _, k := range []string{"GOOS", "GOARCH", "CGO_ENABLED", "vcs.revision", "vcs.time", "vcs.modified", "-trimpath"} {
		if v, ok := settings[k]; ok {
			fmt.Printf("  %-11s %s\n", strings.TrimPrefix(k, "vcs."), v)
		}
	}
}

// validModes lists the collector modes a token can grant.
const validModes = "netgear, flow, scan, sensor, agent, import"
