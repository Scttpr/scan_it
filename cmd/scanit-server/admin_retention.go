package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/internal/server/purge"
	"scanit.local/scanit/internal/server/store"
	"scanit.local/scanit/internal/server/tasks"
)

const retentionUsage = `usage:
  scanit-server admin retention list
  scanit-server admin retention set CLASS PERIOD   (PERIOD in days: 400, 400d, or weeks: 8w)`

const purgeUsage = `usage:
  scanit-server admin purge collector ID|NAME [--site S] [--revoke] [--yes]
  scanit-server admin purge device ID [--yes]
Without --yes nothing is deleted: the counts of what would go are printed (dry run)`

// positional splits the leading arguments that are not flags from the rest.
func positional(args []string) (pos, rest []string) {
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos, args = append(pos, args[0]), args[1:]
	}
	return pos, args
}

// cmdRetention lists the retention classes or changes one (audited, actor
// "cli").
func cmdRetention(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(retentionUsage)
	}
	if isHelp(args[0]) {
		return showUsage(retentionUsage)
	}
	switch args[0] {
	case "list":
		c := newFlags("admin retention list")
		if err := c.parse(args[1:]); err != nil {
			return err
		}
		pool, err := c.open(ctx)
		if err != nil {
			return err
		}
		defer pool.Close()
		list, err := tasks.ListRetention(ctx, pool)
		if err != nil {
			return err
		}
		return printRetention(os.Stdout, list)
	case "set":
		pos, rest := positional(args[1:])
		c := newFlags("admin retention set")
		if err := c.parse(rest); err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New(retentionUsage)
		}
		days, err := tasks.ParsePeriod(pos[1])
		if err != nil {
			return err
		}
		pool, err := c.open(ctx)
		if err != nil {
			return err
		}
		defer pool.Close()
		return store.InTx(ctx, pool, func(tx pgx.Tx) error {
			old, err := tasks.SetRetention(ctx, tx, pos[0], days)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'retention-set', $1, $2)`,
				pos[0], map[string]any{"old_days": old, "days": days}); err != nil {
				return err
			}
			fmt.Printf("%s: %d days (was %d); applied at the next hourly run of the retention task\n", pos[0], days, old)
			return nil
		})
	}
	return fmt.Errorf("unknown retention subcommand %q\n%s", args[0], retentionUsage)
}

func printRetention(out io.Writer, list []tasks.RetentionStatus) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "CLASS\tDAYS\tBOUNDS\tLAST RUN\tREMOVED\tWHAT GOES")
	for _, s := range list {
		days := fmt.Sprint(s.Days)
		if s.Days < s.Min || s.Days > s.Max {
			days += " (out of bounds)"
		}
		last, removed := "never", "-"
		if s.LastRun != nil {
			last = s.LastRun.Local().Format(time.DateTime)
			removed = fmt.Sprint(s.LastRemoved)
			if s.LastPartitions > 0 {
				removed += fmt.Sprintf(" + %d partitions", s.LastPartitions)
			}
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d-%d\t%s\t%s\t%s\n", s.Name, days, s.Min, s.Max, last, removed, s.Prunes)
	}
	return w.Flush()
}

// cmdPurge deletes what one collector contributed, or one device with its
// evidence. Dry run unless --yes; an executed purge is audited (actor "cli",
// the counts only, never a deleted value).
func cmdPurge(ctx context.Context, args []string) error {
	if len(args) > 0 && isHelp(args[0]) {
		return showUsage(purgeUsage)
	}
	if len(args) == 0 || (args[0] != "collector" && args[0] != "device") {
		return errors.New(purgeUsage)
	}
	what := args[0]
	pos, rest := positional(args[1:])
	c := newFlags("admin purge " + what)
	yes := c.fs.Bool("yes", false, "delete (without it: a dry run that prints the counts)")
	dryRun := c.fs.Bool("dry-run", false, "print the counts of what would be deleted (the default without --yes)")
	site := new(string)
	revoke := new(bool)
	if what == "collector" {
		c.fs.StringVar(site, "site", "", "site of the collector, when a name is used by several")
		c.fs.BoolVar(revoke, "revoke", false, "with --yes, revoke the collector first (a live collector would send its data again)")
	}
	if err := c.parse(rest); err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New(purgeUsage)
	}
	if *yes && *dryRun {
		return errors.New("--yes and --dry-run exclude each other")
	}
	if what == "device" {
		id, err := parseUUID("device", pos[0])
		if err != nil {
			return err
		}
		pos[0] = id
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	var counts purge.Counts
	target, detail := pos[0], map[string]any{}
	switch what {
	case "collector":
		col, revoked, err := purge.FindCollector(ctx, pool, pos[0], *site)
		if err != nil {
			return err
		}
		target, detail["name"] = col.ID, col.Name
		if !revoked {
			switch {
			case *yes && *revoke:
				if err := revokeCollector(ctx, pool, col.ID); err != nil {
					return err
				}
				fmt.Printf("collector %s (%s) revoked\n", col.Name, col.ID)
			case *yes:
				return fmt.Errorf("collector %s (%s): %w; revoke it in Admin > Collectors or add --revoke", col.Name, col.ID, purge.ErrNotRevoked)
			default:
				fmt.Printf("collector %s (%s) is not revoked: --yes needs --revoke\n", col.Name, col.ID)
			}
		}
		if counts, err = purge.Collector(ctx, pool, col, *yes); err != nil {
			return err
		}
	case "device":
		if counts, err = purge.Device(ctx, pool, target, *yes); err != nil {
			return err
		}
	}
	if err := printCounts(os.Stdout, counts, *yes); err != nil {
		return err
	}
	if !*yes {
		fmt.Println("dry run: nothing was deleted; add --yes to delete")
		return nil
	}
	for k, v := range counts {
		if v != 0 {
			detail[k] = v
		}
	}
	_, err = pool.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', $1, $2, $3)`, "purge-"+what, target, detail)
	return err
}

func printCounts(out io.Writer, counts purge.Counts, done bool) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	head := "WOULD GO"
	if done {
		head = "DELETED"
	}
	_, _ = fmt.Fprintf(w, "CLASS\t%s\n", head)
	for _, class := range purge.Classes {
		if n, ok := counts[class]; ok {
			label := class
			if strings.HasSuffix(class, "_kept") {
				label = strings.TrimSuffix(class, "_kept") + " (kept, contribution removed)"
			}
			_, _ = fmt.Fprintf(w, "%s\t%d\n", label, n)
		}
	}
	return w.Flush()
}

// revokeCollector revokes a collector like AdminService.RevokeCollector
// (audited).
func revokeCollector(ctx context.Context, pool *pgxpool.Pool, id string) error {
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "update collectors set revoked_at = coalesce(revoked_at, now()), agent_id = null where id = $1", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update jobs set status = 'failed', error = 'collector revoked', finished_at = now()
			where collector_id = $1 and status = 'pending'`, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'revoke-collector', $1, '{}')`, id)
		return err
	})
}
