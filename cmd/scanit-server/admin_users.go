package main

import (
	"context"
	"errors"
	"fmt"

	"scanit.local/scanit/internal/server/auth"
)

const setRoleUsage = `usage:
  scanit-server admin set-role SUBJECT ROLE   (SUBJECT: oidc:<name> or local:<name>; ROLE: viewer, operator or admin)`

// cmdSetRole gives an account a role from the server host: it approves a
// single sign-on account waiting for approval, or changes the role of any
// account, when no admin can sign in (audited, actor "cli").
func cmdSetRole(ctx context.Context, args []string) error {
	if len(args) > 0 && isHelp(args[0]) {
		return showUsage(setRoleUsage + "\n\n" + descriptions["admin set-role"])
	}
	pos, rest := positional(args)
	c := newFlags("admin set-role")
	if err := c.parse(rest); err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New(setRoleUsage)
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	old, err := auth.SetRole(ctx, pool, pos[0], pos[1])
	if err != nil {
		return err
	}
	if old == "" {
		fmt.Printf("%s approved with role %s\n", pos[0], pos[1])
	} else {
		fmt.Printf("%s: role %s → %s; its sessions were ended\n", pos[0], old, pos[1])
	}
	return nil
}
