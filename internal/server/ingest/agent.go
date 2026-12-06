package ingest

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/ident"
)

// A host agent is authoritative for its own host and for nothing else. Its
// collector is bound, on first use, to the agent_id of the host it runs on
// (collectors.agent_id): every device sighting it sends must carry exactly
// that agent_id and must not match a device of another agent, and every
// conversation it sends must have its host at one end. An agent_id may appear
// nowhere else than in those device sightings, except the bound one naming
// its own host (canonicalIDs, F-41). A stolen agent
// certificate therefore cannot describe, or invent traffic for, other
// machines.

func (b *batch) boundAgentID(ctx context.Context) (string, error) {
	if b.agentBound != "" {
		return b.agentBound, nil
	}
	var bound *string
	err := b.tx.QueryRow(ctx, "select agent_id from collectors where id = $1", b.col.ID).Scan(&bound)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("read agent binding: %w", err)
	}
	if bound != nil {
		b.agentBound = *bound
	}
	return b.agentBound, nil
}

// checkAgentConversation enforces that an agent's conversation has the
// agent's own host at one end (src or dst identifiers resolve to it).
func (b *batch) checkAgentConversation(ctx context.Context, src, dst []ident.ID, obsZone *zoneInfo) error {
	bound, err := b.boundAgentID(ctx)
	if err != nil {
		return err
	}
	if bound == "" {
		return rejectf("the agent's host is not known yet: send its device sighting first")
	}
	var host string
	if err := b.tx.QueryRow(ctx, `select coalesce((select device_id::text from identifiers where site_id = $1 and kind = 'agent_id' and value = $2), '')`,
		b.site.id, bound).Scan(&host); err != nil {
		return fmt.Errorf("find agent host: %w", err)
	}
	if host == "" {
		return rejectf("the agent's host is not known yet: send its device sighting first")
	}
	for _, ids := range [][]ident.ID{src, dst} {
		scoped, _ := b.scope(ids, obsZone)
		matches, err := b.lookup(ctx, scoped)
		if err != nil {
			return err
		}
		for _, m := range matches {
			if b.survivor(m.device) == host {
				return nil
			}
		}
	}
	return rejectf("an agent's conversation must have its own host at one end")
}

// ownAgentSighting reports whether the current observation is a device
// sighting from the host agent itself, the only place a new agent_id may
// appear (F-41).
func (b *batch) ownAgentSighting() bool {
	return b.col.Agent && b.curObs.GetDevice() != nil && b.curObs.GetSource() == scanitv1.Source_SOURCE_AGENT
}

// checkAgentDevice enforces the rule on an agent's device sighting (F-41):
//
//   - it carries exactly one agent_id, the one the collector is bound to; an
//     unbound collector binds the first one it sends, unless another active
//     collector holds it (the binding changes only by an admin revoking the
//     collector);
//   - every other identifier is already on the agent's own device or matches
//     nothing. At first contact a sighting whose MAC, address or name matches
//     an existing device is not applied: it is queued for review
//     (conflict_kind agent_adoption) and the collector stays unbound until a
//     human applies it. After binding, a sighting naming another device is
//     queued the same way. The agent's top trust class therefore only ever
//     applies to its own host.
func (b *batch) checkAgentDevice(ctx context.Context, ids []ident.ID, obsZone *zoneInfo) error {
	var agentIDs []string
	for _, id := range ids {
		if id.Kind == ident.AgentID {
			agentIDs = append(agentIDs, id.Value)
		}
	}
	if len(agentIDs) != 1 {
		return rejectf("an agent sighting must carry exactly one agent_id, the host's own")
	}
	mine := agentIDs[0]
	bound, err := b.boundAgentID(ctx)
	if err != nil {
		return err
	}
	if bound != "" && bound != mine {
		return rejectf("this agent reports for its own host only (agent_id %.80q); it cannot describe another host", bound)
	}
	if bound == "" {
		var taken bool
		if err := b.tx.QueryRow(ctx, "select exists (select 1 from collectors where site_id = $1 and agent_id = $2 and id <> $3 and revoked_at is null)",
			b.site.id, mine, b.col.ID).Scan(&taken); err != nil {
			return fmt.Errorf("check agent binding: %w", err)
		}
		if taken {
			return rejectf("agent_id %.80q belongs to another collector", mine)
		}
	}
	// The device holding this agent_id (the host, once known), and the
	// devices the other identifiers match.
	scoped, _ := b.scope(ids, obsZone)
	matches, err := b.lookup(ctx, scoped)
	if err != nil {
		return err
	}
	host := ""
	for _, m := range matches {
		if m.kind == ident.AgentID {
			host = b.survivor(m.device)
		}
	}
	for _, m := range matches {
		if m.kind == ident.AgentID || b.survivor(m.device) == host {
			continue
		}
		if !b.reviewed {
			return &quarantined{device: b.survivor(m.device), agent: true}
		}
	}
	if bound == "" {
		if _, err := b.tx.Exec(ctx, "update collectors set agent_id = $2 where id = $1 and agent_id is null", b.col.ID, mine); err != nil {
			return fmt.Errorf("bind agent: %w", err)
		}
		b.agentBound = mine
		if _, err := b.tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('collector:' || $1, 'agent.bound', $1, $2)`,
			b.col.ID, map[string]any{"agent_id": mine, "reviewed": b.reviewed}); err != nil {
			return fmt.Errorf("audit agent binding: %w", err)
		}
	}
	return nil
}
