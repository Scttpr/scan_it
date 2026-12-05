/**
 * Third-party access chains that reach one device: pure logic, no React.
 *
 * From the access paths of the Remote access page (lib/remoteAccess.ts), keeps those that
 * enter at or reach the device, and rebuilds the internal hops that lead to it:
 * "Siemens AG via vpn-gw-01 → jump-vendor-01 → eng-station-01".
 */
import type { AccessPath } from '@/lib/remoteAccess';

export interface AccessChain {
  key: string;
  organisation: string;
  unattributed: boolean;
  tools: string[];
  toolEvidence: Record<string, number>;
  accounts: string[];
  /** Internal devices from the entry point to the last hop before the device (empty: it is the entry point). */
  via: string[];
  /** The device is an entry point of the path (the third party talks to it directly). */
  entry: boolean;
  /** Writes to this device were observed on the path. */
  writesHere: boolean;
  /** Writes to OT anywhere on the path. */
  writes: boolean;
  lastSeen: number;
  /** The vendor side initiated sessions. */
  inbound: boolean;
}

export function accessChainsTo(paths: readonly AccessPath[], target: string): AccessChain[] {
  const out: AccessChain[] = [];
  for (const p of paths) {
    const isEntry = p.entries.some((e) => e.id === target);
    const reached = p.reached.some((r) => r.id === target);
    if (!isEntry && !reached) continue;
    let via: string[] = [];
    if (!isEntry) {
      // Breadth-first from the entry points over the path's internal conversations: shortest chain.
      const parent = new Map<string, string | null>(p.entries.map((e) => [e.id, null]));
      let frontier = p.entries.map((e) => e.id);
      while (frontier.length && !parent.has(target)) {
        const next: string[] = [];
        for (const id of frontier)
          for (const c of p.conversations)
            if (c.srcDeviceId === id && c.dstDeviceId && !parent.has(c.dstDeviceId)) {
              parent.set(c.dstDeviceId, id);
              next.push(c.dstDeviceId);
            }
        frontier = next;
      }
      for (let n = parent.get(target); n; n = parent.get(n)) via.unshift(n);
      if (!parent.has(target)) via = [];
    }
    out.push({
      key: p.key,
      organisation: p.organisation,
      unattributed: p.unattributed,
      tools: p.tools,
      toolEvidence: p.toolEvidence,
      accounts: p.accounts,
      via,
      entry: isEntry,
      writesHere: p.conversations.some((c) => c.dstDeviceId === target && c.writesObserved),
      writes: p.writes,
      lastSeen: p.lastSeen,
      inbound: p.inbound,
    });
  }
  // Writes to this device first, then the most recent.
  return out.sort((a, b) => Number(b.writesHere) - Number(a.writesHere) || b.lastSeen - a.lastSeen);
}
