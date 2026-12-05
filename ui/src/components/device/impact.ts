/**
 * Blast radius of a device failure: pure logic, no React.
 *
 * Infrastructure (switch, router, firewall, access point, inferred switch): which devices
 * lose their only cabled path to the rest of the network if it fails. Cabling links are
 * undirected; the device is removed and the rest of its connected component splits into
 * parts. The part that keeps the most gateways (routers, firewalls) — the way out of the
 * site — is "the network" (ties: the largest part); every device in another part is cut off.
 * Devices with a redundant path stay in the main part and are not counted.
 *
 * Endpoints: what depends on it are the devices and third parties that initiate
 * conversations towards it (they lose that service), from `buildDependencies`.
 */
import { DeviceKind } from '@/gen/scanit/v1/model_pb';

import type { Dependencies, Peer } from './dependencies';

const INFRA = new Set<DeviceKind>([
  DeviceKind.SWITCH,
  DeviceKind.ROUTER,
  DeviceKind.FIREWALL,
  DeviceKind.ACCESS_POINT,
  DeviceKind.UNKNOWN_SWITCH,
]);

/** Devices whose failure is measured by cabling (they carry other devices' traffic). */
export function isInfrastructure(kind: DeviceKind): boolean {
  return INFRA.has(kind);
}

const GATEWAYS = new Set<DeviceKind>([DeviceKind.ROUTER, DeviceKind.FIREWALL]);

export function isGateway(kind: DeviceKind | undefined): boolean {
  return kind !== undefined && GATEWAYS.has(kind);
}

export interface CableLink {
  a: string;
  b: string;
}

export interface CablingImpact {
  /** Devices that lose every cabled path to the main part of the network, sorted by id. */
  cutOff: string[];
  /** Devices cabled directly to the target. */
  neighbours: string[];
  /** Parts the target's segment splits into when it fails (the main part included); 1 = no split. */
  parts: number;
  /** Devices that keep a path (main part), for context. */
  kept: number;
}

export function cablingImpact(
  links: readonly CableLink[],
  target: string,
  isGatewayId: (id: string) => boolean = () => false,
): CablingImpact {
  const adj = new Map<string, Set<string>>();
  const add = (x: string, y: string) => (adj.get(x) ?? adj.set(x, new Set()).get(x)!).add(y);
  for (const l of links) {
    if (!l.a || !l.b || l.a === l.b) continue;
    add(l.a, l.b);
    add(l.b, l.a);
  }
  const neighbours = [...(adj.get(target) ?? [])].sort();
  if (!neighbours.length) return { cutOff: [], neighbours, parts: 1, kept: 0 };

  // Every part left when the target is removed, starting from each neighbour.
  const partOf = new Map<string, number>();
  const parts: string[][] = [];
  for (const start of neighbours) {
    if (partOf.has(start)) continue;
    const idx = parts.length;
    const members: string[] = [];
    const stack = [start];
    partOf.set(start, idx);
    while (stack.length) {
      const n = stack.pop()!;
      members.push(n);
      for (const m of adj.get(n) ?? []) {
        if (m === target || partOf.has(m)) continue;
        partOf.set(m, idx);
        stack.push(m);
      }
    }
    parts.push(members);
  }
  const score = (p: string[]) => p.filter(isGatewayId).length * 1e7 + p.length;
  let main = 0;
  parts.forEach((p, i) => {
    if (score(p) > score(parts[main]!)) main = i;
  });
  const cutOff = parts
    .filter((_, i) => i !== main)
    .flat()
    .sort();
  return { cutOff, neighbours, parts: parts.length, kept: parts[main]!.length };
}

/** Who depends on an endpoint: every peer that initiates towards it (internal or external). */
export function dependents(deps: Pick<Dependencies, 'upstream'>): Peer[] {
  return deps.upstream.flatMap((g) => g.peers);
}

/** "8 PLC · 3 HMI · 1 RTU": counts per label, largest first. */
export function countBy<T>(items: readonly T[], label: (t: T) => string): Array<[string, number]> {
  const m = new Map<string, number>();
  for (const t of items) m.set(label(t), (m.get(label(t)) ?? 0) + 1);
  return [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

/** Process-critical kinds first, so the list of what is cut off reads by consequence. */
const CRITICAL: DeviceKind[] = [
  DeviceKind.PLC,
  DeviceKind.RTU,
  DeviceKind.HMI,
  DeviceKind.ENGINEERING_STATION,
  DeviceKind.HISTORIAN,
  DeviceKind.SWITCH,
  DeviceKind.UNKNOWN_SWITCH,
  DeviceKind.ROUTER,
  DeviceKind.FIREWALL,
  DeviceKind.SERVER,
  DeviceKind.HYPERVISOR,
];

export function compareCritical(
  a: { kind: DeviceKind; displayName: string },
  b: { kind: DeviceKind; displayName: string },
): number {
  const r = (k: DeviceKind) => {
    const i = CRITICAL.indexOf(k);
    return i < 0 ? CRITICAL.length : i;
  };
  return r(a.kind) - r(b.kind) || a.displayName.localeCompare(b.displayName, 'en', { numeric: true });
}
