/**
 * Directional neighbourhood of a node ("isolate dependencies").
 *
 * Flow edges point from the side that initiated most of the traffic (`source`) to the side
 * that answered (`target`); `bidirectional` edges were initiated from both ends. So:
 *
 *   - upstream (`in`)    = who initiates towards the node, then who initiates towards them…
 *                          ("who reaches this?")
 *   - downstream (`out`) = what the node initiates towards, and so on ("what does it depend on?")
 *   - `both`             = everything within `hops`, whatever the direction, cabling included.
 *
 * Physical links carry no direction: they are only followed in `both`.
 * Pure: works on the model's edges, no rendering concerns.
 */
import type { GEdge } from './model';

export type FocusDir = 'in' | 'out' | 'both';
export const MAX_HOPS = 3;

export interface FocusSpec {
  id: string;
  hops: number;
  dir?: FocusDir;
}

export interface NeighbourhoodResult {
  /** Nodes kept (the start node included). */
  nodes: Set<string>;
  /** Edges kept. */
  edges: Set<string>;
  /** Nodes reachable upstream / downstream within the hops (start excluded), whatever `dir`. */
  upstream: Set<string>;
  downstream: Set<string>;
}

type EdgeLike = Pick<GEdge, 'id' | 'source' | 'target' | 'cls' | 'bidirectional'>;

export function parseDir(raw: string | null | undefined): FocusDir {
  return raw === 'in' || raw === 'out' ? raw : 'both';
}

export function parseHops(raw: string | null | undefined): number {
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 && n <= MAX_HOPS ? n : 1;
}

/** Steps from `n` along `e` in the given direction, or undefined when `e` cannot be followed. */
function step(e: EdgeLike, n: string, dir: FocusDir): string | undefined {
  const other = e.source === n ? e.target : e.target === n ? e.source : undefined;
  if (other === undefined || other === n) return undefined;
  if (dir === 'both') return other;
  if (e.cls === 'physical') return undefined;
  if (e.bidirectional) return other;
  // Upstream: the edge must arrive at n (n is the target). Downstream: leave from n.
  return (dir === 'in' ? e.target === n : e.source === n) ? other : undefined;
}

function walk(
  edges: readonly EdgeLike[],
  incident: Map<string, EdgeLike[]>,
  start: string,
  hops: number,
  dir: FocusDir,
): { nodes: Set<string>; edges: Set<string> } {
  const keep = new Set([start]);
  const used = new Set<string>();
  let frontier = [start];
  for (let h = 0; h < Math.max(1, Math.min(MAX_HOPS, hops)) && frontier.length; h++) {
    const next: string[] = [];
    for (const n of frontier)
      for (const e of incident.get(n) ?? []) {
        const m = step(e, n, dir);
        if (m === undefined) continue;
        used.add(e.id);
        if (!keep.has(m)) {
          keep.add(m);
          next.push(m);
        }
      }
    frontier = next;
  }
  if (dir === 'both') {
    // Undirected: every edge between kept nodes, as in the original neighbourhood view.
    for (const e of edges) if (keep.has(e.source) && keep.has(e.target)) used.add(e.id);
  }
  return { nodes: keep, edges: used };
}

export function directedNeighbourhood(
  edges: readonly EdgeLike[],
  start: string,
  hops: number,
  dir: FocusDir = 'both',
): NeighbourhoodResult {
  const incident = new Map<string, EdgeLike[]>();
  for (const e of edges) {
    (incident.get(e.source) ?? incident.set(e.source, []).get(e.source)!).push(e);
    if (e.target !== e.source) (incident.get(e.target) ?? incident.set(e.target, []).get(e.target)!).push(e);
  }
  const up = walk(edges, incident, start, hops, 'in');
  const down = walk(edges, incident, start, hops, 'out');
  const shown = dir === 'in' ? up : dir === 'out' ? down : walk(edges, incident, start, hops, 'both');
  up.nodes.delete(start);
  down.nodes.delete(start);
  return {
    nodes: dir === 'both' ? shown.nodes : new Set([start, ...shown.nodes]),
    edges: shown.edges,
    upstream: up.nodes,
    downstream: down.nodes,
  };
}

/** Keeps what `directedNeighbourhood` keeps, on node / edge lists. */
export function filterNeighbourhood<N extends { id: string }, E extends EdgeLike>(
  nodes: N[],
  edges: E[],
  start: string,
  hops: number,
  dir: FocusDir = 'both',
): { nodes: N[]; edges: E[]; upstream: number; downstream: number } {
  const r = directedNeighbourhood(edges, start, hops, dir);
  return {
    nodes: nodes.filter((n) => r.nodes.has(n.id)),
    edges: edges.filter((e) => r.edges.has(e.id)),
    upstream: r.upstream.size,
    downstream: r.downstream.size,
  };
}
