/** Shortest path over the visible edges, computed client-side with graphology. */
import { UndirectedGraph } from 'graphology';
import { bidirectional } from 'graphology-shortest-path/unweighted';

import type { GraphModel } from './model';

export interface PathResult {
  nodes: string[];
  /** One edge id per hop (the heaviest edge between the two nodes). */
  edges: string[];
}

/**
 * Edges are treated as undirected: "is there a way from A to B" should not depend on who
 * initiated each conversation. Returns null when the nodes are not connected.
 */
export function shortestPath(
  model: Pick<GraphModel, 'nodes' | 'edges'>,
  from: string,
  to: string,
): PathResult | null {
  const g = new UndirectedGraph();
  for (const n of model.nodes) g.addNode(n.id);
  const best = new Map<string, { id: string; bytes: number }>();
  for (const e of model.edges) {
    if (!g.hasNode(e.source) || !g.hasNode(e.target) || e.source === e.target) continue;
    const key = e.source < e.target ? `${e.source}|${e.target}` : `${e.target}|${e.source}`;
    const cur = best.get(key);
    if (!cur) {
      g.addEdgeWithKey(key, e.source, e.target);
      best.set(key, { id: e.id, bytes: e.bytes });
    } else if (e.bytes > cur.bytes) best.set(key, { id: e.id, bytes: e.bytes });
  }
  if (!g.hasNode(from) || !g.hasNode(to)) return null;
  if (from === to) return { nodes: [from], edges: [] };
  const nodes = bidirectional(g, from, to);
  if (!nodes) return null;
  const edges: string[] = [];
  for (let i = 0; i < nodes.length - 1; i++) {
    const a = nodes[i]!;
    const b = nodes[i + 1]!;
    edges.push(best.get(a < b ? `${a}|${b}` : `${b}|${a}`)!.id);
  }
  return { nodes, edges };
}
