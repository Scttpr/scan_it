import { tally } from './aggregate';
import type { GEdge, GraphModel } from './model';

/**
 * The model restricted to these edges, the nodes on them and `keep` (node ids that stay even
 * without an edge). Zone boxes left without nodes disappear. Nodes are copied, as `tally`
 * recomputes their degree.
 */
export function subModel(model: GraphModel, edges: GEdge[], keep: Iterable<string> = []): GraphModel {
  const used = new Set<string>(keep);
  for (const e of edges) {
    used.add(e.source);
    used.add(e.target);
  }
  if (model.focus) used.add(model.focus.start);
  const nodes = model.nodes.filter((n) => used.has(n.id)).map((n) => ({ ...n }));
  const zoneIds = new Set(nodes.map((n) => n.zoneId).filter(Boolean));
  return {
    ...model,
    zones: model.zones.filter((z) => zoneIds.has(z.id)),
    nodes,
    edges,
    nodeById: tally(nodes, edges),
    edgeById: new Map(edges.map((e) => [e.id, e])),
  };
}
