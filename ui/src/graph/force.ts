/** Optional force-directed layout (ForceAtlas2), run synchronously from the structured positions so it is deterministic too. */
import { UndirectedGraph } from 'graphology';
import forceAtlas2 from 'graphology-layout-forceatlas2';

import type { Point } from './layout';
import { CELL_H, CELL_W } from './layout';
import type { GraphModel } from './model';

export function forceLayout(
  model: Pick<GraphModel, 'nodes' | 'edges'>,
  start: ReadonlyMap<string, Point>,
): Map<string, Point> {
  const g = new UndirectedGraph();
  for (const n of model.nodes) {
    const p = start.get(n.id) ?? { x: 0, y: 0 };
    g.addNode(n.id, { x: p.x, y: p.y });
  }
  for (const e of model.edges) {
    if (e.source === e.target || !g.hasNode(e.source) || !g.hasNode(e.target)) continue;
    if (g.hasEdge(e.source, e.target)) continue;
    g.addEdge(e.source, e.target, { weight: e.cls === 'physical' ? 2 : 1 });
  }
  const n = g.order;
  if (n === 0) return new Map();
  const iterations = n > 1500 ? 60 : n > 500 ? 110 : 220;
  forceAtlas2.assign(g, {
    iterations,
    getEdgeWeight: 'weight',
    settings: {
      ...forceAtlas2.inferSettings(g),
      barnesHutOptimize: n > 400,
      gravity: 0.6,
      scalingRatio: 12,
      slowDown: 4,
      linLogMode: false,
      outboundAttractionDistribution: true,
    },
  });
  // Rescale so node density is comparable to the structured layout (node sizes are in layout units).
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  g.forEachNode((_, a) => {
    minX = Math.min(minX, a.x);
    maxX = Math.max(maxX, a.x);
    minY = Math.min(minY, a.y);
    maxY = Math.max(maxY, a.y);
  });
  const area = Math.max(1, (maxX - minX) * (maxY - minY));
  const k = Math.sqrt((n * CELL_W * CELL_H * 7) / area);
  const out = new Map<string, Point>();
  g.forEachNode((id, a) => out.set(id, { x: (a.x - minX) * k, y: (a.y - minY) * k }));
  return out;
}
