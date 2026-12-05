import { describe, expect, it } from 'vitest';

import { GraphLayer } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import { buildDataset } from '@/mock/dataset';
import { computeGraph } from '@/mock/server';

import { aggregateGraph } from './aggregate';
import type { Point, Region } from './layout';
import { computeLayout } from './layout';
import type { GEdge, GNode } from './model';
import type { EdgeClass } from './palette';
import type { Routing } from './routing';
import { badgePoint, distanceToPolyline, regionOfNode, routeEdges, rowsOf, simplify } from './routing';

const node = (id: string, zoneId: string, extra: Partial<GNode> = {}): GNode => ({
  id,
  type: 'device',
  label: id,
  zoneId,
  provisional: false,
  inferred: false,
  thirdParty: false,
  degree: 1,
  bytes: 0,
  ...extra,
});
const edge = (
  id: string,
  source: string,
  target: string,
  cls: EdgeClass = 'internal',
  bytes = 1000,
): GEdge => ({
  id,
  source,
  target,
  cls,
  bytes,
  flows: 1,
  lastSeen: 0,
  conversations: [],
  bidirectional: false,
  aggregated: false,
});
const region = (id: string, x: number, y: number, w = 200, h = 100): Region => ({
  id,
  type: 'zone',
  title: id,
  subtitle: '',
  x,
  y,
  w,
  h,
  count: 1,
});

/** Every segment is horizontal or vertical. */
function orthogonal(pts: readonly Point[]): boolean {
  for (let i = 0; i + 1 < pts.length; i++) {
    const a = pts[i]!;
    const b = pts[i + 1]!;
    if (Math.abs(a.x - b.x) > 0.01 && Math.abs(a.y - b.y) > 0.01) return false;
  }
  return true;
}

/** Regions whose interior a polyline runs through. */
function crossed(pts: readonly Point[], regions: readonly Region[]): string[] {
  const out: string[] = [];
  for (const r of regions) {
    const x0 = r.x + 1;
    const x1 = r.x + r.w - 1;
    const y0 = r.y + 1;
    const y1 = r.y + r.h - 1;
    for (let i = 0; i + 1 < pts.length; i++) {
      const a = pts[i]!;
      const b = pts[i + 1]!;
      const lx = Math.min(a.x, b.x);
      const hx = Math.max(a.x, b.x);
      const ly = Math.min(a.y, b.y);
      const hy = Math.max(a.y, b.y);
      if (lx < x1 && hx > x0 && ly < y1 && hy > y0) {
        out.push(r.id);
        break;
      }
    }
  }
  return out;
}

const onBorder = (p: Point, r: Region) =>
  ((Math.abs(p.y - r.y) < 0.01 || Math.abs(p.y - r.y - r.h) < 0.01) && p.x >= r.x && p.x <= r.x + r.w) ||
  ((Math.abs(p.x - r.x) < 0.01 || Math.abs(p.x - r.x - r.w) < 0.01) && p.y >= r.y && p.y <= r.y + r.h);

describe('routeEdges on a small diagram', () => {
  // Row 0: A  B   |   row 1: C   |   row 2: D  E
  const regions = [
    region('A', 0, 0),
    region('B', 260, 0),
    region('C', 130, 180),
    region('D', 0, 360),
    region('E', 260, 360),
  ];
  const nodes = [
    node('a1', 'A'),
    node('a2', 'A'),
    node('b1', 'B'),
    node('c1', 'C'),
    node('d1', 'D'),
    node('d2', 'D'),
    node('e1', 'E'),
  ];
  const pos = new Map<string, Point>([
    ['a1', { x: 60, y: 60 }],
    ['a2', { x: 140, y: 60 }],
    ['b1', { x: 360, y: 60 }],
    ['c1', { x: 230, y: 240 }],
    ['d1', { x: 60, y: 420 }],
    ['d2', { x: 140, y: 420 }],
    ['e1', { x: 360, y: 420 }],
  ]);
  const edges = [
    edge('e-a1-d1', 'a1', 'd1'),
    edge('e-d2-a2', 'd2', 'a2'),
    edge('e-a1-d2', 'a1', 'd2', 'third_party'),
    edge('e-a1-a2', 'a1', 'a2'),
    edge('e-a1-b1', 'a1', 'b1'),
    edge('e-b1-e1', 'b1', 'e1'),
    edge('e-c1-e1', 'c1', 'e1', 'physical'),
  ];
  const routing = routeEdges({ regions }, pos, nodes, edges);
  const trunk = (id: string) => routing.trunks.find((t) => t.id === id)!;

  it('groups rows by vertical overlap', () => {
    expect(rowsOf(regions).map((r) => r.regions.map((x) => x.id))).toEqual([['A', 'B'], ['C'], ['D', 'E']]);
  });

  it('bundles edges between two boxes into one trunk per class, both directions included', () => {
    expect(trunk('A|D|internal').edges.sort()).toEqual(['e-a1-d1', 'e-d2-a2']);
    expect(trunk('A|D|internal').forward).toBe(true);
    expect(trunk('A|D|internal').backward).toBe(true);
    expect(trunk('A|D|third_party').edges).toEqual(['e-a1-d2']);
    expect(routing.trunks.map((t) => t.id).sort()).toEqual([
      'A|B|internal',
      'A|D|internal',
      'A|D|third_party',
      'B|E|internal',
      'C|E|physical',
    ]);
  });

  it('leaves edges inside one box to the renderer', () => {
    expect(routing.byEdge.has('e-a1-a2')).toBe(false);
    expect(routing.byEdge.get('e-a1-d1')).toBe('A|D|internal');
  });

  it('sums volume and counts and keeps physical trunks without arrowheads', () => {
    expect(trunk('A|D|internal').bytes).toBe(2000);
    expect(trunk('C|E|physical').forward).toBe(false);
    expect(trunk('C|E|physical').backward).toBe(false);
  });

  it('routes orthogonally, from border to border, through no box', () => {
    for (const t of routing.trunks) {
      expect(orthogonal(t.points), t.id).toBe(true);
      const a = regions.find((r) => r.id === t.a.region)!;
      const b = regions.find((r) => r.id === t.b.region)!;
      expect(onBorder(t.points[0]!, a), `${t.id} starts on ${a.id}`).toBe(true);
      expect(onBorder(t.points[t.points.length - 1]!, b), `${t.id} ends on ${b.id}`).toBe(true);
      expect(crossed(t.points, regions), t.id).toEqual([]);
    }
  });

  it('joins neighbours in a row side to side with a straight trunk', () => {
    const t = trunk('A|B|internal');
    expect(t.a.side).toBe('right');
    expect(t.b.side).toBe('left');
    expect(t.points).toHaveLength(2);
    expect(t.points[0]!.y).toBe(t.points[1]!.y);
  });

  it('crosses an intermediate row through a gap', () => {
    // A -> D passes row 1 (box C spans x 130..330) on its left.
    const xs = trunk('A|D|internal')
      .points.filter((p) => p.y > 100 && p.y < 360)
      .map((p) => p.x);
    for (const x of xs) expect(x < 130 || x > 330).toBe(true);
  });

  it('lets trunks of one class leaving a box share its port', () => {
    // A|D|internal and A|D|third_party differ in class: separate ports.
    expect(trunk('A|D|internal').a.port).not.toEqual(trunk('A|D|third_party').a.port);
  });

  it('lists the nodes at each end with their traffic', () => {
    const t = trunk('A|D|internal');
    expect(t.a.nodes.map((n) => n.id)).toEqual(['a1', 'a2']);
    expect(t.b.nodes.map((n) => [n.id, n.bytes])).toEqual([
      ['d1', 1000],
      ['d2', 1000],
    ]);
  });

  it('is deterministic whatever the input order', () => {
    const again = routeEdges(
      { regions: [...regions].reverse() },
      pos,
      [...nodes].reverse(),
      [...edges].reverse(),
    );
    const shape = (r: Routing) => r.trunks.map((t) => [t.id, t.points]);
    expect(shape(again)).toEqual(shape(routing));
  });
});

describe('routeEdges on the demo site', () => {
  const NOW = Date.UTC(2026, 11, 4, 12, 0, 0);
  const ds = buildDataset(NOW);
  const res = computeGraph(ds, {
    siteId: 'site-lyon',
    filter: '',
    layers: [GraphLayer.PHYSICAL, GraphLayer.INTERNAL_FLOWS, GraphLayer.EXTERNAL_FLOWS],
    maxNodes: 5000,
    window: { $typeName: 'scanit.v1.TimeRange', from: msToTs(NOW - 86_400_000), to: msToTs(NOW) },
  });

  for (const [name, opts] of [
    ['overview', { expandedZones: new Set<string>(), internetCollapsed: true }],
    ['every zone open', { expandedZones: 'all' as const }],
  ] as const) {
    it(`routes every edge between two boxes, around the boxes (${name})`, () => {
      const model = aggregateGraph(res, opts);
      const layout = computeLayout(model);
      const routing = routeEdges(layout, layout.positions, model.nodes, model.edges);
      const ids = new Set(layout.regions.map((r) => r.id));
      const regionOf = new Map(model.nodes.map((n) => [n.id, regionOfNode(n, ids)]));
      let between = 0;
      for (const e of model.edges) {
        const a = regionOf.get(e.source);
        const b = regionOf.get(e.target);
        const inter = !!a && !!b && a !== b;
        if (inter) between++;
        expect(routing.byEdge.has(e.id), e.id).toBe(inter);
      }
      expect(between).toBeGreaterThan(0);
      for (const t of routing.trunks) {
        expect(orthogonal(t.points), t.id).toBe(true);
        expect(crossed(t.points, layout.regions), t.id).toEqual([]);
      }
      expect(routing.bounds).not.toBeNull();
    });
  }
});

describe('routing helpers', () => {
  it('drops repeated and collinear points', () => {
    expect(
      simplify([
        { x: 0, y: 0 },
        { x: 0, y: 0 },
        { x: 0, y: 5 },
        { x: 0, y: 10 },
        { x: 10, y: 10 },
      ]),
    ).toEqual([
      { x: 0, y: 0 },
      { x: 0, y: 10 },
      { x: 10, y: 10 },
    ]);
  });

  it('puts the badge near the end of the last horizontal run', () => {
    const p = badgePoint([
      { x: 0, y: 0 },
      { x: 0, y: 50 },
      { x: 200, y: 50 },
      { x: 200, y: 100 },
    ]);
    expect(p).toEqual({ x: 170, y: 50 });
    // No horizontal run: the middle of the longest segment.
    expect(
      badgePoint([
        { x: 0, y: 0 },
        { x: 0, y: 100 },
      ]),
    ).toEqual({ x: 0, y: 50 });
  });

  it('measures the distance to a polyline', () => {
    const pts = [
      { x: 0, y: 0 },
      { x: 100, y: 0 },
      { x: 100, y: 100 },
    ];
    expect(distanceToPolyline({ x: 50, y: 4 }, pts)).toBeCloseTo(4);
    expect(distanceToPolyline({ x: 103, y: 60 }, pts)).toBeCloseTo(3);
    expect(distanceToPolyline({ x: -5, y: 0 }, pts)).toBeCloseTo(5);
  });
});
