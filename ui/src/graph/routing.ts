/**
 * Inter-zone edge routing for the structured layout.
 *
 * Edges between two different boxes (zones, the internet, third parties) are not drawn
 * as straight lines through whatever lies between them. They are bundled into one trunk
 * per (box pair, edge class) and routed orthogonally: out of the box through a port on its
 * border, along the empty channels between rows of boxes and down the gaps between boxes,
 * into the other box through a port. Inside a box, each node joins its trunk's port with a
 * short stub (drawn by the renderer from the node's live position, so a dragged node keeps
 * its stub).
 *
 * Pure and deterministic: the same layout and edges give the same routes.
 */
import type { Layout, Point, Region } from './layout';
import { HEADER } from './layout';
import type { GEdge, GNode } from './model';
import { edgeConversationCount, edgeFlags, edgeLinkCount } from './model';
import type { EdgeClass } from './palette';

export type Side = 'top' | 'bottom' | 'left' | 'right';

export interface TrunkEnd {
  region: string;
  side: Side;
  port: Point;
  /** Nodes of this box joined to the port, with the traffic each one carries. */
  nodes: Array<{ id: string; bytes: number; edges: string[] }>;
}

export interface Trunk {
  /** `<region a>|<region b>|<class>`; `a` is the upper (or left) box. */
  id: string;
  cls: EdgeClass;
  a: TrunkEnd;
  b: TrunkEnd;
  edges: string[];
  /** Some edge flows from `a` to `b` / from `b` to `a` (arrowheads at the ports). */
  forward: boolean;
  backward: boolean;
  bytes: number;
  /** Conversations (flows) or links (physical) behind the trunk. */
  count: number;
  writes: boolean;
  /** At least one edge is an aggregate (an end stands for several devices). */
  aggregated: boolean;
  /** Orthogonal polyline from `a.port` to `b.port`, layout coordinates (y down). */
  points: Point[];
  /** Where a count or "W" badge goes: the middle of the longest straight run. */
  badge: Point;
}

export interface Routing {
  trunks: Trunk[];
  /** Edge id -> trunk id, for every routed edge. */
  byEdge: Map<string, string>;
  /** Bounds of every route (they can leave the boxes' bounds through the outer channels). */
  bounds: { x: number; y: number; w: number; h: number } | null;
}

const OUTER = 46;
const PORT_MARGIN = 16;
const LANE_GAP = 9;
const GAP_LANE = 8;

interface Row {
  top: number;
  bottom: number;
  regions: Region[];
}

/** The box a node is drawn in, or undefined when it has none. */
export function regionOfNode(n: GNode, ids: ReadonlySet<string>): string | undefined {
  if (n.type === 'external' || n.type === 'group') {
    const id = n.thirdParty ? 'third_party' : 'internet';
    return ids.has(id) ? id : undefined;
  }
  if (n.zoneId && ids.has(n.zoneId)) return n.zoneId;
  return ids.has('__nozone') ? '__nozone' : undefined;
}

/** Rows of boxes: boxes whose vertical extents overlap share a row. */
export function rowsOf(regions: readonly Region[]): Row[] {
  const sorted = [...regions].sort((a, b) => a.y - b.y || a.x - b.x);
  const rows: Row[] = [];
  for (const r of sorted) {
    const last = rows[rows.length - 1];
    if (last && r.y < last.bottom - 1) {
      last.regions.push(r);
      last.bottom = Math.max(last.bottom, r.y + r.h);
      last.top = Math.min(last.top, r.y);
    } else rows.push({ top: r.y, bottom: r.y + r.h, regions: [r] });
  }
  for (const row of rows) row.regions.sort((a, b) => a.x - b.x);
  return rows;
}

interface Bundle {
  id: string;
  cls: EdgeClass;
  ra: Region;
  rb: Region;
  rowA: number;
  rowB: number;
  edges: GEdge[];
  aNodes: Map<string, { bytes: number; edges: string[] }>;
  bNodes: Map<string, { bytes: number; edges: string[] }>;
  forward: boolean;
  backward: boolean;
  /** 'down': a above b; 'side': neighbours in a row; 'below' / 'above': same row via a channel. */
  kind: 'down' | 'side' | 'below' | 'above';
  prefA: number;
  prefB: number;
  /** Row index -> x of the gap it crosses that row through. */
  gapX: Map<number, number>;
  /** Channel index -> lane y. Channel c lies above row c. */
  laneY: Map<number, number>;
  portA?: Point;
  portB?: Point;
  sideA: Side;
  sideB: Side;
}

function clamp(v: number, lo: number, hi: number): number {
  return lo > hi ? (lo + hi) / 2 : Math.min(hi, Math.max(lo, v));
}

function meanX(nodes: Map<string, unknown>, positions: ReadonlyMap<string, Point>, r: Region): number {
  let s = 0;
  let n = 0;
  for (const id of nodes.keys()) {
    const p = positions.get(id);
    if (p) {
      s += p.x;
      n++;
    }
  }
  return clamp(n ? s / n : r.x + r.w / 2, r.x + PORT_MARGIN, r.x + r.w - PORT_MARGIN);
}

/** Offsets for `n` lanes centred on 0, `step` apart, squeezed to fit `room`. */
function laneOffsets(n: number, step: number, room: number): number[] {
  const s = n > 1 ? Math.min(step, Math.max(2.5, room / (n - 1))) : 0;
  return Array.from({ length: n }, (_, i) => (i - (n - 1) / 2) * s);
}

export function routeEdges(
  layout: Pick<Layout, 'regions'>,
  positions: ReadonlyMap<string, Point>,
  nodes: readonly GNode[],
  edges: readonly GEdge[],
): Routing {
  const regions = layout.regions;
  const byId = new Map(regions.map((r) => [r.id, r]));
  const ids = new Set(byId.keys());
  const nodeRegion = new Map<string, string>();
  for (const n of nodes) {
    const r = regionOfNode(n, ids);
    if (r) nodeRegion.set(n.id, r);
  }
  const rows = rowsOf(regions);
  const rowOf = new Map<string, number>();
  rows.forEach((row, i) => row.regions.forEach((r) => rowOf.set(r.id, i)));

  // ---- bundles --------------------------------------------------------------------------
  const bundles = new Map<string, Bundle>();
  for (const e of edges) {
    const rs = nodeRegion.get(e.source);
    const rt = nodeRegion.get(e.target);
    if (!rs || !rt || rs === rt) continue;
    const s = byId.get(rs)!;
    const t = byId.get(rt)!;
    const rowS = rowOf.get(rs)!;
    const rowT = rowOf.get(rt)!;
    // `a` is the upper box, or the left one in a row.
    const sFirst = rowS < rowT || (rowS === rowT && s.x < t.x);
    const [ra, rb] = sFirst ? [s, t] : [t, s];
    const id = `${ra.id}|${rb.id}|${e.cls}`;
    let b = bundles.get(id);
    if (!b) {
      const rowA = rowOf.get(ra.id)!;
      const rowB = rowOf.get(rb.id)!;
      let kind: Bundle['kind'] = 'down';
      if (rowA === rowB) {
        const row = rows[rowA]!.regions;
        const adjacent = row.indexOf(rb) === row.indexOf(ra) + 1;
        kind = adjacent ? 'side' : rowA < rows.length - 1 || rowA === 0 ? 'below' : 'above';
      }
      b = {
        id,
        cls: e.cls,
        ra,
        rb,
        rowA,
        rowB,
        edges: [],
        aNodes: new Map(),
        bNodes: new Map(),
        forward: false,
        backward: false,
        kind,
        prefA: 0,
        prefB: 0,
        gapX: new Map(),
        laneY: new Map(),
        sideA: kind === 'down' || kind === 'below' ? 'bottom' : kind === 'above' ? 'top' : 'right',
        sideB: kind === 'down' ? 'top' : kind === 'below' ? 'bottom' : kind === 'above' ? 'top' : 'left',
      };
      bundles.set(id, b);
    }
    b.edges.push(e);
    const [na, nb] = sFirst ? [e.source, e.target] : [e.target, e.source];
    for (const [map, node] of [
      [b.aNodes, na],
      [b.bNodes, nb],
    ] as const) {
      const cur = map.get(node) ?? { bytes: 0, edges: [] };
      cur.bytes += e.bytes;
      cur.edges.push(e.id);
      map.set(node, cur);
    }
    if (sFirst || e.bidirectional) b.forward = true;
    if (!sFirst || e.bidirectional) b.backward = true;
  }
  const list = [...bundles.values()].sort((x, y) => (x.id < y.id ? -1 : 1));
  for (const b of list) {
    b.prefA = meanX(b.aNodes, positions, b.ra);
    b.prefB = meanX(b.bNodes, positions, b.rb);
  }

  // ---- gaps: where a trunk crosses an intermediate row ----------------------------------
  const gapsOf = (row: Row): Array<[number, number]> => {
    const rs = row.regions;
    const out: Array<[number, number]> = [[rs[0]!.x - OUTER, rs[0]!.x - 10]];
    for (let i = 0; i + 1 < rs.length; i++) out.push([rs[i]!.x + rs[i]!.w, rs[i + 1]!.x]);
    out.push([
      rs[rs.length - 1]!.x + rs[rs.length - 1]!.w + 10,
      rs[rs.length - 1]!.x + rs[rs.length - 1]!.w + OUTER,
    ]);
    return out;
  };
  const gapUse = new Map<string, Bundle[]>();
  const gapRange = new Map<string, [number, number]>();
  for (const b of list) {
    if (b.kind !== 'down') continue;
    for (let k = b.rowA + 1; k < b.rowB; k++) {
      const t = (k - b.rowA) / (b.rowB - b.rowA);
      const want = b.prefA + (b.prefB - b.prefA) * t;
      let best: [number, number] | undefined;
      let bestD = Infinity;
      let bestI = 0;
      gapsOf(rows[k]!).forEach((g, i) => {
        const d = want < g[0] ? g[0] - want : want > g[1] ? want - g[1] : 0;
        if (d < bestD - 0.5) {
          bestD = d;
          best = g;
          bestI = i;
        }
      });
      const key = `${k}:${bestI}`;
      gapRange.set(key, best!);
      (gapUse.get(key) ?? gapUse.set(key, []).get(key)!).push(b);
    }
  }
  for (const [key, users] of gapUse) {
    const [lo, hi] = gapRange.get(key)!;
    // One lane per tree (trunks of a class leaving the same box travel together), in the
    // order of where they come from, so they do not cross in the gap.
    const trees = groupBy(users, treeOf);
    const order = [...trees.entries()].sort(
      (x, y) => mean(x[1].map((b) => b.prefA)) - mean(y[1].map((b) => b.prefA)) || (x[0] < y[0] ? -1 : 1),
    );
    const offs = laneOffsets(order.length, GAP_LANE, hi - lo - 12);
    const mid = (lo + hi) / 2;
    const k = Number(key.split(':')[0]);
    order.forEach(([, bs], i) => bs.forEach((b) => b.gapX.set(k, mid + offs[i]!)));
  }

  // ---- ports ----------------------------------------------------------------------------
  // Target x of a trunk end on a top / bottom side: where the trunk heads next.
  const nextX = (b: Bundle, end: 'a' | 'b'): number => {
    if (b.kind === 'down') {
      if (end === 'a') return b.rowB - b.rowA > 1 ? b.gapX.get(b.rowA + 1)! : b.prefB;
      return b.rowB - b.rowA > 1 ? b.gapX.get(b.rowB - 1)! : b.prefA;
    }
    return end === 'a' ? b.prefB : b.prefA;
  };
  const sides = new Map<string, Array<{ b: Bundle; end: 'a' | 'b' }>>();
  for (const b of list) {
    if (b.kind === 'side') continue;
    for (const end of ['a', 'b'] as const) {
      const r = end === 'a' ? b.ra : b.rb;
      const key = `${r.id}:${end === 'a' ? b.sideA : b.sideB}`;
      (sides.get(key) ?? sides.set(key, []).get(key)!).push({ b, end });
    }
  }
  for (const [key, ends] of sides) {
    const r = byId.get(key.slice(0, key.lastIndexOf(':')))!;
    const side = key.slice(key.lastIndexOf(':') + 1) as Side;
    // Trunks of one class share a port: they leave (or enter) the box as one line.
    const slots = [...groupBy(ends, (x) => x.b.cls).values()].map((members) => ({
      members,
      next: mean(members.map((x) => nextX(x.b, x.end))),
      pref: mean(members.map((x) => (x.end === 'a' ? x.b.prefA : x.b.prefB))),
    }));
    slots.sort((x, y) => x.next - y.next || (x.members[0]!.b.cls < y.members[0]!.b.cls ? -1 : 1));
    const offs = laneOffsets(slots.length, 16, r.w - 2 * PORT_MARGIN);
    const span = (offs[offs.length - 1] ?? 0) - (offs[0] ?? 0);
    const c = clamp(
      mean(slots.map((s) => s.pref)),
      r.x + PORT_MARGIN + span / 2,
      r.x + r.w - PORT_MARGIN - span / 2,
    );
    const y = side === 'top' ? r.y : r.y + r.h;
    slots.forEach((s, i) => {
      const p = { x: c + offs[i]!, y };
      for (const x of s.members) {
        if (x.end === 'a') x.b.portA = p;
        else x.b.portB = p;
      }
    });
  }
  // Neighbours in a row: horizontal trunks between facing sides.
  const pairs = groupBy(
    list.filter((b) => b.kind === 'side'),
    (b) => `${b.ra.id}|${b.rb.id}`,
  );
  for (const group of pairs.values()) {
    const { ra, rb } = group[0]!;
    const top = Math.max(ra.y, rb.y) + HEADER + 6;
    const bottom = Math.min(ra.y + ra.h, rb.y + rb.h) - 8;
    const offs = laneOffsets(group.length, 12, bottom - top);
    const mid = (top + bottom) / 2;
    group.forEach((b, i) => {
      b.portA = { x: ra.x + ra.w, y: mid + offs[i]! };
      b.portB = { x: rb.x, y: mid + offs[i]! };
    });
  }

  // ---- channel lanes --------------------------------------------------------------------
  interface Seg {
    b: Bundle;
    from: number;
    to: number;
  }
  const channels = new Map<number, Seg[]>();
  const addSeg = (c: number, b: Bundle, from: number, to: number) =>
    (channels.get(c) ?? channels.set(c, []).get(c)!).push({ b, from, to });
  for (const b of list) {
    if (b.kind === 'side') continue;
    if (b.kind === 'below') addSeg(b.rowA + 1, b, b.portA!.x, b.portB!.x);
    else if (b.kind === 'above') addSeg(b.rowA, b, b.portA!.x, b.portB!.x);
    else {
      let x = b.portA!.x;
      for (let c = b.rowA + 1; c <= b.rowB; c++) {
        const nx = c < b.rowB ? b.gapX.get(c)! : b.portB!.x;
        addSeg(c, b, x, nx);
        x = nx;
      }
    }
  }
  const channelSpan = (c: number): [number, number] => {
    if (c <= 0) return [rows[0]!.top - OUTER, rows[0]!.top];
    if (c >= rows.length) return [rows[rows.length - 1]!.bottom, rows[rows.length - 1]!.bottom + OUTER];
    return [rows[c - 1]!.bottom, rows[c]!.top];
  };
  for (const [c, segs] of channels) {
    const [top, bottom] = channelSpan(c);
    // A tree's runs in a channel share one lane (they overlap where they leave together).
    const trees = [...groupBy(segs, (s) => treeOf(s.b)).entries()].map(([id, ss]) => {
      const from = mean(ss.map((s) => s.from));
      const to = mean(ss.map((s) => s.to));
      return {
        id,
        ss,
        from,
        to,
        lo: Math.min(...ss.map((s) => Math.min(s.from, s.to))) - 10,
        hi: Math.max(...ss.map((s) => Math.max(s.from, s.to))) + 10,
      };
    });
    // Lane order that avoids crossings between runs heading the same way: among rightward
    // runs, the one starting further right takes the upper lane (mirrored for leftward).
    const key = (t: { from: number; to: number }) => (t.to >= t.from ? -t.from : 1e7 + t.from);
    trees.sort((x, y) => key(x) - key(y) || (x.id < y.id ? -1 : 1));
    // Greedy packing: trees whose runs do not overlap share a lane.
    const lanes: Array<Array<[number, number]>> = [];
    const laneOf: number[] = [];
    for (const t of trees) {
      let i = 0;
      while (i < lanes.length && lanes[i]!.some(([a, z]) => t.lo < z && t.hi > a)) i++;
      (lanes[i] ??= []).push([t.lo, t.hi]);
      laneOf.push(i);
    }
    const offs = laneOffsets(lanes.length, LANE_GAP, bottom - top - 18);
    const mid = c <= 0 ? bottom - OUTER / 2 : c >= rows.length ? top + OUTER / 2 : (top + bottom) / 2;
    trees.forEach((t, i) => t.ss.forEach((s) => s.b.laneY.set(c, mid + offs[laneOf[i]!]!)));
  }

  // ---- polylines ------------------------------------------------------------------------
  const trunks: Trunk[] = [];
  const byEdge = new Map<string, string>();
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const b of list) {
    const pts: Point[] = [b.portA!];
    if (b.kind === 'below' || b.kind === 'above') {
      const y = b.laneY.get(b.kind === 'below' ? b.rowA + 1 : b.rowA)!;
      pts.push({ x: b.portA!.x, y }, { x: b.portB!.x, y });
    } else if (b.kind === 'down') {
      let x = b.portA!.x;
      for (let c = b.rowA + 1; c <= b.rowB; c++) {
        const y = b.laneY.get(c)!;
        const nx = c < b.rowB ? b.gapX.get(c)! : b.portB!.x;
        pts.push({ x, y }, { x: nx, y });
        x = nx;
      }
    }
    pts.push(b.portB!);
    const points = simplify(pts);
    for (const p of points) {
      minX = Math.min(minX, p.x);
      maxX = Math.max(maxX, p.x);
      minY = Math.min(minY, p.y);
      maxY = Math.max(maxY, p.y);
    }
    const physical = b.cls === 'physical';
    const end = (r: Region, side: Side, port: Point, m: Bundle['aNodes']): TrunkEnd => ({
      region: r.id,
      side,
      port,
      nodes: [...m.entries()].sort((x, y) => (x[0] < y[0] ? -1 : 1)).map(([id, v]) => ({ id, ...v })),
    });
    trunks.push({
      id: b.id,
      cls: b.cls,
      a: end(b.ra, b.sideA, b.portA!, b.aNodes),
      b: end(b.rb, b.sideB, b.portB!, b.bNodes),
      edges: b.edges.map((e) => e.id),
      forward: !physical && b.forward,
      backward: !physical && b.backward,
      bytes: b.edges.reduce((s, e) => s + e.bytes, 0),
      count: b.edges.reduce((s, e) => s + (physical ? edgeLinkCount(e) : edgeConversationCount(e)), 0),
      writes: b.edges.some((e) => edgeFlags(e).writes),
      aggregated: b.edges.some((e) => e.aggregated),
      points,
      badge: badgePoint(points),
    });
    for (const e of b.edges) byEdge.set(e.id, b.id);
  }
  return {
    trunks,
    byEdge,
    bounds: trunks.length ? { x: minX, y: minY, w: maxX - minX, h: maxY - minY } : null,
  };
}

/** Drops repeated and collinear points. */
export function simplify(pts: readonly Point[]): Point[] {
  const out: Point[] = [];
  for (const p of pts) {
    const last = out[out.length - 1];
    if (last && Math.abs(last.x - p.x) < 0.01 && Math.abs(last.y - p.y) < 0.01) continue;
    if (out.length >= 2) {
      const a = out[out.length - 2]!;
      const b = last!;
      const cross = (b.x - a.x) * (p.y - b.y) - (b.y - a.y) * (p.x - b.x);
      if (Math.abs(cross) < 0.01) {
        out[out.length - 1] = p;
        continue;
      }
    }
    out.push(p);
  }
  return out;
}

/**
 * Where a trunk's badge goes: near the end of its last horizontal run, where it turns into
 * its target box (trunks of a tree share their first runs; the end of the last one is the
 * trunk's own). Falls back to the middle of the longest segment.
 */
export function badgePoint(pts: readonly Point[]): Point {
  for (let i = pts.length - 2; i >= 0; i--) {
    const a = pts[i]!;
    const b = pts[i + 1]!;
    const len = Math.abs(b.x - a.x);
    if (Math.abs(a.y - b.y) < 0.5 && len > 24) {
      return { x: b.x - Math.sign(b.x - a.x) * Math.min(len / 2, 30), y: a.y };
    }
  }
  let best = 0;
  let at: Point = pts[0] ?? { x: 0, y: 0 };
  for (let i = 0; i + 1 < pts.length; i++) {
    const a = pts[i]!;
    const b = pts[i + 1]!;
    const len = Math.abs(b.x - a.x) + Math.abs(b.y - a.y);
    if (len > best) {
      best = len;
      at = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
    }
  }
  return at;
}

/** Distance from a point to a polyline (for hit-testing trunks). */
export function distanceToPolyline(p: Point, pts: readonly Point[]): number {
  let best = Infinity;
  for (let i = 0; i + 1 < pts.length; i++) {
    const a = pts[i]!;
    const b = pts[i + 1]!;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const len2 = dx * dx + dy * dy;
    const t = len2 ? Math.max(0, Math.min(1, ((p.x - a.x) * dx + (p.y - a.y) * dy) / len2)) : 0;
    best = Math.min(best, Math.hypot(p.x - (a.x + t * dx), p.y - (a.y + t * dy)));
  }
  return best;
}

/** Trunks of one class leaving the same box are drawn as one tree. */
const treeOf = (b: { ra: Region; cls: EdgeClass }) => `${b.ra.id}|${b.cls}`;

function groupBy<T>(items: readonly T[], key: (t: T) => string): Map<string, T[]> {
  const out = new Map<string, T[]>();
  for (const it of items) {
    const k = key(it);
    const cur = out.get(k);
    if (cur) cur.push(it);
    else out.set(k, [it]);
  }
  return out;
}

const mean = (xs: readonly number[]) => (xs.length ? xs.reduce((s, v) => s + v, 0) / xs.length : 0);
