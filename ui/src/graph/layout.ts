/**
 * Deterministic "architecture diagram" layout.
 *
 *   perimeter row     [ Internet ]  [ dmz ]  [ Third parties ]   (no DMZ: the outside on its own row)
 *   IT row            [ office ] [ servers ] [ guest ]
 *   OT rows           by Purdue level, highest first: L3, L2, L1, L0
 *
 * A collapsed zone is a compact box holding its zone node (and any pinned device); an
 * expanded zone stacks its devices in tiers by role (network gear, servers and operator
 * stations, controllers, field devices and endpoints), each tier an aligned grid sorted
 * by kind and name. No randomness and no dependence on input order, so positions are
 * stable between refreshes and a zone keeps its place in its row when it is expanded.
 * Coordinates are screen-like (y grows downwards).
 */
import { DeviceKind, ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Zone } from '@/gen/scanit/v1/query_pb';

import type { GNode, GraphModel } from './model';
import { nodeCount } from './model';
import { kindFamily } from './palette';

export interface Point {
  x: number;
  y: number;
}

export interface Region {
  id: string;
  type: 'zone' | 'internet' | 'third_party';
  zone?: Zone;
  /** Zone regions: drawn as a single node (devices folded). */
  collapsed?: boolean;
  title: string;
  subtitle: string;
  x: number;
  y: number;
  w: number;
  h: number;
  count: number;
  /**
   * Expanded zones with more than one tier: each tier's caption (network, servers and
   * stations, controllers, field) and the y of the separator above it, layout coordinates.
   */
  tiers?: Array<{ label: string; y: number; first: boolean }>;
  /** A collapsed zone group (graph/zoneGroups.ts): how many zones it folds. */
  groupZones?: number;
  /** A zone of an open group: the frame says the kind, so the header leaves the room to the name. */
  inOpenGroup?: boolean;
}

/**
 * The frame drawn around the zones of an open group, one per row they span; `first` carries
 * the group's caption (click it to fold the group again). Decoration only: trunks are routed
 * between the zone boxes, never around frames.
 */
export interface GroupFrame {
  key: string;
  /** The caption: "IT · office-b001–049", the kind first unless the name says it. */
  label: string;
  zones: number;
  x: number;
  y: number;
  w: number;
  h: number;
  first: boolean;
}

const KIND_WORD = ['', 'IT', 'OT', 'DMZ', 'Guest'];

export interface Layout {
  positions: Map<string, Point>;
  regions: Region[];
  groupFrames: GroupFrame[];
  bounds: { x: number; y: number; w: number; h: number };
}

export const CELL_W = 56;
export const CELL_H = 46;
export const HEADER = 30;
const PAD = 22;
const ZONE_GAP = 56;
const ROW_GAP = 72;
const MAX_ROW_W = 3400;
const GROUP_CELL = 150;
const COLLAPSED_W = 300;
/** Room for the zone node of a collapsed zone that also holds pinned devices. */
const ZONE_SLOT = 210;
const COLLAPSED_H = 124;
/** Pinned devices in a collapsed zone get room for their label. */
const PIN_W = 92;

const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });

/** Lower rows are deeper in the plant. */
export function zoneRowOrder(z: Pick<Zone, 'kind' | 'purdueLevel'>): number {
  switch (z.kind) {
    case ZoneKind.DMZ:
      return 10;
    case ZoneKind.IT:
    case ZoneKind.GUEST:
      return 20;
    case ZoneKind.OT:
      return z.purdueLevel >= 0 && z.purdueLevel <= 5 ? 30 + (5 - z.purdueLevel) : 40;
    default:
      return 25;
  }
}

const KIND_ORDER: Record<number, number> = {
  [ZoneKind.IT]: 0,
  [ZoneKind.UNSPECIFIED]: 1,
  [ZoneKind.GUEST]: 2,
  [ZoneKind.DMZ]: 0,
  [ZoneKind.OT]: 0,
};

const FAMILY_ORDER = {
  security: 0,
  network: 1,
  server: 2,
  operator: 3,
  controller: 4,
  endpoint: 5,
  unknown: 6,
} as const;

function deviceOrder(a: GNode, b: GNode): number {
  const fa = FAMILY_ORDER[kindFamily(a.kind)];
  const fb = FAMILY_ORDER[kindFamily(b.kind)];
  if (fa !== fb) return fa - fb;
  if ((a.kind ?? 0) !== (b.kind ?? 0)) return (a.kind ?? 0) - (b.kind ?? 0);
  return collator.compare(a.label, b.label) || (a.id < b.id ? -1 : 1);
}

interface Box {
  region: Region;
  /** Positions relative to the box origin. */
  local: Array<{ id: string; x: number; y: number }>;
}

function zoneSubtitle(zone: Zone, groupZones?: number): string {
  if (groupZones) {
    const purdue = zone.purdueLevel >= 0 ? `Purdue L${zone.purdueLevel}` : '';
    return [`${groupZones} zones`, purdue].filter(Boolean).join(' · ');
  }
  const purdue = zone.kind === ZoneKind.OT && zone.purdueLevel >= 0 ? `Purdue L${zone.purdueLevel}` : '';
  return [purdue, zone.passiveOnly ? 'passive-only' : '', zone.cidrs.join(', ')].filter(Boolean).join(' · ');
}

function memberCount(members: GNode[]): number {
  return members.reduce((a, n) => a + (n.members ? nodeCount(n) : 1), 0);
}

/** Collapsed zone: the zone node on the left, pinned devices in a small grid on the right. */
function collapsedBox(zone: Zone, members: GNode[]): Box {
  const zoneNode = members.find((n) => n.type === 'zone');
  const pins = members.filter((n) => n.type !== 'zone').sort(deviceOrder);
  const pinCols = pins.length ? Math.min(4, Math.max(1, Math.ceil(pins.length / 2))) : 0;
  const pinRows = pinCols ? Math.ceil(pins.length / pinCols) : 0;
  const body = Math.max(COLLAPSED_H - HEADER, pinRows * CELL_H + 2 * PAD - 10);
  const left = zoneNode ? (pins.length ? ZONE_SLOT : COLLAPSED_W) : PAD;
  // A collapsed group is wider: its header also says how many zones it folds.
  const minW = zoneNode?.zoneGroup ? COLLAPSED_W + 60 : COLLAPSED_W;
  const w = Math.max(minW, left + (pinCols ? pinCols * PIN_W + PAD - 10 : 0));
  const h = HEADER + body;
  const local: Box['local'] = [];
  if (zoneNode)
    local.push({ id: zoneNode.id, x: pins.length ? ZONE_SLOT / 2 : w / 2, y: HEADER + body / 2 - 9 });
  pins.forEach((n, i) => {
    const r = Math.floor(i / pinCols);
    local.push({
      id: n.id,
      x: left + (i % pinCols) * PIN_W + PIN_W / 2 - (zoneNode ? 16 : 0),
      y: HEADER + (body - pinRows * CELL_H) / 2 + r * CELL_H + CELL_H / 2 - 8,
    });
  });
  return {
    region: {
      id: zone.id,
      type: 'zone',
      zone,
      collapsed: true,
      title: zone.name,
      subtitle: zoneSubtitle(zone, zoneNode?.zoneGroup?.zones.length),
      groupZones: zoneNode?.zoneGroup?.zones.length,
      x: 0,
      y: 0,
      w,
      h,
      // The zone node already stands for every device of the zone, pinned ones included.
      count: zoneNode ? nodeCount(zoneNode) : pins.length,
    },
    local,
  };
}

/**
 * Tiers of an expanded zone, top to bottom, the Purdue way: network gear, then servers and
 * operator stations, then controllers, then field devices and endpoints.
 */
export const TIERS = [
  { key: 'network', label: 'Network' },
  { key: 'supervisory', label: 'Servers & stations' },
  { key: 'control', label: 'Controllers' },
  { key: 'field', label: 'Field & endpoints' },
] as const;
export type TierIndex = 0 | 1 | 2 | 3;

/** The tier a device (or a cluster of same-kind devices) sits in inside an expanded zone. */
export function tierOf(n: Pick<GNode, 'kind'>): TierIndex {
  switch (kindFamily(n.kind)) {
    case 'network':
    case 'security':
      return 0;
    case 'server':
    case 'operator':
      return 1;
    case 'controller':
      return 2;
    default:
      return 3;
  }
}

/** Grid pitch inside an expanded zone: room for an 11 px label under each node. */
export const TIER_CELL_W = 96;
export const TIER_ROW_H = 62;
/** Extra room above each tier after the first, for its separator and caption. */
export const TIER_GAP = 20;
const TIER_CLUSTER_W = 140;

function expandedBox(zone: Zone, members: GNode[]): Box {
  const sorted = [...members].sort(deviceOrder);
  const tiers: GNode[][] = [[], [], [], []];
  for (const n of sorted) tiers[tierOf(n)]!.push(n);
  // Clusters lead their tier (they are the bulk of it).
  for (const t of tiers) t.sort((a, b) => Number(b.type === 'cluster') - Number(a.type === 'cluster'));
  const width = (n: GNode) => (n.type === 'cluster' ? TIER_CLUSTER_W : TIER_CELL_W);
  const items = sorted.length;
  // Columns: about twice as wide as tall, but never fewer than the widest cluster needs.
  const cols = Math.max(
    3,
    Math.min(14, Math.ceil(Math.sqrt(items * 2))),
    Math.ceil(TIER_CLUSTER_W / TIER_CELL_W),
  );
  const inner = cols * TIER_CELL_W;
  const local: Box['local'] = [];
  const bands: NonNullable<Region['tiers']> = [];
  let y = HEADER + 6;
  let first = true;
  tiers.forEach((tier, ti) => {
    if (!tier.length) return;
    if (!first) y += TIER_GAP;
    bands.push({ label: TIERS[ti]!.label, y: y - (first ? 0 : TIER_GAP / 2), first });
    first = false;
    // Balanced rows: 9 controllers on 7 columns make rows of 5 and 4, not 7 and 2.
    const total = tier.reduce((a, n) => a + width(n), 0);
    const rows = Math.max(1, Math.ceil(total / inner));
    const target = total / rows;
    const lines: GNode[][] = [[]];
    let w = 0;
    for (const n of tier) {
      const cur = lines[lines.length - 1]!;
      if (cur.length && w + width(n) > target + TIER_CELL_W / 2 && w + width(n) > target) {
        lines.push([n]);
        w = width(n);
      } else {
        cur.push(n);
        w += width(n);
      }
    }
    for (const line of lines) {
      const lw = line.reduce((a, n) => a + width(n), 0);
      // Centre each row; whole cells keep the columns of a tier aligned.
      let x = PAD + Math.round((inner - lw) / 2 / (TIER_CELL_W / 2)) * (TIER_CELL_W / 2);
      for (const n of line) {
        local.push({ id: n.id, x: x + width(n) / 2, y: y + TIER_ROW_H / 2 });
        x += width(n);
      }
      y += TIER_ROW_H;
    }
  });
  const w = inner + 2 * PAD;
  const h = Math.max(y, HEADER + PAD + CELL_H) + PAD - 12;
  return {
    region: {
      id: zone.id,
      type: 'zone',
      zone,
      collapsed: false,
      title: zone.name,
      subtitle: zoneSubtitle(zone),
      x: 0,
      y: 0,
      w,
      h,
      count: memberCount(members),
      // A single tier needs no caption.
      tiers: bands.length > 1 ? bands : undefined,
    },
    local,
  };
}

function zoneBox(zone: Zone, members: GNode[]): Box {
  return members.some((n) => n.type === 'zone') ? collapsedBox(zone, members) : expandedBox(zone, members);
}

function outsideBox(type: 'internet' | 'third_party', nodes: GNode[]): Box | null {
  if (!nodes.length) return null;
  const sorted = [...nodes].sort((a, b) => {
    const ka = a.group?.key ?? a.id;
    const kb = b.group?.key ?? b.id;
    const ca = a.group?.category ?? a.external?.category ?? '';
    const cb = b.group?.category ?? b.external?.category ?? '';
    return (
      collator.compare(ca, cb) ||
      collator.compare(ka, kb) ||
      collator.compare(a.label, b.label) ||
      (a.id < b.id ? -1 : 1)
    );
  });
  const cols = Math.max(2, Math.min(14, Math.ceil(Math.sqrt(sorted.length * 4))));
  const rowH = CELL_H + 26;
  const local: Box['local'] = [];
  sorted.forEach((n, i) => {
    local.push({
      id: n.id,
      x: PAD + (i % cols) * GROUP_CELL + GROUP_CELL / 2,
      y: HEADER + PAD + Math.floor(i / cols) * rowH + CELL_H / 2 - 6,
    });
  });
  const rows = Math.ceil(sorted.length / cols);
  const used = Math.min(cols, sorted.length) * GROUP_CELL + 2 * PAD;
  const minW = 300;
  if (used < minW) for (const p of local) p.x += (minW - used) / 2;
  const endpoints = nodes.reduce((a, n) => a + (n.group && n.type === 'group' ? nodeCount(n) : 1), 0);
  return {
    region: {
      id: type,
      type,
      collapsed: type === 'internet' ? nodes.length === 1 && nodes[0]!.group?.key === '*internet' : undefined,
      title: type === 'internet' ? 'Internet' : 'Third parties',
      subtitle: `${endpoints} endpoint${endpoints === 1 ? '' : 's'}${nodes.length === 1 && nodes[0]!.group?.key === '*internet' ? '' : ' · grouped by organisation'}`,
      x: 0,
      y: 0,
      w: Math.max(minW, used),
      h: HEADER + PAD + rows * rowH + PAD - 22,
      count: endpoints,
    },
    local,
  };
}

/** Packs boxes into centred rows no wider than MAX_ROW_W; returns the y after the last row. */
function placeRows(boxes: Box[], startY: number, positions: Map<string, Point>, regions: Region[]): number {
  if (!boxes.length) return startY;
  const rows: Box[][] = [[]];
  let w = 0;
  for (const b of boxes) {
    const cur = rows[rows.length - 1]!;
    if (cur.length && w + b.region.w > MAX_ROW_W) {
      rows.push([b]);
      w = b.region.w + ZONE_GAP;
    } else {
      cur.push(b);
      w += b.region.w + ZONE_GAP;
    }
  }
  let y = startY;
  for (const row of rows) {
    const total = row.reduce((a, b) => a + b.region.w, 0) + ZONE_GAP * (row.length - 1);
    let x = -total / 2;
    const h = Math.max(...row.map((b) => b.region.h));
    for (const b of row) {
      b.region.x = x;
      // Shorter boxes are centred on the row so edges between neighbours stay level.
      b.region.y = y + (h - b.region.h) / 2;
      if (b.region.tiers) b.region.tiers = b.region.tiers.map((t) => ({ ...t, y: t.y + b.region.y }));
      for (const p of b.local) positions.set(p.id, { x: x + p.x, y: b.region.y + p.y });
      regions.push(b.region);
      x += b.region.w + ZONE_GAP;
    }
    y += h + ROW_GAP;
  }
  return y;
}

export function computeLayout(model: Pick<GraphModel, 'nodes' | 'zones' | 'zoneGroups'>): Layout {
  const positions = new Map<string, Point>();
  const regions: Region[] = [];

  const isOutside = (n: GNode) => n.type === 'external' || n.type === 'group';
  const outsideInternet = model.nodes.filter((n) => isOutside(n) && !n.thirdParty);
  const outsideThird = model.nodes.filter((n) => isOutside(n) && n.thirdParty);
  const outside = [outsideBox('internet', outsideInternet), outsideBox('third_party', outsideThird)].filter(
    (b): b is Box => b !== null,
  );
  const byZone = new Map<string, GNode[]>();
  const orphans: GNode[] = [];
  const known = new Set(model.zones.map((z) => z.id));
  for (const n of model.nodes) {
    if (isOutside(n)) continue;
    if (n.zoneId && known.has(n.zoneId))
      (byZone.get(n.zoneId) ?? byZone.set(n.zoneId, []).get(n.zoneId)!).push(n);
    else orphans.push(n);
  }
  const zones: Zone[] = [...model.zones].filter((z) => byZone.has(z.id));
  const rowsByOrder = new Map<number, Zone[]>();
  for (const z of zones) {
    const o = zoneRowOrder(z);
    (rowsByOrder.get(o) ?? rowsByOrder.set(o, []).get(o)!).push(z);
  }
  // The zones of an open group sit side by side (sorted by the group's name among the
  // others), so one frame per row holds them.
  const openGroup = new Map<string, { key: string; label: string }>();
  for (const g of model.zoneGroups ?? [])
    if (g.open) for (const id of g.zoneIds) openGroup.set(id, { key: g.key, label: g.label });
  const sortName = (z: Zone) => openGroup.get(z.id)?.label ?? z.name;
  const orders = [...rowsByOrder.keys()].sort((a, b) => a - b);
  // The perimeter: a DMZ sits between the internet (left) and third parties (right) in one
  // row, which keeps the diagram wide rather than tall. Without a DMZ the outside has its
  // own row on top.
  const dmzBoxes = orders[0] === 10 ? rowsByOrder.get(10)!.length : 0;
  const perimeter = outside.length > 0 && dmzBoxes > 0 && dmzBoxes <= 2;
  let y = perimeter ? 0 : placeRows(outside, 0, positions, regions);
  if (outside.length && !perimeter) y += 10;
  for (const order of orders) {
    const row = rowsByOrder
      .get(order)!
      .sort(
        (a, b) =>
          (KIND_ORDER[a.kind] ?? 9) - (KIND_ORDER[b.kind] ?? 9) ||
          collator.compare(sortName(a), sortName(b)) ||
          collator.compare(a.name, b.name) ||
          (a.id < b.id ? -1 : 1),
      );
    const boxes = row.map((z) => {
      const box = zoneBox(z, byZone.get(z.id)!);
      if (openGroup.has(z.id)) box.region.inOpenGroup = true;
      return box;
    });
    y = placeRows(
      perimeter && order === 10
        ? [
            ...outside.filter((b) => b.region.type === 'internet'),
            ...boxes,
            ...outside.filter((b) => b.region.type === 'third_party'),
          ]
        : boxes,
      y,
      positions,
      regions,
    );
  }
  if (orphans.length) {
    const fake = {
      id: '__nozone',
      name: 'No zone',
      kind: ZoneKind.UNSPECIFIED,
      purdueLevel: -1,
      cidrs: [] as string[],
      passiveOnly: false,
    } as unknown as Zone;
    const box = expandedBox(fake, orphans);
    box.region.zone = undefined;
    // Short title, so it fits; the header adds "1 device", then this when there is room.
    box.region.subtitle = 'unplaced or pending review';
    // The "No zone" node folds the unzoned devices: its header unfolds them (zone:none).
    box.region.collapsed = orphans.some((n) => n.type === 'cluster' && n.clusterKey === '__nozone');
    placeRows([box], y, positions, regions);
  }

  let minX = Infinity;
  let maxX = -Infinity;
  let maxY = 0;
  for (const r of regions) {
    minX = Math.min(minX, r.x);
    maxX = Math.max(maxX, r.x + r.w);
    maxY = Math.max(maxY, r.y + r.h);
  }
  const groupFrames = frames(regions, openGroup, model.zoneGroups ?? []);
  if (!regions.length) return { positions, regions, groupFrames, bounds: { x: 0, y: 0, w: 1, h: 1 } };
  return { positions, regions, groupFrames, bounds: { x: minX, y: 0, w: maxX - minX, h: maxY } };
}

/** Room between a frame and the boxes it holds (the gaps between boxes are 56 wide). */
export const FRAME_PAD = 12;

/** One frame per row the zones of an open group occupy (see GroupFrame). */
function frames(
  regions: readonly Region[],
  openGroup: ReadonlyMap<string, { key: string }>,
  groups: NonNullable<GraphModel['zoneGroups']>,
): GroupFrame[] {
  const out: GroupFrame[] = [];
  for (const g of groups) {
    if (!g.open) continue;
    const boxes = regions
      .filter((r) => r.zone && openGroup.get(r.zone.id)?.key === g.key)
      .sort((a, b) => a.y - b.y || a.x - b.x);
    if (boxes.length < 2) continue;
    // The member boxes drop their kind tag for room; the caption carries it.
    const kind = KIND_WORD[boxes[0]!.zone?.kind ?? 0] ?? '';
    const label = kind && !g.label.includes(kind) ? `${kind} · ${g.label}` : g.label;
    // Boxes of one row overlap vertically (placeRows centres shorter ones on the row).
    const rows: Region[][] = [];
    for (const b of boxes) {
      const row = rows.find((r) => r.some((x) => b.y < x.y + x.h && b.y + b.h > x.y));
      if (row) row.push(b);
      else rows.push([b]);
    }
    rows.forEach((row, i) => {
      const x0 = Math.min(...row.map((r) => r.x)) - FRAME_PAD;
      const y0 = Math.min(...row.map((r) => r.y)) - FRAME_PAD;
      const x1 = Math.max(...row.map((r) => r.x + r.w)) + FRAME_PAD;
      const y1 = Math.max(...row.map((r) => r.y + r.h)) + FRAME_PAD;
      out.push({
        key: g.key,
        label,
        zones: g.zoneIds.length,
        x: x0,
        y: y0,
        w: x1 - x0,
        h: y1 - y0,
        first: i === 0,
      });
    });
  }
  return out;
}

/** Node radius in layout units. */
export function nodeRadius(n: GNode): number {
  if (n.type === 'zone') return Math.min(34, 20 + Math.log2((nodeCount(n) || 1) + 1) * 1.7);
  if (n.type === 'cluster') return Math.min(24, 13 + Math.log2((nodeCount(n) || 1) + 1) * 1.3);
  if (n.type === 'group')
    return n.group?.key === '*internet' ? 30 : Math.min(17, 10 + Math.log2(nodeCount(n) || 1) * 1.8);
  if (n.type === 'external') return 7.5;
  switch (kindFamily(n.kind)) {
    case 'network':
    case 'security':
      return 11;
    case 'server':
    case 'controller':
      return 9.5;
    default:
      return n.kind === DeviceKind.UNSPECIFIED ? 7.5 : 8.5;
  }
}
