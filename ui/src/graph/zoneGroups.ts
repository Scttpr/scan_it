/**
 * Zone groups: on a site with many zones, zones that belong together (same Purdue level,
 * same kind, or a common name pattern such as office-b001 … office-b049) are folded into
 * ONE node with a count until the group is opened, the way a collapsed zone folds its
 * devices. Edges to the folded zones are summed into one edge per region pair and class.
 *
 *   - `resolveGrouping` picks the dimension: none on a small site, automatically above
 *     AUTO_GROUP_MIN_ZONES zones (the name pattern when it explains the zones, else the
 *     Purdue level, else the kind), or what the user chose.
 *   - `foldGroups` rewrites a drawn model (from `summaryModel` or `aggregateGraph`): the
 *     zone nodes, clusters and devices of a collapsed group become one zone node whose zone
 *     is a synthetic `Zone` (id `grp~<key>`), so layout, routing, lenses and panels treat
 *     it as a collapsed zone. Pinned devices (the selection, the focus) stay drawn, in the
 *     group's box.
 *
 * A group never mixes zone kinds, so the synthetic zone has a kind and sits on the row of
 * its members. Pure and deterministic.
 */
import { create } from '@bufbuild/protobuf';

import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Zone } from '@/gen/scanit/v1/query_pb';
import { ZoneSchema } from '@/gen/scanit/v1/query_pb';
import { formatTerm } from '@/lib/filter/tokenize';

import { tally } from './aggregate';
import type { GEdge, GNode, GraphModel } from './model';
import { edgeConversationCount, edgeLinkCount, nodeCount, zoneNodeId } from './model';
import { subModel } from './subset';

export type GroupDim = 'none' | 'purdue' | 'kind' | 'prefix';
export type GroupBy = 'auto' | GroupDim;

export const GROUP_BY: ReadonlyArray<{ key: GroupBy; label: string; hint: string }> = [
  { key: 'auto', label: 'Automatic', hint: 'None on a small site; above 16 zones, the best fit below' },
  { key: 'none', label: 'No grouping', hint: 'Every zone on its own' },
  { key: 'prefix', label: 'Name pattern', hint: 'office-b001 … office-b049 as one group' },
  { key: 'purdue', label: 'Purdue level', hint: 'L0 to L5, per zone kind' },
  { key: 'kind', label: 'Zone kind', hint: 'OT, IT, DMZ, guest' },
];

/** Above this many zones with devices, the automatic choice groups them. */
export const AUTO_GROUP_MIN_ZONES = 16;
/** A name pattern needs this many zones to make a group (two zones read fine side by side). */
const MIN_PATTERN = 3;
/** Values the filter language accepts in one term (internal/filter MaxValues). */
const MAX_FILTER_VALUES = 32;

export interface ZoneGroup {
  /** Stable key, kept in the URL: `prefix:1:office-b`, `purdue:2:1`, `kind:3`. */
  key: string;
  dim: Exclude<GroupDim, 'none'>;
  /** Short name drawn on the map: "office-b001–049", "L1 · OT", "DMZ zones". */
  label: string;
  /** Longer description for panels and screen readers. */
  title: string;
  kind: ZoneKind;
  /** Common Purdue level, -1 when the members differ. */
  purdueLevel: number;
  zoneIds: string[];
  deviceCount: number;
  /** A filter selecting the devices of these zones, when one fits the filter language. */
  filter?: string;
}

/** What the layout and the list need about every group of the current view. */
export interface ZoneGroupInfo {
  key: string;
  label: string;
  title: string;
  /** Members present in the view. */
  zoneIds: string[];
  open: boolean;
}

const KIND_LABEL: Record<number, string> = {
  [ZoneKind.UNSPECIFIED]: 'Unclassified',
  [ZoneKind.IT]: 'IT',
  [ZoneKind.OT]: 'OT',
  [ZoneKind.DMZ]: 'DMZ',
  [ZoneKind.GUEST]: 'Guest',
};
const KIND_SLUG: Record<number, string> = {
  [ZoneKind.IT]: 'it',
  [ZoneKind.OT]: 'ot',
  [ZoneKind.DMZ]: 'dmz',
  [ZoneKind.GUEST]: 'guest',
};
const PURDUE_NAME = [
  'process',
  'basic control',
  'area supervisory control',
  'site operations',
  'business planning',
  'enterprise',
];

const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });

export function parseGroupBy(raw: string | null | undefined): GroupBy {
  return GROUP_BY.some((g) => g.key === raw) ? (raw as GroupBy) : 'auto';
}

export const GROUP_ZONE_PREFIX = 'grp~';
/** Id of the synthetic zone standing for a collapsed group. */
export const groupZoneId = (key: string): string => `${GROUP_ZONE_PREFIX}${key}`;
/** The group key behind a synthetic zone id, or undefined for a real zone. */
export const groupKeyOf = (zoneId: string | undefined): string | undefined =>
  zoneId?.startsWith(GROUP_ZONE_PREFIX) ? zoneId.slice(GROUP_ZONE_PREFIX.length) : undefined;

const namesFilter = (zones: readonly Zone[]): string | undefined =>
  zones.length <= MAX_FILTER_VALUES
    ? formatTerm(
        'zone',
        zones.map((z) => z.name),
      )
    : undefined;

/** "office-b007" -> stem "office-b", digits "007"; undefined without trailing digits. */
function numbered(name: string): { stem: string; digits: string } | undefined {
  const m = /^(.*\D)(\d+)$/.exec(name);
  return m && m[1]!.trim() ? { stem: m[1]!, digits: m[2]! } : undefined;
}

/** The first word of a name ("plant-north" -> "plant-"), for names without a number. */
function firstWord(name: string): string | undefined {
  const m = /^([^-_.\s]+[-_.\s])./.exec(name);
  return m?.[1];
}

function make(
  dim: ZoneGroup['dim'],
  key: string,
  label: string,
  title: string,
  members: Zone[],
  filter: string | undefined,
): ZoneGroup {
  const sorted = [...members].sort((a, b) => collator.compare(a.name, b.name) || (a.id < b.id ? -1 : 1));
  const level = sorted[0]!.purdueLevel;
  return {
    key,
    dim,
    label,
    title,
    kind: sorted[0]!.kind,
    purdueLevel: sorted.every((z) => z.purdueLevel === level) ? level : -1,
    zoneIds: sorted.map((z) => z.id),
    deviceCount: sorted.reduce((a, z) => a + z.deviceCount, 0),
    filter,
  };
}

/**
 * Groups of at least two zones (three for a name pattern) along one dimension; zones left
 * out stay on their own. Groups never mix zone kinds.
 */
export function groupZones(zones: readonly Zone[], dim: GroupDim): ZoneGroup[] {
  if (dim === 'none') return [];
  const buckets = new Map<string, Zone[]>();
  const add = (k: string, z: Zone) => (buckets.get(k) ?? buckets.set(k, []).get(k)!).push(z);
  const out: ZoneGroup[] = [];
  if (dim === 'kind' || dim === 'purdue') {
    for (const z of zones) {
      const level = z.purdueLevel >= 0 && z.purdueLevel <= 5 ? String(z.purdueLevel) : '-';
      add(dim === 'kind' ? `kind:${z.kind}` : `purdue:${z.kind}:${level}`, z);
    }
    for (const [key, members] of buckets) {
      if (members.length < 2) continue;
      const kind = members[0]!.kind;
      const kl = KIND_LABEL[kind] ?? 'Unclassified';
      if (dim === 'kind') {
        const slug = KIND_SLUG[kind];
        out.push(
          make(
            'kind',
            key,
            `${kl} zones`,
            `${kl} zones`,
            members,
            slug ? `zone:${slug}` : namesFilter(members),
          ),
        );
      } else {
        const level = members[0]!.purdueLevel;
        const has = level >= 0 && level <= 5;
        out.push(
          make(
            'purdue',
            key,
            has ? `L${level} · ${kl}` : `${kl} · no level`,
            has
              ? `Purdue level ${level} (${PURDUE_NAME[level]}), ${kl} zones`
              : `${kl} zones without a Purdue level`,
            members,
            namesFilter(members),
          ),
        );
      }
    }
  } else {
    // Name pattern: a common stem before a trailing number first ("office-b" in
    // office-b001 … office-b049), then a common first word for the zones left.
    const rest: Zone[] = [];
    const stems = new Map<string, Array<{ z: Zone; digits: string }>>();
    for (const z of zones) {
      const n = numbered(z.name);
      if (!n) {
        rest.push(z);
        continue;
      }
      const k = `${z.kind}:${n.stem.toLowerCase()}`;
      (stems.get(k) ?? stems.set(k, []).get(k)!).push({ z, digits: n.digits });
    }
    for (const [k, list] of stems) {
      if (list.length < MIN_PATTERN) {
        rest.push(...list.map((x) => x.z));
        continue;
      }
      const stem = numbered(list[0]!.z.name)!.stem;
      const nums = list.map((x) => Number(x.digits)).sort((a, b) => a - b);
      const lo = list.find((x) => Number(x.digits) === nums[0])!.digits;
      const hi = list.find((x) => Number(x.digits) === nums[nums.length - 1])!.digits;
      const contiguous = nums.every((n, i) => i === 0 || n === nums[i - 1]! + 1);
      const plain = /^[^\s",*!()]+$/.test(stem);
      out.push(
        make(
          'prefix',
          `prefix:${k}`,
          `${stem}${lo}${contiguous ? '–' : '…'}${hi}`,
          `${list.length} zones named ${stem}${lo} to ${stem}${hi}`,
          list.map((x) => x.z),
          plain ? `zone:${stem}*` : namesFilter(list.map((x) => x.z)),
        ),
      );
    }
    for (const z of rest) {
      const w = firstWord(z.name);
      if (w) add(`${z.kind}:${w.toLowerCase()}`, z);
    }
    for (const [k, members] of buckets) {
      if (members.length < MIN_PATTERN) continue;
      const word = firstWord(members[0]!.name)!;
      const plain = /^[^\s",*!()]+$/.test(word);
      out.push(
        make(
          'prefix',
          `word:${k}`,
          `${word}*`,
          `${members.length} zones named ${word}…`,
          members,
          plain ? `zone:${word}*` : namesFilter(members),
        ),
      );
    }
  }
  return out.sort((a, b) => collator.compare(a.label, b.label) || (a.key < b.key ? -1 : 1));
}

/** How many boxes the overview draws with these groups collapsed. */
export function unitCount(zoneCount: number, groups: readonly ZoneGroup[]): number {
  return zoneCount - groups.reduce((a, g) => a + g.zoneIds.length, 0) + groups.length;
}

export interface Grouping {
  dim: GroupDim;
  /** The dimension was chosen automatically. */
  auto: boolean;
  groups: ZoneGroup[];
}

/**
 * The grouping to apply. `auto`: none up to AUTO_GROUP_MIN_ZONES zones with devices; above,
 * the first of name pattern, Purdue level and kind that brings the overview down to that
 * many boxes, else the one that comes closest.
 */
export function resolveGrouping(by: GroupBy, zones: readonly Zone[]): Grouping {
  const live = zones.filter((z) => z.deviceCount > 0);
  if (by !== 'auto') return { dim: by, auto: false, groups: groupZones(live, by) };
  if (live.length <= AUTO_GROUP_MIN_ZONES) return { dim: 'none', auto: true, groups: [] };
  let best: Grouping = { dim: 'none', auto: true, groups: [] };
  let bestUnits = live.length;
  for (const dim of ['prefix', 'purdue', 'kind'] as const) {
    const groups = groupZones(live, dim);
    const units = unitCount(live.length, groups);
    if (groups.length && units <= AUTO_GROUP_MIN_ZONES) return { dim, auto: true, groups };
    if (units < bestUnits) {
      best = { dim, auto: true, groups };
      bestUnits = units;
    }
  }
  return best;
}

/**
 * Keys of the open groups: every group when everything is expanded, else those opened by
 * hand and those holding an expanded zone (opening a zone opens its group).
 */
export function openGroupKeys(
  groups: readonly ZoneGroup[],
  open: ReadonlySet<string> | 'all',
  expandedZones: ReadonlySet<string> | 'all',
): Set<string> {
  if (open === 'all' || expandedZones === 'all') return new Set(groups.map((g) => g.key));
  const out = new Set<string>();
  for (const g of groups)
    if (open.has(g.key) || g.zoneIds.some((id) => expandedZones.has(id))) out.add(g.key);
  return out;
}

/**
 * Opening a group of at least this many zones shows it on its own (`gf=`): drawn among the
 * other zones, 49 boxes make one unreadable grid with every edge of the site through it.
 */
export const FOCUS_MIN_ZONES = 12;

/**
 * The model restricted to the zones of one open group: their nodes and the edges between
 * them. Edges to the rest of the site are left out (the banner says so).
 */
export function onlyGroupZones(model: GraphModel, zoneIds: readonly string[]): GraphModel {
  const ids = new Set(zoneIds);
  const keep = model.nodes.filter((n) => n.zoneId && ids.has(n.zoneId)).map((n) => n.id);
  const kept = new Set(keep);
  const edges = model.edges.filter((e) => kept.has(e.source) && kept.has(e.target));
  const sub = subModel({ ...model, focus: undefined }, edges, keep);
  return {
    ...sub,
    focus: model.focus && kept.has(model.focus.start) ? model.focus : undefined,
    zoneGroups: model.zoneGroups?.filter((g) => g.zoneIds.some((id) => ids.has(id))),
  };
}

/** The group a zone belongs to. */
export function groupOfZone(groups: readonly ZoneGroup[], zoneId: string): ZoneGroup | undefined {
  return groups.find((g) => g.zoneIds.includes(zoneId));
}

/**
 * Folds the collapsed groups of a drawn model into one node each. Groups with fewer than
 * two members in the view are left alone (a filter can leave one zone of a group). Every
 * group is reported in `zoneGroups`, open or not, for the layout and the list.
 */
export function foldGroups(
  model: GraphModel,
  groups: readonly ZoneGroup[],
  open: ReadonlySet<string>,
): GraphModel {
  if (!groups.length) return model;
  const zoneById = new Map(model.zones.map((z) => [z.id, z]));
  const fold = new Map<string, ZoneGroup>();
  const infos: ZoneGroupInfo[] = [];
  for (const g of groups) {
    const present = g.zoneIds.filter((id) => zoneById.has(id));
    if (present.length < 2) continue;
    const isOpen = open.has(g.key);
    infos.push({ key: g.key, label: g.label, title: g.title, zoneIds: present, open: isOpen });
    if (!isOpen) for (const id of present) fold.set(id, g);
  }
  if (!fold.size) return { ...model, zoneGroups: infos };

  const groupNodes = new Map<string, GNode>();
  const groupNode = (g: ZoneGroup): GNode => {
    let n = groupNodes.get(g.key);
    if (n) return n;
    const members = g.zoneIds.map((id) => zoneById.get(id)).filter((z): z is Zone => !!z);
    const zone = create(ZoneSchema, {
      id: groupZoneId(g.key),
      siteId: members[0]?.siteId ?? '',
      name: g.label,
      kind: g.kind,
      purdueLevel: g.purdueLevel,
      cidrs: [],
      passiveOnly: members.every((z) => z.passiveOnly),
      deviceCount: members.reduce((a, z) => a + z.deviceCount, 0),
    });
    n = {
      id: zoneNodeId(zone.id),
      type: 'zone',
      label: g.label,
      zoneId: zone.id,
      zone,
      members: [],
      count: 0,
      kindCounts: new Map(),
      provisional: false,
      inferred: false,
      thirdParty: false,
      innerConversations: 0,
      degree: 0,
      bytes: 0,
      zoneGroup: { key: g.key, dim: g.dim, title: g.title, zones: members, filter: g.filter },
    };
    groupNodes.set(g.key, n);
    return n;
  };

  const remap = new Map<string, string>();
  const nodes: GNode[] = [];
  for (const n of model.nodes) {
    const g = n.zoneId ? fold.get(n.zoneId) : undefined;
    if (!g) {
      // Copied: `tally` recomputes degrees on the folded edges.
      nodes.push({ ...n });
      continue;
    }
    const gn = groupNode(g);
    if (n.type === 'device' && n.pinned) {
      // The selection or the focus stays drawn, in the group's box. A collapsed zone already
      // counts it; a device drawn in an open zone is counted here.
      nodes.push({ ...n, zoneId: gn.zoneId });
      if (!model.nodeById.has(zoneNodeId(n.zoneId!))) gn.count! += 1;
      continue;
    }
    remap.set(n.id, gn.id);
    const kinds = gn.kindCounts as Map<number, number>;
    if (n.type === 'device') {
      gn.count! += 1;
      if (n.device) gn.members!.push(n.device);
      kinds.set(n.kind ?? 0, (kinds.get(n.kind ?? 0) ?? 0) + 1);
    } else {
      gn.count! += nodeCount(n);
      gn.members!.push(...(n.members ?? []));
      if (n.kindCounts) for (const [k, c] of n.kindCounts) kinds.set(k, (kinds.get(k) ?? 0) + c);
      else for (const d of n.members ?? []) kinds.set(d.kind, (kinds.get(d.kind) ?? 0) + 1);
    }
    gn.innerConversations! += n.innerConversations ?? 0;
  }

  const byGroupId = new Map([...groupNodes.values()].map((n) => [n.id, n]));
  // ---- edges: one per region pair and class, totals summed --------------------------------
  const edges: GEdge[] = [];
  const merged = new Map<string, GEdge & { mixed?: boolean }>();
  const forward = new Map<string, number>();
  const backward = new Map<string, number>();
  for (const e of model.edges) {
    const s = remap.get(e.source) ?? e.source;
    const t = remap.get(e.target) ?? e.target;
    if (s === e.source && t === e.target) {
      edges.push(e);
      continue;
    }
    if (s === t) {
      const n = byGroupId.get(s);
      if (n && e.cls !== 'physical') n.innerConversations! += edgeConversationCount(e);
      continue;
    }
    const ordered = e.cls === 'third_party';
    const [a, b] = ordered || s < t ? [s, t] : [t, s];
    const id =
      e.cls === 'physical' ? `pl:${a}|${b}` : ordered ? `f:${e.cls}:${a}>${b}` : `f:${e.cls}:${a}|${b}`;
    let m = merged.get(id);
    if (!m) {
      m = {
        id,
        source: a,
        target: b,
        cls: e.cls,
        bytes: 0,
        flows: 0,
        lastSeen: 0,
        conversations: [],
        bidirectional: false,
        aggregated: true,
        conversationCount: 0,
        ...(e.cls === 'physical' ? { links: [], linkCount: 0 } : { summaries: [] }),
      };
      merged.set(id, m);
    }
    m.bytes += e.bytes;
    m.flows += e.flows;
    m.lastSeen = Math.max(m.lastSeen, e.lastSeen);
    m.conversations.push(...e.conversations);
    m.conversationCount! += edgeConversationCount(e);
    if (e.cls === 'physical') {
      m.links!.push(...(e.links ?? (e.link ? [e.link] : [])));
      m.linkCount! += edgeLinkCount(e);
      continue;
    }
    if (e.summaries) m.summaries?.push(...e.summaries);
    else m.mixed = true;
    m.bidirectional ||= e.bidirectional;
    if (!ordered) {
      const w = e.bytes + 1;
      if (s === a) forward.set(id, (forward.get(id) ?? 0) + w);
      else backward.set(id, (backward.get(id) ?? 0) + w);
    }
  }
  for (const m of merged.values()) {
    // Summary rows describe the whole edge only when every part came from them.
    if (m.mixed || !m.summaries?.length) delete m.summaries;
    delete m.mixed;
    if (m.cls !== 'physical' && m.cls !== 'third_party') {
      const f = forward.get(m.id) ?? 0;
      const b = backward.get(m.id) ?? 0;
      m.bidirectional ||= f > 0 && b > 0;
      if (b > f) [m.source, m.target] = [m.target, m.source];
    }
    edges.push(m);
  }

  const allNodes = [...nodes, ...groupNodes.values()];
  const deviceNode = new Map(model.deviceNode);
  for (const [d, n] of deviceNode) {
    const to = remap.get(n);
    if (to) deviceNode.set(d, to);
  }
  const zones = [
    ...model.zones.filter((z) => !fold.has(z.id)),
    ...[...groupNodes.values()].map((n) => n.zone!),
  ];
  const focus = model.focus && { ...model.focus, start: remap.get(model.focus.start) ?? model.focus.start };
  return {
    ...model,
    zones,
    nodes: allNodes,
    edges,
    nodeById: tally(allNodes, edges),
    edgeById: new Map(edges.map((e) => [e.id, e])),
    deviceNode,
    focus,
    zoneGroups: infos,
  };
}
