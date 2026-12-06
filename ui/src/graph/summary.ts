/**
 * The map at overview level, built from the server's GetGraphSummary instead of the whole
 * graph, so its cost does not depend on the number of devices.
 *
 *   - Every collapsed zone is one node sized by `Zone.device_count`; zone-to-zone and
 *     zone-to-organisation edges come from `FlowSummary` rows, cabling from `LinkSummary`.
 *   - Third-party conversations arrive unfolded with their endpoints and stay individual.
 *   - Expanding a zone fetches that zone with GetGraph (`zone:<name>` plus the filter); the
 *     responses are merged here. Edges from an expanded zone's devices to collapsed zones
 *     are derived from what GetGraph returned for the expanded zone (its far-end devices
 *     fold into their zone node), so summary rows touching an expanded zone are skipped.
 *   - Other detail (the selected device, the focus, an expanded organisation) is merged the
 *     same way.
 *
 * The device-level folding is delegated to the client aggregator (`aggregateGraph`); this
 * module adds what only the summary knows. Pure and deterministic.
 */
import { create } from '@bufbuild/protobuf';

import { FlowClass } from '@/gen/scanit/v1/model_pb';
import type {
  Conversation,
  DeviceSummary,
  ExternalEndpoint,
  FlowSummary,
  GetGraphResponse,
  GetGraphSummaryResponse,
  PhysicalLink,
} from '@/gen/scanit/v1/query_pb';
import { GetGraphResponseSchema } from '@/gen/scanit/v1/query_pb';
import { toNumber } from '@/lib/format';
import { tokenize } from '@/lib/filter/tokenize';

import type { AggregateOptions } from './aggregate';
import { aggregateGraph, applyFocus, INTERNET_KEY, tally } from './aggregate';
import type { ExternalGroup, GEdge, GNode, GraphModel } from './model';
import { clusterNodeId, groupId, zoneNodeId } from './model';

/** Cluster key of the node standing for the devices without a zone (summary overview). */
export const UNZONED_KEY = '__nozone';

/** Filter keys GetGraphSummary understands (zone and flow keys); anything else needs GetGraph. */
const SUMMARY_KEYS = new Set([
  'process',
  'tool',
  'account',
  'zone',
  'proto',
  'port',
  'class',
  'external',
  'country',
  'asn',
  'domain',
  'endpoint',
]);

/** True when the overview for this filter can come from GetGraphSummary. */
export function summaryFilter(q: string): boolean {
  return tokenize(q).every((t) => t.key !== undefined && SUMMARY_KEYS.has(t.key));
}

/**
 * One GetGraph response merged into the view. `zoneId` restricts it to that zone's edges,
 * `unzoned` to those of the devices without a zone (the "No zone" node opened, `zone:none`).
 */
export interface DetailPart {
  res: GetGraphResponse;
  zoneId?: string;
  unzoned?: boolean;
}

export interface SummaryLayers {
  physical: boolean;
  internal: boolean;
  external: boolean;
}

/**
 * Unions GetGraph responses, each record once. A part for a zone keeps only the devices,
 * links and conversations that touch that zone: `zone:<name>` also matches a zone *kind*
 * of the same name, and what the server sent beyond the zone is not wanted here.
 */
export function mergeDetail(
  zones: GetGraphSummaryResponse['zones'],
  parts: readonly DetailPart[],
  extra?: Pick<GetGraphSummaryResponse, 'thirdParty' | 'thirdPartyDevices' | 'thirdPartyExternals'>,
): GetGraphResponse {
  const devices = new Map<string, DeviceSummary>();
  const externals = new Map<string, ExternalEndpoint>();
  const links = new Map<string, PhysicalLink>();
  const conversations = new Map<string, Conversation>();
  let truncated = false;
  for (const { res, zoneId, unzoned } of parts) {
    truncated ||= res.truncated;
    const devById = new Map(res.devices.map((d) => [d.id, d]));
    const all = !zoneId && !unzoned;
    const ofPart = (d: DeviceSummary | undefined) => !!d && (unzoned ? !d.zoneId : d.zoneId === zoneId);
    const inZone = (id: string) => all || ofPart(devById.get(id));
    const used = new Set<string>();
    for (const c of res.conversations) {
      if (!inZone(c.srcDeviceId) && !(c.dstDeviceId && inZone(c.dstDeviceId))) continue;
      conversations.set(c.id, c);
      used.add(c.srcDeviceId);
      if (c.dstDeviceId) used.add(c.dstDeviceId);
    }
    for (const l of res.links) {
      if (!inZone(l.aDeviceId) && !inZone(l.bDeviceId)) continue;
      links.set(l.id, l);
      used.add(l.aDeviceId);
      used.add(l.bDeviceId);
    }
    for (const d of res.devices) if (all || ofPart(d) || used.has(d.id)) devices.set(d.id, d);
    for (const e of res.externals) externals.set(e.id, e);
  }
  for (const c of extra?.thirdParty ?? []) conversations.set(c.id, c);
  for (const d of extra?.thirdPartyDevices ?? []) if (!devices.has(d.id)) devices.set(d.id, d);
  for (const e of extra?.thirdPartyExternals ?? []) if (!externals.has(e.id)) externals.set(e.id, e);
  // Keep only conversations whose ends are known (a truncated part may lack one).
  const conv = [...conversations.values()].filter(
    (c) =>
      devices.has(c.srcDeviceId) &&
      (c.dstDeviceId ? devices.has(c.dstDeviceId) : externals.has(c.dstExternalId)),
  );
  return create(GetGraphResponseSchema, {
    zones,
    devices: [...devices.values()],
    externals: [...externals.values()],
    links: [...links.values()].filter((l) => devices.has(l.aDeviceId) && devices.has(l.bDeviceId)),
    conversations: conv,
    truncated,
  });
}

export interface SummaryModelInput {
  summary: GetGraphSummaryResponse;
  /** GetGraph responses for the expanded zones that have loaded, and other detail. */
  parts: readonly DetailPart[];
  /** Zones whose detail has loaded; other requested zones stay collapsed until it arrives. */
  loadedZones: ReadonlySet<string>;
  layers: SummaryLayers;
}

/** Group key for an external organisation as the summary names it (same as `externalGroupKey`). */
export function summaryGroupKey(asOrg: string): { key: string; label: string } {
  const label = asOrg || 'Unknown network';
  return { key: `net:${label.toLowerCase()}`, label };
}

export function summaryModel(input: SummaryModelInput, opts: AggregateOptions = {}): GraphModel {
  const { summary, layers } = input;
  const zoneIds = summary.zones.map((z) => z.id);
  const requested = opts.expandedZones === 'all' ? new Set(zoneIds) : (opts.expandedZones ?? new Set());
  const open = new Set([...requested].filter((id) => input.loadedZones.has(id)));
  const third = summary.thirdParty.filter((c) => (c.dstExternalId ? layers.external : layers.internal));
  const detail = mergeDetail(summary.zones, input.parts, {
    thirdParty: third,
    thirdPartyDevices: summary.thirdPartyDevices,
    thirdPartyExternals: summary.thirdPartyExternals,
  });
  const base = aggregateGraph(detail, { ...opts, expandedZones: open, focus: undefined });
  const nodeById = new Map(base.nodes.map((n) => [n.id, n]));
  const edgeById = new Map(base.edges.map((e) => [e.id, e]));
  const externalNode = new Map(base.externalNode);
  const deviceNode = new Map(base.deviceNode);
  const zoneById = new Map(summary.zones.map((z) => [z.id, z]));

  const kindsByZone = new Map(
    summary.zoneKinds.map((z) => [z.zoneId, new Map(z.kinds.map((k) => [k.kind as number, k.count]))]),
  );
  // ---- every collapsed zone is a node, sized by its device count --------------------------
  const zoneNode = (zid: string): GNode | undefined => {
    const zone = zoneById.get(zid);
    if (!zone || open.has(zid)) return undefined;
    const id = zoneNodeId(zid);
    let n = nodeById.get(id);
    if (!n) {
      n = {
        id,
        type: 'zone',
        label: zone.name,
        zoneId: zid,
        zone,
        members: [],
        provisional: false,
        inferred: false,
        thirdParty: false,
        innerConversations: 0,
        degree: 0,
        bytes: 0,
      };
      nodeById.set(id, n);
    }
    // Members hold only the devices some detail brought in; the zone stands for all of them.
    n.count = Math.max(zone.deviceCount, n.members?.length ?? 0);
    const kinds = kindsByZone.get(zid);
    if (kinds) n.kindCounts = kinds;
    return n;
  };
  for (const z of summary.zones) if (z.deviceCount > 0) zoneNode(z.id);
  // Devices without a zone (unplaced, pending review) have no zone box: one node stands for
  // those no detail drew, so the overview shows every device (laid out under "No zone").
  const unzonedKinds = kindsByZone.get('');
  const unzoned = unzonedKinds ? [...unzonedKinds.values()].reduce((a, c) => a + c, 0) : 0;
  // Unzoned devices some detail drew, one by one or in a same-kind cluster.
  const unzonedDrawn = [...nodeById.values()].reduce(
    (a, n) =>
      a + (n.zoneId ? 0 : n.type === 'device' ? 1 : n.type === 'cluster' ? (n.members?.length ?? 0) : 0),
    0,
  );
  if (unzoned > unzonedDrawn) {
    const id = clusterNodeId(UNZONED_KEY);
    const kinds = [...unzonedKinds!.keys()];
    nodeById.set(id, {
      id,
      type: 'cluster',
      label: 'No zone',
      clusterKey: UNZONED_KEY,
      kind: kinds.length === 1 ? kinds[0] : undefined,
      count: unzoned - unzonedDrawn,
      kindCounts: unzonedKinds,
      members: [],
      provisional: true,
      inferred: false,
      thirdParty: false,
      innerConversations: 0,
      degree: 0,
      bytes: 0,
    });
  }

  // ---- external organisations from the summary ----------------------------------------------
  const groupNode = (row: FlowSummary): GNode => {
    const { key, label } = opts.internetCollapsed
      ? { key: INTERNET_KEY, label: 'Internet' }
      : summaryGroupKey(row.dstAsOrg);
    const id = groupId(key);
    let n = nodeById.get(id);
    if (!n) {
      const group: ExternalGroup = {
        key,
        label,
        category: '',
        thirdParty: false,
        members: [],
        countries: [],
        count: 0,
        asn: key === INTERNET_KEY ? undefined : row.dstAsn || undefined,
      };
      n = {
        id,
        type: 'group',
        label,
        provisional: false,
        inferred: false,
        thirdParty: false,
        group,
        degree: 0,
        bytes: 0,
      };
      nodeById.set(id, n);
    }
    const g = n.group!;
    if (row.dstCountry && !g.countries.includes(row.dstCountry)) g.countries.push(row.dstCountry);
    return n;
  };
  /** Endpoints per group: summed over the rows of one zone, then the largest zone (zones overlap). */
  const groupCount = new Map<string, number>();
  const orgs = new Map<string, Set<string>>();

  // ---- flow rows ------------------------------------------------------------------------------
  const forward = new Map<string, number>();
  const backward = new Map<string, number>();
  const touched = new Set<string>();
  for (const row of summary.flows) {
    if (row.flowClass === FlowClass.THIRD_PARTY) continue; // returned unfolded above
    const external = !row.dstZoneId;
    if (external ? !layers.external : !layers.internal) continue;
    const src = zoneNode(row.srcZoneId);
    if (!src) continue; // expanded: its own GetGraph carries these flows
    let dst: GNode | undefined;
    if (external) {
      const { key } = summaryGroupKey(row.dstAsOrg);
      // An expanded organisation has its endpoints loaded through detail.
      if (
        !opts.internetCollapsed &&
        opts.expandedGroups?.has(key) &&
        base.nodes.some((n) => n.groupKey === key)
      )
        continue;
      dst = groupNode(row);
      const gk = dst.group!.key;
      groupCount.set(
        `${gk}|${row.srcZoneId}`,
        (groupCount.get(`${gk}|${row.srcZoneId}`) ?? 0) + row.dstEndpoints,
      );
      (orgs.get(gk) ?? orgs.set(gk, new Set()).get(gk)!).add(row.dstAsOrg || '?');
    } else {
      dst = zoneNode(row.dstZoneId);
      if (!dst) continue;
    }
    if (src.id === dst.id) {
      src.innerConversations = (src.innerConversations ?? 0) + row.conversations;
      continue;
    }
    const cls = external ? 'internet' : 'internal';
    const [from, to] = external && row.inbound ? [dst.id, src.id] : [src.id, dst.id];
    const [s, t] = from < to ? [from, to] : [to, from];
    const id = `f:${cls}:${s}|${t}`;
    let e = edgeById.get(id);
    if (!e) {
      e = {
        id,
        source: s,
        target: t,
        cls,
        bytes: 0,
        flows: 0,
        lastSeen: 0,
        conversations: [],
        bidirectional: false,
        aggregated: true,
      };
      edgeById.set(id, e);
    }
    if (!touched.has(id)) {
      // The summary is authoritative for a pair of collapsed regions: drop partial totals
      // that detail may have contributed.
      touched.add(id);
      e.bytes = 0;
      e.flows = 0;
      e.conversationCount = 0;
      e.summaries = [];
    }
    const bytes = toNumber(row.bytesOut) + toNumber(row.bytesIn);
    e.summaries!.push(row);
    e.bytes += bytes;
    e.flows += toNumber(row.flows);
    e.conversationCount! += row.conversations;
    e.aggregated = true;
    if (from === s) forward.set(id, (forward.get(id) ?? 0) + bytes + 1);
    else backward.set(id, (backward.get(id) ?? 0) + bytes + 1);
  }
  for (const id of touched) {
    const e = edgeById.get(id)!;
    const f = forward.get(id) ?? 0;
    const b = backward.get(id) ?? 0;
    e.bidirectional = f > 0 && b > 0;
    if ((b > f && e.source < e.target) || (f >= b && e.source > e.target))
      [e.source, e.target] = [e.target, e.source];
  }
  // A lone endpoint that detail drew individually joins its organisation's summary node
  // unless that organisation was expanded.
  for (const n of [...nodeById.values()]) {
    if (n.type !== 'external' || n.thirdParty || !n.groupKey || opts.expandedGroups?.has(n.groupKey))
      continue;
    const target = nodeById.get(groupId(n.groupKey));
    if (!target?.group || !n.external) continue;
    target.group.members.push(n.external);
    nodeById.delete(n.id);
    externalNode.set(n.external.id, target.id);
    for (const e of [...edgeById.values()]) {
      if (e.source !== n.id && e.target !== n.id) continue;
      edgeById.delete(e.id);
      const s = e.source === n.id ? target.id : e.source;
      const t = e.target === n.id ? target.id : e.target;
      const id = e.id.startsWith('f:')
        ? `f:${e.cls}:${s < t ? `${s}|${t}` : `${t}|${s}`}`
        : `${e.id}>${target.id}`;
      const into = edgeById.get(id);
      if (into) {
        into.conversations.push(...e.conversations);
        if (!into.summaries) {
          into.bytes += e.bytes;
          into.flows += e.flows;
        }
      } else edgeById.set(id, { ...e, id, source: s, target: t, aggregated: true });
    }
  }
  for (const n of nodeById.values()) {
    if (n.type !== 'group' || !n.group) continue;
    let total = 0;
    for (const [k, v] of groupCount) if (k.startsWith(`${n.group.key}|`)) total = Math.max(total, v);
    n.group.count = Math.max(n.group.members.length, total);
    if (n.group.key === INTERNET_KEY) n.group.category = `${orgs.get(INTERNET_KEY)?.size ?? 0} organisations`;
  }

  // ---- cabling between collapsed zones --------------------------------------------------------
  if (layers.physical) {
    for (const l of summary.links) {
      const a = zoneNode(l.aZoneId);
      const b = zoneNode(l.bZoneId);
      if (!a || !b || a.id === b.id) continue;
      const [s, t] = a.id < b.id ? [a.id, b.id] : [b.id, a.id];
      const id = `pl:${s}|${t}`;
      const e: GEdge = edgeById.get(id) ?? {
        id,
        source: s,
        target: t,
        cls: 'physical',
        bytes: 0,
        flows: 0,
        lastSeen: 0,
        conversations: [],
        bidirectional: false,
        links: [],
        aggregated: true,
      };
      e.linkCount = Math.max(l.links, e.links?.length ?? 0);
      edgeById.set(id, e);
    }
  }

  let nodes = [...nodeById.values()];
  let edges = [...edgeById.values()];
  let focus: GraphModel['focus'];
  if (opts.focus)
    ({ nodes, edges, focus } = applyFocus(nodes, edges, opts.focus, nodeById, externalNode, deviceNode));
  const finalNodes = tally(nodes, edges);
  const usedZones = new Set(nodes.map((n) => n.zoneId).filter(Boolean));
  const zones = summary.zones.filter((z) =>
    opts.focus ? usedZones.has(z.id) : z.deviceCount > 0 || usedZones.has(z.id),
  );
  const rowConversations = summary.flows.reduce(
    (a, r) => a + (r.flowClass === FlowClass.THIRD_PARTY ? 0 : r.conversations),
    0,
  );
  return {
    zones,
    nodes,
    edges,
    nodeById: finalNodes,
    edgeById: new Map(edges.map((e) => [e.id, e])),
    externalNode,
    deviceNode,
    truncated: summary.truncated || detail.truncated,
    focus,
    counts: {
      devices: summary.zones.reduce((a, z) => a + z.deviceCount, 0) + unzoned,
      externals: Math.max(
        detail.externals.length,
        [...nodeById.values()].reduce((a, n) => a + (n.type === 'group' ? (n.group?.count ?? 0) : 0), 0),
      ),
      links: summary.links.reduce((a, l) => a + l.links, 0),
      conversations: rowConversations + third.length,
    },
  };
}
