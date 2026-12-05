/**
 * Progressive disclosure for the map: turns a GetGraph response into the model to draw,
 * at the level of detail the user asked for.
 *
 *   - A collapsed zone is ONE node; a flow between two regions (zone, external
 *     organisation) is ONE edge whatever the number of conversations behind it.
 *   - An expanded zone shows its devices. Edges are per device there and still folded
 *     towards collapsed regions (device -> collapsed zone = one edge).
 *   - Inside an expanded zone, a large group of same-kind end devices is drawn as one
 *     cluster node with a count until that cluster is expanded.
 *   - Devices on a third-party path, and the selected device, are always drawn
 *     individually ("pinned"), so vendor access is never hidden inside an aggregate.
 *
 * Pure and deterministic. This is the seam for a future server-side aggregate endpoint:
 * anything that returns a `GraphModel` for the same options can replace it.
 */
import { DeviceKind, FlowClass } from '@/gen/scanit/v1/model_pb';
import type { DeviceSummary, GetGraphResponse } from '@/gen/scanit/v1/query_pb';
import { toNumber, tsToMs } from '@/lib/format';

import type { ExternalGroup, GEdge, GNode, GraphModel } from './model';
import {
  clusterNodeId,
  conversationClass,
  conversationDirection,
  externalGroupKey,
  groupId,
  zoneNodeId,
} from './model';
import type { FocusSpec } from './neighbourhood';
import { filterNeighbourhood } from './neighbourhood';
import { kindFamily } from './palette';

export interface AggregateOptions {
  /** Zone ids shown with their devices, or 'all'. Default: none (overview). */
  expandedZones?: ReadonlySet<string> | 'all';
  /** Keys of external organisation groups shown as individual endpoints. */
  expandedGroups?: ReadonlySet<string>;
  /** Cluster keys (`<zone id>:<device kind>`) shown as individual devices. */
  expandedClusters?: ReadonlySet<string>;
  /** Fold every internet organisation into one "Internet" node (third parties are never folded). */
  internetCollapsed?: boolean;
  /** Device ids always drawn individually (the selection). */
  pinned?: ReadonlySet<string>;
  /** Same-kind end devices in one zone are clustered from this count. 0 disables clustering. */
  clusterMin?: number;
  /** Keep only what is within `hops` of this node, upstream, downstream or both. */
  focus?: FocusSpec;
}

/** The contract a server-side aggregation would have to honour to replace `aggregateGraph`. */
export type GraphAggregator = (res: GetGraphResponse, opts?: AggregateOptions) => GraphModel;

export const DEFAULT_CLUSTER_MIN = 24;
/** Group key of the single node that stands for the whole internet. */
export const INTERNET_KEY = '*internet';

const byId = <T extends { id: string }>(a: T, b: T) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

function clusterable(d: DeviceSummary): boolean {
  const f = kindFamily(d.kind);
  return f === 'endpoint' || f === 'unknown' || f === 'operator' || d.kind === DeviceKind.SERVER;
}

export const aggregateGraph: GraphAggregator = (res, opts = {}) => {
  const expandedZones = opts.expandedZones ?? new Set<string>();
  const zoneOpen = (id: string) => expandedZones === 'all' || expandedZones.has(id);
  const expandedGroups = opts.expandedGroups ?? new Set<string>();
  const expandedClusters = opts.expandedClusters ?? new Set<string>();
  const clusterMin = opts.clusterMin ?? DEFAULT_CLUSTER_MIN;
  const knownZones = new Set(res.zones.map((z) => z.id));
  const zoneById = new Map(res.zones.map((z) => [z.id, z]));
  const devices = [...res.devices].sort(byId);
  const deviceById = new Map(devices.map((d) => [d.id, d]));

  // ---- which devices must stay individually visible -------------------------------------
  const pinned = new Set<string>();
  for (const id of opts.pinned ?? []) if (deviceById.has(id)) pinned.add(id);
  const selectedPins = new Set(pinned);
  /** Device id -> its zone node, for devices pinned only by a third-party path in a collapsed zone. */
  const softPinned = new Map<string, string>();
  const tpExternal = new Set<string>();
  for (const c of res.conversations) {
    if (c.flowClass !== FlowClass.THIRD_PARTY) continue;
    if (deviceById.has(c.srcDeviceId)) pinned.add(c.srcDeviceId);
    if (c.dstDeviceId && deviceById.has(c.dstDeviceId)) pinned.add(c.dstDeviceId);
    if (c.dstExternalId) tpExternal.add(c.dstExternalId);
  }

  // ---- device representatives ---------------------------------------------------------
  const nodeById = new Map<string, GNode>();
  const deviceNode = new Map<string, string>();
  const deviceAsNode = (d: DeviceSummary, isPinned: boolean) => {
    nodeById.set(d.id, {
      id: d.id,
      type: 'device',
      label: d.displayName || d.primaryIp || d.primaryMac || d.id,
      zoneId: d.zoneId,
      kind: d.kind,
      provisional: d.provisional,
      inferred: d.kind === DeviceKind.UNKNOWN_SWITCH,
      thirdParty: false,
      device: d,
      pinned: isPinned || undefined,
      degree: 0,
      bytes: 0,
    });
    deviceNode.set(d.id, d.id);
  };

  const perZone = new Map<string, DeviceSummary[]>();
  for (const d of devices) {
    const z = knownZones.has(d.zoneId) ? d.zoneId : '';
    (perZone.get(z) ?? perZone.set(z, []).get(z)!).push(d);
  }
  for (const [zid, list] of [...perZone.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const open = zid === '' || zoneOpen(zid);
    if (!open) {
      // The zone node stands for the whole zone. Pinned devices are called out next to it:
      // the selected one carries all of its own edges; a device pinned only because it is on
      // a third-party path carries just those, its ordinary traffic stays with the zone.
      const id = zoneNodeId(zid);
      for (const d of list) {
        if (!pinned.has(d.id)) continue;
        deviceAsNode(d, true);
        if (!selectedPins.has(d.id)) softPinned.set(d.id, id);
      }
      {
        const zone = zoneById.get(zid)!;
        nodeById.set(id, {
          id,
          type: 'zone',
          label: zone.name,
          zoneId: zid,
          zone,
          members: list,
          provisional: false,
          inferred: false,
          thirdParty: false,
          innerConversations: 0,
          degree: 0,
          bytes: 0,
        });
        for (const d of list) if (!pinned.has(d.id)) deviceNode.set(d.id, id);
      }
      continue;
    }
    // Expanded zone: cluster large same-kind groups of end devices.
    const byKind = new Map<number, DeviceSummary[]>();
    for (const d of list) {
      if (pinned.has(d.id) || !clusterable(d)) continue;
      (byKind.get(d.kind) ?? byKind.set(d.kind, []).get(d.kind)!).push(d);
    }
    const clustered = new Map<string, string>();
    for (const [kind, group] of [...byKind.entries()].sort((a, b) => a[0] - b[0])) {
      const key = `${zid}:${kind}`;
      if (clusterMin <= 0 || group.length < clusterMin || expandedClusters.has(key)) continue;
      const id = clusterNodeId(key);
      nodeById.set(id, {
        id,
        type: 'cluster',
        label: '',
        zoneId: zid || undefined,
        kind,
        clusterKey: key,
        members: group,
        provisional: false,
        inferred: false,
        thirdParty: false,
        innerConversations: 0,
        degree: 0,
        bytes: 0,
      });
      for (const d of group) clustered.set(d.id, id);
    }
    for (const d of list) {
      const c = clustered.get(d.id);
      if (c) deviceNode.set(d.id, c);
      else deviceAsNode(d, false);
    }
  }

  // ---- externals: one node per organisation unless expanded -----------------------------
  const externalNode = new Map<string, string>();
  const groups = new Map<string, ExternalGroup>();
  for (const e of [...res.externals].sort(byId)) {
    const thirdParty = tpExternal.has(e.id);
    const { key, label } = externalGroupKey(e, thirdParty);
    let g = groups.get(key);
    if (!g) {
      g = { key, label, category: e.category, thirdParty, members: [], countries: [] };
      groups.set(key, g);
    }
    g.members.push(e);
    if (e.country && !g.countries.includes(e.country)) g.countries.push(e.country);
    if (!g.category) g.category = e.category;
  }
  if (opts.internetCollapsed) {
    const net = [...groups.values()].filter((g) => !g.thirdParty).sort((a, b) => (a.key < b.key ? -1 : 1));
    const members = net.flatMap((g) => g.members);
    if (members.length) {
      const all: ExternalGroup = {
        key: INTERNET_KEY,
        label: 'Internet',
        category: `${net.length} organisations`,
        thirdParty: false,
        members,
        countries: [...new Set(net.flatMap((g) => g.countries))].sort(),
      };
      const id = groupId(INTERNET_KEY);
      nodeById.set(id, {
        id,
        type: 'group',
        label: all.label,
        provisional: false,
        inferred: false,
        thirdParty: false,
        group: all,
        degree: 0,
        bytes: 0,
      });
      for (const m of members) externalNode.set(m.id, id);
      for (const g of net) groups.delete(g.key);
    }
  }
  for (const g of [...groups.values()].sort((a, b) => (a.key < b.key ? -1 : 1))) {
    if (g.members.length > 1 && !expandedGroups.has(g.key)) {
      const id = groupId(g.key);
      nodeById.set(id, {
        id,
        type: 'group',
        label: g.label,
        provisional: false,
        inferred: false,
        thirdParty: g.thirdParty,
        group: g,
        degree: 0,
        bytes: 0,
      });
      for (const m of g.members) externalNode.set(m.id, id);
    } else {
      for (const m of g.members) {
        nodeById.set(m.id, {
          id: m.id,
          type: 'external',
          label: m.domain || m.ip || m.id,
          provisional: false,
          inferred: false,
          thirdParty: g.thirdParty,
          external: m,
          group: g,
          groupKey: g.key,
          degree: 0,
          bytes: 0,
        });
        externalNode.set(m.id, m.id);
      }
    }
  }

  // ---- edges ----------------------------------------------------------------------------
  const edgeById = new Map<string, GEdge>();
  const isAggregate = (id: string) => {
    const t = nodeById.get(id)?.type;
    return t === 'zone' || t === 'cluster' || t === 'group';
  };
  /** Where ordinary (non third-party) links and flows of a device attach. */
  const flowNode = (deviceId: string) => softPinned.get(deviceId) ?? deviceNode.get(deviceId);
  for (const l of [...res.links].sort(byId)) {
    const a = flowNode(l.aDeviceId);
    const b = flowNode(l.bDeviceId);
    if (!a || !b || a === b) continue;
    const last = tsToMs(l.lastSeen) ?? 0;
    if (!isAggregate(a) && !isAggregate(b)) {
      const id = `l:${l.id}`;
      edgeById.set(id, {
        id,
        source: a,
        target: b,
        cls: 'physical',
        bytes: 0,
        flows: 0,
        lastSeen: last,
        conversations: [],
        bidirectional: false,
        link: l,
        aggregated: false,
      });
      continue;
    }
    const [s, t] = a < b ? [a, b] : [b, a];
    const id = `pl:${s}|${t}`;
    let e = edgeById.get(id);
    if (!e) {
      e = {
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
      edgeById.set(id, e);
    }
    e.links!.push(l);
    e.lastSeen = Math.max(e.lastSeen, last);
  }

  // Volume initiated from the edge's `source` side, to decide direction afterwards.
  const forward = new Map<string, number>();
  const backward = new Map<string, number>();
  for (const c of [...res.conversations].sort(byId)) {
    const cls = conversationClass(c);
    const end = cls === 'third_party' ? (id: string) => deviceNode.get(id) : flowNode;
    const inner = end(c.srcDeviceId);
    const outer = c.dstExternalId ? externalNode.get(c.dstExternalId) : end(c.dstDeviceId);
    if (!inner || !outer) continue;
    if (inner === outer) {
      const n = nodeById.get(inner);
      if (n) n.innerConversations = (n.innerConversations ?? 0) + 1;
      continue;
    }
    const [from, to] = conversationDirection(c) === 'inbound' ? [outer, inner] : [inner, outer];
    const bytes = toNumber(c.bytesIn) + toNumber(c.bytesOut);
    // Third-party paths keep their direction and are never merged with the reverse flow.
    const ordered = cls === 'third_party';
    const [s, t] = ordered || from < to ? [from, to] : [to, from];
    const id = ordered ? `f:${cls}:${s}>${t}` : `f:${cls}:${s}|${t}`;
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
        aggregated: isAggregate(s) || isAggregate(t),
      };
      edgeById.set(id, e);
    }
    e.conversations.push(c);
    e.bytes += bytes;
    e.flows += toNumber(c.flows);
    e.lastSeen = Math.max(e.lastSeen, tsToMs(c.lastSeen) ?? 0);
    if (from === s) forward.set(id, (forward.get(id) ?? 0) + bytes + 1);
    else backward.set(id, (backward.get(id) ?? 0) + bytes + 1);
  }
  for (const e of edgeById.values()) {
    if (e.cls === 'physical' || e.cls === 'third_party') continue;
    const f = forward.get(e.id) ?? 0;
    const b = backward.get(e.id) ?? 0;
    e.bidirectional = f > 0 && b > 0;
    // The arrow points the way most of the traffic was initiated.
    if (b > f) [e.source, e.target] = [e.target, e.source];
  }

  let nodes = [...nodeById.values()];
  let edges = [...edgeById.values()];

  let focus: GraphModel['focus'];
  if (opts.focus)
    ({ nodes, edges, focus } = applyFocus(nodes, edges, opts.focus, nodeById, externalNode, deviceNode));

  const finalNodes = tally(nodes, edges);
  const usedZones = new Set(nodes.map((n) => n.zoneId).filter(Boolean));
  return {
    zones: res.zones.filter((z) =>
      !opts.focus ? perZone.has(z.id) || !res.devices.length : usedZones.has(z.id),
    ),
    nodes,
    edges,
    nodeById: finalNodes,
    edgeById: new Map(edges.map((e) => [e.id, e])),
    externalNode,
    deviceNode,
    truncated: res.truncated,
    focus,
    counts: {
      devices: res.devices.length,
      externals: res.externals.length,
      links: res.links.length,
      conversations: res.conversations.length,
    },
  };
};

/** Keeps what is within `hops` of `start` over the given edges, whatever the direction. */
export function neighbourhood(
  nodes: GNode[],
  edges: GEdge[],
  start: string,
  hops: number,
): { nodes: GNode[]; edges: GEdge[] } {
  const r = filterNeighbourhood(nodes, edges, start, hops, 'both');
  return { nodes: r.nodes, edges: r.edges };
}

/** Resolves the focus id (a node, or a device / external folded into one) and isolates it. */
export function applyFocus(
  nodes: GNode[],
  edges: GEdge[],
  spec: FocusSpec,
  nodeById: ReadonlyMap<string, GNode>,
  externalNode: ReadonlyMap<string, string>,
  deviceNode: ReadonlyMap<string, string>,
): { nodes: GNode[]; edges: GEdge[]; focus: GraphModel['focus'] } {
  const start = nodeById.has(spec.id) ? spec.id : (externalNode.get(spec.id) ?? deviceNode.get(spec.id));
  if (!start) return { nodes, edges, focus: undefined };
  const dir = spec.dir ?? 'both';
  const r = filterNeighbourhood(nodes, edges, start, spec.hops, dir);
  return {
    nodes: r.nodes,
    edges: r.edges,
    focus: { start, hops: spec.hops, dir, upstream: r.upstream, downstream: r.downstream },
  };
}

/** Resets and recomputes node degree and volume from the edges; returns the node index. */
export function tally(nodes: GNode[], edges: GEdge[]): Map<string, GNode> {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  for (const n of nodes) {
    n.degree = 0;
    n.bytes = 0;
  }
  for (const e of edges) {
    const s = byId.get(e.source)!;
    const t = byId.get(e.target)!;
    s.degree++;
    t.degree++;
    s.bytes += e.bytes;
    t.bytes += e.bytes;
  }
  return byId;
}
