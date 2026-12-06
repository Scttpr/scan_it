/**
 * The "New" lens: what appeared since a cut-off (`since`, lib/since.ts), placed on the map.
 *
 * Where the data comes from: the overview (GetGraphSummary) carries no first-seen dates for
 * zone-to-zone traffic and lists devices only for expanded zones, so the new items are read
 * separately (ListDevices / ListConversations sorted by `first_seen desc`, stopped at the
 * cut-off; the same queries as the tables' "New since…"). This module maps them onto whatever the
 * map draws at its current level of detail: a new device folded into a collapsed zone lights
 * that zone and counts in its "3 new" badge; a new conversation lights the edge between the
 * nodes that stand for its two ends, aggregated or not.
 *
 * Pure.
 */
import type { Conversation, DeviceSummary } from '@/gen/scanit/v1/query_pb';

import type { GraphModel } from './model';
import { zoneNodeId } from './model';

export interface NewItems {
  devices: ReadonlyArray<Pick<DeviceSummary, 'id' | 'zoneId'>>;
  conversations: ReadonlyArray<Pick<Conversation, 'id' | 'srcDeviceId' | 'dstDeviceId' | 'dstExternalId'>>;
  /** Zone of a device that the model has not loaded (a conversation's far end). */
  zoneOf?: (deviceId: string) => string | undefined;
}

export interface NewHighlight {
  /** Nodes drawn at full strength: new devices (or the zone / cluster folding them) and the ends of new edges. */
  nodes: Set<string>;
  /** Edges carrying at least one new conversation. */
  edges: Set<string>;
  /** Device nodes that are themselves new (drawn with a "NEW" tag). */
  marked: Set<string>;
  /** Zone id -> new devices in it (the zone's "3 new" badge), whatever its level of detail. */
  zoneCounts: Map<string, number>;
}

type Model = Pick<GraphModel, 'nodeById' | 'edges' | 'deviceNode' | 'externalNode'>;

export function newHighlight(model: Model, items: NewItems): NewHighlight {
  const zoneById = new Map(items.devices.map((d) => [d.id, d.zoneId]));
  // A zone folded into a collapsed group (graph/zoneGroups.ts) is drawn by the group's node.
  const groupOf = new Map<string, { node: string; zone: string }>();
  for (const n of model.nodeById.values())
    if (n.zoneGroup && n.zoneId)
      for (const z of n.zoneGroup.zones) groupOf.set(z.id, { node: n.id, zone: n.zoneId });
  const nodeOfDevice = (id: string): string | undefined => {
    const n = model.deviceNode.get(id) ?? (model.nodeById.has(id) ? id : undefined);
    if (n) return n;
    const z = zoneById.get(id) ?? items.zoneOf?.(id);
    if (!z) return undefined;
    return model.nodeById.has(zoneNodeId(z)) ? zoneNodeId(z) : groupOf.get(z)?.node;
  };
  const out: NewHighlight = { nodes: new Set(), edges: new Set(), marked: new Set(), zoneCounts: new Map() };
  for (const d of items.devices) {
    if (d.zoneId) out.zoneCounts.set(d.zoneId, (out.zoneCounts.get(d.zoneId) ?? 0) + 1);
    const g = d.zoneId ? groupOf.get(d.zoneId) : undefined;
    if (g) out.zoneCounts.set(g.zone, (out.zoneCounts.get(g.zone) ?? 0) + 1);
    const n = nodeOfDevice(d.id);
    if (!n) continue;
    out.nodes.add(n);
    if (n === d.id && model.nodeById.get(n)?.type === 'device') out.marked.add(n);
  }
  const pairs = new Set<string>();
  const convIds = new Set<string>();
  for (const c of items.conversations) {
    convIds.add(c.id);
    const a = c.srcDeviceId ? nodeOfDevice(c.srcDeviceId) : undefined;
    const b = c.dstDeviceId
      ? nodeOfDevice(c.dstDeviceId)
      : c.dstExternalId
        ? model.externalNode.get(c.dstExternalId)
        : undefined;
    // Both ends light up even when no edge stands for the conversation at this level of
    // detail (folded into one zone, or between two devices drawn inside a collapsed zone).
    if (a) out.nodes.add(a);
    if (b) out.nodes.add(b);
    if (a && b && a !== b) {
      pairs.add(`${a}|${b}`);
      pairs.add(`${b}|${a}`);
    }
  }
  for (const e of model.edges) {
    if (e.cls === 'physical') continue;
    if (pairs.has(`${e.source}|${e.target}`) || e.conversations.some((c) => convIds.has(c.id))) {
      out.edges.add(e.id);
      out.nodes.add(e.source);
      out.nodes.add(e.target);
    }
  }
  return out;
}
