/**
 * The node / edge model drawn on the map, and small helpers shared by its producers and
 * consumers. The model is produced by `aggregateGraph` (graph/aggregate.ts).
 */
import type { DeviceKind } from '@/gen/scanit/v1/model_pb';
import { FlowClass } from '@/gen/scanit/v1/model_pb';
import type {
  Conversation,
  DeviceSummary,
  ExternalEndpoint,
  FlowSummary,
  PhysicalLink,
  Zone,
} from '@/gen/scanit/v1/query_pb';

import { protoText, toolText } from '@/lib/proto';

import type { FocusDir } from './neighbourhood';
import type { EdgeClass } from './palette';

export interface ExternalGroup {
  key: string;
  label: string;
  category: string;
  thirdParty: boolean;
  members: ExternalEndpoint[];
  countries: string[];
  /** Number of endpoints when they are not all loaded (overview from the server summary). */
  count?: number;
  asn?: number;
}

export type NodeType = 'device' | 'external' | 'group' | 'zone' | 'cluster';

export interface GNode {
  id: string;
  type: NodeType;
  label: string;
  zoneId?: string;
  kind?: DeviceKind;
  provisional: boolean;
  /** Never observed directly (e.g. an unmanaged switch deduced from MAC tables). */
  inferred: boolean;
  /** External endpoint or group reached by a third-party (vendor / maintenance) flow. */
  thirdParty: boolean;
  device?: DeviceSummary;
  external?: ExternalEndpoint;
  group?: ExternalGroup;
  /** Group key this external belongs to, when shown expanded. */
  groupKey?: string;
  /** Zone node: the zone it stands for. */
  zone?: Zone;
  /** Zone or cluster node: the devices folded into it (only the loaded ones, see `count`). */
  members?: DeviceSummary[];
  /** Zone node: devices per kind from the server summary, when its members are not all loaded. */
  kindCounts?: ReadonlyMap<number, number>;
  /** Zone node: how many devices it stands for, when its members are not all loaded. */
  count?: number;
  /** Cluster node: `<zone id>:<device kind>`. */
  clusterKey?: string;
  /** Device drawn individually although its zone is collapsed (selected, or on a third-party path). */
  pinned?: boolean;
  /**
   * Zone node standing for a collapsed group of zones (graph/zoneGroups.ts): its key, the
   * zones folded into it and a filter for their devices when one fits.
   */
  zoneGroup?: {
    key: string;
    dim: 'purdue' | 'kind' | 'prefix';
    title: string;
    zones: Zone[];
    filter?: string;
  };
  /** Conversations that stay inside this node (both ends folded into it). */
  innerConversations?: number;
  degree: number;
  bytes: number;
}

export interface GEdge {
  id: string;
  source: string;
  target: string;
  cls: EdgeClass;
  bytes: number;
  flows: number;
  lastSeen: number;
  conversations: Conversation[];
  /** Traffic was initiated from both ends (aggregated edges only): arrowheads on both sides. */
  bidirectional: boolean;
  /** A single physical link between two devices. */
  link?: PhysicalLink;
  /** Several physical links folded into one edge between regions (uplinks). */
  links?: PhysicalLink[];
  /** Overview rows from GetGraphSummary behind this edge (conversations are then not loaded). */
  summaries?: FlowSummary[];
  /** Conversation count when `conversations` holds only part of them (summary edges). */
  conversationCount?: number;
  /** Cabling count between two collapsed zones, from the summary (`links` is then empty). */
  linkCount?: number;
  /** True when at least one end stands for several devices. */
  aggregated: boolean;
}

export interface GraphModel {
  zones: Zone[];
  nodes: GNode[];
  edges: GEdge[];
  nodeById: Map<string, GNode>;
  edgeById: Map<string, GEdge>;
  /** External endpoint id -> id of the node that represents it (itself or its group). */
  externalNode: Map<string, string>;
  /** Device id -> id of the node that represents it (itself, its cluster or its zone). */
  deviceNode: Map<string, string>;
  truncated: boolean;
  /** The isolated neighbourhood, when a focus was asked for and found. */
  focus?: {
    /** Node the focus resolved to (the device itself, or the zone / cluster it is folded into). */
    start: string;
    hops: number;
    dir: FocusDir;
    /** Nodes reachable upstream / downstream within `hops` (the start excluded). */
    upstream: number;
    downstream: number;
  };
  counts: { devices: number; externals: number; links: number; conversations: number };
  /** Zone groups of the view (graph/zoneGroups.ts), open or collapsed. */
  zoneGroups?: ReadonlyArray<{ key: string; label: string; title: string; zoneIds: string[]; open: boolean }>;
}

export const groupId = (key: string): string => `grp:${key}`;
export const zoneNodeId = (zoneId: string): string => `zone:${zoneId}`;
export const clusterNodeId = (clusterKey: string): string => `cl:${clusterKey}`;

/** "a.b.example.co" -> "example.co" (good enough for grouping; not a public-suffix lookup). */
function baseDomain(domain: string): string {
  const parts = domain.toLowerCase().split('.').filter(Boolean);
  return parts.slice(-2).join('.');
}

export function externalGroupKey(e: ExternalEndpoint, thirdParty: boolean): { key: string; label: string } {
  const label = e.asOrg || baseDomain(e.domain) || 'Unknown network';
  return { key: `${thirdParty ? 'tp' : 'net'}:${label.toLowerCase()}`, label };
}

export function conversationClass(c: Conversation): EdgeClass {
  if (c.flowClass === FlowClass.THIRD_PARTY) return 'third_party';
  return c.dstExternalId ? 'internet' : 'internal';
}

/**
 * Who started the conversation. Inbound conversations are stored from the internal
 * device's side (`src_device_id` is the internal end) with `inbound = true`: read them as
 * external -> device.
 */
export function conversationDirection(c: Conversation): 'outbound' | 'inbound' {
  return c.inbound && c.dstExternalId ? 'inbound' : 'outbound';
}

/** Edge width in pixels from traffic volume (log scale). Physical links have a fixed width. */
export function edgeWidth(
  e: Pick<GEdge, 'cls' | 'bytes'> & { aggregated?: boolean; links?: unknown[]; linkCount?: number },
): number {
  // Presence-only (agent sightings): no volume, so a fixed width rather than a hairline.
  if (e.cls !== 'physical' && e.bytes === 0) return e.cls === 'third_party' ? 2.2 : 1.6;
  if (e.cls === 'physical')
    return e.links ? Math.min(4, 1.4 + Math.log2((e.linkCount ?? e.links.length) + 1) * 0.6) : 1.2;
  const w = 0.7 + Math.max(0, Math.log10(Math.max(1, e.bytes)) - 4) * 0.7;
  return Math.min(e.aggregated ? 9 : 6, Math.max(0.7, w)) * (e.cls === 'third_party' ? 1.35 : 1);
}

/** Most used application protocols on an edge, by volume. */
export function topProtocols(convs: readonly Conversation[], max = 3): string[] {
  const by = new Map<string, number>();
  for (const c of convs) {
    const k = protoText(c) || (c.dstPort ? `port ${c.dstPort}` : 'other');
    by.set(k, (by.get(k) ?? 0) + Number(c.bytesIn) + Number(c.bytesOut));
  }
  return [...by.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .slice(0, max)
    .map(([k]) => k);
}

/** Devices (zone, cluster) or endpoints (group) a node stands for, loaded or not. */
export function nodeCount(n: Pick<GNode, 'type' | 'count' | 'members' | 'group'>): number {
  if (n.type === 'group') return n.group?.count ?? n.group?.members.length ?? 0;
  return n.count ?? n.members?.length ?? 0;
}

/** Conversations behind an edge, including those only counted by the summary. */
export const edgeConversationCount = (e: Pick<GEdge, 'conversations' | 'conversationCount'>): number =>
  e.conversationCount ?? e.conversations.length;

/** Physical links behind an edge. */
export const edgeLinkCount = (e: Pick<GEdge, 'link' | 'links' | 'linkCount'>): number =>
  e.linkCount ?? e.links?.length ?? (e.link ? 1 : 0);

/** What an edge's conversations (or summary rows) say beyond volume. */
export interface EdgeFlags {
  /** Some volume is an estimate from sampled traffic. */
  sampled: boolean;
  /** Writes to an industrial device were observed (value changes, downloads). */
  writes: boolean;
  /** Only agent sightings without byte counts: show "seen", never "0 B". */
  sightingsOnly: boolean;
  /** Remote-access tools and accounts on third-party conversations. */
  tools: string[];
  accounts: string[];
}

export function edgeFlags(e: Pick<GEdge, 'conversations' | 'summaries'>): EdgeFlags {
  if (e.summaries)
    return {
      sampled: e.summaries.some((r) => r.sampled),
      writes: e.summaries.some((r) => r.writesObserved),
      sightingsOnly: false,
      tools: [],
      accounts: [],
    };
  const c = e.conversations;
  return {
    sampled: c.some((x) => x.sampled),
    writes: c.some((x) => x.writesObserved),
    sightingsOnly: c.length > 0 && c.every((x) => isSightingsOnly(x)),
    tools: [
      ...new Set(c.map((x) => toolText(x.remoteAccessTool, x.remoteAccessEvidence)).filter(Boolean)),
    ].sort(),
    accounts: [...new Set(c.map((x) => x.remoteAccessAccount).filter(Boolean))].sort(),
  };
}

/** A conversation reported by a host agent as socket sightings, with no byte counters. */
export function isSightingsOnly(c: Pick<Conversation, 'presenceOnly'>): boolean {
  return c.presenceOnly;
}

/** Summary protocols with the decoded/guessed convention ("modbus" / "modbus?"). */
export function summaryProtocols(rows: readonly FlowSummary[], max = 5): string[] {
  const out: string[] = [];
  for (const r of rows)
    r.topAppProtos.forEach((p, i) => {
      const t = r.topAppProtosDecoded[i] ? p : `${p}?`;
      if (!out.includes(t)) out.push(t);
    });
  return out.slice(0, max);
}
