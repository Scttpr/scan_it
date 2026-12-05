/**
 * A device's dependencies, from its conversations: pure logic, no React.
 *
 *   upstream   = who initiates towards the device ("talks to it", "who reaches this?")
 *   downstream = what the device initiates towards ("it talks to", "what does it depend on?")
 *
 * Same reading of direction as the map's isolation (graph/neighbourhood.ts): a conversation
 * goes from its initiator (`src`) to the responder (`dst`); an inbound external conversation
 * is stored from the internal side and read as external -> device.
 *
 * Peers are grouped by zone (external peers by organisation, under "Internet" or "Third
 * parties"), and each zone group gets the flow-matrix policy checks (`assessCell`) for the
 * direction it is crossed in, so a dependency that breaks the Purdue model stands out here
 * exactly as it does on /flows.
 */
import type { Axis, Risk } from '@/components/flows/matrix';
import { assessCell, compareAxes, INTERNET, THIRD_PARTY, zoneAxes } from '@/components/flows/matrix';
import { FlowClass } from '@/gen/scanit/v1/model_pb';
import type { Conversation, DeviceSummary, ExternalEndpoint, Zone } from '@/gen/scanit/v1/query_pb';
import { externalGroupKey } from '@/graph/model';
import { tsToMs } from '@/lib/format';
import { protoText, toolText } from '@/lib/proto';

export type Side = 'upstream' | 'downstream';

const TRANSPORT: Record<number, string> = { 1: 'TCP', 2: 'UDP', 3: 'ICMP', 4: 'other' };

export interface ProtoUse {
  /** Display text with the conventions: "s7comm", "modbus?" (guessed), or "TCP/8080" when unknown. */
  text: string;
  /** Decoded from the traffic (false: guessed from the port, or unknown). */
  decoded: boolean;
  /** "TCP/102", "UDP/161"… */
  ports: string[];
  bytes: number;
  conversations: number;
  sampled: boolean;
}

export interface Peer {
  /** `d:<device id>` or `o:<organisation>`. */
  key: string;
  type: 'device' | 'external';
  /** Device id, or the id of the busiest endpoint of the organisation. */
  id: string;
  name: string;
  device?: DeviceSummary;
  externals: ExternalEndpoint[];
  conversations: Conversation[];
  protos: ProtoUse[];
  bytes: number;
  sampled: boolean;
  /** Every conversation is agent sightings without byte counters: show "seen ×n", not a volume. */
  sightingsOnly: boolean;
  sightings: number;
  writes: boolean;
  thirdParty: boolean;
  tools: string[];
  lastSeen: number;
}

export interface ZoneGroup {
  axis: Axis;
  /** The device's own zone. */
  own: boolean;
  peers: Peer[];
  bytes: number;
  conversations: number;
  writes: boolean;
  thirdParty: number;
  /** Policy checks for this zone crossing, in the direction it is crossed. */
  risks: Risk[];
}

export interface Dependencies {
  upstream: ZoneGroup[];
  downstream: ZoneGroup[];
  /** Largest peer volume on either side: the scale of the volume bars. */
  maxPeerBytes: number;
  peerCount: Record<Side, number>;
}

const NO_ZONE = '@nozone';

export interface DependencyInput {
  self: Pick<DeviceSummary, 'id' | 'zoneId'>;
  conversations: readonly Conversation[];
  devices: ReadonlyMap<string, DeviceSummary>;
  externals: ReadonlyMap<string, ExternalEndpoint>;
  zones: readonly Zone[];
}

/** Which side of `self` a conversation's peer is on, and the peer; undefined when `self` is not an end. */
export function classify(
  c: Conversation,
  selfId: string,
): { side: Side; peerDevice?: string; peerExternal?: string } | undefined {
  if (c.srcDeviceId === selfId) {
    if (c.dstDeviceId)
      return c.dstDeviceId === selfId ? undefined : { side: 'downstream', peerDevice: c.dstDeviceId };
    if (c.dstExternalId)
      return { side: c.inbound ? 'upstream' : 'downstream', peerExternal: c.dstExternalId };
    return undefined;
  }
  if (c.dstDeviceId === selfId) return { side: 'upstream', peerDevice: c.srcDeviceId };
  return undefined;
}

const bytesOf = (c: Conversation) => Number(c.bytesIn) + Number(c.bytesOut);

function protoKey(c: Conversation): string {
  return protoText(c) || `${TRANSPORT[c.transport] ?? ''}${c.dstPort ? `/${c.dstPort}` : ''}` || 'other';
}

function buildPeer(key: string, type: Peer['type'], convs: Conversation[], name: string): Peer {
  const protos = new Map<string, ProtoUse>();
  let bytes = 0;
  let sampled = false;
  let writes = false;
  let thirdParty = false;
  let lastSeen = 0;
  let sightings = 0;
  const tools = new Set<string>();
  for (const c of convs) {
    const b = bytesOf(c);
    bytes += b;
    sampled ||= c.sampled;
    writes ||= c.writesObserved;
    thirdParty ||= c.flowClass === FlowClass.THIRD_PARTY;
    lastSeen = Math.max(lastSeen, tsToMs(c.lastSeen) ?? 0);
    if (c.presenceOnly) sightings += Number(c.flows);
    const t = toolText(c.remoteAccessTool, c.remoteAccessEvidence);
    if (t) tools.add(t);
    const k = protoKey(c);
    const p =
      protos.get(k) ??
      protos
        .set(k, {
          text: k,
          decoded: !!c.appProto && c.appProtoDecoded,
          ports: [],
          bytes: 0,
          conversations: 0,
          sampled: false,
        })
        .get(k)!;
    p.bytes += b;
    p.conversations += 1;
    p.sampled ||= c.sampled;
    const port = `${TRANSPORT[c.transport] ?? '?'}${c.dstPort ? `/${c.dstPort}` : ''}`;
    if (!p.ports.includes(port)) p.ports.push(port);
  }
  return {
    key,
    type,
    id: '',
    name,
    externals: [],
    conversations: convs,
    protos: [...protos.values()].sort((a, b) => b.bytes - a.bytes || b.conversations - a.conversations),
    bytes,
    sampled,
    sightingsOnly: convs.length > 0 && convs.every((c) => c.presenceOnly),
    sightings,
    writes,
    thirdParty,
    tools: [...tools].sort(),
    lastSeen,
  };
}

/** Peers with volume first (largest first), then sightings-only peers, then by name. */
export function comparePeers(a: Peer, b: Peer): number {
  if (a.sightingsOnly !== b.sightingsOnly) return a.sightingsOnly ? 1 : -1;
  return (
    b.bytes - a.bytes ||
    b.conversations.length - a.conversations.length ||
    a.name.localeCompare(b.name, 'en', { numeric: true })
  );
}

export function buildDependencies(input: DependencyInput): Dependencies {
  const { self } = input;
  const axes = zoneAxes(input.zones);
  const axisById = new Map(axes.map((a) => [a.id, a]));
  const noZone: Axis = { id: NO_ZONE, label: 'No zone', kind: 'unknown', level: -1 };
  const axisOfZone = (zoneId: string | undefined) => (zoneId && axisById.get(zoneId)) || noZone;
  const selfAxis = axisOfZone(self.zoneId);

  type Bucket = { axis: Axis; convs: Map<string, Conversation[]>; names: Map<string, string> };
  const sides: Record<Side, Map<string, Bucket>> = { upstream: new Map(), downstream: new Map() };
  const extsOf = new Map<string, ExternalEndpoint[]>();

  for (const c of input.conversations) {
    const k = classify(c, self.id);
    if (!k) continue;
    let axis: Axis;
    let peerKey: string;
    let name: string;
    if (k.peerDevice) {
      const d = input.devices.get(k.peerDevice);
      axis = axisOfZone(d?.zoneId);
      peerKey = `d:${k.peerDevice}`;
      name = d?.displayName || d?.primaryIp || k.peerDevice;
    } else {
      const tp = c.flowClass === FlowClass.THIRD_PARTY;
      axis = axisById.get(tp ? THIRD_PARTY : INTERNET)!;
      const e = input.externals.get(k.peerExternal!);
      name = e ? externalGroupKey(e, tp).label : k.peerExternal!;
      peerKey = `o:${tp ? 'tp' : 'net'}:${name.toLowerCase()}`;
      if (e) {
        const list = extsOf.get(peerKey) ?? extsOf.set(peerKey, []).get(peerKey)!;
        if (!list.some((x) => x.id === e.id)) list.push(e);
      }
    }
    const side = sides[k.side];
    const b =
      side.get(axis.id) ?? side.set(axis.id, { axis, convs: new Map(), names: new Map() }).get(axis.id)!;
    (b.convs.get(peerKey) ?? b.convs.set(peerKey, []).get(peerKey)!).push(c);
    b.names.set(peerKey, name);
  }

  let maxPeerBytes = 0;
  const peerCount: Record<Side, number> = { upstream: 0, downstream: 0 };
  const groups = (side: Side): ZoneGroup[] => {
    const out: ZoneGroup[] = [];
    for (const b of sides[side].values()) {
      const peers: Peer[] = [];
      for (const [key, convs] of b.convs) {
        const external = key.startsWith('o:');
        const p = buildPeer(key, external ? 'external' : 'device', convs, b.names.get(key) ?? key);
        if (external) {
          p.externals = extsOf.get(key) ?? [];
          // The busiest endpoint stands for the organisation when the row is opened.
          const byEndpoint = new Map<string, number>();
          for (const c of convs)
            byEndpoint.set(c.dstExternalId, (byEndpoint.get(c.dstExternalId) ?? 0) + bytesOf(c) + 1);
          p.id = [...byEndpoint.entries()].sort((x, y) => y[1] - x[1])[0]![0];
        } else {
          p.id = key.slice(2);
          p.device = input.devices.get(p.id);
        }
        maxPeerBytes = Math.max(maxPeerBytes, p.bytes);
        peers.push(p);
      }
      peers.sort(comparePeers);
      peerCount[side] += peers.length;
      const conversations = peers.reduce((n, p) => n + p.conversations.length, 0);
      const writes = peers.some((p) => p.writes);
      const thirdParty = peers.reduce(
        (n, p) => n + p.conversations.filter((c) => c.flowClass === FlowClass.THIRD_PARTY).length,
        0,
      );
      const [src, dst] = side === 'upstream' ? [b.axis, selfAxis] : [selfAxis, b.axis];
      out.push({
        axis: b.axis,
        own: b.axis.id === selfAxis.id,
        peers,
        bytes: peers.reduce((n, p) => n + p.bytes, 0),
        conversations,
        writes,
        thirdParty,
        risks: assessCell(src, dst, { writes, thirdParty, conversations }),
      });
    }
    // The device's own zone first, then the Purdue order of the flow matrix.
    return out.sort((a, b) => (a.own === b.own ? compareAxes(a.axis, b.axis) : a.own ? -1 : 1));
  };
  return { upstream: groups('upstream'), downstream: groups('downstream'), maxPeerBytes, peerCount };
}

/** The worst severity among risks, for a single flag. */
export function worstRisk(risks: readonly Risk[]): Risk['severity'] | undefined {
  if (risks.some((r) => r.severity === 'violation')) return 'violation';
  return risks.length ? 'review' : undefined;
}

/** Volume bar fill, 0..1, on a square-root scale so small peers stay visible next to a large one. */
export function barFraction(bytes: number, max: number): number {
  if (bytes <= 0 || max <= 0) return 0;
  const v = Math.sqrt(bytes / max);
  return Math.max(0.04, Math.min(1, v));
}
