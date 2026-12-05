/**
 * "Since your last visit": what appeared after a cut-off, as counts an engineer can act on.
 * Pure logic, no React.
 *
 * Inputs are what `useWhatsNew` fetches: devices and conversations first seen after the
 * cut-off (newest first, stopped at the cut-off) and the external endpoints already talked to
 * before it. External endpoints carry no first-seen date in the API, so an endpoint is new
 * when no conversation with it started before the cut-off.
 */
import { DeviceKind, FlowClass, ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Conversation, DeviceSummary, ExternalEndpoint, Zone } from '@/gen/scanit/v1/query_pb';
import { deviceKindLabel, deviceKindSlug } from '@/api/labels';
import type { Axis, Risk, Severity } from '@/components/flows/matrix';
import { assessCell, zoneAxes } from '@/components/flows/matrix';
import { isNew } from '@/lib/since';

export interface Group {
  /** Filter value (kind slug or zone name) used by the links. */
  key: string;
  label: string;
  count: number;
  ot: boolean;
}

export interface NewDevices {
  total: number;
  /** In an OT zone, or an industrial kind anywhere. */
  ot: number;
  byKind: Group[];
  byZone: Group[];
}

export interface NewCrossing {
  src: Axis;
  dst: Axis;
  count: number;
  writes: boolean;
  /** Policy findings of the zone pair (`assessCell`), worst first. */
  risks: Risk[];
}

export interface NewCrossings {
  /** New conversations between two different zones. */
  total: number;
  violations: number;
  reviews: number;
  /** Zone pairs, worst first then by count. */
  pairs: NewCrossing[];
}

export interface NewExternal {
  e: ExternalEndpoint;
  fromOt: boolean;
  thirdParty: boolean;
  devices: number;
}

export interface NewExternals {
  total: number;
  fromOt: number;
  top: NewExternal[];
}

export interface NewPath {
  /** Remote-access tool or protocol. */
  tool: string;
  account: string;
  device?: DeviceSummary;
  peer: string;
  ot: boolean;
}

export interface NewPaths {
  total: number;
  ot: number;
  top: NewPath[];
}

export interface WhatsNew {
  devices: NewDevices;
  crossings: NewCrossings;
  externals: NewExternals;
  paths: NewPaths;
  /** Nothing at all is new. */
  empty: boolean;
}

export interface WhatsNewInput {
  from: Date;
  zones: readonly Zone[];
  /** Devices first seen after `from` (extra rows are ignored). */
  devices: readonly DeviceSummary[];
  /** Conversations first seen after `from` (extra rows are ignored). */
  conversations: readonly Conversation[];
  /** Devices and externals referenced by `conversations`. */
  convDevices: ReadonlyMap<string, DeviceSummary>;
  externals: ReadonlyMap<string, ExternalEndpoint>;
  /** External endpoints with a conversation that started before `from`. */
  knownExternals: ReadonlySet<string>;
}

const INDUSTRIAL: ReadonlySet<DeviceKind> = new Set([
  DeviceKind.PLC,
  DeviceKind.HMI,
  DeviceKind.RTU,
  DeviceKind.ENGINEERING_STATION,
  DeviceKind.HISTORIAN,
]);

const SEVERITY_RANK: Record<Severity, number> = { violation: 0, review: 1 };
const worst = (r: readonly Risk[]) => (r.length ? Math.min(...r.map((x) => SEVERITY_RANK[x.severity])) : 2);

function groups(items: Array<{ key: string; label: string; ot: boolean }>): Group[] {
  const m = new Map<string, Group>();
  for (const it of items) {
    const g = m.get(it.key) ?? { ...it, count: 0 };
    g.count++;
    g.ot ||= it.ot;
    m.set(it.key, g);
  }
  return [...m.values()].sort(
    (a, b) => Number(b.ot) - Number(a.ot) || b.count - a.count || a.label.localeCompare(b.label),
  );
}

export function summarizeNew(input: WhatsNewInput): WhatsNew {
  const { from } = input;
  const zoneById = new Map(input.zones.map((z) => [z.id, z]));
  const isOtZone = (zoneId: string | undefined) => !!zoneId && zoneById.get(zoneId)?.kind === ZoneKind.OT;

  // Devices
  const devs = input.devices.filter((d) => isNew(d.firstSeen, from));
  const otDev = (d: DeviceSummary) => isOtZone(d.zoneId) || INDUSTRIAL.has(d.kind);
  const devices: NewDevices = {
    total: devs.length,
    ot: devs.filter(otDev).length,
    byKind: groups(
      devs.map((d) => ({
        key: deviceKindSlug(d.kind),
        label: deviceKindLabel(d.kind),
        ot: INDUSTRIAL.has(d.kind),
      })),
    ),
    byZone: groups(
      devs.map((d) => {
        const z = zoneById.get(d.zoneId);
        return { key: z?.name ?? '', label: z?.name ?? 'no zone', ot: isOtZone(d.zoneId) };
      }),
    ),
  };

  const convs = input.conversations.filter((c) => isNew(c.firstSeen, from));
  const dev = (id: string) => input.convDevices.get(id);

  // Zone crossings (internal conversations between two different zones).
  const axisById = new Map(zoneAxes(input.zones).map((a) => [a.id, a]));
  const pairs = new Map<string, NewCrossing>();
  for (const c of convs) {
    if (!c.dstDeviceId) continue;
    const sz = dev(c.srcDeviceId)?.zoneId;
    const dz = dev(c.dstDeviceId)?.zoneId;
    if (!sz || !dz || sz === dz) continue;
    const src = axisById.get(sz);
    const dst = axisById.get(dz);
    if (!src || !dst) continue;
    const k = `${sz}>${dz}`;
    const p = pairs.get(k) ?? { src, dst, count: 0, writes: false, risks: [] };
    p.count++;
    p.writes ||= c.writesObserved;
    pairs.set(k, p);
  }
  const pairList = [...pairs.values()].map((p) => ({
    ...p,
    risks: assessCell(p.src, p.dst, { conversations: p.count, writes: p.writes, thirdParty: 0 }).sort(
      (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity],
    ),
  }));
  pairList.sort((a, b) => worst(a.risks) - worst(b.risks) || b.count - a.count);
  const crossings: NewCrossings = {
    total: pairList.reduce((s, p) => s + p.count, 0),
    violations: pairList.filter((p) => worst(p.risks) === 0).reduce((s, p) => s + p.count, 0),
    reviews: pairList.filter((p) => worst(p.risks) === 1).reduce((s, p) => s + p.count, 0),
    pairs: pairList,
  };

  // External destinations never talked to before the cut-off.
  const ext = new Map<string, NewExternal & { peers: Set<string> }>();
  for (const c of convs) {
    if (!c.dstExternalId || input.knownExternals.has(c.dstExternalId)) continue;
    const e = input.externals.get(c.dstExternalId);
    if (!e) continue;
    const r = ext.get(e.id) ?? { e, fromOt: false, thirdParty: false, devices: 0, peers: new Set<string>() };
    r.peers.add(c.srcDeviceId);
    r.fromOt ||= isOtZone(dev(c.srcDeviceId)?.zoneId);
    r.thirdParty ||= c.flowClass === FlowClass.THIRD_PARTY;
    ext.set(e.id, r);
  }
  const extList = [...ext.values()]
    .map(({ peers, ...r }) => ({ ...r, devices: peers.size }))
    .sort(
      (a, b) =>
        Number(b.fromOt) - Number(a.fromOt) ||
        Number(b.thirdParty) - Number(a.thirdParty) ||
        b.devices - a.devices ||
        (a.e.domain || a.e.ip).localeCompare(b.e.domain || b.e.ip),
    );
  const externals: NewExternals = {
    total: extList.length,
    fromOt: extList.filter((x) => x.fromOt).length,
    top: extList,
  };

  // Vendor / third-party access paths: one per (device, tool, account, peer).
  const seen = new Map<string, NewPath>();
  for (const c of convs) {
    if (c.flowClass !== FlowClass.THIRD_PARTY) continue;
    const d = dev(c.srcDeviceId);
    const peerDev = c.dstDeviceId ? dev(c.dstDeviceId) : undefined;
    const e = c.dstExternalId ? input.externals.get(c.dstExternalId) : undefined;
    const peer = peerDev?.displayName || e?.domain || e?.ip || c.dstDeviceId || c.dstExternalId;
    const tool = c.remoteAccessTool || c.appProto || `port ${c.dstPort}`;
    const k = [c.srcDeviceId, tool, c.remoteAccessAccount, peer].join('|');
    if (seen.has(k)) continue;
    seen.set(k, {
      tool,
      account: c.remoteAccessAccount,
      device: d,
      peer,
      ot: isOtZone(d?.zoneId) || isOtZone(peerDev?.zoneId),
    });
  }
  const pathList = [...seen.values()].sort(
    (a, b) => Number(b.ot) - Number(a.ot) || a.tool.localeCompare(b.tool),
  );
  const paths: NewPaths = { total: pathList.length, ot: pathList.filter((p) => p.ot).length, top: pathList };

  return {
    devices,
    crossings,
    externals,
    paths,
    empty: !devices.total && !crossings.total && !externals.total && !paths.total,
  };
}
