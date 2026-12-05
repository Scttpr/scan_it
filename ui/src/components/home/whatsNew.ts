/**
 * "Since your last visit": what appeared, as counts an engineer can act on. Pure logic.
 *
 * Input is the server's change feed (ChangeService.ListChanges): `device.appeared`,
 * `conversation.appeared` and `external.appeared` events, already filtered by the server to
 * what is new to this person (unseen) or to a time span. Routine new conversations come as
 * hourly `digest` rows and are counted apart.
 */
import { deviceKindLabel, deviceKindSlug } from '@/api/labels';
import type { Axis, Risk, Severity } from '@/components/flows/matrix';
import { assessCell, zoneAxes } from '@/components/flows/matrix';
import type { Change } from '@/gen/scanit/v1/changes_pb';
import { DeviceKind, FlowClass, ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { DeviceSummary, ExternalEndpoint, Zone } from '@/gen/scanit/v1/query_pb';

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
  /** Routine new conversations counted in digests (not listed one by one). */
  digested: number;
  /** Nothing at all is new. */
  empty: boolean;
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

/** Counts of what appeared, from change events (any order; duplicates by subject are merged). */
export function summarizeChanges(changes: readonly Change[], zones: readonly Zone[]): WhatsNew {
  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const isOtZone = (zoneId: string | undefined) => !!zoneId && zoneById.get(zoneId)?.kind === ZoneKind.OT;

  // Devices (one per device, whatever the number of events).
  const devMap = new Map<string, DeviceSummary>();
  for (const c of changes) if (c.kind === 'device.appeared' && c.device) devMap.set(c.device.id, c.device);
  const devs = [...devMap.values()];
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

  const convEvents = new Map<string, Change>();
  for (const c of changes)
    if (c.kind === 'conversation.appeared') convEvents.set(c.conversationId || c.id, c);

  // Zone crossings (internal conversations between two different zones).
  const axisById = new Map(zoneAxes(zones).map((a) => [a.id, a]));
  const pairs = new Map<string, NewCrossing>();
  for (const c of convEvents.values()) {
    if (!c.peerDevice) continue;
    const sz = c.device?.zoneId;
    const dz = c.peerDevice.zoneId;
    if (!sz || !dz || sz === dz) continue;
    const src = axisById.get(sz);
    const dst = axisById.get(dz);
    if (!src || !dst) continue;
    const k = `${sz}>${dz}`;
    const p = pairs.get(k) ?? { src, dst, count: 0, writes: false, risks: [] };
    p.count++;
    p.writes ||= !!c.conversation?.writesObserved;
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

  // External peers never reached before (the server decides; one per endpoint).
  const thirdPartyExt = new Set<string>();
  const peersOf = new Map<string, Set<string>>();
  for (const c of convEvents.values()) {
    if (!c.external) continue;
    if (c.flowClass === FlowClass.THIRD_PARTY) thirdPartyExt.add(c.external.id);
    if (c.device) peersOf.set(c.external.id, (peersOf.get(c.external.id) ?? new Set()).add(c.device.id));
  }
  const ext = new Map<string, NewExternal>();
  for (const c of changes) {
    if (c.kind !== 'external.appeared' || !c.external) continue;
    const prev = ext.get(c.external.id);
    const peers = peersOf.get(c.external.id) ?? new Set<string>();
    if (c.device) peers.add(c.device.id);
    ext.set(c.external.id, {
      e: c.external,
      fromOt: !!prev?.fromOt || isOtZone(c.device?.zoneId),
      thirdParty: thirdPartyExt.has(c.external.id) || c.external.category === 'remote_access',
      devices: peers.size,
    });
  }
  const extList = [...ext.values()].sort(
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

  // Vendor / third-party access paths: one per (device, tool, peer).
  const seen = new Map<string, NewPath>();
  for (const c of convEvents.values()) {
    if (c.flowClass !== FlowClass.THIRD_PARTY && c.conversation?.flowClass !== FlowClass.THIRD_PARTY)
      continue;
    const conv = c.conversation;
    const peer =
      c.peerDevice?.displayName || c.external?.domain || c.external?.ip || c.peerDevice?.primaryIp || '?';
    const tool =
      conv?.remoteAccessTool || conv?.appProto || (conv?.dstPort ? `port ${conv.dstPort}` : 'unknown');
    const k = [c.device?.id ?? '', tool, peer].join('|');
    if (seen.has(k)) continue;
    seen.set(k, {
      tool,
      device: c.device,
      peer,
      ot: isOtZone(c.device?.zoneId) || isOtZone(c.peerDevice?.zoneId),
    });
  }
  const pathList = [...seen.values()].sort(
    (a, b) => Number(b.ot) - Number(a.ot) || a.tool.localeCompare(b.tool),
  );
  const paths: NewPaths = { total: pathList.length, ot: pathList.filter((p) => p.ot).length, top: pathList };

  const digested = changes.reduce((s, c) => s + (c.kind === 'digest' ? c.digestCount : 0), 0);

  return {
    devices,
    crossings,
    externals,
    paths,
    digested,
    empty: !devices.total && !crossings.total && !externals.total && !paths.total,
  };
}
