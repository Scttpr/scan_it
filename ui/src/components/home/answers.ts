/**
 * The home page's answers: pure functions from data the app already fetches (zone matrix,
 * third-party paths, zones and collectors, cabling) to one verdict per question. No React,
 * so every answer is unit-tested directly.
 *
 * Colour semantics are the shared ones (`components/assess/logic.ts`): danger = risk or
 * violation, warn = needs attention, ok = good, neutral = information or unknown.
 */
import type { VerdictTone } from '@/components/assess/logic';
import { zoneStatus } from '@/components/assess/logic';
import { compareCritical, isGateway, isInfrastructure, cablingImpact } from '@/components/device/impact';
import type { Axis, Cell, Matrix } from '@/components/flows/matrix';
import { drillQuery, encodeCell, INTERNET, THIRD_PARTY } from '@/components/flows/matrix';
import { DeviceKind, ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Collector, DeviceSummary, Zone, ZoneKinds } from '@/gen/scanit/v1/query_pb';
import { formatTerm } from '@/lib/filter/tokenize';
import { collectorHealth } from '@/lib/health';
import type { AccessPath } from '@/lib/remoteAccess';
import { pathMapParams } from '@/lib/remoteAccess';

export type { VerdictTone };

/** What every card shows: one number, what it counts, and the answer in a sentence. */
export interface Answer {
  tone: VerdictTone;
  /** The big number (or short word when nothing is countable). */
  value: string;
  /** What the number counts, read right after it ("OT zones reach the internet"). */
  unit: string;
  /** Yes / No / a short verdict word in front of the number, when the question is yes-no. */
  verdict?: string;
  /** One sentence: why this verdict. */
  explain: string;
  /** Primary action: label and in-app link (path + query, without global parameters). */
  action: { label: string; to: string };
  /** Optional second, quieter link. */
  secondary?: { label: string; to: string };
}

const enc = encodeURIComponent;
const n = (v: number) => v.toLocaleString('en');
export const plural = (v: number, one: string, many = `${one}s`) => `${n(v)} ${v === 1 ? one : many}`;

/** "OT reaches…" stays as is, "Guest network…" becomes "guest network…". */
export const lowerFirst = (s: string) => (/^[A-Z][a-z]/.test(s) ? s[0]!.toLowerCase() + s.slice(1) : s);

function query(path: string, params: Record<string, string | null | undefined>): string {
  const s = Object.entries(params)
    .filter(([, v]) => v)
    .map(([k, v]) => `${k}=${enc(v!)}`)
    .join('&');
  return s ? `${path}?${s}` : path;
}

/** Flows table drilled into one matrix cell (same URL the matrix builds on click). */
export function cellLink(src: Axis, dst: Axis): string {
  return query('/flows', { view: 'table', q: drillQuery('', src, dst), cell: encodeCell(src.id, dst.id) });
}

/** The matrix with a cell highlighted. */
export function matrixLink(cell?: Pick<Cell, 'src' | 'dst'>): string {
  return query('/flows', { view: 'matrix', cell: cell ? encodeCell(cell.src, cell.dst) : null });
}

// ------------------------------------------------------------------ OT <-> internet

export interface Crossing {
  cell: Cell;
  src: Axis;
  dst: Axis;
  /** The OT end. */
  zone: Axis;
  /** The outside end: the internet or third parties. */
  outside: Axis;
  /** The outside started it. */
  inbound: boolean;
}

export interface OtInternetAnswer extends Answer {
  crossings: Crossing[];
  zones: number;
  conversations: number;
}

const isOutside = (id: string) => id === INTERNET || id === THIRD_PARTY;

/**
 * OT zones that talk to the internet or to a third party directly, either way. A third party
 * is outside too: the flows page flags "OT reaches a third party directly", so this card never
 * answers "fine" while it does.
 */
export function otInternet(m: Matrix): OtInternetAnswer {
  const axis = new Map(m.axes.map((a) => [a.id, a]));
  const crossings: Crossing[] = [];
  for (const c of m.cells.values()) {
    if (!c.conversations) continue;
    const src = axis.get(c.src);
    const dst = axis.get(c.dst);
    if (!src || !dst) continue;
    if (src.kind === 'ot' && isOutside(dst.id))
      crossings.push({ cell: c, src, dst, zone: src, outside: dst, inbound: false });
    else if (isOutside(src.id) && dst.kind === 'ot')
      crossings.push({ cell: c, src, dst, zone: dst, outside: src, inbound: true });
  }
  // Inbound first (the internet starting a conversation into OT is the worse case), then volume.
  crossings.sort(
    (a, b) => Number(b.inbound) - Number(a.inbound) || b.cell.conversations - a.cell.conversations,
  );
  const zones = new Set(crossings.map((x) => x.zone.id)).size;
  const conversations = crossings.reduce((s, x) => s + x.cell.conversations, 0);
  const otZones = m.axes.filter((a) => a.kind === 'ot').length;
  if (!crossings.length)
    return {
      tone: otZones ? 'ok' : 'neutral',
      verdict: 'No',
      value: '0',
      unit: 'OT zones reach the outside',
      explain: otZones
        ? `None of the ${plural(otZones, 'OT zone')} exchanged traffic with the internet or a third party in this time window.`
        : 'No zone is classified as OT yet: classify zones in Admin to get this answer.',
      action: { label: 'Open the zone matrix', to: matrixLink() },
      secondary: { label: 'Internet lens', to: '/map?lens=internet' },
      crossings,
      zones,
      conversations,
    };
  const inbound = crossings.filter((x) => x.inbound).length;
  const reached = [
    crossings.some((x) => x.outside.id === INTERNET) && 'the internet',
    crossings.some((x) => x.outside.id === THIRD_PARTY) && 'third parties',
  ]
    .filter(Boolean)
    .join(' and ');
  const first = crossings[0]!;
  return {
    tone: 'danger',
    verdict: 'Yes',
    value: n(zones),
    unit: `OT zone${zones === 1 ? '' : 's'} reach${zones === 1 ? 'es' : ''} ${reached}`,
    explain: `${plural(conversations, 'conversation')} cross the OT boundary straight to ${reached}${
      inbound ? `, ${inbound === crossings.length ? 'all' : 'some'} started from outside` : ''
    }: OT should only talk outward through the DMZ.`,
    action:
      crossings.length === 1
        ? { label: 'Show these conversations', to: cellLink(first.src, first.dst) }
        : { label: 'Open in the zone matrix', to: matrixLink(first.cell) },
    secondary: { label: 'Internet lens', to: '/map?lens=internet' },
    crossings,
    zones,
    conversations,
  };
}

// ------------------------------------------------------------------ zone model

export interface ZoneModelAnswer extends Answer {
  matrix: Matrix;
  violations: Cell[];
  reviews: Cell[];
  pairs: number;
}

/** Boundary crossings against the Purdue / zones-and-conduits model (`assessCell`). */
export function zoneModel(m: Matrix): ZoneModelAnswer {
  const violations = m.flagged.filter((c) => c.risks.some((r) => r.severity === 'violation'));
  const reviews = m.flagged.filter((c) => !violations.includes(c));
  const pairs = [...m.cells.values()].filter((c) => c.src !== c.dst && c.conversations).length;
  const base = {
    matrix: m,
    violations,
    reviews,
    pairs,
    secondary: { label: 'Who talks to what', to: '/map?lens=talk' },
  };
  if (!m.flagged.length)
    return {
      ...base,
      tone: pairs ? 'ok' : 'neutral',
      verdict: 'Yes',
      value: '0',
      unit: 'crossings against the zone model',
      explain: pairs
        ? `All ${plural(pairs, 'zone pair')} that talk follow the zone model (OT reached only through the DMZ).`
        : 'No traffic between zones in this time window.',
      action: { label: 'Open the zone matrix', to: matrixLink() },
    };
  const worst = m.flagged[0]!;
  return {
    ...base,
    tone: violations.length ? 'danger' : 'warn',
    verdict: violations.length ? 'No' : 'Mostly',
    value: n(m.flagged.length),
    unit: `zone crossing${m.flagged.length === 1 ? '' : 's'} to check`,
    explain: violations.length
      ? `${plural(violations.length, 'zone pair')} break${violations.length === 1 ? 's' : ''} the model — ${lowerFirst(worst.risks[0]!.why)}${
          reviews.length ? `; ${n(reviews.length)} more worth a look` : ''
        }.`
      : `Nothing breaks the model, but ${plural(reviews.length, 'zone pair')} ${reviews.length === 1 ? 'is' : 'are'} worth a look — ${lowerFirst(worst.risks[0]!.why)}.`,
    action: { label: 'Review in the zone matrix', to: matrixLink(worst) },
  };
}

// ------------------------------------------------------------------ remote access

/** Kinds an operator calls "controllers". */
export const CONTROLLER_KINDS: ReadonlySet<DeviceKind> = new Set([DeviceKind.PLC, DeviceKind.RTU]);

export interface RemoteChip {
  key: string;
  vendor: string;
  entry: string;
  /** Controllers reached by this path. */
  controllers: number;
  ot: number;
  writes: boolean;
  /** Map link drawing this path. */
  to: string;
}

export interface RemoteAnswer extends Answer {
  paths: number;
  vendors: number;
  controllers: number;
  otReached: number;
  writes: number;
  chips: RemoteChip[];
}

export function remoteReach(paths: readonly AccessPath[]): RemoteAnswer {
  const controllers = new Set<string>();
  const ot = new Set<string>();
  for (const p of paths)
    for (const r of p.reached) {
      if (r.zone?.kind === ZoneKind.OT) ot.add(r.id);
      if (r.device && CONTROLLER_KINDS.has(r.device.kind)) controllers.add(r.id);
    }
  const vendors = new Set(paths.filter((p) => !p.unattributed).map((p) => p.organisation)).size;
  const writes = paths.filter((p) => p.writes).length;
  const chips: RemoteChip[] = paths.map((p) => {
    const e = p.entries[0];
    const params = pathMapParams(p);
    return {
      key: p.key,
      vendor: p.organisation,
      entry: e?.device?.displayName || e?.device?.primaryIp || e?.id || '',
      controllers: p.reached.filter((r) => r.device && CONTROLLER_KINDS.has(r.device.kind)).length,
      ot: p.otReached,
      writes: p.writes,
      to: query('/map', params),
    };
  });
  chips.sort((a, b) => Number(b.writes) - Number(a.writes) || b.controllers - a.controllers || b.ot - a.ot);
  const base = {
    paths: paths.length,
    vendors,
    controllers: controllers.size,
    otReached: ot.size,
    writes,
    chips,
    secondary: { label: 'Third-party lens', to: '/map?lens=vendors' },
  };
  if (!paths.length)
    return {
      ...base,
      tone: 'ok',
      verdict: 'Nobody',
      value: '0',
      unit: 'controllers reachable by a third party',
      explain: 'No third-party access (VPN, remote-access tool) was seen in this time window.',
      action: { label: 'Open Remote access', to: '/remote' },
    };
  const tone: VerdictTone = writes ? 'danger' : controllers.size || ot.size ? 'warn' : 'ok';
  const who = plural(
    vendors || paths.length,
    vendors ? 'third party' : 'path',
    vendors ? 'third parties' : 'paths',
  );
  return {
    ...base,
    tone,
    verdict: controllers.size ? undefined : 'None',
    value: n(controllers.size),
    unit: `controller${controllers.size === 1 ? '' : 's'} (PLC, RTU) reachable from outside`,
    explain: `${who} came in over ${plural(paths.length, 'path')}, reaching ${plural(ot.size, 'OT device')}${
      writes ? `; ${plural(writes, 'path')} wrote to OT` : ''
    }.`,
    action: controllers.size
      ? { label: 'Who reaches each controller?', to: query('/remote', { view: 'device', q: 'kind:plc' }) }
      : { label: 'Open Remote access', to: '/remote' },
  };
}

// ------------------------------------------------------------------ monitoring

export interface ZoneWatch {
  zone: Zone;
  tone: VerdictTone;
  label: string;
  devices: number;
}

export interface MonitoringAnswer extends Answer {
  zones: ZoneWatch[];
  unmonitored: ZoneWatch[];
  /** Devices in unmonitored zones. */
  blindDevices: number;
}

const zoneMapLink = (z: Zone) => query('/map', { sel: `z:${z.id}`, x: z.id });

/** Zones without a healthy collector (same rule as the Coverage page's `zoneStatus`). */
export function monitoring(
  zones: readonly Zone[],
  collectors: readonly Collector[],
  now: number = Date.now(),
): MonitoringAnswer {
  const list: ZoneWatch[] = zones.map((zone) => {
    const cols = collectors.filter((c) => c.zoneId === zone.id && !c.revoked);
    const healthy = cols.filter((c) => collectorHealth(c, now).state === 'healthy').length;
    // Freshness needs every device: the Coverage page judges it; here only "is it watched".
    const s = zoneStatus({ zone, collectors: cols, healthy, devices: zone.deviceCount, newest: now }, now);
    return { zone, tone: s.tone, label: s.label, devices: zone.deviceCount };
  });
  const order = (z: ZoneWatch) => (z.zone.kind === ZoneKind.OT ? 0 : 1);
  const unmonitored = list
    .filter((z) => z.tone === 'danger')
    .sort((a, b) => order(a) - order(b) || b.devices - a.devices);
  const blindDevices = unmonitored.reduce((s, z) => s + z.devices, 0);
  const ot = unmonitored.filter((z) => z.zone.kind === ZoneKind.OT).length;
  if (!zones.length)
    return {
      tone: 'neutral',
      value: '—',
      unit: 'no zone yet',
      explain: 'Create zones in Admin first: coverage is judged per zone.',
      action: { label: 'Open Coverage', to: '/coverage' },
      zones: list,
      unmonitored,
      blindDevices,
    };
  if (!unmonitored.length)
    return {
      tone: 'ok',
      verdict: 'None',
      value: '0',
      unit: 'zones unmonitored',
      explain: `Every one of the ${plural(zones.length, 'zone')} has a healthy collector.`,
      action: { label: 'Open Coverage', to: '/coverage' },
      zones: list,
      unmonitored,
      blindDevices,
    };
  const first = unmonitored[0]!;
  return {
    tone: 'danger',
    value: n(unmonitored.length),
    unit: `of ${plural(zones.length, 'zone')} unmonitored`,
    explain: `No healthy collector watches ${unmonitored.length === 1 ? first.zone.name : `${n(unmonitored.length)} zones`}${
      ot ? ` (${ot === unmonitored.length ? (ot === 1 ? 'an OT zone' : 'all OT') : `${n(ot)} OT`})` : ''
    }: ${plural(blindDevices, 'device')} are only seen from other zones.`,
    action: { label: 'See the blind spots', to: '/coverage' },
    secondary: { label: 'On the map', to: zoneMapLink(first.zone) },
    zones: list,
    unmonitored,
    blindDevices,
  };
}

export { zoneMapLink };

// ------------------------------------------------------------------ review queue

export interface ReviewAnswer extends Answer {
  merges: number;
  quarantined: number;
}

export function reviewQueue(merges: number, quarantined: number): ReviewAnswer {
  const total = merges + quarantined;
  const counts = { merges, quarantined };
  const parts = [
    merges ? plural(merges, 'possible duplicate') : '',
    quarantined ? plural(quarantined, 'out-of-zone sighting') : '',
  ].filter(Boolean);
  return total
    ? {
        ...counts,
        tone: 'warn',
        value: n(total),
        unit: `decision${total === 1 ? '' : 's'} waiting`,
        explain: `${parts.join(' and ')}: the evidence cannot settle ${total === 1 ? 'it' : 'them'} alone.`,
        action: {
          label: 'Start reviewing',
          to: quarantined && !merges ? '/review?queue=quarantine' : '/review',
        },
      }
    : {
        ...counts,
        tone: 'ok',
        verdict: 'Nothing',
        value: '0',
        unit: 'decisions waiting',
        explain: 'No duplicate or out-of-zone sighting is waiting for a decision.',
        action: { label: 'Open Review', to: '/review' },
      };
}

// ------------------------------------------------------------------ single points of failure

export interface Spof {
  device: DeviceSummary;
  cutOff: number;
  /** Process-critical devices among those cut off (PLC, RTU, HMI). */
  critical: number;
  to: string;
}

export interface SpofAnswer extends Answer {
  top: Spof[];
  infra: number;
}

const CRITICAL_KINDS = new Set<DeviceKind>([DeviceKind.PLC, DeviceKind.RTU, DeviceKind.HMI]);

/** Infrastructure devices ranked by how many devices lose their only cabled path if they fail. */
export function singlePoints(
  devices: readonly DeviceSummary[],
  links: ReadonlyArray<{ aDeviceId: string; bDeviceId: string }>,
  max = 3,
): SpofAnswer {
  const byId = new Map(devices.map((d) => [d.id, d]));
  const cable = links.map((l) => ({ a: l.aDeviceId, b: l.bDeviceId }));
  const gw = (id: string) => isGateway(byId.get(id)?.kind);
  const cabled = new Set(cable.flatMap((c) => [c.a, c.b]));
  // Only infrastructure with cabling data can be judged.
  const infra = devices.filter((d) => isInfrastructure(d.kind) && cabled.has(d.id));
  const all: Spof[] = infra
    .map((device) => {
      const cut = cablingImpact(cable, device.id, gw).cutOff;
      return {
        device,
        cutOff: cut.length,
        critical: cut.filter((id) => {
          const k = byId.get(id)?.kind;
          return k !== undefined && CRITICAL_KINDS.has(k);
        }).length,
        to: query('/map', { lens: 'cabling', focus: device.id, hops: '2', sel: `d:${device.id}` }),
      };
    })
    .filter((s) => s.cutOff > 0)
    .sort((a, b) => b.critical - a.critical || b.cutOff - a.cutOff || compareCritical(a.device, b.device));
  const top = all.slice(0, max);
  const first = top[0];
  if (!first)
    return {
      tone: infra.length ? 'ok' : 'neutral',
      verdict: infra.length ? 'None' : undefined,
      value: infra.length ? '0' : '—',
      unit: infra.length ? 'single points of failure' : 'no cabling known',
      explain: infra.length
        ? `Every device keeps a cabled path if any one of the ${plural(infra.length, 'switch', 'switches')} fails.`
        : 'No switch or router has cabling data yet (LLDP / CDP, switch MAC tables).',
      action: { label: 'Cabling lens', to: '/map?lens=cabling' },
      top,
      infra: infra.length,
    };
  const name = first.device.displayName || first.device.primaryIp || first.device.id;
  return {
    tone: first.critical ? 'warn' : 'neutral',
    value: n(all.length),
    unit: `single point${all.length === 1 ? '' : 's'} of failure`,
    explain: `If ${name} fails, ${plural(first.cutOff, 'device')} lose${first.cutOff === 1 ? 's' : ''} their only cabled path${
      first.critical
        ? `, ${plural(first.critical, 'controller or HMI', 'controllers and HMIs')} among them`
        : ''
    }.`,
    action: { label: 'Show the blast radius', to: first.to },
    secondary: { label: 'Device page', to: `/devices/${enc(first.device.id)}` },
    top,
    infra: infra.length,
  };
}

// ------------------------------------------------------------------ inventory

export interface KindShare {
  kind: 'ot' | 'it' | 'dmz' | 'guest' | 'unknown';
  label: string;
  devices: number;
}

export interface InventoryAnswer extends Answer {
  total: number;
  weak: number | undefined;
  byZoneKind: KindShare[];
  controllers: number;
}

const ZONE_KIND_SHARE: Array<[ZoneKind, KindShare['kind'], string]> = [
  [ZoneKind.OT, 'ot', 'OT'],
  [ZoneKind.DMZ, 'dmz', 'DMZ'],
  [ZoneKind.IT, 'it', 'IT'],
  [ZoneKind.GUEST, 'guest', 'Guest'],
];

export function inventory(
  zones: readonly Zone[],
  weak: number | undefined,
  zoneKinds: readonly ZoneKinds[] = [],
): InventoryAnswer {
  const total = zones.reduce((s, z) => s + z.deviceCount, 0);
  const byZoneKind: KindShare[] = ZONE_KIND_SHARE.map(([k, kind, label]) => ({
    kind,
    label,
    devices: zones.filter((z) => z.kind === k).reduce((s, z) => s + z.deviceCount, 0),
  }));
  const known = byZoneKind.reduce((s, k) => s + k.devices, 0);
  if (total - known > 0) byZoneKind.push({ kind: 'unknown', label: 'Unclassified', devices: total - known });
  const controllers = zoneKinds
    .flatMap((z) => z.kinds)
    .filter((k) => CONTROLLER_KINDS.has(k.kind))
    .reduce((s, k) => s + k.count, 0);
  const share = weak !== undefined && total ? Math.round((weak / total) * 100) : undefined;
  const base = {
    total,
    weak,
    byZoneKind: byZoneKind.filter((k) => k.devices > 0),
    controllers,
    value: n(total),
    unit: `device${total === 1 ? '' : 's'}`,
  };
  if (!total)
    return {
      ...base,
      tone: 'neutral',
      explain: 'Nothing has been discovered on this site yet: enrol a collector in Admin.',
      action: { label: 'Open Devices', to: '/devices' },
    };
  return {
    ...base,
    tone: weak === undefined ? 'neutral' : weak ? 'warn' : 'ok',
    explain:
      weak === undefined
        ? `${plural(controllers, 'controller')} among them.`
        : weak
          ? `${plural(weak, 'device')} (${share}%) ${weak === 1 ? 'is' : 'are'} weakly identified — known only by address or name, which another zone can reuse.`
          : 'Every device is strongly identified (MAC or a stable hardware identity).',
    action: weak
      ? { label: 'Show weakly identified', to: query('/devices', { q: formatTerm('provisional', ['true']) }) }
      : { label: 'Open Devices', to: '/devices' },
    secondary: weak ? { label: 'All devices', to: '/devices' } : undefined,
  };
}
