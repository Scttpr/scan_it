/**
 * Third-party access paths, reconstructed from third-party conversations:
 *
 *   vendor endpoint ⇄ entry point (VPN gateway, jump host, 4G router…) → internal hops → targets
 *
 * One path per (organisation, remote-access tool). Its entry points are the internal ends of
 * the third-party conversations with that organisation's endpoints; what it reaches is found
 * by following third-party conversations between internal devices from those entry points.
 * Third-party conversations that no external path leads to are grouped by their tool as
 * "unattributed" paths, so nothing is hidden.
 */
import { deviceKindSlug, zoneKindLabel } from '@/api/labels';
import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Conversation, DeviceSummary, ExternalEndpoint, Zone } from '@/gen/scanit/v1/query_pb';
import { toNumber, tsToMs } from '@/lib/format';
import { tokenize } from '@/lib/filter/tokenize';
import { strongestEvidence } from '@/lib/proto';

export interface ReachedDevice {
  device: DeviceSummary | undefined;
  id: string;
  zone: Zone | undefined;
  /** Hops from the nearest entry point (1 = talked to directly by an entry point). */
  hops: number;
  /** Writes to this device were observed on the path. */
  written: boolean;
  /** The entry point it was reached from (the path's map trace starts there). */
  from?: string;
}

export interface AccessPath {
  key: string;
  organisation: string;
  category: string;
  /** Remote-access tools seen on the path ("" when the observer could not tell). */
  tools: string[];
  /** Strongest evidence per tool (RemoteAccessEvidence). */
  toolEvidence: Record<string, number>;
  /** Accounts or vendor logins from the access logs (empty for roles that may not see them). */
  accounts: string[];
  externals: ExternalEndpoint[];
  entries: Array<{ id: string; device: DeviceSummary | undefined; zone: Zone | undefined }>;
  reached: ReachedDevice[];
  conversations: Conversation[];
  firstSeen: number;
  lastSeen: number;
  bytes: number;
  sampled: boolean;
  /** Only agent sightings: no volume known. */
  sightings: number;
  /** The vendor side initiated at least one session. */
  inbound: boolean;
  writes: boolean;
  /** Internal devices reached that sit in OT zones. */
  otReached: number;
  /** No external endpoint leads to this path. */
  unattributed: boolean;
  /** Internal hops were joined to this path by sharing its account (VPN-assigned addresses). */
  linkedByAccount?: boolean;
}

export function buildAccessPaths(
  convs: readonly Conversation[],
  devices: ReadonlyMap<string, DeviceSummary>,
  externals: ReadonlyMap<string, ExternalEndpoint>,
  zones: ReadonlyMap<string, Zone>,
): AccessPath[] {
  const third = convs.filter((c) => c.flowClass === 3);
  const adj = new Map<string, Conversation[]>();
  for (const c of third)
    if (c.dstDeviceId) (adj.get(c.srcDeviceId) ?? adj.set(c.srcDeviceId, []).get(c.srcDeviceId)!).push(c);

  const paths = new Map<string, AccessPath>();
  const newPath = (
    key: string,
    organisation: string,
    category: string,
    unattributed: boolean,
  ): AccessPath => ({
    key,
    organisation,
    category,
    tools: [],
    toolEvidence: {},
    accounts: [],
    externals: [],
    entries: [],
    reached: [],
    conversations: [],
    firstSeen: Infinity,
    lastSeen: 0,
    bytes: 0,
    sampled: false,
    sightings: 0,
    inbound: false,
    writes: false,
    otReached: 0,
    unattributed,
  });
  const entry = (p: AccessPath, id: string) => {
    if (p.entries.some((e) => e.id === id)) return;
    const device = devices.get(id);
    p.entries.push({ id, device, zone: device && zones.get(device.zoneId) });
  };

  for (const c of third) {
    if (!c.dstExternalId) continue;
    const e = externals.get(c.dstExternalId);
    const organisation = e?.asOrg || e?.domain || 'Unknown organisation';
    const tool = c.remoteAccessTool;
    const key = `${organisation.toLowerCase()}|${tool}`;
    const p =
      paths.get(key) ?? paths.set(key, newPath(key, organisation, e?.category ?? '', false)).get(key)!;
    if (e && !p.externals.some((x) => x.id === e.id)) p.externals.push(e);
    entry(p, c.srcDeviceId);
    p.conversations.push(c);
  }

  // Follow internal third-party hops from each path's entry points.
  const used = new Set<string>();
  for (const p of paths.values()) {
    const seen = new Map<string, number>(p.entries.map((e) => [e.id, 0]));
    const origin = new Map<string, string>(p.entries.map((e) => [e.id, e.id]));
    let frontier = p.entries.map((e) => e.id);
    for (let hop = 1; frontier.length && hop <= 6; hop++) {
      const next: string[] = [];
      for (const id of frontier)
        for (const c of adj.get(id) ?? []) {
          p.conversations.push(c);
          used.add(c.id);
          if (!seen.has(c.dstDeviceId)) {
            seen.set(c.dstDeviceId, hop);
            origin.set(c.dstDeviceId, origin.get(id) ?? id);
            next.push(c.dstDeviceId);
          }
        }
      frontier = next;
    }
    for (const [id, hops] of seen) if (hops > 0) p.reached.push(reach(id, hops, origin.get(id)));
  }
  // Internal third-party conversations no external path leads to.
  for (const c of third) {
    if (c.dstExternalId || used.has(c.id) || [...paths.values()].some((p) => p.conversations.includes(c)))
      continue;
    const key = `unattributed|${c.remoteAccessTool}|${c.srcDeviceId}`;
    const p = paths.get(key) ?? paths.set(key, newPath(key, 'Unattributed third party', '', true)).get(key)!;
    entry(p, c.srcDeviceId);
    p.conversations.push(c);
    if (!p.reached.some((r) => r.id === c.dstDeviceId))
      p.reached.push(reach(c.dstDeviceId, 1, c.srcDeviceId));
  }

  function reach(id: string, hops: number, from?: string): ReachedDevice {
    const device = devices.get(id);
    return { id, device, zone: device && zones.get(device.zoneId), hops, written: false, from };
  }

  // A VPN hands out its own addresses: the session then shows up as an internal device (the
  // client address) talking to targets, apart from the vendor-facing conversation. The server
  // ties such a hop to the vendor endpoint whose session carries the same account
  // (`remoteAccessViaExternalId`, set for every role while the account is not): join it to the
  // path of that endpoint (the tunnel and the client flows are often reported with different
  // tools, e.g. ipsec and the protocol inside it).
  for (const p of [...paths.values()]) {
    if (!p.unattributed) continue;
    const via = new Set(p.conversations.map((c) => c.remoteAccessViaExternalId).filter(Boolean));
    const target = [...paths.values()].find(
      (q) => !q.unattributed && q.conversations.some((c) => via.has(c.dstExternalId)),
    );
    if (!target) continue;
    for (const e of p.entries) if (!target.entries.some((x) => x.id === e.id)) target.entries.push(e);
    for (const r of p.reached) if (!target.reached.some((x) => x.id === r.id)) target.reached.push(r);
    target.conversations.push(...p.conversations);
    target.linkedByAccount = true;
    paths.delete(p.key);
  }

  for (const p of paths.values()) {
    const unique = [...new Map(p.conversations.map((c) => [c.id, c])).values()];
    p.conversations = unique;
    for (const c of unique) {
      p.firstSeen = Math.min(p.firstSeen, tsToMs(c.firstSeen) ?? Infinity);
      p.lastSeen = Math.max(p.lastSeen, tsToMs(c.lastSeen) ?? 0);
      const b = toNumber(c.bytesIn) + toNumber(c.bytesOut);
      p.bytes += b;
      if (!b) p.sightings += toNumber(c.flows);
      p.sampled ||= c.sampled;
      p.inbound ||= c.inbound && !!c.dstExternalId;
      if (c.remoteAccessTool && !p.tools.includes(c.remoteAccessTool)) p.tools.push(c.remoteAccessTool);
      if (c.remoteAccessTool)
        p.toolEvidence[c.remoteAccessTool] = strongestEvidence([
          p.toolEvidence[c.remoteAccessTool] ?? 0,
          c.remoteAccessEvidence,
        ]);
      if (c.remoteAccessAccount && !p.accounts.includes(c.remoteAccessAccount))
        p.accounts.push(c.remoteAccessAccount);
      if (c.writesObserved) {
        p.writes = true;
        const r = p.reached.find((x) => x.id === c.dstDeviceId);
        if (r) r.written = true;
      }
    }
    if (!Number.isFinite(p.firstSeen)) p.firstSeen = 0;
    p.reached.sort(
      (a, b) =>
        a.hops - b.hops || (a.device?.displayName ?? a.id).localeCompare(b.device?.displayName ?? b.id),
    );
    p.otReached = p.reached.filter((r) => r.zone?.kind === ZoneKind.OT).length;
  }
  return [...paths.values()].sort(
    (a, b) =>
      Number(b.writes) - Number(a.writes) ||
      b.otReached - a.otReached ||
      b.lastSeen - a.lastSeen ||
      a.key.localeCompare(b.key),
  );
}

// ------------------------------------------------------------------------------ filtering

/**
 * Distinct OT devices a third party reaches on these paths, entry points included: a vendor
 * that lands directly on an OT workstation or SCADA server reaches OT as much as one that
 * hops there.
 */
export function otDevicesTouched(paths: readonly AccessPath[]): number {
  const ids = new Set<string>();
  for (const p of paths)
    for (const d of [...p.entries, ...p.reached]) if (d.zone?.kind === ZoneKind.OT) ids.add(d.id);
  return ids.size;
}

/** Filter keys the Remote access page understands (the rest of the language is ignored). */
export const PATH_FILTER_KEYS = ['vendor', 'tool', 'account', 'zone', 'kind', 'name', 'device'] as const;

/**
 * Why the Remote access filter is not valid, worded like the server's filter errors (the
 * page filters in the browser): boolean syntax and parentheses, and a `zone:` naming no zone
 * of the site and no zone kind (internal/filter UnknownZone), so a typo does not read as
 * "no third-party access".
 */
export function pathFilterError(query: string, zones: readonly Zone[]): string | undefined {
  const names = zones.map((z) => z.name).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const known = new Set([...names.map((n) => n.toLowerCase()), ...zones.map((z) => z.id)]);
  for (const t of tokenize(query)) {
    if (t.problem && !t.problem.startsWith('Unknown key'))
      return `filter: ${t.problem.replace(/^P/, 'p')} at position ${t.start}`;
    if (t.key !== 'zone') continue;
    for (const v of t.values) {
      const text = v.text.toLowerCase();
      if (v.prefix || !text || known.has(text) || ['it', 'ot', 'dmz', 'guest', 'none'].includes(text))
        continue;
      const hint = names.slice(0, 8).join(', ') + (names.length > 8 ? ', …' : '');
      return `filter: unknown zone "${v.text}" (${hint ? `zones: ${hint}; ` : ''}or a kind: it, ot, dmz, guest) at position ${v.start}`;
    }
  }
  return undefined;
}

const zoneTerms = (z: Zone | undefined): string[] =>
  z ? [z.name.toLowerCase(), zoneKindLabel(z.kind).toLowerCase()] : [];

/** What each key of the filter language matches on a path. */
function pathValues(p: AccessPath, key: string | undefined): string[] {
  const devs = [...p.entries, ...p.reached];
  const name = (d: { id: string; device: DeviceSummary | undefined }) =>
    [d.device?.displayName ?? '', d.device?.primaryIp ?? '', d.id]
      .filter(Boolean)
      .map((v) => v.toLowerCase());
  switch (key) {
    case 'vendor':
      return [p.organisation.toLowerCase(), p.category.toLowerCase()];
    case 'tool':
      return p.tools.map((t) => t.toLowerCase());
    case 'account':
      return p.accounts.map((a) => a.toLowerCase());
    case 'zone':
      return devs.flatMap((d) => zoneTerms(d.zone));
    case 'kind':
      return devs.filter((d) => d.device).map((d) => deviceKindSlug(d.device!.kind));
    case 'name':
    case 'device':
      return devs.flatMap(name);
    default:
      return [
        p.organisation,
        p.category,
        ...p.tools,
        ...p.accounts,
        ...p.externals.flatMap((e) => [e.domain, e.ip, e.asOrg]),
      ]
        .filter(Boolean)
        .map((v) => v.toLowerCase())
        .concat(devs.flatMap(name));
  }
}

/**
 * Paths matching a filter written in the shared filter language (the Remote access page
 * filters in the browser): `vendor:`, `tool:`, `account:`, `zone:` (entry or reached device,
 * by name or kind), `kind:` and `name:` / `device:` of the devices on the path, and free text.
 * Terms are AND, commas OR, `!` negates, `*` is a prefix match. Bare words match anywhere.
 * Other keys (e.g. `class:third_party`) do not narrow the list.
 */
export function filterPaths(paths: readonly AccessPath[], query: string): AccessPath[] {
  const tokens = tokenize(query).filter(
    (t) =>
      t.values.some((v) => v.text) &&
      (t.key === undefined || (PATH_FILTER_KEYS as readonly string[]).includes(t.key)),
  );
  if (!tokens.length) return [...paths];
  return paths.filter((p) =>
    tokens.every((t) => {
      const hay = pathValues(p, t.key);
      const hit = t.values.some((v) => {
        const want = v.text.toLowerCase();
        if (!want) return false;
        if (v.prefix) return hay.some((h) => h.startsWith(want));
        // Free text and names match a part; keyed values match whole (or a part of a name).
        return t.key === undefined || t.key === 'name' || t.key === 'device' || t.key === 'vendor'
          ? hay.some((h) => h.includes(want))
          : hay.includes(want);
      });
      return t.negated ? !hit : hit;
    }),
  );
}

// ------------------------------------------------------------------------------ reverse view

export interface DeviceAccess {
  id: string;
  device: DeviceSummary | undefined;
  zone: Zone | undefined;
  /** Each path reaching the device, with the hops from its entry point (0 = it is the entry point). */
  via: Array<{ path: AccessPath; hops: number; written: boolean }>;
  /** Writes to the device were observed on at least one path. */
  written: boolean;
  /** Fewest hops from any third party. */
  nearest: number;
}

/**
 * "Who can reach this device?": every internal device on a third-party path (entry points
 * included, at 0 hops), with the paths that reach it. Written devices first, then OT, then
 * the most reached, then by name.
 */
export function accessByDevice(paths: readonly AccessPath[]): DeviceAccess[] {
  const acc = new Map<string, DeviceAccess>();
  const add = (
    id: string,
    device: DeviceSummary | undefined,
    zone: Zone | undefined,
    path: AccessPath,
    hops: number,
    written: boolean,
  ) => {
    const d =
      acc.get(id) ?? acc.set(id, { id, device, zone, via: [], written: false, nearest: Infinity }).get(id)!;
    const prev = d.via.find((v) => v.path === path);
    if (prev) {
      prev.hops = Math.min(prev.hops, hops);
      prev.written ||= written;
    } else d.via.push({ path, hops, written });
    d.written ||= written;
    d.nearest = Math.min(d.nearest, hops);
  };
  for (const p of paths) {
    for (const e of p.entries) add(e.id, e.device, e.zone, p, 0, false);
    for (const r of p.reached) add(r.id, r.device, r.zone, p, r.hops, r.written);
  }
  const label = (d: DeviceAccess) => d.device?.displayName || d.device?.primaryIp || d.id;
  return [...acc.values()].sort(
    (a, b) =>
      Number(b.written) - Number(a.written) ||
      Number(b.zone?.kind === ZoneKind.OT) - Number(a.zone?.kind === ZoneKind.OT) ||
      b.via.length - a.via.length ||
      label(a).localeCompare(label(b), 'en', { numeric: true }),
  );
}

/**
 * The device a path is "about" on the map: the first written device, else the farthest
 * device reached, else the entry point.
 */
export function pathTarget(p: AccessPath): string | undefined {
  const written = p.reached.find((r) => r.written);
  if (written) return written.id;
  const far = [...p.reached].sort((a, b) => b.hops - a.hops)[0];
  return far?.id ?? p.entries[0]?.id;
}

/**
 * Map link parameters drawing one path with the third-party lens: from the vendor endpoint
 * (or the entry point when no endpoint was seen) to the path's target, which is selected.
 *
 * The trace starts at the vendor endpoint that talked to the entry point the target was
 * reached from. An entry point joined by account (a VPN-assigned client address) has no
 * conversation with the vendor endpoint, so the trace starts at that entry point instead:
 * the map only follows edges.
 */
export function pathMapParams(p: AccessPath): Record<string, string> {
  const target = pathTarget(p);
  // The target is a device reached (from one entry point) or, when nothing was reached, an entry point.
  const reached = p.reached.find((r) => r.id === target);
  const via = reached ? (reached.from ?? p.entries[0]?.id) : target;
  const vendor = p.externals.find((e) =>
    p.conversations.some((c) => c.dstExternalId === e.id && c.srcDeviceId === via),
  );
  const from = vendor?.id ?? via ?? p.externals[0]?.id;
  const out: Record<string, string> = { lens: 'vendors' };
  if (from && target && from !== target) out.path = `${from}~${target}`;
  if (target) out.sel = `d:${target}`;
  return out;
}
