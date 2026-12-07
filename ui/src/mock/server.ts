/** In-browser implementation of QueryService and AdminService over the demo dataset. */
import { create } from '@bufbuild/protobuf';
import type { Transport as ConnectTransport, ServiceImpl } from '@connectrpc/connect';
import { Code, ConnectError, createRouterTransport } from '@connectrpc/connect';

import { ChangeService, ChangeSeverity } from '@/gen/scanit/v1/changes_pb';
import { MaintenanceService } from '@/gen/scanit/v1/maintenance_pb';
import { RetentionService } from '@/gen/scanit/v1/retention_pb';
import { JobKind, JobStatus } from '@/gen/scanit/v1/collector_pb';
import { DeviceKind, FlowClass, IdentifierKind, Source } from '@/gen/scanit/v1/model_pb';
import type {
  Conversation,
  DeviceSummary,
  ExternalEndpoint,
  FlowSummary,
  GetGraphRequest,
  GetGraphSummaryRequest,
  Zone,
} from '@/gen/scanit/v1/query_pb';
import {
  AdminService,
  ConversationSchema,
  DeviceSummarySchema,
  ExternalEndpointSchema,
  FlowSummarySchema,
  LinkSummarySchema,
  KindCountSchema,
  ZoneKindsSchema,
  MergeRecordSchema,
  FlowBucketSchema,
  GetGraphResponseSchema,
  GraphLayer,
  JobRecordSchema,
  QueryService,
  SearchHitSchema,
  SiteSchema,
  ZoneSchema,
} from '@/gen/scanit/v1/query_pb';
import { UserService } from '@/gen/scanit/v1/users_pb';
import { tokenize } from '@/lib/filter/tokenize';
import { msToTs, tsToMs } from '@/lib/format';

import type { Dataset } from './dataset';
import { buildDataset, hashString, mulberry32 } from './dataset';
import { createChangeLog } from './changes';
import { createMaintenanceMock } from './maintenance';
import { createRetentionService } from './retention';
import { buildDevice } from './detail';
import { createUserService } from './users';
import type { CompiledFilter } from './filter-eval';
import { cidrsOverlap, compileFilter, FilterError } from './filter-eval';

const DAY = 86_400_000;

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function ipKey(ip: string): number {
  return ip.split('.').reduce((a, p) => a * 256 + (Number(p) || 0), 0);
}

export interface MockServer {
  transport: ConnectTransport;
  dataset: Dataset;
}

/** Zones of a site with live device counts (merges, splits and applied sightings change them). */
function siteZones(ds: Dataset, site: string): Zone[] {
  ds.ensureSite(site);
  const zs = ds.zones.filter((z) => z.siteId === site);
  const ids = new Set(zs.map((z) => z.id));
  const count = new Map<string, number>();
  for (const d of ds.devices) if (ids.has(d.zoneId)) count.set(d.zoneId, (count.get(d.zoneId) ?? 0) + 1);
  for (const z of zs) z.deviceCount = count.get(z.id) ?? 0;
  return zs;
}

export function computeGraph(
  ds: Dataset,
  req: Pick<GetGraphRequest, 'siteId' | 'filter' | 'layers' | 'window' | 'maxNodes'>,
) {
  ds.ensureSite(req.siteId);
  const zones = siteZones(ds, req.siteId);
  const f = compile(ds, req.filter, zones);
  const devs = ds.devices.filter((d) => d.siteId === req.siteId);
  const devById = new Map(devs.map((d) => [d.id, d]));
  const extById = new Map(ds.externals.map((e) => [e.id, e]));
  const layers = req.layers.length ? req.layers : [GraphLayer.PHYSICAL, GraphLayer.INTERNAL_FLOWS];
  const want = (l: GraphLayer) => layers.includes(l);
  const from = tsToMs(req.window?.from) ?? ds.now - DAY;
  const to = tsToMs(req.window?.to) ?? ds.now;
  const factor = Math.max(0.02, (to - from) / DAY);
  const match = new Set(devs.filter(f.device).map((d) => d.id));
  const anyTerm = f.hasDeviceTerms || f.hasFlowTerms;

  const convs: Conversation[] = [];
  for (const c of ds.conversations) {
    if (!devById.has(c.srcDeviceId)) continue;
    const external = c.dstExternalId !== '';
    if (external ? !want(GraphLayer.EXTERNAL_FLOWS) : !want(GraphLayer.INTERNAL_FLOWS)) continue;
    const last = tsToMs(c.lastSeen) ?? 0;
    const first = tsToMs(c.firstSeen) ?? 0;
    if (last < from || first > to) continue;
    if (!f.flow(c, external ? extById.get(c.dstExternalId) : undefined)) continue;
    if (f.hasDeviceTerms && !match.has(c.srcDeviceId) && !match.has(c.dstDeviceId)) continue;
    convs.push(
      factor === 1
        ? c
        : create(ConversationSchema, {
            ...c,
            bytesOut: BigInt(Math.round(Number(c.bytesOut) * factor)),
            bytesIn: BigInt(Math.round(Number(c.bytesIn) * factor)),
            packets: BigInt(Math.max(1, Math.round(Number(c.packets) * factor))),
            flows: BigInt(Math.max(1, Math.round(Number(c.flows) * factor))),
          }),
    );
  }

  const nodeIds = new Set<string>(anyTerm ? (f.hasFlowTerms ? [] : match) : devById.keys());
  const extIds = new Set<string>();
  for (const c of convs) {
    nodeIds.add(c.srcDeviceId);
    if (c.dstDeviceId) nodeIds.add(c.dstDeviceId);
    else extIds.add(c.dstExternalId);
  }
  let links = want(GraphLayer.PHYSICAL)
    ? ds.links.filter((l) => devById.has(l.aDeviceId) && devById.has(l.bDeviceId))
    : [];
  if (f.hasFlowTerms) links = links.filter((l) => nodeIds.has(l.aDeviceId) && nodeIds.has(l.bDeviceId));
  else if (f.hasDeviceTerms) {
    links = links.filter((l) => match.has(l.aDeviceId) || match.has(l.bDeviceId));
    for (const l of links) {
      nodeIds.add(l.aDeviceId);
      nodeIds.add(l.bDeviceId);
    }
  }

  const max = req.maxNodes || 5000;
  let truncated = false;
  let ids = [...nodeIds];
  if (ids.length > max) {
    truncated = true;
    ids = ids.slice(0, max);
  }
  const keep = new Set(ids);
  const devices = ids.map((id) => devById.get(id)!).filter(Boolean);
  const outConvs = truncated
    ? convs.filter((c) => keep.has(c.srcDeviceId) && (!c.dstDeviceId || keep.has(c.dstDeviceId)))
    : convs;
  const outLinks = truncated ? links.filter((l) => keep.has(l.aDeviceId) && keep.has(l.bDeviceId)) : links;
  const usedZones = new Set(devices.map((d) => d.zoneId));
  return create(GetGraphResponseSchema, {
    zones: anyTerm ? zones.filter((z) => usedZones.has(z.id)) : zones,
    devices,
    externals: [...extIds].map((id) => extById.get(id)!).filter(Boolean),
    links: outLinks,
    conversations: outConvs,
    truncated,
  });
}

/** Devices at either end of a conversation with this application protocol. */
function speakersOf(ds: Dataset, proto: string): Set<string> {
  const out = new Set<string>();
  for (const c of ds.conversations) {
    if (c.appProto.toLowerCase() !== proto) continue;
    out.add(c.srcDeviceId);
    if (c.dstDeviceId) out.add(c.dstDeviceId);
  }
  return out;
}

const personal = (k: DeviceKind | undefined) => k === DeviceKind.WORKSTATION || k === DeviceKind.MOBILE;

/**
 * Viewers do not get the domain of an external endpoint reached from a workstation or a
 * mobile device (organisation, country and category stay).
 */
function redactExternals(
  role: string | null,
  convs: readonly Conversation[],
  externals: ExternalEndpoint[],
  devById: ReadonlyMap<string, DeviceSummary>,
): ExternalEndpoint[] {
  if (role !== 'viewer') return externals;
  const hide = new Set<string>();
  for (const c of convs)
    if (c.dstExternalId && personal(devById.get(c.srcDeviceId)?.kind)) hide.add(c.dstExternalId);
  return externals.map((e) =>
    hide.has(e.id) && e.domain
      ? create(ExternalEndpointSchema, { ...e, domain: '', domainRedacted: true })
      : e,
  );
}

/**
 * Viewers do not get the remote-access account, nor the programs on either end of a
 * conversation that touches a workstation or a mobile device (a person's machine).
 */
function redactAccounts(role: string | null, convs: Conversation[], ds?: Dataset): Conversation[] {
  if (role !== 'viewer') return convs;
  const kind = new Map(ds?.devices.map((d) => [d.id, d.kind]) ?? []);
  return convs.map((c) => {
    const hideProc =
      (c.srcProcesses.length > 0 || c.dstProcesses.length > 0) &&
      (personal(kind.get(c.srcDeviceId)) || personal(kind.get(c.dstDeviceId)));
    if (!c.remoteAccessAccount && !hideProc) return c;
    return create(ConversationSchema, {
      ...c,
      remoteAccessAccount: '',
      srcProcesses: hideProc ? [] : c.srcProcesses,
      dstProcesses: hideProc ? [] : c.dstProcesses,
    });
  });
}

/** GetGraphSummary over the dataset: grouped in one pass, like the server does in SQL. */
export function computeSummary(
  ds: Dataset,
  req: Pick<GetGraphSummaryRequest, 'siteId' | 'filter' | 'window' | 'maxRows'>,
) {
  ds.ensureSite(req.siteId);
  const zones = siteZones(ds, req.siteId);
  const f = compile(ds, req.filter, zones);
  const devs = ds.devices.filter((d) => d.siteId === req.siteId);
  const devById = new Map(devs.map((d) => [d.id, d]));
  const extById = new Map(ds.externals.map((e) => [e.id, e]));
  const from = tsToMs(req.window?.from) ?? ds.now - DAY;
  const to = tsToMs(req.window?.to) ?? ds.now;
  const factor = Math.max(0.02, (to - from) / DAY);
  const rows = new Map<
    string,
    FlowSummary & { srcSet: Set<string>; dstSet: Set<string>; protos: Map<string, number> }
  >();
  const third: Conversation[] = [];
  for (const c of ds.conversations) {
    const src = devById.get(c.srcDeviceId);
    if (!src) continue;
    const last = tsToMs(c.lastSeen) ?? 0;
    const first = tsToMs(c.firstSeen) ?? 0;
    if (last < from || first > to) continue;
    const ext = c.dstExternalId ? extById.get(c.dstExternalId) : undefined;
    if (!f.flow(c, ext)) continue;
    const dst = c.dstDeviceId ? devById.get(c.dstDeviceId) : undefined;
    if (f.hasDeviceTerms && !f.device(src) && !(dst && f.device(dst))) continue;
    if (c.flowClass === FlowClass.THIRD_PARTY) {
      third.push(c);
      continue;
    }
    const bo = Math.round(Number(c.bytesOut) * factor);
    const bi = Math.round(Number(c.bytesIn) * factor);
    const fl = Math.max(1, Math.round(Number(c.flows) * factor));
    const key = ext
      ? `${src.zoneId}>ext:${ext.asOrg}|${ext.asn}|${ext.country}|${c.flowClass}|${c.inbound ? 1 : 0}`
      : `${src.zoneId}>${dst?.zoneId ?? ''}|${c.flowClass}`;
    let r = rows.get(key);
    if (!r) {
      r = {
        ...create(FlowSummarySchema, {
          srcZoneId: src.zoneId,
          dstZoneId: ext ? '' : (dst?.zoneId ?? ''),
          dstAsOrg: ext?.asOrg ?? '',
          dstAsn: ext?.asn ?? 0,
          dstCountry: ext?.country ?? '',
          flowClass: c.flowClass,
          inbound: !!ext && c.inbound,
        }),
        srcSet: new Set(),
        dstSet: new Set(),
        protos: new Map(),
      };
      rows.set(key, r);
    }
    r.conversations++;
    r.srcSet.add(src.id);
    r.dstSet.add(c.dstDeviceId || c.dstExternalId);
    r.bytesOut += BigInt(bo);
    r.bytesIn += BigInt(bi);
    r.flows += BigInt(fl);
    if (c.appProto) {
      const k = `${c.appProto}\u0000${c.appProtoDecoded ? 1 : 0}`;
      r.protos.set(k, (r.protos.get(k) ?? 0) + bo + bi);
    }
    r.sampled ||= c.sampled;
    r.writesObserved ||= c.writesObserved;
  }
  const max = req.maxRows || 500;
  const sorted = [...rows.values()].sort(
    (a, b) => Number(b.bytesOut + b.bytesIn) - Number(a.bytesOut + a.bytesIn),
  );
  const flows = sorted.slice(0, max).map((r) =>
    create(FlowSummarySchema, {
      srcZoneId: r.srcZoneId,
      dstZoneId: r.dstZoneId,
      dstAsOrg: r.dstAsOrg,
      dstAsn: r.dstAsn,
      dstCountry: r.dstCountry,
      flowClass: r.flowClass,
      inbound: r.inbound,
      sampled: r.sampled,
      writesObserved: r.writesObserved,
      conversations: r.conversations,
      srcDevices: r.srcSet.size,
      dstEndpoints: r.dstSet.size,
      bytesOut: r.bytesOut,
      bytesIn: r.bytesIn,
      flows: r.flows,
      topAppProtos: [...r.protos.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([p]) => p.split('\u0000')[0]!),
      topAppProtosDecoded: [...r.protos.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([p]) => p.endsWith('\u00001')),
    }),
  );
  const linkCount = new Map<string, number>();
  for (const l of ds.links) {
    const a = devById.get(l.aDeviceId);
    const b = devById.get(l.bDeviceId);
    if (!a || !b || a.zoneId === b.zoneId) continue;
    const key = a.zoneId < b.zoneId ? `${a.zoneId}|${b.zoneId}` : `${b.zoneId}|${a.zoneId}`;
    linkCount.set(key, (linkCount.get(key) ?? 0) + 1);
  }
  const links = [...linkCount.entries()].map(([k, n]) => {
    const [a, b] = k.split('|') as [string, string];
    return create(LinkSummarySchema, { aZoneId: a, bZoneId: b, links: n });
  });
  const tpDev = new Set<string>();
  const tpExt = new Set<string>();
  for (const c of third) {
    tpDev.add(c.srcDeviceId);
    if (c.dstDeviceId) tpDev.add(c.dstDeviceId);
    else tpExt.add(c.dstExternalId);
  }
  return {
    zones,
    flows,
    links,
    third,
    thirdDevices: [...tpDev].map((id) => devById.get(id)!).filter(Boolean),
    thirdExternals: [...tpExt].map((id) => extById.get(id)!).filter(Boolean),
    truncated: sorted.length > max,
    // Like the server: devices without a zone are counted under zone id "".
    zoneKinds: [...zones, { id: '' }].map((z) => {
      const by = new Map<number, number>();
      for (const d of devs) if (d.zoneId === z.id) by.set(d.kind, (by.get(d.kind) ?? 0) + 1);
      return create(ZoneKindsSchema, {
        zoneId: z.id,
        kinds: [...by.entries()].map(([kind, count]) => create(KindCountSchema, { kind, count })),
      });
    }),
    devById,
  };
}

const softwareCache = new WeakMap<Dataset, Map<string, string[]>>();
/** Software products of a device, from its (generated) agent inventory. */
function softwareOf(ds: Dataset, id: string): string[] {
  let cache = softwareCache.get(ds);
  if (!cache) softwareCache.set(ds, (cache = new Map()));
  const hit = cache.get(id);
  if (hit) return hit;
  const d = ds.devices.find((x) => x.id === id);
  const list = d?.sources.includes(Source.AGENT) ? buildDevice(d, '').software.map((s) => s.product) : [];
  cache.set(id, list);
  return list;
}

/** `account:` reveals who connected: operators and admins only, like the server. */
function gateFilter(role: string | null, filter: string) {
  if (
    role === 'viewer' &&
    tokenize(filter).some((t) => t.key === 'account' || t.key === 'tool' || t.key === 'domain')
  )
    throw new ConnectError(
      'filtering by remote-access tool or account needs the operator role',
      Code.PermissionDenied,
    );
}

function compile(ds: Dataset, filter: string, zones: readonly Zone[]): CompiledFilter {
  try {
    return compileFilter(filter, zones, ds.now, {
      speakers: (proto) => speakersOf(ds, proto),
      processesOf: (id) => {
        const m = ds.convMeta.get(id);
        return m ? [...m.srcProc, ...m.dstProc] : [];
      },
      softwareOf: (id) => softwareOf(ds, id),
    });
  } catch (e) {
    if (e instanceof FilterError) throw new ConnectError(`filter: ${e.message}`, Code.InvalidArgument);
    throw e;
  }
}

/** `getSubject` names the signed-in account for UserService; by default the demo accounts are named after their role. */
export function createMockServer(
  getRole: () => string | null,
  now: number = Date.now(),
  getSubject: () => string | null = getRole,
  /** Who gives single sign-on accounts their role in the mock UserService: app (default) or claim. */
  oidcRoleSource: 'app' | 'claim' = 'app',
): MockServer {
  const ds = buildDataset(now);
  let seq = 2000;
  // The change feed; built now for the demo site (it dates a few demo devices' first sighting).
  const changeLog = createChangeLog(ds);
  changeLog.events('site-lyon');
  // Maintenance windows: the clock starts at `now` (fixed in tests) and runs in real time.
  const started = Date.now();
  const maintenance = createMaintenanceMock(
    () => ds.zones,
    () => now + (Date.now() - started),
    getRole,
  );

  const authed = () => {
    if (!getRole()) throw new ConnectError('not signed in', Code.Unauthenticated);
  };
  const need = (...roles: string[]) => {
    authed();
    if (!roles.includes(getRole() ?? ''))
      throw new ConnectError(`this action requires the ${roles[0]} role`, Code.PermissionDenied);
  };
  const mergedInto = new Map<string, string>();
  /** An automatic merge older than the retained evidence: shown, but no longer undoable. */
  const AUTO_MERGES = new Map([
    [
      'dev-zone-servers-7',
      [
        create(MergeRecordSchema, {
          decisionId: 'md-auto-1',
          mergedDeviceName: '10.20.0.7 (provisional)',
          decidedBy: 'auto',
          reason: 'same MAC address seen by SNMP and nmap',
          at: msToTs(ds.now - 40 * DAY),
          undoable: false,
        }),
      ],
    ],
  ]);
  /** The decision log, newest last: enough to reverse a merge. */
  const merges: Array<{
    id: string;
    keepId: string;
    gone: DeviceSummary;
    keptName: string;
    links: Array<[string, 'a' | 'b']>;
    convs: Array<[string, 'src' | 'dst']>;
    at: number;
    by: string;
    reason: string;
  }> = [];
  const fullDevice = (s: DeviceSummary) =>
    buildDevice(s, ds.zones.find((z) => z.id === s.zoneId)?.name ?? '', ds.collectors);
  const zonesOf = (site: string) => siteZones(ds, site);

  const query: ServiceImpl<typeof QueryService> = {
    async listSites() {
      await sleep(60);
      authed();
      return { sites: ds.sites };
    },
    async listZones(req) {
      await sleep(60);
      authed();
      return { zones: zonesOf(req.siteId) };
    },
    async listDevices(req) {
      await sleep(140);
      authed();
      gateFilter(getRole(), req.filter);
      ds.ensureSite(req.siteId);
      const zones = zonesOf(req.siteId);
      const f = compile(ds, req.filter, zones);
      let list = ds.devices.filter((d) => d.siteId === req.siteId && f.device(d));
      if (f.hasFlowTerms) {
        const ext = new Map(ds.externals.map((e) => [e.id, e]));
        const active = new Set<string>();
        for (const c of ds.conversations) {
          if (f.flow(c, c.dstExternalId ? ext.get(c.dstExternalId) : undefined)) {
            active.add(c.srcDeviceId);
            if (c.dstDeviceId) active.add(c.dstDeviceId);
          }
        }
        list = list.filter((d) => active.has(d.id));
      }
      const [field = 'display_name', dir] = (req.orderBy || 'display_name').trim().split(/\s+/);
      const zoneName = new Map(zones.map((z) => [z.id, z.name]));
      const key: Record<string, (d: DeviceSummary) => string | number> = {
        display_name: (d) => d.displayName.toLowerCase(),
        kind: (d) => d.kind,
        zone: (d) => zoneName.get(d.zoneId) ?? '',
        vendor: (d) => d.vendor.toLowerCase(),
        model: (d) => d.model.toLowerCase(),
        os: (d) => d.os.toLowerCase(),
        primary_ip: (d) => ipKey(d.primaryIp),
        primary_mac: (d) => d.primaryMac,
        provisional: (d) => (d.provisional ? 1 : 0),
        first_seen: (d) => tsToMs(d.firstSeen) ?? 0,
        last_seen: (d) => tsToMs(d.lastSeen) ?? 0,
      };
      const k = key[field];
      if (!k) throw new ConnectError(`invalid order_by: unknown field "${field}"`, Code.InvalidArgument);
      const sign = dir?.toLowerCase() === 'desc' ? -1 : 1;
      list = [...list].sort((a, b) => {
        const x = k(a);
        const y = k(b);
        return (x < y ? -1 : x > y ? 1 : a.id < b.id ? -1 : 1) * sign;
      });
      const size = Math.min(req.pageSize || 100, 1000);
      const offset = Number(req.pageToken || 0) || 0;
      const page = list.slice(offset, offset + size);
      return {
        devices: page,
        total: list.length,
        nextPageToken: offset + size < list.length ? String(offset + size) : '',
      };
    },
    async getDevice(req) {
      await sleep(120);
      authed();
      // A merged id answers with the survivor.
      const id = mergedInto.get(req.id) ?? req.id;
      const s = ds.devices.find((d) => d.id === id);
      if (!s) throw new ConnectError(`device "${req.id}" not found`, Code.NotFound);
      const full = fullDevice(s);
      // Viewers do not get process details of personal devices, and are told so.
      if (getRole() === 'viewer' && personal(s.kind)) {
        full.processes = [];
        full.redacted = ['processes'];
      }
      // The decision log: merges into this device, newest first.
      full.mergeHistory = [
        ...merges
          .filter((m) => m.keepId === s.id)
          .reverse()
          .map((m) =>
            create(MergeRecordSchema, {
              decisionId: m.id,
              mergedDeviceName: m.gone.displayName || m.gone.primaryIp || m.gone.id,
              keptDeviceName: m.keptName,
              decidedBy: m.by,
              reason: m.reason,
              at: msToTs(m.at),
              undoable: true,
            }),
          ),
        ...(AUTO_MERGES.get(s.id) ?? []),
      ];
      return { device: full };
    },
    async listConversations(req) {
      await sleep(160);
      authed();
      gateFilter(getRole(), req.filter);
      const g = computeGraph(ds, {
        siteId: req.siteId,
        filter: req.filter,
        window: req.window,
        layers: [GraphLayer.INTERNAL_FLOWS, GraphLayer.EXTERNAL_FLOWS],
        maxNodes: 1_000_000,
      });
      const [field = 'bytes', dir = field === 'bytes' && !req.orderBy ? 'desc' : 'asc'] = (
        req.orderBy || 'bytes desc'
      )
        .trim()
        .toLowerCase()
        .split(/\s+/);
      const key: Record<string, (c: Conversation) => number | string> = {
        bytes: (c) => Number(c.bytesIn) + Number(c.bytesOut),
        bytes_out: (c) => Number(c.bytesOut),
        bytes_in: (c) => Number(c.bytesIn),
        packets: (c) => Number(c.packets),
        flows: (c) => Number(c.flows),
        dst_port: (c) => c.dstPort,
        app_proto: (c) => c.appProto,
        flow_class: (c) => c.flowClass,
        first_seen: (c) => tsToMs(c.firstSeen) ?? 0,
        last_seen: (c) => tsToMs(c.lastSeen) ?? 0,
      };
      const k = key[field];
      if (!k) throw new ConnectError(`order_by: unknown field "${field}"`, Code.InvalidArgument);
      if (dir !== 'asc' && dir !== 'desc')
        throw new ConnectError('order_by: direction must be asc or desc', Code.InvalidArgument);
      const sign = dir === 'desc' ? -1 : 1;
      const sorted = [...g.conversations].sort((a, b) => {
        const x = k(a);
        const y = k(b);
        return (x < y ? -1 : x > y ? 1 : a.id < b.id ? -1 : 1) * sign;
      });
      const size = Math.min(req.pageSize || 100, 1000);
      const offset = Number(req.pageToken || 0) || 0;
      const page = sorted.slice(offset, offset + size);
      const devIds = new Set<string>();
      const extIds = new Set<string>();
      for (const c of page) {
        devIds.add(c.srcDeviceId);
        if (c.dstDeviceId) devIds.add(c.dstDeviceId);
        else extIds.add(c.dstExternalId);
      }
      return {
        conversations: redactAccounts(getRole(), page, ds),
        devices: g.devices.filter((d) => devIds.has(d.id)),
        externals: redactExternals(
          getRole(),
          page,
          g.externals.filter((e) => extIds.has(e.id)),
          new Map(g.devices.map((d) => [d.id, d])),
        ),
        nextPageToken: offset + size < sorted.length ? String(offset + size) : '',
        total: sorted.length,
      };
    },
    async getGraph(req) {
      await sleep(220);
      authed();
      gateFilter(getRole(), req.filter);
      const g = computeGraph(ds, req);
      g.conversations = redactAccounts(getRole(), g.conversations, ds);
      g.externals = redactExternals(
        getRole(),
        g.conversations,
        g.externals,
        new Map(g.devices.map((d) => [d.id, d])),
      );
      return g;
    },
    async getConversation(req) {
      await sleep(150);
      authed();
      const c = ds.conversations.find((x) => x.id === req.id);
      if (!c) throw new ConnectError(`conversation "${req.id}" not found`, Code.NotFound);
      const from = tsToMs(req.window?.from) ?? ds.now - DAY;
      const to = tsToMs(req.window?.to) ?? ds.now;
      const span = Math.max(60_000, to - from);
      const step = req.bucketSeconds
        ? req.bucketSeconds * 1000
        : ([60_000, 300_000, 900_000, 3600_000, 6 * 3600_000, DAY].find((s) => span / s <= 120) ?? DAY);
      const rnd = mulberry32(hashString(c.id));
      const duty = 0.35 + rnd() * 0.6;
      const phase = rnd() * 24;
      const first = tsToMs(c.firstSeen) ?? 0;
      const last = tsToMs(c.lastSeen) ?? ds.now;
      const weights: number[] = [];
      const starts: number[] = [];
      for (let t = Math.floor(from / step) * step; t < to; t += step) {
        const hour = (t / 3600_000 + phase) % 24;
        const diurnal = 0.25 + 0.75 * Math.max(0, Math.sin(((hour - 6) / 24) * 2 * Math.PI));
        const r = mulberry32(hashString(`${c.id}:${t}`))();
        const active = t >= first - step && t <= last && r < duty;
        starts.push(t);
        weights.push(active ? diurnal * (0.3 + r * 1.4) : 0);
      }
      const total = weights.reduce((a, b) => a + b, 0) || 1;
      const factor = Math.max(0.02, span / DAY);
      const buckets = starts.map((t, i) => {
        const w = weights[i]! / total;
        return create(FlowBucketSchema, {
          start: msToTs(t),
          bytesOut: BigInt(Math.round(Number(c.bytesOut) * factor * w)),
          bytesIn: BigInt(
            Math.round(
              Number(c.bytesIn) * factor * w * (0.8 + mulberry32(hashString(`${t}i${c.id}`))() * 0.4),
            ),
          ),
          packets: BigInt(Math.round(Number(c.packets) * factor * w)),
          flows: BigInt(Math.round(Number(c.flows) * factor * w)),
        });
      });
      const src = ds.devices.find((d) => d.id === c.srcDeviceId);
      const dstDev = c.dstDeviceId ? ds.devices.find((d) => d.id === c.dstDeviceId) : undefined;
      const hide = getRole() === 'viewer' && (personal(src?.kind) || personal(dstDev?.kind));
      const meta = hide ? undefined : ds.convMeta.get(c.id);
      let dstExternal = c.dstExternalId ? ds.externals.find((e) => e.id === c.dstExternalId) : undefined;
      const redacted: string[] = [];
      if (hide) {
        redacted.push('src_processes', 'dst_processes', 'dst_domains');
        if (dstExternal?.domain) {
          dstExternal = create(ExternalEndpointSchema, { ...dstExternal, domain: '', domainRedacted: true });
          redacted.push('dst_external.domain');
        }
      }
      return {
        conversation: redactAccounts(getRole(), [c], ds)[0],
        srcDevice: src,
        dstDevice: dstDev,
        dstExternal,
        buckets,
        srcProcesses: meta?.srcProc ?? [],
        dstProcesses: meta?.dstProc ?? [],
        dstDomains: meta?.domains ?? [],
        redacted,
      };
    },
    async getGraphSummary(req) {
      await sleep(120);
      authed();
      gateFilter(getRole(), req.filter);
      const s = computeSummary(ds, req);
      return {
        zones: s.zones,
        flows: s.flows,
        links: s.links,
        thirdParty: redactAccounts(getRole(), s.third, ds),
        thirdPartyDevices: s.thirdDevices,
        thirdPartyExternals: redactExternals(getRole(), s.third, s.thirdExternals, s.devById),
        truncated: s.truncated,
        zoneKinds: s.zoneKinds,
      };
    },
    async search(req) {
      await sleep(80);
      authed();
      const q = req.query.trim().toLowerCase();
      const limit = req.limit || 20;
      if (!q) return { hits: [] };
      const hits = [];
      for (const z of zonesOf(req.siteId)) {
        if (z.name.toLowerCase().includes(q))
          hits.push(create(SearchHitSchema, { target: { case: 'zone', value: z }, matched: z.name }));
      }
      for (const d of ds.devices) {
        if (hits.length >= limit) break;
        if (d.siteId !== req.siteId) continue;
        const m = [d.displayName, d.primaryIp, d.primaryMac, d.vendor, d.model].find((v) =>
          v.toLowerCase().includes(q),
        );
        if (m) hits.push(create(SearchHitSchema, { target: { case: 'device', value: d }, matched: m }));
      }
      for (const e of ds.externals) {
        if (hits.length >= limit) break;
        const m = [e.domain, e.ip, e.asOrg].find((v) => v.toLowerCase().includes(q));
        if (m) hits.push(create(SearchHitSchema, { target: { case: 'external', value: e }, matched: m }));
      }
      return { hits: hits.slice(0, limit) };
    },
  };

  const admin: ServiceImpl<typeof AdminService> = {
    async createSite(req) {
      await sleep(150);
      need('admin');
      if (!req.name.trim()) throw new ConnectError('site name is required', Code.InvalidArgument);
      const site = create(SiteSchema, { id: `site-${++seq}`, name: req.name.trim() });
      ds.sites.push(site);
      return { site };
    },
    async upsertZone(req) {
      await sleep(150);
      need('admin');
      const z = req.zone;
      if (!z || !z.name.trim()) throw new ConnectError('zone name is required', Code.InvalidArgument);
      for (const c of z.cidrs) {
        if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(c))
          throw new ConnectError(`invalid CIDR "${c}"`, Code.InvalidArgument);
      }
      if (!z.id) {
        const created = create(ZoneSchema, { ...z, id: `zone-${++seq}`, deviceCount: 0 });
        ds.zones.push(created);
        return { zone: created };
      }
      const i = ds.zones.findIndex((x) => x.id === z.id);
      if (i < 0) throw new ConnectError(`zone "${z.id}" not found`, Code.NotFound);
      const updated = create(ZoneSchema, { ...z, deviceCount: ds.zones[i]!.deviceCount });
      ds.zones[i] = updated;
      return { zone: updated };
    },
    async createEnrolmentToken(req) {
      await sleep(150);
      need('admin');
      if (!ds.zones.some((z) => z.id === req.zoneId)) throw new ConnectError('zone not found', Code.NotFound);
      if (!req.modes.length)
        throw new ConnectError(
          'modes: at least one is required (valid: netgear, flow, scan, sensor, agent, import)',
          Code.InvalidArgument,
        );
      const bytes = new Uint8Array(24);
      crypto.getRandomValues(bytes);
      const token = `scn_${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;
      return {
        token,
        expiresAt: msToTs(Date.now() + Math.min(req.ttlSeconds || 3600, 86400) * 1000),
        caFingerprint: 'sha256:3f9a1c7e5b2d4f60819a0b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e',
      };
    },
    async listCollectors(req) {
      await sleep(100);
      authed();
      return { collectors: ds.collectors.filter((c) => !req.siteId || c.siteId === req.siteId) };
    },
    async revokeCollector(req) {
      await sleep(150);
      need('admin');
      const c = ds.collectors.find((x) => x.id === req.id);
      if (!c) throw new ConnectError('collector not found', Code.NotFound);
      c.revoked = true;
      return {};
    },
    async createJob(req) {
      await sleep(200);
      need('operator', 'admin');
      const col = ds.collectors.find((c) => c.id === req.collectorId);
      if (!col) throw new ConnectError('collector not found', Code.NotFound);
      if (col.revoked) throw new ConnectError('collector is revoked', Code.FailedPrecondition);
      const job = req.job;
      const targets =
        job?.spec.case === 'nmapScan' || job?.spec.case === 'snmpWalk' ? job.spec.value.targets : [];
      if (!job || !targets.length)
        throw new ConnectError('at least one target is required', Code.InvalidArgument);
      for (const t of targets) {
        if (!/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(t))
          throw new ConnectError(`invalid target "${t}": expected an address or CIDR`, Code.InvalidArgument);
      }
      // OT safety: the same rule the real server enforces (and the collector re-checks).
      const colZone = ds.zones.find((z) => z.id === col.zoneId);
      const siteZones = zonesOf(col.siteId);
      for (const t of targets) {
        const inOwnZone = !!colZone && colZone.cidrs.some((c) => cidrsOverlap(c, t));
        const hit = colZone?.passiveOnly
          ? colZone
          : inOwnZone
            ? undefined
            : siteZones.find((z) => z.passiveOnly && z.cidrs.some((c) => cidrsOverlap(c, t)));
        if (hit)
          throw new ConnectError(
            `refused: target ${t} is inside zone "${hit.name}", which is passive-only. Active jobs can never target a passive-only zone.`,
            Code.FailedPrecondition,
          );
      }
      const outsideWindow = maintenance.refusal(colZone);
      if (outsideWindow) throw new ConnectError(outsideWindow, Code.FailedPrecondition);
      if (job.spec.case === 'nmapScan') {
        const pol = colZone?.policy;
        if (job.spec.value.serviceDetection && !pol?.allowServiceDetection)
          throw new ConnectError(
            `refused: service version probing is not allowed by the policy of zone "${colZone?.name}"`,
            Code.FailedPrecondition,
          );
        if (job.spec.value.osDetection && !pol?.allowOsDetection)
          throw new ConnectError(
            `refused: OS fingerprinting is not allowed by the policy of zone "${colZone?.name}"`,
            Code.FailedPrecondition,
          );
      }
      const id = `job-${++seq}`;
      ds.jobs.unshift(
        create(JobRecordSchema, {
          job: { ...job, id },
          collectorId: col.id,
          status: JobStatus.PENDING,
          createdAt: msToTs(Date.now()),
        }),
      );
      return { jobId: id };
    },
    async listJobs(req) {
      await sleep(100);
      authed();
      return {
        jobs: ds.jobs
          .filter((j) => !req.collectorId || j.collectorId === req.collectorId)
          .filter(
            (j) => !req.siteId || ds.collectors.find((c) => c.id === j.collectorId)?.siteId === req.siteId,
          )
          .map((j) => ({
            ...j,
            collectorName: ds.collectors.find((c) => c.id === j.collectorId)?.name ?? '',
          })),
        nextPageToken: '',
      };
    },
    async mergeDevices(req) {
      await sleep(200);
      need('operator', 'admin');
      const keep = ds.devices.find((d) => d.id === req.keepId);
      const gone = ds.devices.find((d) => d.id === req.mergeId);
      if (!keep || !gone) throw new ConnectError('device not found', Code.NotFound);
      if (keep.id === gone.id)
        throw new ConnectError('cannot merge a device with itself', Code.InvalidArgument);
      if (keep.zoneId !== gone.zoneId && !gone.primaryMac)
        throw new ConnectError(
          'refused: weak identifiers from different zones cannot be merged',
          Code.FailedPrecondition,
        );
      ds.devices.splice(ds.devices.indexOf(gone), 1);
      const record: (typeof merges)[number] = {
        id: `md-${++seq}`,
        keepId: keep.id,
        gone: create(DeviceSummarySchema, gone),
        keptName: keep.displayName || keep.primaryIp || keep.id,
        links: [],
        convs: [],
        at: Date.now(),
        by: getRole() ?? '',
        reason: req.reason,
      };
      for (const l of ds.links) {
        for (const end of ['a', 'b'] as const) {
          const key = end === 'a' ? 'aDeviceId' : 'bDeviceId';
          if (l[key] !== gone.id) continue;
          l[key] = keep.id;
          record.links.push([l.id, end]);
        }
      }
      for (const c of ds.conversations) {
        for (const end of ['src', 'dst'] as const) {
          const key = end === 'src' ? 'srcDeviceId' : 'dstDeviceId';
          if (c[key] !== gone.id) continue;
          c[key] = keep.id;
          record.convs.push([c.id, end]);
        }
      }
      merges.push(record);
      changeLog.record(keep.siteId, {
        kind: 'identity.merged',
        severity: ChangeSeverity.NOTICE,
        occurredAt: record.at,
        explain: 'A person merged two records: identity decisions by hand are worth a second look.',
        zoneId: keep.zoneId,
        deviceId: keep.id,
        oldValue: gone.displayName,
        actor: record.by,
        decisionId: record.id,
      });
      keep.provisional = keep.provisional && gone.provisional;
      keep.sources = [...new Set([...keep.sources, ...gone.sources])];
      mergedInto.set(gone.id, keep.id);
      const z = ds.zones.find((x) => x.id === gone.zoneId);
      if (z && z.deviceCount > 0) z.deviceCount--;
      ds.candidates = ds.candidates.filter((c) => c.deviceA?.id !== gone.id && c.deviceB?.id !== gone.id);
      return { device: fullDevice(keep) };
    },
    async splitDevice(req) {
      await sleep(200);
      need('operator', 'admin');
      const original = ds.devices.find((d) => d.id === req.deviceId);
      if (!original) throw new ConnectError('device not found', Code.NotFound);
      const full = fullDevice(original);
      if (!req.identifiers.length)
        throw new ConnectError('select at least one identifier to move', Code.InvalidArgument);
      if (req.identifiers.length >= full.identifiers.length)
        throw new ConnectError(
          'refused: at least one identifier must stay on the original device',
          Code.FailedPrecondition,
        );
      const first = req.identifiers[0]!;
      const created = create(DeviceSummarySchema, {
        ...original,
        id: `dev-split-${++seq}`,
        displayName: first.value,
        primaryIp: req.identifiers.find((i) => i.kind === IdentifierKind.IP)?.value ?? '',
        primaryMac: req.identifiers.find((i) => i.kind === IdentifierKind.MAC)?.value ?? '',
        provisional: !req.identifiers.some((i) => i.kind <= IdentifierKind.MAC),
      });
      ds.devices.push(created);
      changeLog.record(original.siteId, {
        kind: 'identity.split',
        severity: ChangeSeverity.NOTICE,
        occurredAt: Date.now(),
        explain: 'A person split a record: identity decisions by hand are worth a second look.',
        zoneId: original.zoneId,
        deviceId: original.id,
        peerId: created.id,
        actor: getRole() ?? '',
      });
      return { original: full, created: fullDevice(created) };
    },
    async listMergeCandidates(req) {
      await sleep(120);
      need('operator', 'admin');
      const list = ds.candidates.filter((c) => !req.siteId || c.deviceA?.siteId === req.siteId);
      return { candidates: list, nextPageToken: '', total: list.length };
    },
    async undoMerge(req) {
      await sleep(200);
      need('operator', 'admin');
      const i = req.decisionId
        ? merges.findIndex((m) => m.id === req.decisionId)
        : merges.findLastIndex((m) => m.keepId === req.deviceId);
      if (i < 0)
        throw new ConnectError(
          req.decisionId ? 'merge decision not found' : 'no merge into this device is recorded',
          Code.FailedPrecondition,
        );
      const m = merges[i]!;
      const keep = ds.devices.find((d) => d.id === m.keepId);
      if (!keep) throw new ConnectError('the surviving device no longer exists', Code.FailedPrecondition);
      merges.splice(i, 1);
      const restored = create(DeviceSummarySchema, m.gone);
      ds.devices.push(restored);
      const linkById = new Map(ds.links.map((l) => [l.id, l]));
      for (const [id, end] of m.links) {
        const l = linkById.get(id);
        if (l) l[end === 'a' ? 'aDeviceId' : 'bDeviceId'] = restored.id;
      }
      const convById = new Map(ds.conversations.map((c) => [c.id, c]));
      for (const [id, end] of m.convs) {
        const c = convById.get(id);
        if (c) c[end === 'src' ? 'srcDeviceId' : 'dstDeviceId'] = restored.id;
      }
      mergedInto.delete(restored.id);
      const z = ds.zones.find((x) => x.id === restored.zoneId);
      if (z) z.deviceCount++;
      return { survivor: fullDevice(keep), restored: fullDevice(restored) };
    },
    async listQuarantinedSightings(req) {
      await sleep(120);
      need('operator', 'admin');
      const siteZones = new Set(zonesOf(req.siteId).map((z) => z.id));
      const list = ds.quarantine.filter((q) => !req.siteId || siteZones.has(q.collectorZoneId));
      const size = Math.min(req.pageSize || 100, 1000);
      const offset = Number(req.pageToken || 0) || 0;
      return {
        sightings: list.slice(offset, offset + size),
        nextPageToken: offset + size < list.length ? String(offset + size) : '',
        total: list.length,
      };
    },
    async resolveQuarantinedSighting(req) {
      await sleep(180);
      need('operator', 'admin');
      const q = ds.quarantine.find((x) => x.id === req.id);
      if (!q) throw new ConnectError('quarantined sighting not found', Code.NotFound);
      ds.quarantine = ds.quarantine.filter((x) => x.id !== req.id);
      if (req.apply && !q.targetDevice) {
        // Applying a sighting that names no known device creates one in the target zone.
        const z = ds.zones.find((x) => x.id === q.targetZoneId);
        if (z) {
          const ip = q.identifiers.find((x) => x.kind === IdentifierKind.IP)?.value ?? '';
          const host = q.identifiers.find((x) => x.kind === IdentifierKind.HOSTNAME)?.value;
          ds.devices.push(
            create(DeviceSummarySchema, {
              id: `dev-q-${++seq}`,
              siteId: z.siteId,
              zoneId: z.id,
              displayName: host ?? ip,
              primaryIp: ip,
              vendor: q.facts.find((f) => f.key === 'vendor')?.value ?? '',
              provisional: true,
              firstSeen: q.observedAt,
              lastSeen: q.observedAt,
              sources: [...new Set(q.facts.map((f) => f.source))],
            }),
          );
          z.deviceCount++;
        }
      }
      return {};
    },
    async dismissMergeCandidate(req) {
      await sleep(150);
      need('operator', 'admin');
      if (!ds.candidates.some((c) => c.id === req.id))
        throw new ConnectError('candidate not found', Code.NotFound);
      ds.candidates = ds.candidates.filter((c) => c.id !== req.id);
      return {};
    },
  };

  const transport = createRouterTransport(({ service }) => {
    service(QueryService, query);
    service(AdminService, admin);
    service(UserService, createUserService(getSubject, getRole, now, oidcRoleSource));
    service(MaintenanceService, maintenance.service);
    service(RetentionService, createRetentionService(getRole, now));
    service(
      ChangeService,
      changeLog.service(getRole, (id) => {
        let cur = id;
        for (let i = 0; i < 8 && mergedInto.has(cur); i++) cur = mergedInto.get(cur)!;
        return ds.devices.find((d) => d.id === cur);
      }),
    );
  });
  return { transport, dataset: ds };
}

export { FlowClass, JobKind };
