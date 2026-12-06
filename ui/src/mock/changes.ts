/**
 * Mock of `scanit.v1.ChangeService`: a believable change feed generated from the demo
 * dataset, with the server's rules (docs/design/change-history.md, CHANGES_API notes):
 *
 * - appearance events from `first_seen` (devices, interesting conversations, external peers);
 *   routine new conversations are counted in hourly digests per (zone, class);
 * - a backfill at "migration time" for the 30 days before it (`backfilled`, `occurred_at`
 *   = first seen), identity events (auto and manual merges, a DHCP move), a new cable and a
 *   late offline bundle (recorded now, happened two days ago);
 * - severities from the phase-1 table, each with its one-sentence `explain`;
 * - a cursor per user and site (`seen_through`, never moving backwards), unseen = id > cursor;
 * - the same redactions as elsewhere: viewers lose the domain of an endpoint reached from a
 *   person's machine; conversations never carry volumes, processes or accounts.
 */
import { create } from '@bufbuild/protobuf';
import type { ServiceImpl } from '@connectrpc/connect';
import { Code, ConnectError } from '@connectrpc/connect';

import type { Change, ChangeService } from '@/gen/scanit/v1/changes_pb';
import { ChangeSchema, ChangeSeverity } from '@/gen/scanit/v1/changes_pb';
import { DeviceKind, FlowClass, ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Conversation, DeviceSummary, ExternalEndpoint, Zone } from '@/gen/scanit/v1/query_pb';
import { ConversationSchema, ExternalEndpointSchema, TimeRangeSchema } from '@/gen/scanit/v1/query_pb';
import { tokenize } from '@/lib/filter/tokenize';
import { msToTs, tsToMs } from '@/lib/format';

import type { Dataset } from './dataset';

const MIN = 60_000;
const H = 60 * MIN;
const D = 24 * H;
/** Before this, events come from the backfill (recorded at migration time). */
const MIGRATION_AGO = 10 * D;
/** The backfill materialises 30 days before the migration. */
const BACKFILL_SPAN = 30 * D;
/** Where the demo user's cursor starts: everything after it is unseen. */
const LAST_VISIT_AGO = 20 * H;
const CAP = 10_000;

export interface Ev {
  id: number;
  siteId: string;
  recordedAt: number;
  occurredAt: number;
  kind: string;
  severity: ChangeSeverity;
  zoneId: string;
  deviceId: string;
  peerId: string;
  externalId: string;
  conversationId: string;
  linkId: string;
  field: string;
  oldValue: string;
  newValue: string;
  actor: string;
  backfilled: boolean;
  digestCount: number;
  digestWindow?: { from: number; to: number };
  flowClass: FlowClass;
  explain: string;
  decisionId: string;
  triage: { state: string; by: string; reason: string } | null;
}

type Draft = Partial<Ev> & Pick<Ev, 'kind' | 'severity' | 'occurredAt' | 'explain'>;

const CONTROLLERS = new Set([DeviceKind.PLC, DeviceKind.RTU, DeviceKind.HMI]);
const personal = (k: DeviceKind | undefined) => k === DeviceKind.WORKSTATION || k === DeviceKind.MOBILE;

const SEVERITY_KEYS: Record<string, ChangeSeverity> = {
  info: ChangeSeverity.INFO,
  notice: ChangeSeverity.NOTICE,
  warning: ChangeSeverity.WARNING,
  critical: ChangeSeverity.CRITICAL,
};

export interface ChangeLog {
  /** Events of a site, oldest first (by id). */
  events(siteId: string): Ev[];
  /** Records a live event (e.g. a manual merge) now. */
  record(siteId: string, d: Draft): Ev;
  service(
    getRole: () => string | null,
    resolve: (id: string) => DeviceSummary | undefined,
  ): ServiceImpl<typeof ChangeService>;
}

export function createChangeLog(ds: Dataset): ChangeLog {
  const now = ds.now;
  let nextId = 1000;
  const bySite = new Map<string, Ev[]>();
  /** `${user}|${site}` -> cursor. */
  const cursors = new Map<string, { through: number; at: number }>();

  const zoneById = () => new Map(ds.zones.map((z) => [z.id, z]));
  const devById = () => new Map(ds.devices.map((d) => [d.id, d]));

  const full = (d: Draft & { siteId: string; recordedAt: number }): Ev => ({
    id: 0,
    zoneId: '',
    deviceId: '',
    peerId: '',
    externalId: '',
    conversationId: '',
    linkId: '',
    field: '',
    oldValue: '',
    newValue: '',
    actor: 'ingest',
    backfilled: false,
    digestCount: 0,
    flowClass: FlowClass.UNSPECIFIED,
    decisionId: '',
    triage: null,
    ...d,
  });

  function build(siteId: string): Ev[] {
    ds.ensureSite(siteId);
    const zones = zoneById();
    const devs = devById();
    const zoneKind = (id: string | undefined) => (id ? zones.get(id)?.kind : undefined);
    const isOt = (id: string | undefined) => zoneKind(id) === ZoneKind.OT;
    const isDmz = (id: string | undefined) => zoneKind(id) === ZoneKind.DMZ;
    const siteDevices = ds.devices.filter((d) => d.siteId === siteId);
    const siteIds = new Set(siteDevices.map((d) => d.id));
    const migration = now - MIGRATION_AGO;
    const drafts: Array<Draft & { recordedAt: number }> = [];
    // Live events are recorded a few seconds after they happen; backfilled ones at migration.
    const at = (occurred: number) =>
      occurred >= migration
        ? { recordedAt: occurred + 20_000, backfilled: false, actor: 'ingest' }
        : { recordedAt: migration, backfilled: true, actor: 'backfill' };
    const inRange = (ms: number) => ms >= migration - BACKFILL_SPAN && ms <= now;

    // A few demo devices get a recent first sighting so the feed has every severity.
    if (siteId === 'site-lyon') {
      const redate = (pred: (d: DeviceSummary) => boolean, ago: number) => {
        const d = siteDevices.find(pred);
        if (d) d.firstSeen = msToTs(now - ago);
      };
      redate((d) => d.zoneId === 'zone-ot-cell2' && d.kind === DeviceKind.HMI, 27 * H);
      redate((d) => d.displayName === 'webproxy-01', 2 * D + 5 * H);
      redate((d) => d.displayName === 'prn-lobby', 4 * D + 2 * H);
      redate((d) => d.displayName === 'op-station-04', 13 * D);
    }

    // ---- devices
    for (const d of siteDevices) {
      const first = tsToMs(d.firstSeen) ?? 0;
      if (!inRange(first) || !d.zoneId) continue;
      const ot = isOt(d.zoneId);
      const dmz = isDmz(d.zoneId);
      drafts.push({
        ...at(first),
        kind: 'device.appeared',
        occurredAt: first,
        severity: ot || dmz ? ChangeSeverity.WARNING : ChangeSeverity.INFO,
        explain: ot
          ? 'New device in an OT zone: anything new next to controllers deserves a look.'
          : dmz
            ? 'New device in the DMZ, the boundary between the plant and the outside.'
            : 'New device in an IT zone: routine.',
        zoneId: d.zoneId,
        deviceId: d.id,
      });
    }

    // ---- conversations: materialised when interesting, otherwise counted per zone and hour
    const convs = ds.conversations.filter((c) => siteIds.has(c.srcDeviceId));
    const digests = new Map<
      string,
      { zoneId: string; cls: FlowClass; hour: number; count: number; last: number }
    >();
    const extFirst = new Map<string, { ms: number; src: string }>();
    for (const c of convs) {
      const first = tsToMs(c.firstSeen) ?? 0;
      if (c.dstExternalId) {
        const e = extFirst.get(c.dstExternalId);
        if (!e || first < e.ms) extFirst.set(c.dstExternalId, { ms: first, src: c.srcDeviceId });
      }
      if (!inRange(first)) continue;
      const src = devs.get(c.srcDeviceId);
      const dst = c.dstDeviceId ? devs.get(c.dstDeviceId) : undefined;
      const otEnd = isOt(src?.zoneId) || isOt(dst?.zoneId);
      const dmzEnd = isDmz(src?.zoneId) || isDmz(dst?.zoneId);
      const third = c.flowClass === FlowClass.THIRD_PARTY;
      const external = !!c.dstExternalId;
      let severity: ChangeSeverity | null = null;
      let explain = '';
      if (c.writesObserved && dst && CONTROLLERS.has(dst.kind)) {
        severity = ChangeSeverity.CRITICAL;
        explain = 'Writes toward a controller over a conversation never seen before.';
      } else if (third && (isOt(dst?.zoneId) || isOt(src?.zoneId))) {
        severity = ChangeSeverity.CRITICAL;
        explain = 'A new third-party path reaches into an OT zone.';
      } else if ((external || c.inbound) && isOt(src?.zoneId)) {
        severity = ChangeSeverity.CRITICAL;
        explain = 'A device in an OT zone reached a new internet peer.';
      } else if (c.remoteAccessTool) {
        severity = ChangeSeverity.WARNING;
        explain = `A remote-access tool (${c.remoteAccessTool}) appeared on a new conversation.`;
      } else if (third) {
        severity = ChangeSeverity.WARNING;
        explain = 'A new third-party path.';
      } else if (otEnd || dmzEnd || c.writesObserved) {
        severity = ChangeSeverity.NOTICE;
        explain = otEnd ? 'A new conversation touches an OT zone.' : 'A new conversation touches the DMZ.';
      }
      if (severity !== null) {
        drafts.push({
          ...at(first),
          kind: 'conversation.appeared',
          occurredAt: first,
          severity,
          explain,
          zoneId: src?.zoneId ?? '',
          deviceId: c.srcDeviceId,
          peerId: c.dstDeviceId,
          externalId: c.dstExternalId,
          conversationId: c.id,
          flowClass: c.flowClass,
        });
      } else if (first >= migration) {
        // Digest-only (owner decision): IT conversations, IT to internet.
        const hour = Math.floor(first / H) * H;
        const key = `${src?.zoneId}|${c.flowClass}|${hour}`;
        const g = digests.get(key) ?? {
          zoneId: src?.zoneId ?? '',
          cls: c.flowClass,
          hour,
          count: 0,
          last: first,
        };
        g.count++;
        g.last = Math.max(g.last, first);
        digests.set(key, g);
      }
    }
    for (const g of digests.values()) {
      drafts.push({
        recordedAt: Math.min(now, g.hour + H),
        kind: 'digest',
        occurredAt: g.hour,
        severity: ChangeSeverity.INFO,
        explain: 'Routine new conversations are counted per zone and hour rather than listed.',
        zoneId: g.zoneId,
        field: 'conversation.appeared',
        digestCount: g.count,
        digestWindow: { from: g.hour, to: g.hour + H },
        flowClass: g.cls,
      });
    }

    // ---- external peers never reached before
    for (const [extId, f] of extFirst) {
      if (!inRange(f.ms)) continue;
      const src = devs.get(f.src);
      const ot = isOt(src?.zoneId);
      const server = src?.kind === DeviceKind.SERVER;
      drafts.push({
        ...at(f.ms),
        kind: 'external.appeared',
        occurredAt: f.ms,
        severity: ot ? ChangeSeverity.CRITICAL : server ? ChangeSeverity.NOTICE : ChangeSeverity.INFO,
        explain: ot
          ? 'First internet peer reached from a device in an OT zone.'
          : server
            ? 'A server reached a new external peer.'
            : 'A new external peer from an IT device: routine unless unexpected.',
        zoneId: src?.zoneId ?? '',
        deviceId: f.src,
        externalId: extId,
      });
    }

    // ---- identity, cabling, a late bundle (demo site)
    if (siteId === 'site-lyon') {
      const byName = (n: string) => siteDevices.find((d) => d.displayName === n);
      const srv7 = devs.get('dev-zone-servers-7');
      if (srv7)
        drafts.push({
          recordedAt: now - 26 * H,
          occurredAt: now - 26 * H,
          kind: 'identity.merged',
          severity: ChangeSeverity.INFO,
          explain: 'Automatic merge on a strong identifier (same MAC address seen by two sources).',
          zoneId: srv7.zoneId,
          deviceId: srv7.id,
          oldValue: '10.20.0.7 (provisional)',
          actor: 'auto',
          decisionId: 'md-auto-2',
        });
      const op3 = byName('op-station-03');
      if (op3)
        drafts.push({
          recordedAt: now - 31 * H,
          occurredAt: now - 31 * H,
          kind: 'identity.merged',
          severity: ChangeSeverity.NOTICE,
          explain: 'A person merged two records: identity decisions by hand are worth a second look.',
          zoneId: op3.zoneId,
          deviceId: op3.id,
          oldValue: 'op-station-03 (nmap)',
          actor: 'operator',
          decisionId: 'md-manual-1',
        });
      const prnA = byName('prn-hr');
      const prnB = byName('prn-rd');
      if (prnA && prnB)
        drafts.push({
          recordedAt: now - 9 * H,
          occurredAt: now - 9 * H - 3 * MIN,
          kind: 'identity.moved',
          severity: ChangeSeverity.INFO,
          explain: 'Address moves between IT devices are routine (DHCP).',
          zoneId: prnA.zoneId,
          deviceId: prnA.id,
          peerId: prnB.id,
          field: 'ip',
          newValue: '10.10.0.57',
        });
      const otSw = byName('sw-ot-core');
      const laptop = byName('eng-laptop-07');
      if (otSw && laptop)
        drafts.push({
          recordedAt: now - 3 * H + 4 * MIN,
          occurredAt: now - 3 * H + 3 * MIN,
          kind: 'link.appeared',
          severity: ChangeSeverity.NOTICE,
          explain: 'A new cable in an OT zone.',
          zoneId: otSw.zoneId,
          deviceId: otSw.id,
          peerId: laptop.id,
          linkId: 'lnk-new-1',
        });
      const cellPlc = siteDevices.find((d) => d.zoneId === 'zone-ot-cell2' && d.kind === DeviceKind.PLC);
      // Dated after the device pass: its event is the late one below, not a live one.
      if (cellPlc) cellPlc.firstSeen = msToTs(now - 2 * D - 3 * H);
      if (cellPlc)
        drafts.push({
          recordedAt: now - 40 * MIN,
          occurredAt: now - 2 * D - 3 * H,
          kind: 'device.appeared',
          severity: ChangeSeverity.WARNING,
          explain: 'New device in an OT zone, reported late by an offline collector bundle.',
          zoneId: cellPlc.zoneId,
          deviceId: cellPlc.id,
          actor: 'ingest',
        });
    }

    // Recording order is id order.
    drafts.sort((a, b) => a.recordedAt - b.recordedAt || a.occurredAt - b.occurredAt);
    return drafts.map((d) => ({ ...full({ ...d, siteId }), id: nextId++ }));
  }

  function events(siteId: string): Ev[] {
    let list = bySite.get(siteId);
    if (!list) bySite.set(siteId, (list = build(siteId)));
    return list;
  }

  function record(siteId: string, d: Draft): Ev {
    const list = events(siteId);
    const ev = { ...full({ ...d, siteId, recordedAt: Date.now() }), id: nextId++ };
    list.push(ev);
    return ev;
  }

  const latest = (siteId: string) => events(siteId).at(-1)?.id ?? 0;

  function cursorOf(user: string, siteId: string): { through: number; at: number } {
    const k = `${user}|${siteId}`;
    let c = cursors.get(k);
    if (!c) {
      // The demo person last looked 20 hours ago.
      const cut = now - LAST_VISIT_AGO;
      const seen = events(siteId).filter((e) => e.recordedAt <= cut);
      c = { through: seen.at(-1)?.id ?? 0, at: cut };
      cursors.set(k, c);
    }
    return c;
  }

  function service(
    getRole: () => string | null,
    resolve: (id: string) => DeviceSummary | undefined,
  ): ServiceImpl<typeof ChangeService> {
    const user = () => {
      const r = getRole();
      if (!r) throw new ConnectError('not signed in', Code.Unauthenticated);
      return r;
    };
    const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

    const toChange = (e: Ev, role: string, cursor: number): Change => {
      const device = e.deviceId ? resolve(e.deviceId) : undefined;
      const peer = e.peerId ? resolve(e.peerId) : undefined;
      let external: ExternalEndpoint | undefined = e.externalId
        ? ds.externals.find((x) => x.id === e.externalId)
        : undefined;
      const redacted: string[] = [];
      if (external && role === 'viewer' && personal(device?.kind) && external.domain) {
        external = create(ExternalEndpointSchema, { ...external, domain: '', domainRedacted: true });
        redacted.push('external.domain');
      }
      let conversation: Conversation | undefined;
      if (e.conversationId) {
        const c = ds.conversations.find((x) => x.id === e.conversationId);
        if (c)
          conversation = create(ConversationSchema, {
            id: c.id,
            srcDeviceId: c.srcDeviceId,
            dstDeviceId: c.dstDeviceId,
            dstExternalId: c.dstExternalId,
            flowClass: c.flowClass,
            transport: c.transport,
            dstPort: c.dstPort,
            appProto: c.appProto,
            appProtoDecoded: c.appProtoDecoded,
            firstSeen: c.firstSeen,
            lastSeen: c.lastSeen,
            sources: c.sources,
            inbound: c.inbound,
            writesObserved: c.writesObserved,
            remoteAccessTool: c.remoteAccessTool,
            remoteAccessEvidence: c.remoteAccessEvidence,
          });
      }
      return create(ChangeSchema, {
        id: String(e.id),
        recordedAt: msToTs(e.recordedAt),
        occurredAt: msToTs(e.occurredAt),
        kind: e.kind,
        severity: e.severity,
        zoneId: e.zoneId,
        field: e.field,
        oldValue: e.oldValue,
        newValue: e.newValue,
        device,
        peerDevice: peer,
        external,
        conversationId: e.conversationId,
        actor: e.actor,
        backfilled: e.backfilled,
        unseen: e.id > cursor,
        triageState: e.triage?.state ?? '',
        triageBy: e.triage?.by ?? '',
        triageReason: e.triage?.reason ?? '',
        digestCount: e.digestCount,
        explain: e.explain,
        redacted,
        linkId: e.linkId,
        conversation,
        flowClass: e.flowClass,
        digestWindow: e.digestWindow
          ? create(TimeRangeSchema, { from: msToTs(e.digestWindow.from), to: msToTs(e.digestWindow.to) })
          : undefined,
        decisionId: e.decisionId,
      });
    };

    /** The ListChanges filter: kind (prefix, repeated = OR), severity (minimum), zone, field, device, backfilled. */
    const compile = (filter: string, zones: readonly Zone[]): ((e: Ev) => boolean) => {
      const tests: Array<(e: Ev) => boolean> = [];
      const kinds: string[] = [];
      for (const t of tokenize(filter)) {
        const v = t.values[0]?.text ?? '';
        let test: ((e: Ev) => boolean) | null = null;
        if (t.problem && !t.problem.startsWith('Unknown key'))
          throw new ConnectError(
            `filter: ${t.problem.replace(/^P/, 'p')} at position ${t.start}`,
            Code.InvalidArgument,
          );
        switch (t.key) {
          case 'kind':
            if (t.negated) test = (e) => !e.kind.startsWith(v);
            else kinds.push(...t.values.map((x) => x.text));
            break;
          case 'severity': {
            const min = SEVERITY_KEYS[v.toLowerCase()];
            if (!min) throw new ConnectError(`unknown severity "${v}"`, Code.InvalidArgument);
            test = (e) => e.severity >= min;
            break;
          }
          case 'zone': {
            const found = t.values.flatMap((x) => {
              const kind = ZoneKind[`ZONE_KIND_${x.text.toUpperCase()}` as keyof typeof ZoneKind];
              const hit = zones.filter((z) =>
                kind ? z.kind === kind : z.id === x.text || z.name.toLowerCase() === x.text.toLowerCase(),
              );
              return kind || hit.length ? hit : [undefined];
            });
            const missing = t.values.findIndex(
              (x) =>
                !(`ZONE_KIND_${x.text.toUpperCase()}` in ZoneKind) &&
                !zones.some((z) => z.id === x.text || z.name.toLowerCase() === x.text.toLowerCase()),
            );
            if (missing >= 0)
              throw new ConnectError(
                `filter: unknown zone "${t.values[missing]!.text}" (zones: ${zones.map((z) => z.name).join(', ')}; or a kind: it, ot, dmz, guest) at position ${t.values[missing]!.start}`,
                Code.InvalidArgument,
              );
            test = (e) => found.some((z) => e.zoneId === z!.id);
            break;
          }
          case 'field':
            test = (e) => e.field === v;
            break;
          case 'device':
            test = (e) => e.deviceId === v || e.peerId === v;
            break;
          case 'backfilled':
            test = (e) => e.backfilled === (v === 'true');
            break;
          default:
            throw new ConnectError(`unknown filter key "${t.key}" for changes`, Code.InvalidArgument);
        }
        if (test) tests.push(t.negated && t.key !== 'kind' ? (e) => !test(e) : test);
      }
      if (kinds.length) tests.push((e) => kinds.some((k) => e.kind === k || e.kind.startsWith(k)));
      return (e) => tests.every((f) => f(e));
    };

    return {
      async listChanges(req) {
        await sleep(110);
        const role = user();
        const zones = ds.zones.filter((z) => z.siteId === req.siteId);
        const cursor = cursorOf(role, req.siteId).through;
        const f = compile(req.filter, zones);
        const from = tsToMs(req.window?.from);
        const to = tsToMs(req.window?.to);
        const min = req.minSeverity || 0;
        const list = events(req.siteId)
          .filter(
            (e) =>
              f(e) &&
              e.severity >= min &&
              (!req.unseenOnly || e.id > cursor) &&
              (req.includeExpected || e.triage?.state !== 'expected') &&
              (!req.deviceId || e.deviceId === req.deviceId || e.peerId === req.deviceId) &&
              (from === undefined || e.occurredAt >= from) &&
              (to === undefined || e.occurredAt <= to),
          )
          .reverse();
        const size = Math.min(req.pageSize || 100, 500);
        const offset = Number(req.pageToken || 0) || 0;
        return {
          changes: list.slice(offset, offset + size).map((e) => toChange(e, role, cursor)),
          nextPageToken: offset + size < list.length ? String(offset + size) : '',
          total: Math.min(list.length, CAP),
          seenThrough: String(cursor),
        };
      },
      async countChanges(req) {
        await sleep(70);
        const role = user();
        const c = cursorOf(role, req.siteId);
        const unseen = events(req.siteId).filter((e) => e.id > c.through && e.triage?.state !== 'expected');
        const n = (s: ChangeSeverity) => unseen.filter((e) => e.severity === s).length;
        const month = now - 30 * D;
        return {
          unseen: Math.min(unseen.length, CAP),
          unseenCritical: n(ChangeSeverity.CRITICAL),
          unseenWarning: n(ChangeSeverity.WARNING),
          unseenNotice: n(ChangeSeverity.NOTICE),
          openTriage: events(req.siteId).filter(
            (e) => e.severity >= ChangeSeverity.WARNING && !e.triage && e.recordedAt >= month,
          ).length,
          seenThrough: String(c.through),
          latestId: String(latest(req.siteId)),
          seenAt: msToTs(c.at),
        };
      },
      async markChangesSeen(req) {
        await sleep(80);
        const role = user();
        const c = cursorOf(role, req.siteId);
        const top = latest(req.siteId);
        const want = req.throughId ? Math.min(Number(req.throughId) || 0, top) : top;
        if (want > c.through) {
          c.through = want;
          c.at = Date.now();
        }
        return { seenThrough: String(c.through) };
      },
      async triageChanges(req) {
        await sleep(100);
        const role = user();
        if (role === 'viewer')
          throw new ConnectError('this action requires the operator role', Code.PermissionDenied);
        const ids = new Set(req.ids.map(Number));
        let updated = 0;
        for (const list of bySite.values())
          for (const e of list)
            if (ids.has(e.id)) {
              e.triage = req.state ? { state: req.state, by: role, reason: req.reason } : null;
              updated++;
            }
        return { updated };
      },
      async upsertChangeExpectation() {
        throw new ConnectError('maintenance windows come in a later phase', Code.Unimplemented);
      },
      async listChangeExpectations() {
        throw new ConnectError('maintenance windows come in a later phase', Code.Unimplemented);
      },
      async deleteChangeExpectation() {
        throw new ConnectError('maintenance windows come in a later phase', Code.Unimplemented);
      },
    };
  }

  return { events, record, service };
}
