/**
 * Coverage and blind spots: for each zone, what feeds the map there and how sure it is.
 * Read-only and computed in the browser from ListZones, ListCollectors, ListDevices (all
 * pages), the physical layer of GetGraph and GetGraphSummary. What the API does not give is
 * said, not guessed.
 */
import { useQueries, useQuery } from '@tanstack/react-query';
import { CircleCheck, LocateFixed, Plus, Radar, Settings, Shapes, Table2, TriangleAlert } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';

import { useApi } from '@/api/context';
import { collectorModeLabel, sourceLabel } from '@/api/labels';
import { useCollectors, useFetchAllDevices, useGraphSummary, useMe, useZones } from '@/api/queries';
import type { VerdictTone } from '@/components/assess/logic';
import { coverageVerdict, STALE_MS, WEAK_SHARE, zoneStatus } from '@/components/assess/logic';
import { SEEN_FROM_OUTSIDE_HINT, SimpleTable, Time, ZoneBadge } from '@/components/bits';
import { WEAK_ID_HINT } from '@/components/columns';
import { PageBody, PageFrame, VerdictTile } from '@/components/page/PageFrame';
import { Badge, EmptyState, ErrorState, LoadingState } from '@/components/ui';
import type { Source } from '@/gen/scanit/v1/model_pb';
import { GraphLayer } from '@/gen/scanit/v1/query_pb';
import type { Collector, DeviceSummary, Zone } from '@/gen/scanit/v1/query_pb';
import { cn } from '@/lib/cn';
import { formatTerm } from '@/lib/filter/tokenize';
import { tsToMs } from '@/lib/format';
import type { HealthState } from '@/lib/health';
import { collectorHealth } from '@/lib/health';
import { useSite } from '@/lib/site';
import { useGlobalSearch, useTimeWindow } from '@/lib/url';

const DEVICE_LIMIT = 50_000;
const LINK_NODES = 25_000;
/** Above this many devices the page counts on the server instead of reading every device. */
export const LARGE_SITE = 20_000;

export interface ZoneCoverage {
  zone: Zone;
  collectors: Collector[];
  healthy: number;
  devices: number;
  provisional?: number;
  /** No MAC known: identified only by address or name, which other zones may reuse. */
  noMac?: number;
  seenFromOutside?: number;
  /** Devices with no physical link (undefined when the link data was truncated). */
  unlinked?: number;
  sources: Array<[Source, number]>;
  newest?: number;
  conversations: number;
}

export function zoneCoverage(
  zones: readonly Zone[],
  collectors: readonly Collector[],
  devices: readonly DeviceSummary[],
  linked: ReadonlySet<string> | undefined,
  conversationsByZone: ReadonlyMap<string, number>,
  now: number = Date.now(),
): ZoneCoverage[] {
  return zones.map((zone) => {
    const list = devices.filter((d) => d.zoneId === zone.id);
    const cols = collectors.filter((c) => c.zoneId === zone.id && !c.revoked);
    const src = new Map<Source, number>();
    for (const d of list) for (const s of d.sources) src.set(s, (src.get(s) ?? 0) + 1);
    return {
      zone,
      collectors: cols,
      healthy: cols.filter((c) => collectorHealth(c, now).state === 'healthy').length,
      devices: list.length,
      provisional: list.filter((d) => d.provisional).length,
      noMac: list.filter((d) => !d.primaryMac).length,
      seenFromOutside: list.filter((d) => d.seenFromOutside).length,
      unlinked: linked ? list.filter((d) => !linked.has(d.id)).length : undefined,
      sources: [...src.entries()].sort((a, b) => b[1] - a[1]),
      newest: list.reduce<number | undefined>(
        (m, d) => Math.max(m ?? 0, tsToMs(d.lastSeen) ?? 0) || m,
        undefined,
      ),
      conversations: conversationsByZone.get(zone.id) ?? 0,
    };
  });
}

const pct = (n: number, of: number) => (of ? `${Math.round((n / of) * 100)}%` : '—');

export function CoveragePage() {
  const { siteId } = useSite();
  const { query } = useApi();
  const window = useTimeWindow();
  const global = useGlobalSearch();
  const withGlobal = (extra: string) => `${global ? `${global}&` : '?'}${extra}`;
  const me = useMe();
  const zones = useZones(siteId);
  const collectors = useCollectors(siteId);
  const fetchAll = useFetchAllDevices();
  // Large sites: reading every device page in the browser is too heavy (tens of MB). Count
  // with the server instead (zone totals, provisional devices per zone, newest observation)
  // and say what is not computed.
  const siteDevices = (zones.data ?? []).reduce((a, z) => a + z.deviceCount, 0);
  const large = siteDevices >= LARGE_SITE;
  const counts = useQueries({
    queries: (large ? (zones.data ?? []) : []).flatMap((z) => [
      {
        queryKey: ['coverage-count', siteId, z.id, 'provisional'],
        queryFn: ({ signal }: { signal: AbortSignal }) =>
          query.listDevices(
            {
              siteId: siteId!,
              filter: `${formatTerm('zone', [z.name])} provisional:true`,
              pageSize: 1,
              pageToken: '',
              orderBy: '',
            },
            { signal },
          ),
        staleTime: 60_000,
      },
      {
        queryKey: ['coverage-count', siteId, z.id, 'newest'],
        queryFn: ({ signal }: { signal: AbortSignal }) =>
          query.listDevices(
            {
              siteId: siteId!,
              filter: formatTerm('zone', [z.name]),
              pageSize: 1,
              pageToken: '',
              orderBy: 'last_seen desc',
            },
            { signal },
          ),
        staleTime: 60_000,
      },
    ]),
  });
  const devices = useQuery({
    queryKey: ['coverage-devices', siteId],
    queryFn: () => fetchAll({ siteId: siteId!, filter: '', orderBy: 'display_name' }, DEVICE_LIMIT),
    enabled: !!siteId && zones.isSuccess && !large,
    staleTime: 60_000,
  });
  const links = useQuery({
    queryKey: ['coverage-links', siteId],
    queryFn: ({ signal }) =>
      query.getGraph(
        { siteId: siteId!, filter: '', layers: [GraphLayer.PHYSICAL], maxNodes: LINK_NODES },
        { signal },
      ),
    enabled: !!siteId && zones.isSuccess && !large,
    staleTime: 60_000,
  });
  const summary = useGraphSummary({ siteId, filter: '', window });

  if (zones.isLoading || collectors.isLoading || devices.isLoading)
    return <LoadingState label="Reading every zone, collector and device…" />;
  const error = zones.error ?? collectors.error ?? devices.error;
  if (error)
    return (
      <ErrorState error={error} title="Could not compute coverage" onRetry={() => void devices.refetch()} />
    );
  if (!zones.data?.length) return <EmptyState title="No zone yet">Create zones in Admin first.</EmptyState>;

  const linked =
    links.data && !links.data.truncated
      ? new Set(links.data.links.flatMap((l) => [l.aDeviceId, l.bDeviceId]))
      : undefined;
  const conv = new Map<string, number>();
  for (const r of summary.data?.flows ?? []) {
    conv.set(r.srcZoneId, (conv.get(r.srcZoneId) ?? 0) + r.conversations);
    if (r.dstZoneId && r.dstZoneId !== r.srcZoneId)
      conv.set(r.dstZoneId, (conv.get(r.dstZoneId) ?? 0) + r.conversations);
  }
  const rows = large
    ? zones.data.map((zone, i): ZoneCoverage => {
        const cols = (collectors.data ?? []).filter((c) => c.zoneId === zone.id && !c.revoked);
        return {
          zone,
          collectors: cols,
          healthy: cols.filter((c) => collectorHealth(c).state === 'healthy').length,
          devices: zone.deviceCount,
          provisional: counts[2 * i]?.data?.total,
          sources: [],
          newest: tsToMs(counts[2 * i + 1]?.data?.devices[0]?.lastSeen),
          conversations: conv.get(zone.id) ?? 0,
        };
      })
    : zoneCoverage(zones.data, collectors.data ?? [], devices.data ?? [], linked, conv);
  const now = Date.now();
  const verdict = coverageVerdict(rows, now);
  const isAdmin = me.data?.role === 'admin';
  const term = (z: Zone) => encodeURIComponent(formatTerm('zone', [z.name]));
  const zoneLinks = (z: Zone) => ({
    map: `/map${withGlobal(`sel=${encodeURIComponent(`z:${z.id}`)}&x=${encodeURIComponent(z.id)}`)}`,
    devices: `/devices${withGlobal(`q=${term(z)}`)}`,
    flows: `/flows${withGlobal(`q=${term(z)}`)}`,
    enrol: `/admin${withGlobal(`tab=enrolment&zone=${encodeURIComponent(z.id)}`)}`,
  });
  const sitePct = (n: number | undefined) =>
    n === undefined
      ? 'not computed on large sites'
      : `${pct(n, verdict.devices)} of ${verdict.devices.toLocaleString()} devices`;

  return (
    <PageFrame
      icon={<Radar />}
      title="Coverage"
      question="Which zones are watched, and how far can you trust what the map shows in each of them?"
      actions={
        isAdmin ? (
          <Link to={`/admin${withGlobal('tab=collectors')}`} className={LINK_BUTTON}>
            <Settings size={14} aria-hidden /> Collectors
          </Link>
        ) : undefined
      }
    >
      <PageBody>
        <div
          role="status"
          className={cn(
            'flex items-start gap-2 rounded-md border px-3 py-2 text-sm',
            verdict.tone === 'danger'
              ? 'border-danger/60 bg-danger-soft'
              : verdict.tone === 'warn'
                ? 'border-warn/50 bg-warn-soft'
                : 'border-border bg-ok-soft',
          )}
        >
          {verdict.tone === 'ok' ? (
            <CircleCheck size={16} className="mt-0.5 shrink-0 text-ok" aria-hidden />
          ) : (
            <TriangleAlert
              size={16}
              className={cn('mt-0.5 shrink-0', verdict.tone === 'danger' ? 'text-danger' : 'text-warn')}
              aria-hidden
            />
          )}
          <span>
            <b className="font-semibold">{verdict.headline}.</b>{' '}
            {verdict.unmonitored.length > 0 && (
              <>
                {verdict.unmonitored.length === 1 ? 'The blind spot is' : 'The blind spots are'}{' '}
                {verdict.unmonitored.map((z, i) => (
                  <span key={z.id}>
                    {i > 0 && ', '}
                    <Link
                      to={zoneLinks(z as Zone).map}
                      className="font-medium underline decoration-border-strong underline-offset-2"
                    >
                      {z.name}
                    </Link>
                  </span>
                ))}
                . No healthy collector watches{' '}
                {verdict.unmonitored.length === 1 ? 'this zone' : 'these zones'}: what the map shows there is
                only what other zones saw, and changes go unnoticed.
              </>
            )}
          </span>
        </div>
        <dl className="mt-3 grid grid-cols-2 gap-2 md:grid-cols-5" aria-label="Coverage summary">
          <VerdictTile
            label="Unmonitored zones"
            value={verdict.unmonitored.length}
            tone={verdict.unmonitored.length ? 'danger' : 'ok'}
            detail={`of ${verdict.zones} zones`}
          />
          <VerdictTile
            label="Stale zones"
            value={verdict.stale.length}
            tone={verdict.stale.length ? 'warn' : 'ok'}
            detail="nothing new for a day"
          />
          <VerdictTile
            label="Weakly identified devices"
            value={verdict.weak?.toLocaleString() ?? '—'}
            tone={verdict.weak ? 'warn' : verdict.weak === 0 ? 'ok' : 'neutral'}
            detail={sitePct(verdict.weak)}
          />
          <VerdictTile
            label="Seen only from outside"
            value={verdict.outside?.toLocaleString() ?? '—'}
            tone="neutral"
            detail={sitePct(verdict.outside)}
          />
          <VerdictTile
            label="Devices"
            value={verdict.devices.toLocaleString()}
            detail={`${(summary.data?.flows ?? []).reduce((a, r) => a + r.conversations, 0).toLocaleString()} conversations`}
          />
        </dl>
        <div className="mt-4">
          <SimpleTable
            label="Coverage per zone"
            head={[
              'Zone',
              'Watched by',
              <span key="s" title="Collection paths recorded on the zone's devices, most common first">
                Seen by
              </span>,
              'Devices',
              <span key="w" title={WEAK_ID_HINT}>
                Weakly identified
              </span>,
              <span key="m" title="Identified only by address or name, which another zone can reuse">
                No MAC
              </span>,
              <span key="o" title={SEEN_FROM_OUTSIDE_HINT}>
                Seen from outside
              </span>,
              <span key="l" title="No LLDP / CDP or switch MAC table placed the device (not: unplugged)">
                No link
              </span>,
              'Newest',
              <span key="g" className="sr-only">
                Go to
              </span>,
            ]}
          >
            {rows.map((r) => {
              const age = r.newest ? now - r.newest : undefined;
              const st = zoneStatus(r, now);
              const to = zoneLinks(r.zone);
              const shown = r.sources.slice(0, SOURCES_SHOWN);
              const more = r.sources.slice(SOURCES_SHOWN);
              return (
                <tr key={r.zone.id} aria-label={`Zone ${r.zone.name}`}>
                  <td className="w-40">
                    <span className="flex flex-col items-start gap-1">
                      <Link to={to.map} className="rounded" title={`Show ${r.zone.name} on the map`}>
                        <ZoneBadge zone={r.zone} />
                      </Link>
                      <span
                        className={cn(
                          'flex items-center gap-1 text-2xs font-medium whitespace-nowrap',
                          STATUS_TEXT[st.tone],
                        )}
                        title={st.reasons.join(' ')}
                      >
                        <span className={cn('size-1.5 rounded-full', STATUS_DOT[st.tone])} aria-hidden />
                        {st.label}
                      </span>
                    </span>
                  </td>
                  <td className="w-56">
                    <span className="flex flex-col items-start gap-1">
                      {r.collectors.length === 0 ? (
                        <Badge tone="danger">nothing — blind spot</Badge>
                      ) : (
                        r.healthy === 0 && <Badge tone="danger">no healthy collector</Badge>
                      )}
                      {r.collectors.map((c) => {
                        const h = collectorHealth(c, now).state;
                        return (
                          <span key={c.id} className="leading-5">
                            <span
                              className={cn(
                                'mr-1 inline-block size-1.5 rounded-full align-middle',
                                HEALTH_DOT[h],
                              )}
                              aria-hidden
                            />
                            <span className="font-medium">{c.name}</span>{' '}
                            <span className="text-muted">
                              {c.modes.map(collectorModeLabel).join(', ')} ({h})
                            </span>
                          </span>
                        );
                      })}
                      {isAdmin && r.healthy === 0 && (
                        <RowLink
                          to={to.enrol}
                          label={`Enrol a collector in ${r.zone.name}`}
                          icon={<Plus />}
                          primary
                        >
                          Enrol a collector
                        </RowLink>
                      )}
                    </span>
                  </td>
                  <td>
                    <span className="flex flex-wrap gap-1">
                      {shown.length ? (
                        shown.map(([s, n]) => (
                          <Badge key={s}>
                            {sourceLabel(s)} <b className="tabular-nums">{n}</b>
                          </Badge>
                        ))
                      ) : (
                        <span className="text-muted">—</span>
                      )}
                      {more.length > 0 && (
                        <span
                          className="self-center text-2xs text-muted"
                          title={more.map(([s, n]) => `${sourceLabel(s)} ${n}`).join(', ')}
                        >
                          +{more.length} more
                        </span>
                      )}
                    </span>
                  </td>
                  <td className="whitespace-nowrap tabular-nums">{r.devices.toLocaleString()}</td>
                  <td className="whitespace-nowrap tabular-nums">
                    <ShareCell
                      n={r.provisional}
                      of={r.devices}
                      warn={r.devices > 0 && (r.provisional ?? 0) / r.devices > WEAK_SHARE}
                    />
                  </td>
                  <td className="whitespace-nowrap tabular-nums">
                    <Count n={r.noMac} of={r.devices} />
                  </td>
                  <td className="whitespace-nowrap tabular-nums">
                    <Count n={r.seenFromOutside} />
                  </td>
                  <td className="whitespace-nowrap tabular-nums">
                    {r.unlinked === undefined ? (
                      <span
                        className="text-muted"
                        title="The physical layer was truncated or is still loading"
                      >
                        unknown
                      </span>
                    ) : (
                      <>
                        {r.unlinked} <span className="text-muted">({pct(r.unlinked, r.devices)})</span>
                      </>
                    )}
                  </td>
                  <td
                    className={cn(
                      'whitespace-nowrap',
                      age !== undefined && age > STALE_MS && 'font-semibold text-warn',
                    )}
                  >
                    {r.newest ? <Time ms={r.newest} /> : <span className="text-muted">never</span>}
                  </td>
                  <td>
                    <span className="flex items-center justify-end gap-1">
                      <RowLink to={to.map} label={`Show ${r.zone.name} on the map`} icon={<LocateFixed />}>
                        Map
                      </RowLink>
                      <RowLink to={to.devices} label={`Devices in ${r.zone.name}`} icon={<Shapes />}>
                        Devices
                      </RowLink>
                      <RowLink
                        to={to.flows}
                        label={`Flows of ${r.zone.name}: ${r.conversations.toLocaleString()} conversations`}
                        icon={<Table2 />}
                      >
                        Flows{' '}
                        <span className="font-normal text-muted tabular-nums">
                          {r.conversations.toLocaleString()}
                        </span>
                      </RowLink>
                    </span>
                  </td>
                </tr>
              );
            })}
          </SimpleTable>
        </div>
        <section
          aria-label="What this page cannot tell"
          className="mt-4 max-w-3xl rounded-md border border-border bg-surface p-3 text-sm"
        >
          <h2 className="mb-1 text-2xs font-semibold tracking-wide text-muted uppercase">
            What this page cannot tell
          </h2>
          <ul className="list-disc space-y-1 pl-5 text-muted">
            <li>
              Devices that no collector has ever seen are not here: an empty or quiet zone may be truly empty,
              or simply unwatched.
            </li>
            <li>
              Collection paths are those recorded on devices. The sources of conversations are not aggregated
              per zone by the API, so flow coverage is shown as a count of conversations only.
            </li>
            <li>
              &ldquo;No MAC&rdquo; and &ldquo;weakly identified&rdquo; mean the identity rests on addresses or
              names, which another zone can reuse; they do not say the device is wrong.
            </li>
            <li>
              &ldquo;No link&rdquo; means no LLDP/CDP or switch MAC table placed the device, not that it is
              unplugged.
              {links.data?.truncated &&
                ` The physical layer has more than ${LINK_NODES.toLocaleString()} nodes, so link counts are not shown.`}
            </li>
            {devices.data && devices.data.length >= DEVICE_LIMIT && (
              <li>Only the first {DEVICE_LIMIT.toLocaleString()} devices were read.</li>
            )}
            {large && (
              <li>
                This site has {siteDevices.toLocaleString()} devices, at or above the{' '}
                {LARGE_SITE.toLocaleString()} this page reads in the browser. Zone totals, provisional devices
                and the newest observation are counted by the server; collection paths, missing MACs,
                seen-from-outside devices and physical links are not computed here. Use the Devices table with
                a zone filter for those.
              </li>
            )}
          </ul>
        </section>
      </PageBody>
    </PageFrame>
  );
}

/** A count with its share, or "not computed" on large sites. */
function Count({ n, of }: { n: number | undefined; of?: number }) {
  if (n === undefined)
    return (
      <span
        className="text-muted"
        title={`Not computed on sites with more than ${LARGE_SITE.toLocaleString()} devices`}
      >
        not computed
      </span>
    );
  return (
    <>
      {n.toLocaleString()} {of !== undefined && <span className="text-muted">({pct(n, of)})</span>}
    </>
  );
}

/** A count with its share and a small bar; amber when the share needs attention. */
function ShareCell({ n, of, warn }: { n: number | undefined; of: number; warn?: boolean }) {
  if (n === undefined) return <Count n={n} />;
  const share = of ? n / of : 0;
  return (
    <span className="flex items-center gap-1.5">
      <span className="relative h-1.5 w-10 shrink-0 overflow-hidden rounded-full bg-surface-3" aria-hidden>
        <span
          className={cn('absolute inset-y-0 left-0 rounded-full', warn ? 'bg-warn' : 'bg-muted/60')}
          style={{ width: `${Math.round(share * 100)}%` }}
        />
      </span>
      <span className={cn(warn && 'font-semibold text-warn')}>
        {n.toLocaleString()} <span className="font-normal text-muted">({pct(n, of)})</span>
      </span>
    </span>
  );
}

/** Collection paths listed per zone; the rest are counted. */
const SOURCES_SHOWN = 4;

const LINK_BUTTON =
  'inline-flex h-7 items-center gap-1.5 rounded-md border border-border bg-surface px-2 text-sm font-medium hover:bg-surface-3';

function RowLink({
  to,
  label,
  icon,
  primary,
  children,
}: {
  to: string;
  label: string;
  icon: ReactNode;
  primary?: boolean;
  children: ReactNode;
}) {
  return (
    <Link
      to={to}
      aria-label={label}
      title={label}
      className={cn(
        'inline-flex h-6 items-center gap-1 rounded border px-1.5 text-2xs font-medium whitespace-nowrap [&_svg]:size-3',
        primary
          ? 'border-accent bg-accent text-accent-fg hover:opacity-90'
          : 'border-border bg-surface hover:bg-surface-3',
      )}
    >
      <span aria-hidden>{icon}</span>
      {children}
    </Link>
  );
}

const STATUS_TEXT: Record<VerdictTone, string> = {
  danger: 'text-danger',
  warn: 'text-warn',
  ok: 'text-ok',
  neutral: 'text-muted',
};
const STATUS_DOT: Record<VerdictTone, string> = {
  danger: 'bg-danger',
  warn: 'bg-warn',
  ok: 'bg-ok',
  neutral: 'bg-muted',
};
const HEALTH_DOT: Record<HealthState, string> = {
  healthy: 'bg-ok',
  degraded: 'bg-warn',
  stale: 'bg-danger',
  revoked: 'bg-muted',
};
