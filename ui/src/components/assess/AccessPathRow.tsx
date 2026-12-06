/**
 * One third-party access path, collapsed to a single line that reads left to right
 * (vendor → entry point → hops → devices reached, with the W badge when OT writes were
 * observed), expanding to the detail: both ends, what is reached per zone, the account,
 * times, volume and the session timeline.
 */
import { useQueries } from '@tanstack/react-query';
import { ArrowRight, CalendarRange, ChevronRight, LocateFixed, ShieldAlert, Table2 } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router';

import type { User } from '@/api/backend';
import { useApi } from '@/api/context';
import { deviceKindLabel } from '@/api/labels';
import { ProtoLabel, Time, ToolBadge, ZoneBadge } from '@/components/bits';
import { Badge, Button, Spinner } from '@/components/ui';
import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Conversation, DeviceSummary } from '@/gen/scanit/v1/query_pb';
import { cn } from '@/lib/cn';
import { formatTerm } from '@/lib/filter/tokenize';
import { formatDateTime, msToTs, toNumber, tsToMs } from '@/lib/format';
import { WRITES_HINT, volumeText } from '@/lib/proto';
import type { AccessPath } from '@/lib/remoteAccess';
import { pathMapParams } from '@/lib/remoteAccess';
import { windowLabel } from '@/lib/time';
import { useGlobalSearch, useTimeWindow, useUrlState } from '@/lib/url';

/** The round black "W" of observed OT writes (the map and tables use the same mark). */
export function WMark({ className }: { className?: string }) {
  return (
    <span
      className={cn(
        'inline-flex size-4 shrink-0 items-center justify-center rounded-full bg-fg text-[10px] font-extrabold text-bg',
        className,
      )}
      title={WRITES_HINT}
    >
      W<span className="sr-only"> writes observed</span>
    </span>
  );
}

export function DeviceChip({
  d,
  id,
  onOpen,
  written,
}: {
  d?: DeviceSummary;
  id: string;
  onOpen: () => void;
  written?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={onOpen}
      className={cn(
        'inline-flex max-w-full items-center gap-1.5 rounded-md border bg-surface px-2 py-0.5 text-left text-sm hover:bg-surface-2',
        written ? 'border-danger' : 'border-border',
      )}
    >
      <span className="truncate font-medium">{d?.displayName || d?.primaryIp || id}</span>
      {d && <span className="text-xs text-muted">{deviceKindLabel(d.kind)}</span>}
      {written && <WMark />}
    </button>
  );
}

/** Link with the look of a small button. */
const LINK_SM =
  'inline-flex h-7 items-center gap-1.5 rounded-md border border-border bg-surface px-2 text-sm font-medium whitespace-nowrap hover:bg-surface-3';

export function AccessPathRow({
  path: p,
  user,
  expanded,
  onToggle,
}: {
  path: AccessPath;
  user: User;
  expanded: boolean;
  onToggle: () => void;
}) {
  const { patch } = useUrlState();
  const global = useGlobalSearch();
  const [timeline, setTimeline] = useState(false);
  const open = (id: string) => patch({ sel: `d:${id}`, tab: null });
  const tool = p.tools[0];
  // `tool:` and `account:` are refused for viewers (they reveal who connected).
  const flowsQuery = [
    'class:third_party',
    ...(tool && user.role !== 'viewer' ? [formatTerm('tool', [tool])] : []),
  ].join(' ');
  const mapSearch = new URLSearchParams(global.replace(/^\?/, ''));
  for (const [k, v] of Object.entries(pathMapParams(p))) mapSearch.set(k, v);
  const byZone = new Map<string, AccessPath['reached']>();
  for (const r of p.reached) {
    const k = r.zone?.id ?? '';
    (byZone.get(k) ?? byZone.set(k, []).get(k)!).push(r);
  }
  const written = p.reached.filter((r) => r.written);
  const viewer = user.role === 'viewer';
  const entry = p.entries[0];
  const maxHops = p.reached.reduce((m, r) => Math.max(m, r.hops), 0);
  const vendorSide = p.externals[0]?.domain || p.externals[0]?.ip;
  const detailId = `path-${p.key.replace(/[^a-z0-9]+/gi, '-')}`;

  return (
    <article
      aria-label={`${p.organisation}${tool ? ` via ${tool}` : ''}`}
      className={cn(
        'rounded-lg border bg-surface',
        p.writes ? 'border-danger/60' : 'border-border',
        expanded && 'shadow-sm',
      )}
    >
      <div className="flex flex-wrap items-center gap-2 px-2 py-1.5 md:flex-nowrap">
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={expanded}
          aria-controls={detailId}
          className="flex min-w-0 flex-1 basis-full flex-wrap items-center gap-2 rounded-md px-1 py-1 text-left hover:bg-surface-2 md:basis-auto md:flex-nowrap"
        >
          <ChevronRight
            size={16}
            className={cn('shrink-0 text-muted transition-transform', expanded && 'rotate-90')}
            aria-hidden
          />
          <span className="flex min-w-0 flex-1 items-center gap-1.5 md:w-56 md:flex-none md:shrink-0">
            {p.writes ? <WMark /> : <span className="size-4 shrink-0" aria-hidden />}
            <span className="truncate font-semibold" title={p.organisation}>
              {p.organisation}
            </span>
          </span>
          <span className="flex shrink-0 flex-wrap gap-1 md:w-36">
            {p.tools.length ? (
              p.tools.map((t) => <ToolBadge key={t} tool={t} evidence={p.toolEvidence[t] ?? 0} />)
            ) : (
              <Badge>tool not identified</Badge>
            )}
          </span>
          {/* The path itself, read left to right. */}
          <span className="flex min-w-0 basis-full flex-wrap items-center gap-1.5 pl-6 text-sm md:basis-auto md:flex-1 md:flex-nowrap md:pl-0">
            <span className="max-w-[14rem] truncate text-muted" title={vendorSide || 'vendor side not seen'}>
              {vendorSide || 'via an internal device'}
            </span>
            <ArrowRight size={13} className="shrink-0 text-muted" aria-hidden />
            <span className="truncate font-medium" title="Entry point">
              {entry ? entry.device?.displayName || entry.device?.primaryIp || entry.id : '—'}
            </span>
            {entry?.zone?.kind === ZoneKind.OT && (
              <span
                className="text-xs font-semibold text-warn"
                title="The entry point itself sits in an OT zone"
              >
                OT
              </span>
            )}
            {p.entries.length > 1 && <span className="text-xs text-muted">+{p.entries.length - 1}</span>}
            {maxHops > 0 && (
              <>
                <ArrowRight size={13} className="shrink-0 text-muted" aria-hidden />
                <span className="text-xs whitespace-nowrap text-muted">
                  {maxHops} hop{maxHops === 1 ? '' : 's'}
                </span>
              </>
            )}
            <ArrowRight size={13} className="shrink-0 text-muted" aria-hidden />
            <span className="whitespace-nowrap">
              <b className="font-semibold tabular-nums">{p.reached.length}</b> device
              {p.reached.length === 1 ? '' : 's'}
              {p.otReached > 0 && (
                <span className="text-warn">
                  {' '}
                  · <b className="font-semibold tabular-nums">{p.otReached}</b> OT
                </span>
              )}
            </span>
          </span>
          <span className="hidden w-20 shrink-0 text-right text-xs text-muted xl:block">
            <Time ms={p.lastSeen} />
          </span>
        </button>
        <Link
          to={{
            pathname: '/flows',
            search: `${global ? `${global}&` : '?'}q=${encodeURIComponent(flowsQuery)}`,
          }}
          className={LINK_SM}
          title="Conversations of this path"
        >
          <Table2 size={14} aria-hidden /> Flows
        </Link>
        <Link
          to={{ pathname: '/map', search: `?${mapSearch.toString()}` }}
          className={LINK_SM}
          title="Draw this path on the map with the third-party lens"
        >
          <LocateFixed size={14} className="text-accent" aria-hidden /> Show path on map
        </Link>
      </div>

      {expanded && (
        <div id={detailId} className="border-t border-border px-3 pt-3 pb-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {p.category && <Badge>{p.category}</Badge>}
            {p.unattributed && <Badge tone="warn">no external endpoint seen</Badge>}
            {p.linkedByAccount && (
              <Badge title="Some hops start at a VPN-assigned address; they were joined to this path because they carry the same remote-access account">
                joined by account
              </Badge>
            )}
            {p.inbound && <Badge tone="warn">vendor-initiated</Badge>}
            {p.writes && (
              <Badge tone="danger" title={WRITES_HINT}>
                <span aria-hidden className="font-bold">
                  W
                </span>{' '}
                writes to OT
              </Badge>
            )}
          </div>

          {/* Vendor endpoints ⇄ entry points → what they reach, by zone. */}
          <div className="mt-2 grid gap-2 lg:grid-cols-[minmax(0,15rem)_minmax(0,14rem)_minmax(0,1fr)]">
            <section
              aria-label={`${p.organisation}: vendor side`}
              className="min-w-0 rounded-md border border-dashed border-border-strong bg-surface-2 p-2"
            >
              <p className="text-2xs font-semibold tracking-wide text-muted uppercase">Vendor side</p>
              {p.externals.length ? (
                <ul className="mt-1 flex flex-col gap-0.5 text-sm">
                  {p.externals.slice(0, 4).map((e) => (
                    <li key={e.id} className="break-all">
                      <button
                        type="button"
                        className="rounded text-left underline decoration-border-strong underline-offset-2"
                        onClick={() => patch({ sel: `x:${e.id}`, tab: null })}
                      >
                        {e.domain || e.ip}
                      </button>
                      {e.country && <span className="ml-1 text-xs text-muted">{e.country}</span>}
                    </li>
                  ))}
                  {p.externals.length > 4 && (
                    <li className="text-xs text-muted">+{p.externals.length - 4} more</li>
                  )}
                </ul>
              ) : (
                <p className="mt-1 text-sm text-muted">
                  Not seen: the session arrived through an internal device.
                </p>
              )}
            </section>
            <section
              aria-label={`${p.organisation}: entry points`}
              className="min-w-0 rounded-md border border-border bg-surface-2 p-2"
            >
              <p className="text-2xs font-semibold tracking-wide text-muted uppercase">Entry point</p>
              <ul className="mt-1 flex flex-col gap-1">
                {p.entries.map((e) => (
                  <li key={e.id} className="flex flex-wrap items-center gap-1">
                    <DeviceChip d={e.device} id={e.id} onOpen={() => open(e.id)} />
                    <ZoneBadge zone={e.zone} />
                  </li>
                ))}
              </ul>
            </section>
            <section
              aria-label={`${p.organisation}: reaches`}
              className="min-w-0 rounded-md border border-border bg-surface-2 p-2"
            >
              <p className="text-2xs font-semibold tracking-wide text-muted uppercase">
                Reaches{' '}
                {p.reached.length ? `${p.reached.length} device${p.reached.length === 1 ? '' : 's'}` : ''}
              </p>
              {p.reached.length === 0 ? (
                <p className="mt-1 text-sm text-muted">No internal hop seen beyond the entry point.</p>
              ) : (
                <ul className="mt-1 flex flex-col gap-1.5">
                  {[...byZone.entries()].map(([zid, list]) => (
                    <li key={zid} className="flex flex-wrap items-center gap-1">
                      <ZoneBadge zone={list[0]!.zone} />
                      {list.map((r) => (
                        <DeviceChip
                          key={r.id}
                          d={r.device}
                          id={r.id}
                          onOpen={() => open(r.id)}
                          written={r.written}
                        />
                      ))}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>

          {p.writes && (
            <p className="mt-2 flex items-start gap-2 rounded-md border border-danger/60 bg-danger-soft px-2.5 py-1.5 text-sm">
              <ShieldAlert size={16} className="mt-0.5 shrink-0 text-danger" aria-hidden />
              <span>
                <b className="font-semibold">Writes to OT devices observed</b> on this path
                {written.length ? `: ${written.map((r) => r.device?.displayName || r.id).join(', ')}` : ''}.
                The initiator changed values or state on these industrial devices, not only read them.
              </span>
            </p>
          )}

          <div className="mt-2 flex flex-wrap items-end gap-x-6 gap-y-2">
            <dl className="grid flex-1 grid-cols-2 gap-x-6 gap-y-1 text-sm sm:grid-cols-4">
              <div>
                <dt className="text-2xs text-muted">Account</dt>
                <dd>
                  {p.accounts.length ? (
                    p.accounts.join(', ')
                  ) : viewer ? (
                    <span className="text-muted">shown to operators and admins</span>
                  ) : (
                    <span className="text-muted">not recorded by the observer</span>
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-2xs text-muted">First seen</dt>
                <dd>
                  <Time ms={p.firstSeen} />
                </dd>
              </div>
              <div>
                <dt className="text-2xs text-muted">Last seen</dt>
                <dd>
                  <Time ms={p.lastSeen} />
                </dd>
              </div>
              <div>
                <dt className="text-2xs text-muted">Volume · conversations</dt>
                <dd className="tabular-nums">
                  {p.bytes ? volumeText(p.bytes, p.sampled) : 'no byte count'}
                  {p.sightings ? ` + seen ×${p.sightings}` : ''} · {p.conversations.length}
                </dd>
              </div>
            </dl>
            <Button size="sm" onClick={() => setTimeline(!timeline)} aria-expanded={timeline}>
              <CalendarRange size={14} aria-hidden /> Sessions
            </Button>
          </div>
          {timeline && <SessionTimeline path={p} />}
        </div>
      )}
    </article>
  );
}

/** Up to this many conversations get a timeline row (vendor-facing ones first). */
const TIMELINE_ROWS = 12;

/** When each conversation of a path was active, from GetConversation's buckets. */
function SessionTimeline({ path: p }: { path: AccessPath }) {
  const { query } = useApi();
  const window = useTimeWindow();
  const rows = [...p.conversations]
    .sort(
      (a, b) =>
        Number(!!b.dstExternalId) - Number(!!a.dstExternalId) ||
        (tsToMs(b.lastSeen) ?? 0) - (tsToMs(a.lastSeen) ?? 0),
    )
    .slice(0, TIMELINE_ROWS);
  const results = useQueries({
    queries: rows.map((c) => ({
      queryKey: ['conversation', c.id, window.from, window.to],
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        query.getConversation(
          { id: c.id, window: { from: msToTs(window.from), to: msToTs(window.to) }, bucketSeconds: 0 },
          { signal },
        ),
    })),
  });
  const names = new Map<string, string>();
  for (const e of p.entries) names.set(e.id, e.device?.displayName || e.id);
  for (const r of p.reached) names.set(r.id, r.device?.displayName || r.id);
  const extName = new Map(p.externals.map((e) => [e.id, e.domain || e.ip]));
  const label = (c: Conversation) =>
    `${names.get(c.srcDeviceId) ?? c.srcDeviceId} → ${c.dstDeviceId ? (names.get(c.dstDeviceId) ?? c.dstDeviceId) : (extName.get(c.dstExternalId) ?? 'vendor')}`;
  const W = 640;
  const ROW = 22;
  const span = Math.max(1, window.to - window.from);
  const x = (ms: number) => ((ms - window.from) / span) * W;
  const loading = results.some((r) => r.isLoading);
  let active = 0;

  return (
    <section
      aria-label={`${p.organisation}: session timeline`}
      className="mt-3 rounded-md border border-border bg-surface-2 p-2"
    >
      <p className="mb-1 flex items-center gap-2 text-2xs font-semibold tracking-wide text-muted uppercase">
        Sessions · {windowLabel(window).toLowerCase()}
        {loading && <Spinner size={12} />}
      </p>
      <div className="grid grid-cols-[minmax(0,16rem)_1fr] gap-x-2 text-xs">
        {rows.map((c, i) => {
          const buckets = results[i]?.data?.buckets ?? [];
          const step =
            buckets.length > 1 ? (tsToMs(buckets[1]!.start) ?? 0) - (tsToMs(buckets[0]!.start) ?? 0) : span;
          const on = buckets.filter(
            (b) => toNumber(b.bytesIn) + toNumber(b.bytesOut) + toNumber(b.flows) > 0,
          );
          active += on.length;
          return (
            <div key={c.id} className="contents">
              <div className="flex min-w-0 items-center gap-1 py-0.5">
                <span className="truncate" title={label(c)}>
                  {label(c)}
                </span>
                <span className="shrink-0 text-muted">
                  <ProtoLabel c={c} />
                </span>
                {c.writesObserved && <WMark />}
              </div>
              <svg
                viewBox={`0 0 ${W} ${ROW}`}
                preserveAspectRatio="none"
                className="h-[22px] w-full"
                role="img"
                aria-label={`${label(c)}: active in ${on.length} of ${buckets.length} intervals${c.writesObserved ? ', writes observed' : ''}`}
              >
                <rect x="0" y={ROW / 2 - 0.5} width={W} height="1" fill="var(--border)" />
                {on.map((b, k) => {
                  const s = tsToMs(b.start) ?? window.from;
                  return (
                    <rect
                      key={k}
                      x={x(s)}
                      y="4"
                      width={Math.max(1.5, x(s + step) - x(s))}
                      height={ROW - 8}
                      rx="1.5"
                      fill={c.writesObserved ? 'var(--danger)' : 'var(--edge-third-party)'}
                    />
                  );
                })}
              </svg>
            </div>
          );
        })}
        <div />
        <div className="flex justify-between pt-1 text-2xs text-muted">
          <span>{formatDateTime(window.from)}</span>
          <span>{formatDateTime(window.to)}</span>
        </div>
      </div>
      {!loading && active === 0 && (
        <p className="mt-1 text-xs text-muted">No activity recorded in this time window.</p>
      )}
      {p.conversations.length > rows.length && (
        <p className="mt-1 text-xs text-muted">
          The {TIMELINE_ROWS} most recent of {p.conversations.length} conversations.
        </p>
      )}
    </section>
  );
}
