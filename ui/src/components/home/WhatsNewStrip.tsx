/**
 * "Since your last visit": the first thing on the home page, fed by the server's change feed
 * (ChangeService). The header counts unseen changes by severity (critical in red) and opens
 * the Changes page; four tiles — new devices, new conversations across zones, new external
 * peers, new vendor paths — link to the views that list them, with the cut-off kept in the
 * URL (`since`); the worst changes are listed underneath. "Nothing new" is a good state and
 * says so in green.
 */
import {
  AlertTriangle,
  ArrowRight,
  History,
  Check,
  CheckCheck,
  Eye,
  Globe,
  KeyRound,
  Network,
  Sparkles,
  Waypoints,
} from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';

import type { SentenceContext } from '@/components/changes/feed';
import { changeLinks, changeSentence, occurredMs } from '@/components/changes/feed';
import { SeverityMark, SeverityPill } from '@/components/changes/SeverityMark';
import { AxisLabel } from '@/components/flows/FlowMatrix';
import { cellTerms, encodeCell } from '@/components/flows/matrix';
import { Badge, errorMessage } from '@/components/ui';
import { cn } from '@/lib/cn';
import type { Change } from '@/gen/scanit/v1/changes_pb';
import { formatAtLeast, formatDateTime, formatRelative } from '@/lib/format';
import { formatTerm } from '@/lib/filter/tokenize';
import type { SinceSpec, UseSince } from '@/lib/since';
import { SINCE_CHOICES, sinceLink } from '@/lib/since';
import { useSite } from '@/lib/site';

import type { VerdictTone } from './answers';
import { useZones } from '@/api/queries';

import { useWithGlobal } from './QuestionCard';
import type { TileCount, TileKey, WhatsNewState } from './useWhatsNew';
import type { WhatsNew } from './whatsNew';

/** Heading of the strip for a cut-off. */
export function sinceHeading(s: Pick<UseSince, 'spec' | 'fallback' | 'lastVisit' | 'from'>): {
  title: string;
  empty: string;
  detail?: string;
} {
  if (s.spec === 'lastvisit')
    return s.fallback || !s.lastVisit
      ? {
          title: 'New in the last 7 days',
          empty: 'Nothing new in the last 7 days',
          detail: 'no earlier visit recorded, so the last 7 days are counted',
        }
      : {
          title: 'Since your last visit',
          empty: 'Nothing new since your last visit',
          detail: formatDateTime(s.lastVisit.getTime()),
        };
  if (s.spec === '24h')
    return { title: 'New in the last 24 hours', empty: 'Nothing new in the last 24 hours' };
  if (s.spec === '7d') return { title: 'New in the last 7 days', empty: 'Nothing new in the last 7 days' };
  const detail = s.from ? formatDateTime(s.from.getTime()) : undefined;
  return { title: 'New since', empty: 'Nothing new since', detail };
}

export function SinceSelector({ spec, onChange }: { spec: SinceSpec; onChange: (s: SinceSpec) => void }) {
  const current = SINCE_CHOICES.some((c) => c.spec === spec) ? spec : null;
  return (
    <div role="group" aria-label="New since" className="flex rounded-md bg-surface-3 p-0.5">
      {SINCE_CHOICES.map((c) => (
        <button
          key={c.spec}
          type="button"
          aria-pressed={current === c.spec}
          onClick={() => current !== c.spec && onChange(c.spec)}
          className={cn(
            'inline-flex h-6 items-center rounded px-2 text-xs font-medium whitespace-nowrap',
            current === c.spec
              ? 'bg-surface text-fg shadow-sm ring-1 ring-border-strong'
              : 'text-muted hover:text-fg',
          )}
        >
          {c.label}
        </button>
      ))}
    </div>
  );
}

const TONE_NUM: Record<VerdictTone, string> = {
  danger: 'text-danger',
  warn: 'text-warn',
  ok: 'text-ok',
  neutral: 'text-fg',
};

interface TileProps {
  id: string;
  icon: ReactNode;
  count: number;
  one: string;
  many: string;
  tone: VerdictTone;
  to: string;
  /** Flag next to the count, e.g. "2 in OT". */
  flag?: { text: string; tone: 'danger' | 'warn' | 'ot' };
  children?: ReactNode;
  /** `count` is a lower bound: shown "N+", and a 0 is "not counted", never "nothing new". */
  atLeast?: boolean;
}

const tileCount = (t: TileCount) => ({ count: t.count, atLeast: t.atLeast });

function Tile({ id, icon, count, one, many, tone, to, flag, children, atLeast }: TileProps) {
  const withGlobal = useWithGlobal();
  const uncounted = count === 0 && !!atLeast;
  const zero = count === 0 && !atLeast;
  const noun = count === 1 && !atLeast ? one : many;
  return (
    <li
      data-testid={`new-${id}`}
      data-count={count}
      data-at-least={atLeast || undefined}
      className={cn('flex min-w-0 flex-col gap-1.5 px-4 py-3', zero && 'opacity-80')}
    >
      <Link
        to={withGlobal(to)}
        className="group flex min-w-0 items-baseline gap-2 rounded-sm"
        aria-label={
          uncounted
            ? `${many}: not counted here, show them`
            : `${formatAtLeast(count, atLeast)} ${noun}: show them`
        }
      >
        <span className="self-center text-muted [&_svg]:size-4" aria-hidden>
          {zero ? <Check className="text-ok" /> : icon}
        </span>
        <span
          className={cn(
            'text-2xl leading-8 font-semibold tracking-tight tabular-nums',
            zero || uncounted ? 'text-muted' : TONE_NUM[tone],
          )}
        >
          {uncounted ? '?' : formatAtLeast(count, atLeast)}
        </span>
        <span className="min-w-0 truncate text-sm font-medium text-fg group-hover:underline">{noun}</span>
        {flag && !zero && (
          <Badge tone={flag.tone} className="shrink-0 self-center">
            {flag.text}
          </Badge>
        )}
        {!zero && (
          <ArrowRight
            size={13}
            className="shrink-0 self-center text-muted opacity-0 transition-opacity group-hover:opacity-100"
            aria-hidden
          />
        )}
      </Link>
      {uncounted ? (
        <p className="min-w-0 text-xs text-muted">Too many changes in this window to count them here.</p>
      ) : (
        !zero && children && <div className="min-w-0 text-xs text-muted">{children}</div>
      )}
    </li>
  );
}

function ChipLink({
  to,
  children,
  title,
  ot,
}: {
  to: string;
  children: ReactNode;
  title?: string;
  ot?: boolean;
}) {
  const withGlobal = useWithGlobal();
  return (
    <Link
      to={withGlobal(to)}
      title={title}
      className={cn(
        'inline-flex h-6 max-w-full min-w-0 items-center gap-1 rounded-full border px-2 text-xs font-medium text-fg hover:bg-surface-2',
        ot ? 'border-zone-ot/50' : 'border-border-strong',
      )}
    >
      {children}
    </Link>
  );
}

const More = ({ n }: { n: number }) => (n > 0 ? <span className="text-xs text-muted">+{n} more</span> : null);

function Tiles({
  data,
  spec,
  tiles,
}: {
  data: WhatsNew;
  spec: SinceSpec;
  tiles: Record<TileKey, TileCount>;
}) {
  const { devices, crossings, externals, paths } = data;
  // The flags are counted on the rows read: a lower bound when the tile counts more.
  const plus = (k: TileKey) => (tiles[k].atLeast || tiles[k].count > data[k].total ? '+' : '');
  const link = (to: string) => sinceLink(to, spec);
  const kinds = devices.byKind.slice(0, 3);
  const pairs = crossings.pairs.slice(0, 2);
  const exts = externals.top.slice(0, 2);
  const vend = paths.top.slice(0, 2);
  const mapLink = sinceLink('/map?lens=new', spec, false);
  return (
    <ul
      className="grid grid-cols-1 divide-border max-md:divide-y md:grid-cols-2 md:[&>li:nth-child(n+3)]:border-t md:[&>li:nth-child(n+3)]:border-border md:[&>li:nth-child(even)]:border-l md:[&>li:nth-child(even)]:border-border xl:grid-cols-4 xl:divide-x xl:[&>li]:border-t-0 xl:[&>li:nth-child(even)]:border-l-0"
      aria-label="What is new"
    >
      <Tile
        id="devices"
        icon={<Sparkles />}
        {...tileCount(tiles.devices)}
        one="new device"
        many="new devices"
        tone={devices.ot ? 'warn' : 'neutral'}
        to={link('/devices')}
        flag={devices.ot ? { text: `${devices.ot}${plus('devices')} OT`, tone: 'ot' } : undefined}
      >
        <span className="flex flex-wrap items-center gap-1">
          {kinds.map((k) => (
            <ChipLink
              key={k.key}
              to={link(`/devices?q=${encodeURIComponent(formatTerm('kind', [k.key]))}`)}
              ot={k.ot}
            >
              <span className="truncate">{k.label}</span>
              <span className="text-muted tabular-nums">{k.count}</span>
            </ChipLink>
          ))}
          <More n={devices.byKind.length - kinds.length} />
        </span>
        {devices.byZone.length > 0 && (
          <span className="mt-1 block truncate">
            in{' '}
            {devices.byZone
              .slice(0, 3)
              .map((z) => z.label)
              .join(', ')}
            {devices.byZone.length > 3 && ` +${devices.byZone.length - 3}`}
          </span>
        )}
      </Tile>

      <Tile
        id="crossings"
        icon={<Waypoints />}
        {...tileCount(tiles.crossings)}
        one="new zone crossing"
        many="new zone crossings"
        tone={crossings.violations ? 'danger' : crossings.reviews ? 'warn' : 'neutral'}
        to={mapLink}
        flag={
          crossings.violations
            ? { text: `${crossings.violations}${plus('crossings')} against policy`, tone: 'danger' }
            : crossings.reviews
              ? { text: `${crossings.reviews}${plus('crossings')} to review`, tone: 'warn' }
              : undefined
        }
      >
        <ul className="flex flex-col gap-1" aria-label="New zone crossings">
          {pairs.map((p) => {
            const risk = p.risks[0];
            return (
              <li key={`${p.src.id}>${p.dst.id}`} className="min-w-0">
                <ChipLink
                  to={link(
                    `/flows?view=table&q=${encodeURIComponent(cellTerms(p.src, p.dst).join(' '))}&cell=${encodeURIComponent(encodeCell(p.src.id, p.dst.id))}`,
                  )}
                  title={risk ? risk.why : undefined}
                >
                  {risk &&
                    (risk.severity === 'violation' ? (
                      <AlertTriangle size={12} className="shrink-0 text-danger" aria-label="Against policy" />
                    ) : (
                      <Eye size={12} className="shrink-0 text-warn" aria-label="To review" />
                    ))}
                  <span className="flex min-w-0 items-center gap-1 [&_.truncate]:max-w-28">
                    <AxisLabel axis={p.src} compact />
                    <span aria-label="to" className="text-muted">
                      →
                    </span>
                    <AxisLabel axis={p.dst} compact />
                  </span>
                  <span className="text-muted tabular-nums">{p.count}</span>
                </ChipLink>
              </li>
            );
          })}
        </ul>
        {crossings.pairs.length > pairs.length && <More n={crossings.pairs.length - pairs.length} />}
      </Tile>

      <Tile
        id="externals"
        icon={<Globe />}
        {...tileCount(tiles.externals)}
        one="new external peer"
        many="new external peers"
        tone={externals.fromOt ? 'danger' : 'neutral'}
        to={link('/external')}
        flag={
          externals.fromOt
            ? { text: `${externals.fromOt}${plus('externals')} from OT`, tone: 'danger' }
            : undefined
        }
      >
        <span className="flex flex-col gap-0.5">
          {exts.map((x) => (
            <span key={x.e.id} className="flex min-w-0 items-center gap-1.5">
              <span
                className="max-w-[65%] shrink-0 truncate font-medium text-fg"
                title={x.e.domain || x.e.ip}
              >
                {x.e.domain || x.e.ip}
              </span>
              <span className="min-w-0 truncate">{[x.e.asOrg, x.e.country].filter(Boolean).join(' · ')}</span>
              {x.fromOt && (
                <Badge tone="ot" className="shrink-0">
                  from OT
                </Badge>
              )}
            </span>
          ))}
          <More n={externals.total - exts.length} />
        </span>
      </Tile>

      <Tile
        id="paths"
        icon={<KeyRound />}
        {...tileCount(tiles.paths)}
        one="new vendor path"
        many="new vendor paths"
        tone={paths.ot ? 'danger' : paths.total ? 'warn' : 'neutral'}
        to={link(`/flows?view=table&q=${encodeURIComponent('class:third_party')}`)}
        flag={paths.ot ? { text: `${paths.ot}${plus('paths')} into OT`, tone: 'danger' } : undefined}
      >
        <span className="flex flex-col gap-0.5">
          {vend.map((p) => (
            <span key={`${p.device?.id}|${p.tool}|${p.peer}`} className="flex min-w-0 items-center gap-1.5">
              <span className="shrink-0 font-mono font-medium text-fg">{p.tool}</span>
              <span className="truncate" title={`${p.device?.displayName ?? ''} → ${p.peer}`}>
                {p.device?.displayName ?? '?'} → {p.peer}
              </span>
            </span>
          ))}
          <More n={paths.total - vend.length} />
        </span>
      </Tile>
    </ul>
  );
}

/** The worst unseen changes, one line each, linking to where they can be seen. */
function TopChanges({
  changes,
  ctx,
  more,
}: {
  changes: readonly Change[];
  ctx: SentenceContext;
  more: string;
}) {
  const withGlobal = useWithGlobal();
  const now = Date.now();
  return (
    <div className="border-t border-border px-4 py-2.5">
      <h3 className="mb-1 text-2xs font-semibold tracking-wider text-muted uppercase">Worst first</h3>
      <ul className="flex flex-col" aria-label="Most important changes">
        {changes.map((c) => {
          const s = changeSentence(c, ctx);
          const to = changeLinks(c, ctx).map ?? more;
          return (
            <li key={c.id} className="min-w-0">
              <Link
                to={withGlobal(to)}
                className="group flex min-w-0 items-center gap-2 rounded-sm py-1 text-sm"
                title={c.explain}
              >
                <SeverityMark severity={c.severity} size={15} />
                <span className="min-w-0 flex-1 truncate group-hover:underline">{s.text}</span>
                <span className="shrink-0 text-xs text-muted tabular-nums">
                  {formatRelative(occurredMs(c), now)}
                </span>
              </Link>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function WhatsNewStrip({ since, state }: { since: UseSince; state: WhatsNewState }) {
  const withGlobal = useWithGlobal();
  const { siteId } = useSite();
  const zones = useZones(siteId);
  const head = sinceHeading(since);
  const ready = state.status === 'ready' ? state : undefined;
  const sev = ready?.severities;
  const worth = sev ? sev.critical + sev.warning + sev.notice : 0;
  const empty =
    !!ready && ready.data.empty && worth === 0 && Object.values(ready.tiles).every((t) => !t.atLeast);
  const lastVisit = since.spec === 'lastvisit';
  const mapLink = sinceLink('/map?lens=new', since.spec, false);
  const changesLink = lastVisit ? '/changes?unseen=1' : '/changes';
  const ctx: SentenceContext = { zoneById: new Map((zones.data ?? []).map((z) => [z.id, z])) };
  return (
    <section
      aria-labelledby="whats-new-title"
      aria-busy={state.status === 'loading' || undefined}
      data-testid="whats-new"
      data-state={empty ? 'empty' : state.status}
      className={cn(
        'overflow-hidden rounded-lg border shadow-xs',
        empty ? 'border-ok/40 bg-ok-soft' : 'border-border bg-surface',
      )}
    >
      <header
        className={cn(
          'flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2.5',
          !empty && state.status !== 'error' && state.status !== 'unavailable' && 'border-b border-border',
        )}
      >
        <h2 id="whats-new-title" className="flex min-w-0 items-baseline gap-2 text-[15px] font-semibold">
          {empty ? (
            <CheckCheck size={16} className="self-center text-ok" aria-hidden />
          ) : (
            <Sparkles size={15} className="self-center text-accent" aria-hidden />
          )}
          <span>{empty ? head.empty : head.title}</span>
          {head.detail && (
            <span className="text-sm font-normal text-muted tabular-nums">({head.detail})</span>
          )}
        </h2>
        {ready && worth > 0 && sev && (
          <span className="flex flex-wrap items-center gap-1.5" data-testid="whats-new-severity">
            {sev.critical > 0 && (
              <SeverityPill
                severity="critical"
                count={sev.critical}
                capped={ready.severitiesCapped.critical}
              />
            )}
            {sev.warning > 0 && (
              <SeverityPill severity="warning" count={sev.warning} capped={ready.severitiesCapped.warning} />
            )}
            {sev.notice > 0 && (
              <SeverityPill severity="notice" count={sev.notice} capped={ready.severitiesCapped.notice} />
            )}
          </span>
        )}
        {ready?.fetching && <span className="text-xs text-muted">updating…</span>}
        <span className="flex-1" />
        {ready && (
          <Link
            to={withGlobal(changesLink)}
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border-strong bg-surface px-2 text-xs font-medium hover:bg-surface-2"
          >
            <History size={13} aria-hidden />
            {lastVisit && ready.total > 0
              ? `Open ${formatAtLeast(ready.total, ready.totalCapped)} ${ready.total === 1 && !ready.totalCapped ? 'change' : 'changes'}`
              : 'Open Changes'}
          </Link>
        )}
        {!empty && ready && (
          <Link
            to={withGlobal(mapLink)}
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border-strong bg-surface px-2 text-xs font-medium hover:bg-surface-2"
          >
            <Network size={13} aria-hidden /> Show on the map
          </Link>
        )}
        <SinceSelector spec={since.spec} onChange={(s) => since.setSince(s)} />
        {lastVisit && ready && ready.total > 0 && (
          <button
            type="button"
            onClick={since.markSeen}
            disabled={since.markingSeen}
            className="text-xs font-medium text-muted underline-offset-2 hover:text-fg hover:underline disabled:opacity-50"
            title="Move your cursor to the newest change: counting starts again from now"
          >
            Mark all as seen
          </button>
        )}
        {since.markError != null && (
          <span role="alert" className="text-xs text-danger">
            Could not mark as seen: {errorMessage(since.markError)}
          </span>
        )}
      </header>
      {state.status === 'loading' && (
        <div className="grid grid-cols-1 gap-4 px-4 py-3 md:grid-cols-2 xl:grid-cols-4" aria-hidden>
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="flex flex-col gap-2">
              <div className="h-7 w-40 animate-pulse rounded bg-surface-3" />
              <div className="h-3 w-3/4 animate-pulse rounded bg-surface-3" />
            </div>
          ))}
        </div>
      )}
      {state.status === 'unavailable' && (
        <p className="px-4 pb-3 text-sm text-muted">
          This server does not record changes yet: open Devices or Flows and use “New since…” instead.
        </p>
      )}
      {state.status === 'error' && (
        <p className="flex items-center gap-2 px-4 pb-3 text-sm text-danger">
          Could not read what is new: {errorMessage(state.error)}
          <button type="button" onClick={state.retry} className="font-medium text-accent hover:underline">
            Retry
          </button>
        </p>
      )}
      {ready && empty && (
        <p className="px-4 pb-3 text-sm text-fg/80">
          No new device, no new conversation across zones, no new external peer and no new vendor path
          {lastVisit && !since.fallback ? ' since you last looked' : ''}.
          {ready.data.digested > 0 &&
            ` ${ready.data.digested.toLocaleString('en')} routine new ${ready.data.digested === 1 ? 'conversation was' : 'conversations were'} counted.`}
        </p>
      )}
      {ready && !empty && <Tiles data={ready.data} spec={since.spec} tiles={ready.tiles} />}
      {ready && !empty && ready.read < ready.total && (
        <p className="border-t border-border px-4 py-1.5 text-xs text-muted" data-testid="whats-new-sampled">
          Read the newest {ready.read.toLocaleString('en')} of {formatAtLeast(ready.total, ready.totalCapped)}{' '}
          changes: counts marked + are lower bounds, and the examples come from those changes.
        </p>
      )}
      {ready && !empty && ready.top.length > 0 && (
        <TopChanges changes={ready.top} ctx={ctx} more={changesLink} />
      )}
    </section>
  );
}
