/**
 * One row of the change feed: severity marker, the sentence (names open the slide-over),
 * why it matters, where and when, and the ways to look at it. Digest rows expand into the
 * conversations they count.
 */
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, ChevronRight, ExternalLink, Network, PanelRight, Shapes, Tag } from 'lucide-react';
import type { ReactNode } from 'react';
import { forwardRef, useState } from 'react';
import { Link } from 'react-router';

import type { TriageState } from '@/api/changes';
import { useApi } from '@/api/context';
import { ZoneBadge } from '@/components/bits';
import { useWithGlobal } from '@/components/home/QuestionCard';
import { Badge, Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger, Spinner } from '@/components/ui';
import type { Change } from '@/gen/scanit/v1/changes_pb';
import type { Zone } from '@/gen/scanit/v1/query_pb';
import { cn } from '@/lib/cn';
import { formatTerm } from '@/lib/filter/tokenize';
import { formatDateTime, formatRelative, tsToMs } from '@/lib/format';
import { protoText } from '@/lib/proto';

import type { Part } from './feed';
import { changeLinks, changeSentence, occurredMs, recordedLate, recordedMs, severityMeta } from './feed';
import { SeverityMark } from './SeverityMark';

export interface RowContext {
  siteId: string;
  zoneById: ReadonlyMap<string, Zone>;
  now: number;
  /** Opens the slide-over (`sel=d:<id>`, `x:<id>`). */
  onSelect: (sel: string) => void;
  /** Set for operators and admins: triage one change. */
  onTriage?: (c: Change, state: TriageState) => void;
  /** Id of the change whose triage is being saved. */
  triaging?: string;
}

const TRIAGE_CHOICES: ReadonlyArray<{ state: Exclude<TriageState, ''>; label: string; hint: string }> = [
  { state: 'acknowledged', label: 'Acknowledged', hint: 'seen and fine' },
  { state: 'investigating', label: 'Investigating', hint: 'someone is on it' },
  { state: 'expected', label: 'Expected', hint: 'planned; hidden from the feed' },
];

/** The triage menu of a row (operators). */
function TriageMenu({ c, ctx }: { c: Change; ctx: RowContext }) {
  const onTriage = ctx.onTriage!;
  const busy = ctx.triaging === c.id;
  return (
    <Menu>
      <MenuTrigger asChild>
        <button
          type="button"
          className={actionClass}
          data-triage-trigger
          // Not disabled while saving: a disabled button drops the focus the menu gives back.
          aria-busy={busy || undefined}
          aria-label={`Triage${c.triageState ? ` (now ${c.triageState})` : ''}`}
          onClick={(e) => e.stopPropagation()}
        >
          {busy ? <Spinner size={13} /> : <Tag size={13} aria-hidden />} Triage
        </button>
      </MenuTrigger>
      <MenuContent align="end" onClick={(e) => e.stopPropagation()}>
        {TRIAGE_CHOICES.map((t) => (
          <MenuItem key={t.state} disabled={c.triageState === t.state} onSelect={() => onTriage(c, t.state)}>
            <span className="font-medium">{t.label}</span>
            <span className="text-xs text-muted">{t.hint}</span>
          </MenuItem>
        ))}
        {c.triageState && (
          <>
            <MenuSeparator />
            <MenuItem onSelect={() => onTriage(c, '')}>Clear the triage</MenuItem>
          </>
        )}
      </MenuContent>
    </Menu>
  );
}

const actionClass =
  'inline-flex h-6 shrink-0 items-center gap-1 rounded px-1.5 text-xs font-medium whitespace-nowrap text-muted hover:bg-surface-3 hover:text-fg';

function SentenceView({ parts, onSelect }: { parts: readonly Part[]; onSelect: (sel: string) => void }) {
  return (
    <>
      {parts.map((p, i) => {
        if (p.t === 'device' || p.t === 'external')
          return (
            <button
              key={i}
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onSelect(`${p.t === 'device' ? 'd' : 'x'}:${p.id}`);
              }}
              className="max-w-[24ch] truncate rounded-sm align-bottom font-semibold text-fg underline decoration-border-strong underline-offset-2 hover:decoration-fg"
              title={p.text}
            >
              {p.text}
            </button>
          );
        if (p.t === 'em')
          return (
            <span key={i} className="font-mono text-[0.92em] font-medium">
              {p.text}
            </span>
          );
        if (p.t === 'zone')
          return (
            <span key={i} className="font-medium">
              {p.text}
            </span>
          );
        return <span key={i}>{p.text}</span>;
      })}
    </>
  );
}

function When({ c, now }: { c: Change; now: number }) {
  const occurred = occurredMs(c);
  return (
    <time
      className="text-xs whitespace-nowrap text-muted tabular-nums"
      dateTime={new Date(occurred).toISOString()}
      title={`Happened ${formatDateTime(occurred)}`}
    >
      {formatRelative(occurred, now)}
    </time>
  );
}

/** The conversations a digest row counts, read on demand. */
function DigestConversations({ c, ctx }: { c: Change; ctx: RowContext }) {
  const { query } = useApi();
  const zone = ctx.zoneById.get(c.zoneId)?.name ?? c.zoneId;
  const from = tsToMs(c.digestWindow?.from) ?? 0;
  const to = tsToMs(c.digestWindow?.to) ?? 0;
  const cls = c.flowClass === 2 ? 'internet' : c.flowClass === 3 ? 'third_party' : 'internal';
  const res = useQuery({
    queryKey: ['digest-conversations', c.id, zone, from, to, cls],
    queryFn: ({ signal }) =>
      query.listConversations(
        {
          siteId: ctx.siteId,
          filter: `${formatTerm('zone', [zone])} class:${cls}`,
          orderBy: 'first_seen desc',
          pageSize: 200,
          pageToken: '',
          window: c.digestWindow,
        },
        { signal },
      ),
    enabled: !!zone && !!ctx.siteId,
  });
  if (res.isLoading)
    return (
      <p className="flex items-center gap-2 py-1 text-xs text-muted">
        <Spinner size={12} /> Reading the conversations…
      </p>
    );
  if (res.isError || !res.data) return <p className="py-1 text-xs text-danger">Could not read them.</p>;
  const dev = new Map(res.data.devices.map((d) => [d.id, d]));
  const ext = new Map(res.data.externals.map((e) => [e.id, e]));
  const fresh = res.data.conversations.filter((x) => {
    const f = tsToMs(x.firstSeen) ?? 0;
    return f >= from && f < to;
  });
  const shown = fresh.slice(0, 12);
  return (
    <ul
      className="mt-1 flex flex-col gap-0.5 border-l-2 border-border pl-3 text-xs"
      aria-label="Counted conversations"
    >
      {shown.map((x) => {
        const s = dev.get(x.srcDeviceId);
        const d = x.dstDeviceId ? dev.get(x.dstDeviceId) : undefined;
        const e = x.dstExternalId ? ext.get(x.dstExternalId) : undefined;
        return (
          <li key={x.id} className="flex min-w-0 items-baseline gap-1.5">
            <span className="truncate font-medium">{s?.displayName || s?.primaryIp || '?'}</span>
            <span className="text-muted">→</span>
            <span className="truncate">{d?.displayName || e?.domain || e?.ip || d?.primaryIp || '?'}</span>
            <span className="shrink-0 font-mono text-muted">{protoText(x) || `port ${x.dstPort}`}</span>
          </li>
        );
      })}
      {fresh.length === 0 && <li className="text-muted">They are no longer in the retained data.</li>}
      {fresh.length > shown.length && (
        <li className="text-muted">+{fresh.length - shown.length} more in Flows</li>
      )}
    </ul>
  );
}

export interface ChangeRowProps {
  change: Change;
  ctx: RowContext;
  /** New to the person when the page opened (stays marked after "mark as seen"). */
  fresh: boolean;
  focused: boolean;
  onFocus: () => void;
  /** Compact form for the home strip: no explain line, no actions. */
  compact?: boolean;
  trailing?: ReactNode;
}

export const ChangeRow = forwardRef<HTMLLIElement, ChangeRowProps>(function ChangeRow(
  { change: c, ctx, fresh, focused, onFocus, compact },
  ref,
) {
  const withGlobal = useWithGlobal();
  const [open, setOpen] = useState(false);
  const sentence = changeSentence(c, ctx);
  const links = changeLinks(c, ctx);
  const m = severityMeta(c.severity);
  const zone = ctx.zoneById.get(c.zoneId || c.device?.zoneId || '');
  const digest = c.kind === 'digest';
  return (
    <li
      ref={ref}
      id={`change-${c.id}`}
      data-testid="change-row"
      data-severity={m.key}
      data-fresh={fresh || undefined}
      aria-current={focused || undefined}
      onClick={onFocus}
      className={cn(
        'group relative grid grid-cols-[1.25rem_minmax(0,1fr)_auto] gap-x-3 px-3 py-2.5',
        focused ? 'bg-surface-2 ring-1 ring-accent/50 ring-inset' : 'hover:bg-surface-2',
      )}
    >
      {fresh && (
        <span
          aria-hidden
          className="absolute top-2 bottom-2 left-0 w-[3px] rounded-r-full bg-accent"
          title="New since your last visit"
        />
      )}
      <SeverityMark
        severity={c.severity}
        className="mt-0.5"
        title={`${m.label}${c.explain ? ` — ${c.explain}` : ''}`}
      />
      <div className="min-w-0">
        {/* leading-6: the device names in the sentence are buttons, 24px tall (WCAG 2.5.8). */}
        <p className={cn('text-sm leading-6 text-fg', m.rank >= 3 && 'font-medium')}>
          {fresh && <span className="sr-only">New: </span>}
          <SentenceView parts={sentence.parts} onSelect={ctx.onSelect} />
        </p>
        {!compact && (
          <div className="mt-0.5 flex min-h-6 flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-muted">
            {/* Info rows would all say that no rule ranks them higher: kept in the tooltip only. */}
            {c.explain && m.key !== 'info' && <span className="min-w-0">{c.explain}</span>}
            {c.actor && !['ingest', 'backfill', 'seed', 'sweep', 'auto'].includes(c.actor) && (
              <span>by {c.actor}</span>
            )}
            {c.actor === 'auto' && <span>automatic</span>}
            {recordedLate(c) && (
              <Badge
                tone={c.backfilled ? 'neutral' : 'warn'}
                title={`Happened ${formatDateTime(occurredMs(c))}, recorded ${formatDateTime(recordedMs(c))}`}
              >
                {c.backfilled ? 'from history' : `reported late, ${formatRelative(recordedMs(c), ctx.now)}`}
              </Badge>
            )}
            {c.redacted.includes('external.domain') && (
              <Badge title="The domain is withheld for your role because a workstation or a mobile device talked to this endpoint.">
                domain hidden for your role
              </Badge>
            )}
            {c.triageState && (
              <Badge
                tone={c.triageState === 'investigating' ? 'warn' : 'ok'}
                title={`${c.triageState}${c.triageBy ? ` by ${c.triageBy}` : ''}`}
              >
                <span className="truncate">
                  {c.triageState}
                  {c.triageBy ? ` by ${c.triageBy}` : ''}
                </span>
              </Badge>
            )}
            {digest && (
              <button
                type="button"
                className={cn(actionClass, '-ml-1 text-accent')}
                aria-expanded={open}
                onClick={(e) => {
                  e.stopPropagation();
                  setOpen((o) => !o);
                }}
              >
                {open ? <ChevronDown size={13} aria-hidden /> : <ChevronRight size={13} aria-hidden />}
                {open ? 'Hide' : 'List'} the conversations
              </button>
            )}
            <span
              className={cn(
                // On a phone the actions take a line of their own, under the sentence.
                '-ml-1.5 flex basis-full flex-wrap items-center gap-0.5 transition-opacity sm:ml-auto sm:basis-auto [@media(hover:none)]:opacity-100',
                focused ? 'opacity-100' : 'opacity-0 group-focus-within:opacity-100 group-hover:opacity-100',
              )}
            >
              {links.map && (
                <Link to={withGlobal(links.map)} className={actionClass} onClick={(e) => e.stopPropagation()}>
                  <Network size={13} aria-hidden /> Show on map
                </Link>
              )}
              {links.sel && (
                <button
                  type="button"
                  className={actionClass}
                  onClick={(e) => {
                    e.stopPropagation();
                    ctx.onSelect(links.sel!);
                  }}
                >
                  <PanelRight size={13} aria-hidden /> Open device
                </button>
              )}
              {links.flows && (
                <Link
                  to={withGlobal(links.flows)}
                  className={actionClass}
                  onClick={(e) => e.stopPropagation()}
                >
                  <Shapes size={13} aria-hidden /> Show flows
                  {digest && <ExternalLink size={11} aria-hidden />}
                </Link>
              )}
              {ctx.onTriage && <TriageMenu c={c} ctx={ctx} />}
            </span>
          </div>
        )}
        {digest && open && <DigestConversations c={c} ctx={ctx} />}
      </div>
      <div className="flex flex-col items-end gap-1 pt-0.5">
        <When c={c} now={ctx.now} />
        {zone && !compact && <ZoneBadge zone={zone} />}
      </div>
    </li>
  );
});
