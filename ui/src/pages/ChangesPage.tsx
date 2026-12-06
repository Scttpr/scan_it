/**
 * Changes: what changed on the site, newest first, grouped by day — new devices,
 * conversations worth reading, new external peers, identity decisions, digests of the
 * routine rest. Each row says what happened in one sentence, why it matters, where and when,
 * and links to the map, the device and its flows.
 *
 * "New to me" is a server cursor per user and site (ChangeService): the rows above it are
 * marked, and looking at the top of the whole feed moves it (or "Mark all as seen").
 */
import { Code } from '@connectrpc/connect';
import { CheckCheck, History, Inbox } from 'lucide-react';
import { useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router';

import { changeFeedAvailable, useChangeCounts, useChanges, useTriageChanges } from '@/api/changes';
import type { CountChangesResponse } from '@/gen/scanit/v1/changes_pb';
import { isCode, useMe, useZones } from '@/api/queries';
import { stepIndex } from '@/components/assess/logic';
import { useTriage } from '@/components/assess/useTriage';
import type { FacetCounts } from '@/components/changes/ChangeFilters';
import { ChangeFilters } from '@/components/changes/ChangeFilters';
import type { RowContext } from '@/components/changes/ChangeRow';
import { ChangeRow } from '@/components/changes/ChangeRow';
import {
  badgeCounts,
  changeLinks,
  changeServerFilter,
  compareIds,
  groupByDay,
  isFiltered,
  KIND_CHOICES,
  readChangeFilter,
  severityCounts,
  writeChangeFilter,
} from '@/components/changes/feed';
import type { ChangeFilter } from '@/components/changes/feed';
import { SeverityPill } from '@/components/changes/SeverityMark';
import { useAutoMarkSeen } from '@/components/changes/useAutoMarkSeen';
import { DetailHost } from '@/components/DetailHost';
import { useWithGlobal } from '@/components/home/QuestionCard';
import { PageBody, PageFrame } from '@/components/page/PageFrame';
import {
  Button,
  EmptyState,
  ErrorState,
  errorMessage,
  InlineError,
  Kbd,
  LoadingState,
  Spinner,
} from '@/components/ui';
import { toast } from '@/components/ui/toast';
import { formatAtLeast, formatDateTime, tsToMs } from '@/lib/format';
import { useSite } from '@/lib/site';
import { useUrlState } from '@/lib/url';

export const UNSEEN_PARAM = 'unseen';

function KeysHint() {
  const keys: Array<[string, string]> = [
    ['J K', 'move'],
    ['O', 'open device'],
    ['M', 'show on map'],
  ];
  return (
    <span
      className="hidden flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted lg:flex"
      aria-label="Keyboard"
    >
      {keys.map(([k, label]) => (
        <span key={k} className="inline-flex items-center gap-1">
          {k.split(' ').map((x) => (
            <Kbd key={x}>{x}</Kbd>
          ))}
          {label}
        </span>
      ))}
    </span>
  );
}

/**
 * Changes of one day among the loaded rows. The oldest loaded day may go on past the last
 * page: its count is then what is loaded so far, and says so.
 */
function DayCount({ n, partial }: { n: number; partial: boolean }) {
  return (
    <span
      className="ml-2 font-normal tracking-normal normal-case tabular-nums"
      title={partial ? 'Counted on the loaded changes: load more to count the whole day' : undefined}
    >
      {partial
        ? `${n.toLocaleString('en')} loaded so far`
        : `${n.toLocaleString('en')} ${n === 1 ? 'change' : 'changes'}`}
    </span>
  );
}

export function ChangesPage() {
  const { siteId, site } = useSite();
  const { params, patch } = useUrlState();
  const navigate = useNavigate();
  const withGlobal = useWithGlobal();
  const q = params.get('q') ?? '';
  const unseenOnly = params.get(UNSEEN_PARAM) === '1';
  const filter = useMemo(() => readChangeFilter(q), [q]);
  const serverFilter = changeServerFilter(q);
  const filtered = isFiltered(filter) || serverFilter !== '';
  const zones = useZones(siteId);
  const counts = useChangeCounts(siteId);
  const feed = useChanges({ siteId, filter: serverFilter, unseenOnly });
  const rows = useMemo(() => feed.data?.pages.flatMap((p) => p.changes) ?? [], [feed.data]);
  const first = feed.data?.pages[0];
  const total = first?.total ?? 0;

  // The cursor as it was when the page opened: rows above it stay marked "new" after they
  // are marked seen, so the person keeps their place (adjusted during render, per site).
  const [opened, setOpened] = useState<{ site: string; through: string } | null>(null);
  if (siteId && first && !feed.isPlaceholderData && opened?.site !== siteId)
    setOpened({ site: siteId, through: first.seenThrough || '0' });
  const cursorAtOpen = opened && opened.site === siteId ? opened.through : undefined;
  // The unseen totals as they were when the page opened, for "Marked as seen: …" once the
  // cursor has moved (the loaded page holds only the newest of them).
  const [countsAtOpen, setCountsAtOpen] = useState<{ site: string; c: CountChangesResponse } | null>(null);
  if (siteId && counts.data && !counts.isPlaceholderData && countsAtOpen?.site !== siteId)
    setCountsAtOpen({ site: siteId, c: counts.data });
  const unseenAtOpen = countsAtOpen && countsAtOpen.site === siteId ? countsAtOpen.c : undefined;
  const isFresh = (id: string) => (cursorAtOpen === undefined ? false : compareIds(id, cursorAtOpen) > 0);

  const top = useRef<HTMLDivElement>(null);
  const mark = useAutoMarkSeen({
    siteId,
    topId: rows[0]?.id,
    seenThrough: counts.data?.seenThrough ?? first?.seenThrough,
    // Unseen-only shows every unseen change: it does not hide any from the person.
    filtered,
    sentinel: top,
  });

  const zoneById = useMemo(() => new Map((zones.data ?? []).map((z) => [z.id, z])), [zones.data]);
  const me = useMe();
  const triage = useTriageChanges();
  const canTriage = me.data?.role === 'operator' || me.data?.role === 'admin';
  const ctx: RowContext = {
    siteId: siteId ?? '',
    zoneById,
    now: Date.now(),
    onSelect: (sel) => patch({ sel, tab: null }),
    onTriage: canTriage
      ? (c, state) => {
          // Focus goes back to the row's Triage button; an expected change leaves the feed,
          // so to the next row's (or the previous one's at the end).
          const i = rows.findIndex((r) => r.id === c.id);
          const then = state === 'expected' ? (rows[i + 1] ?? rows[i - 1])?.id : c.id;
          triage.mutate(
            { ids: [c.id], state },
            {
              onSuccess: () => {
                toast(
                  state ? `Marked as ${state}` : 'Triage cleared',
                  state === 'expected' ? 'Expected changes are hidden from the feed.' : undefined,
                );
                requestAnimationFrame(() =>
                  document
                    .getElementById(`change-${then}`)
                    ?.querySelector<HTMLElement>('[data-triage-trigger]')
                    ?.focus(),
                );
              },
            },
          );
        }
      : undefined,
    triaging: triage.isPending ? triage.variables?.ids[0] : undefined,
  };

  const facetCounts = useMemo<FacetCounts>(() => {
    const kinds = new Map<string, number>();
    const zs = new Map<string, number>();
    for (const c of rows) {
      const k = KIND_CHOICES.find((x) => c.kind === x.value || c.kind.startsWith(`${x.value}.`));
      if (k) kinds.set(k.value, (kinds.get(k.value) ?? 0) + 1);
      const z = c.zoneId || c.device?.zoneId;
      if (z) zs.set(z, (zs.get(z) ?? 0) + 1);
    }
    return { kinds, zones: zs };
  }, [rows]);

  const setFilter = (f: ChangeFilter) => patch({ q: writeChangeFilter(f) || null }, { replace: true });

  // Keyboard: J/K move, O/Enter open the device, M show on map.
  const [focus, setFocus] = useState(0);
  const index = Math.min(focus, Math.max(0, rows.length - 1));
  const focused = rows[index];
  const move = (i: number) => {
    setFocus(i);
    document.getElementById(`change-${rows[i]?.id}`)?.scrollIntoView({ block: 'nearest' });
  };
  useTriage(rows.length > 0 && !params.get('sel'), (a) => {
    if (a === 'next') move(stepIndex(index, rows.length, 1));
    else if (a === 'prev') move(stepIndex(index, rows.length, -1));
    else if (a === 'open' && focused) {
      const sel = changeLinks(focused, ctx).sel;
      if (!sel) return false;
      ctx.onSelect(sel);
    } else if (a === 'merge' && focused) {
      const to = changeLinks(focused, ctx).map;
      if (!to) return false;
      void navigate(withGlobal(to));
    } else return false;
  });

  const badge = badgeCounts(counts.data);
  const unseenAll = counts.data?.unseen ?? 0;
  const info = Math.max(0, unseenAll - badge.total);
  const seenAt = tsToMs(counts.data?.seenAt);
  const groups = useMemo(() => groupByDay(rows, Date.now()), [rows]);
  const freshCounts = useMemo(() => {
    const fresh = cursorAtOpen === undefined ? [] : rows.filter((c) => compareIds(c.id, cursorAtOpen) > 0);
    const n = severityCounts(fresh);
    return { ...n, total: fresh.length };
  }, [rows, cursorAtOpen]);
  const marked = unseenAtOpen?.unseen
    ? {
        total: unseenAtOpen.unseen,
        totalCapped: unseenAtOpen.unseenCapped,
        critical: unseenAtOpen.unseenCritical,
        criticalCapped: unseenAtOpen.unseenCriticalCapped,
        warning: unseenAtOpen.unseenWarning,
        warningCapped: unseenAtOpen.unseenWarningCapped,
      }
    : { ...freshCounts, totalCapped: false, criticalCapped: false, warningCapped: false };
  const unavailable = feed.isError && !changeFeedAvailable(feed.error);

  let body;
  if (!siteId || feed.isLoading) body = <LoadingState label="Reading the change feed…" />;
  else if (unavailable)
    body = (
      <EmptyState
        title="This server does not record changes yet"
        icon={<History size={28} strokeWidth={1.5} />}
      >
        The change feed needs a newer scanit server. The tables still mark what was first seen recently.
      </EmptyState>
    );
  else if (feed.isError && isCode(feed.error, Code.InvalidArgument))
    body = (
      <EmptyState title="The filter is not valid">
        <p className="mb-2 font-mono text-xs break-all text-fg">{q}</p>
        <InlineError message={errorMessage(feed.error)} className="text-left" />
        <button
          type="button"
          className="mt-2 font-medium text-accent hover:underline"
          onClick={() => patch({ q: null }, { replace: true })}
        >
          Clear the filter
        </button>
      </EmptyState>
    );
  else if (feed.isError)
    body = (
      <ErrorState
        error={feed.error}
        title="Could not read the change feed"
        onRetry={() => void feed.refetch()}
      />
    );
  else if (rows.length === 0)
    body =
      unseenOnly && !filtered ? (
        <div className="flex items-start justify-center p-8" data-testid="changes-empty">
          <div className="flex max-w-md flex-col items-center gap-2 rounded-lg border border-ok/40 bg-ok-soft px-6 py-5 text-center">
            <CheckCheck size={22} className="text-ok" aria-hidden />
            <p className="text-sm font-semibold text-fg">You are up to date</p>
            <p className="text-sm text-fg/80">Nothing changed since you last marked the feed as seen.</p>
            <button
              type="button"
              onClick={() => patch({ [UNSEEN_PARAM]: null }, { replace: true })}
              className="text-sm font-medium text-accent hover:underline"
            >
              Show every change
            </button>
          </div>
        </div>
      ) : filtered || unseenOnly ? (
        <EmptyState title="No change matches these filters" icon={<Inbox size={28} strokeWidth={1.5} />}>
          <button
            type="button"
            className="font-medium text-accent hover:underline"
            onClick={() => patch({ q: null, [UNSEEN_PARAM]: null }, { replace: true })}
          >
            Clear filters
          </button>
        </EmptyState>
      ) : (
        <EmptyState title="No change recorded yet" icon={<History size={28} strokeWidth={1.5} />}>
          New devices, conversations worth reading, new external peers and identity decisions will be listed
          here as collectors report them.
        </EmptyState>
      );
  else {
    let dividerShown = false;
    let sawFresh = false;
    let i = 0;
    body = (
      <PageBody className="max-w-5xl">
        <div ref={top} aria-hidden className="h-px" />
        {groups.map((g, gi) => (
          <section key={g.key} aria-labelledby={`day-${g.key}`} className="mb-4">
            <h2
              id={`day-${g.key}`}
              className="sticky top-0 z-[1] -mx-1 mb-1 bg-bg/95 px-1 py-1 text-2xs font-semibold tracking-wider text-muted uppercase backdrop-blur"
            >
              {g.label}
              <DayCount n={g.changes.length} partial={gi === groups.length - 1 && !!feed.hasNextPage} />
            </h2>
            <ul className="divide-y divide-border overflow-hidden rounded-lg border border-border bg-surface shadow-xs">
              {g.changes.flatMap((c) => {
                const fresh = isFresh(c.id);
                const at = i++;
                const showDivider = !fresh && sawFresh && !dividerShown && !unseenOnly;
                if (fresh) sawFresh = true;
                if (showDivider) dividerShown = true;
                // Flat, keyed children: a nested array would remount every row when one leaves.
                return [
                  showDivider && (
                    <li
                      key={`seen-${c.id}`}
                      className="flex items-center gap-2 bg-surface-2 px-3 py-1 text-2xs font-medium text-muted"
                    >
                      <span className="h-px flex-1 bg-border-strong" aria-hidden />
                      Seen before{seenAt ? ` · your last visit ${formatDateTime(seenAt)}` : ''}
                      <span className="h-px flex-1 bg-border-strong" aria-hidden />
                    </li>
                  ),
                  <ChangeRow
                    key={c.id}
                    change={c}
                    ctx={ctx}
                    fresh={fresh}
                    focused={at === index}
                    onFocus={() => setFocus(at)}
                  />,
                ];
              })}
            </ul>
          </section>
        ))}
        <div className="flex items-center justify-center gap-3 py-2 text-sm text-muted">
          <span className="tabular-nums">
            {rows.length.toLocaleString('en')} of {formatAtLeast(total, first?.totalCapped)}{' '}
            {total === 1 && !first?.totalCapped ? 'change' : 'changes'}
          </span>
          {feed.hasNextPage && (
            <Button size="sm" onClick={() => void feed.fetchNextPage()} disabled={feed.isFetchingNextPage}>
              {feed.isFetchingNextPage && <Spinner />} Load more
            </Button>
          )}
        </div>
      </PageBody>
    );
  }

  return (
    <PageFrame
      icon={<History />}
      title="Changes"
      question={`What changed${site ? ` in ${site.name}` : ''} since you last looked? Newest first, with why each one matters.`}
      actions={
        <>
          <KeysHint />
          <Button
            size="sm"
            onClick={() => siteId && mark.mutate({ siteId })}
            disabled={!siteId || mark.isPending || unseenAll === 0}
            title="Move your cursor to the newest change"
          >
            {mark.isPending ? <Spinner /> : <CheckCheck size={14} aria-hidden />} Mark all as seen
          </Button>
          {mark.isError && (
            <span role="alert" className="text-xs text-danger">
              Could not mark as seen: {errorMessage(mark.error)}
            </span>
          )}
          {triage.isError && (
            <span role="alert" className="text-xs text-danger">
              Could not save the triage: {errorMessage(triage.error)}
            </span>
          )}
        </>
      }
      filter={
        <>
          <ChangeFilters
            filter={filter}
            onChange={setFilter}
            unseenOnly={unseenOnly}
            onUnseenOnly={(on) => patch({ [UNSEEN_PARAM]: on ? '1' : null }, { replace: true })}
            onClear={() => patch({ q: null, [UNSEEN_PARAM]: null }, { replace: true })}
            unseenCount={unseenAll}
            unseenCapped={counts.data?.unseenCapped}
            zones={zones.data ?? []}
            counts={facetCounts}
            note={
              rows.length ? `Counted on the ${rows.length.toLocaleString('en')} loaded changes` : undefined
            }
          />
          {counts.data && (
            <div
              className="flex flex-wrap items-center gap-2 border-b border-border bg-surface px-4 py-2 text-sm"
              data-testid="changes-unseen"
              aria-live="polite"
            >
              {unseenAll > 0 ? (
                <>
                  <span className="text-muted">
                    New since your last visit
                    {seenAt ? <span className="tabular-nums"> ({formatDateTime(seenAt)})</span> : null}:
                  </span>
                  <SeverityPill
                    severity="critical"
                    count={badge.critical}
                    capped={counts.data.unseenCriticalCapped}
                  />
                  <SeverityPill
                    severity="warning"
                    count={badge.warning}
                    capped={counts.data.unseenWarningCapped}
                  />
                  <SeverityPill
                    severity="notice"
                    count={badge.notice}
                    capped={counts.data.unseenNoticeCapped}
                  />
                  {info > 0 && (
                    <span className="text-xs text-muted tabular-nums">
                      + {formatAtLeast(info, counts.data.unseenCapped)} info
                    </span>
                  )}
                </>
              ) : marked.total > 0 ? (
                <>
                  <CheckCheck size={14} className="text-ok" aria-hidden />
                  <span className="text-muted">
                    Marked as seen: {formatAtLeast(marked.total, marked.totalCapped)} new since your previous
                    visit,{' '}
                    {marked.total > freshCounts.total || marked.totalCapped
                      ? `the newest ${freshCounts.total.toLocaleString('en')} loaded are highlighted below`
                      : 'still highlighted below'}
                  </span>
                  {marked.critical > 0 && (
                    <SeverityPill
                      severity="critical"
                      count={marked.critical}
                      capped={marked.criticalCapped}
                    />
                  )}
                  {marked.warning > 0 && (
                    <SeverityPill severity="warning" count={marked.warning} capped={marked.warningCapped} />
                  )}
                </>
              ) : (
                <span className="text-muted">
                  Nothing new since your last visit
                  {seenAt ? <span className="tabular-nums"> ({formatDateTime(seenAt)})</span> : null}
                </span>
              )}
              {feed.isFetching && !feed.isLoading && <Spinner size={12} />}
            </div>
          )}
        </>
      }
      aside={<DetailHost />}
    >
      {body}
    </PageFrame>
  );
}
