/**
 * "What's new": the cut-off that splits new from known, shared by home, tables and the map.
 *
 *   URL `since=lastvisit|24h|7d|<ISO date-time>` (absent = `lastvisit`). Not a global
 *   parameter: pages that link to a "new" view pass it explicitly (`sinceParam`).
 *   URL `new=1`: the table shows only items first seen after the cut-off.
 *
 * "Last visit" is the person's change cursor on the server (ChangeService, per user and
 * site, so it follows them across browsers): the moment they last marked the change feed as
 * seen (`CountChanges.seen_at`). It moves only when they look at the top of the Changes page
 * or say "Mark all as seen", so browsing does not erase what is new. Without a cursor (or on
 * a server without the change feed) the cut-off is the last 7 days.
 */
import type { Timestamp } from '@bufbuild/protobuf/wkt';
import { useCallback, useMemo } from 'react';

import { useChangeCounts, useMarkSeen } from '@/api/changes';
import { formatDateTime, tsToMs } from '@/lib/format';
import { useSite } from '@/lib/site';
import { useUrlState } from '@/lib/url';

export type SinceSpec = 'lastvisit' | '24h' | '7d' | (string & {});
export const SINCE_PARAM = 'since';
export const NEW_PARAM = 'new';
/** Choices offered by the selectors, in order. */
export const SINCE_CHOICES: ReadonlyArray<{ spec: SinceSpec; label: string }> = [
  { spec: 'lastvisit', label: 'Last visit' },
  { spec: '24h', label: '24 h' },
  { spec: '7d', label: '7 d' },
];

const H = 3600_000;
const D = 24 * H;
/** Used when no previous visit is known (the change cursor never moved). */
export const DEFAULT_SINCE_MS = 7 * D;

// ------------------------------------------------------------------------------ pure logic

export interface ResolvedSince {
  spec: SinceSpec;
  from: Date;
  /** Reads after "since": "your last visit (2026-12-04 18:20)", "24 hours ago". */
  label: string;
  /** True when `lastvisit` was asked but no visit is known, so the default span is used. */
  fallback: boolean;
}

const RELATIVE = /^(\d{1,4})([hd])$/;

function relativeLabel(n: number, unit: string): string {
  const word = unit === 'h' ? 'hour' : 'day';
  return `${n} ${word}${n === 1 ? '' : 's'} ago`;
}

/** Resolves a `since` value. Invalid or future values fall back to the last visit. */
export function resolveSince(raw: string | null, now: number, lastVisitMs: number | null): ResolvedSince {
  const v = (raw ?? '').trim();
  const m = RELATIVE.exec(v);
  if (m) {
    const n = Number(m[1]);
    if (n > 0)
      return {
        spec: v,
        from: new Date(now - n * (m[2] === 'h' ? H : D)),
        label: relativeLabel(n, m[2]!),
        fallback: false,
      };
  }
  if (v && v !== 'lastvisit') {
    const ms = Date.parse(v);
    if (Number.isFinite(ms) && ms <= now)
      return { spec: v, from: new Date(ms), label: formatDateTime(ms), fallback: false };
  }
  // `now` may be snapped to the minute: a visit marked seen a few seconds ago is still valid.
  if (lastVisitMs !== null && lastVisitMs <= now + 60_000)
    return {
      spec: 'lastvisit',
      from: new Date(lastVisitMs),
      label: `your last visit (${formatDateTime(lastVisitMs)})`,
      fallback: false,
    };
  return {
    spec: 'lastvisit',
    from: new Date(now - DEFAULT_SINCE_MS),
    label: relativeLabel(7, 'd'),
    fallback: true,
  };
}

/** Milliseconds of a proto timestamp, epoch number or Date. */
export function toMs(t: Timestamp | number | Date | undefined | null): number | undefined {
  if (t === undefined || t === null) return undefined;
  if (typeof t === 'number') return t;
  if (t instanceof Date) return t.getTime();
  return tsToMs(t);
}

/** True when the item was first seen at or after the cut-off. Unknown dates are never new. */
export function isNew(firstSeen: Timestamp | number | Date | undefined | null, from: Date | null): boolean {
  if (!from) return false;
  const ms = toMs(firstSeen);
  return ms !== undefined && ms > 0 && ms >= from.getTime();
}

/** URL value for a spec: '' for the default (`lastvisit`), so links stay short. */
export function sinceParam(spec: SinceSpec): string {
  return spec === 'lastvisit' ? '' : spec;
}

/** An in-app link with `since` (and `new=1` when `onlyNew`) added to its query string. */
export function sinceLink(to: string, spec: SinceSpec, onlyNew = true): string {
  const [path = '/', q = ''] = to.split('?');
  const p = new URLSearchParams(q);
  const s = sinceParam(spec);
  if (s) p.set(SINCE_PARAM, s);
  if (onlyNew) p.set(NEW_PARAM, '1');
  const out = p.toString();
  return out ? `${path}?${out}` : path;
}

// ------------------------------------------------------------------------------ hooks

export interface UseSince {
  /** What the URL asks for (default `lastvisit`). */
  spec: SinceSpec;
  /** The resolved cut-off. Typed nullable for callers that may run before sign-in. */
  from: Date | null;
  label: string;
  /** No previous visit known: `from` is the default span. */
  fallback: boolean;
  /** When the person last marked the change feed as seen, when known. */
  lastVisit: Date | null;
  /** Changes the URL; null or `lastvisit` removes the parameter. */
  setSince: (spec: SinceSpec | null) => void;
  /** Moves the person's change cursor to the newest change of the site. */
  markSeen: () => void;
  markingSeen: boolean;
  /** Why the last "mark all as seen" failed, if it did. */
  markError: unknown;
}

export function useSince(): UseSince {
  const { params, patch } = useUrlState();
  const { siteId } = useSite();
  const counts = useChangeCounts(siteId);
  const mark = useMarkSeen();
  const minute = Math.floor(Date.now() / 60_000) * 60_000;
  const seenAt = tsToMs(counts.data?.seenAt);
  const lastVisit = seenAt && seenAt > 0 ? seenAt : null;
  const raw = params.get(SINCE_PARAM);
  const r = useMemo(() => resolveSince(raw, minute, lastVisit), [raw, minute, lastVisit]);
  const setSince = useCallback(
    (spec: SinceSpec | null) =>
      patch({ [SINCE_PARAM]: spec ? sinceParam(spec) || null : null }, { replace: true }),
    [patch],
  );
  const { mutate } = mark;
  const markSeen = useCallback(() => {
    if (siteId) mutate({ siteId });
  }, [siteId, mutate]);
  return {
    spec: r.spec,
    from: r.from,
    label: r.label,
    fallback: r.fallback,
    lastVisit: lastVisit === null ? null : new Date(lastVisit),
    setSince,
    markSeen,
    markingSeen: mark.isPending,
    markError: mark.error,
  };
}

/** The `new=1` table filter. */
export function useNewOnly(): [boolean, (on: boolean) => void] {
  const { params, patch } = useUrlState();
  const on = params.get(NEW_PARAM) === '1';
  const set = useCallback((v: boolean) => patch({ [NEW_PARAM]: v ? '1' : null }, { replace: true }), [patch]);
  return [on, set];
}
