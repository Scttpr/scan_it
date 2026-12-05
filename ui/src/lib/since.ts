/**
 * "What's new": the cut-off that splits new from known, shared by home, tables and the map.
 *
 *   URL `since=lastvisit|24h|7d|<ISO date-time>` (absent = `lastvisit`). Not a global
 *   parameter: pages that link to a "new" view pass it explicitly (`sinceParam`).
 *   URL `new=1`: the table shows only items first seen after the cut-off.
 *
 * The last visit is remembered per signed-in user in local storage (like query history: one
 * person's visits must not shape what the next person on the same browser sees). A visit is
 * a run of activity without a gap longer than `VISIT_GAP_MS`; the cut-off is the end of the
 * previous visit, so browsing during the current one does not erase what is new.
 */
import type { Timestamp } from '@bufbuild/protobuf/wkt';
import { useCallback, useEffect, useMemo, useSyncExternalStore } from 'react';

import { useMe } from '@/api/queries';
import { formatDateTime, tsToMs } from '@/lib/format';
import { loadJson, saveJson } from '@/lib/storage';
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
/** Without activity for this long, the next page view starts a new visit. */
export const VISIT_GAP_MS = 30 * 60_000;
/** Used when no previous visit is known (first visit on this browser). */
export const DEFAULT_SINCE_MS = 7 * D;

// ------------------------------------------------------------------------------ pure logic

export interface VisitState {
  /** End of the previous visit (ms), null on the first visit. */
  prev: number | null;
  /** Last activity of the current visit (ms). */
  last: number;
}

function validState(s: unknown): VisitState | null {
  if (!s || typeof s !== 'object') return null;
  const { prev, last } = s as Record<string, unknown>;
  if (typeof last !== 'number' || !Number.isFinite(last)) return null;
  return { prev: typeof prev === 'number' && Number.isFinite(prev) ? prev : null, last };
}

/** Records activity at `now`: extends the current visit, or starts a new one after a gap. */
export function touchVisit(s: VisitState | null, now: number, gap = VISIT_GAP_MS): VisitState {
  if (!s) return { prev: null, last: now };
  if (now - s.last > gap) return { prev: s.last, last: now };
  return { prev: s.prev, last: Math.max(s.last, now) };
}

/** The previous visit's end as seen at `now` (what `touchVisit` would make it), without writing. */
export function lastVisitOf(s: VisitState | null, now: number, gap = VISIT_GAP_MS): number | null {
  return s ? touchVisit(s, now, gap).prev : null;
}

/** "Mark everything as seen": the cut-off moves to now. */
export function markSeenState(now: number): VisitState {
  return { prev: now, last: now };
}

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

// ------------------------------------------------------------------------------ store

const STORE_KEY = 'visits';
const listeners = new Set<() => void>();
const keyOf = (subject: string) => `${STORE_KEY}.${subject}`;

function read(subject: string): VisitState | null {
  return validState(loadJson<unknown>(keyOf(subject), null));
}

function write(subject: string, s: VisitState) {
  saveJson(keyOf(subject), s);
  listeners.forEach((l) => l());
}

function subscribe(l: () => void) {
  listeners.add(l);
  const onStorage = (e: StorageEvent) => {
    if (!e.key || e.key.includes(STORE_KEY)) l();
  };
  window.addEventListener('storage', onStorage);
  return () => {
    listeners.delete(l);
    window.removeEventListener('storage', onStorage);
  };
}

/** Records activity for the signed-in user now, on an interval while visible, and on leaving. */
function useVisitTracker(subject: string | undefined) {
  useEffect(() => {
    if (!subject) return;
    const touch = () => write(subject, touchVisit(read(subject), Date.now()));
    touch();
    const id = window.setInterval(() => {
      if (document.visibilityState === 'visible') touch();
    }, 60_000);
    const onHide = () => touch();
    window.addEventListener('pagehide', onHide);
    document.addEventListener('visibilitychange', onHide);
    return () => {
      window.clearInterval(id);
      window.removeEventListener('pagehide', onHide);
      document.removeEventListener('visibilitychange', onHide);
    };
  }, [subject]);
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
  /** End of the previous visit, when known. */
  lastVisit: Date | null;
  /** Changes the URL; null or `lastvisit` removes the parameter. */
  setSince: (spec: SinceSpec | null) => void;
  /** Moves the last visit to now (only meaningful for `lastvisit`). */
  markSeen: () => void;
}

export function useSince(): UseSince {
  const { params, patch } = useUrlState();
  const subject = useMe().data?.subject || undefined;
  useVisitTracker(subject);
  const minute = Math.floor(Date.now() / 60_000) * 60_000;
  const lastVisit = useSyncExternalStore(
    subscribe,
    () => (subject ? lastVisitOf(read(subject), Date.now()) : null),
    () => null,
  );
  const raw = params.get(SINCE_PARAM);
  const r = useMemo(() => resolveSince(raw, minute, lastVisit), [raw, minute, lastVisit]);
  const setSince = useCallback(
    (spec: SinceSpec | null) =>
      patch({ [SINCE_PARAM]: spec ? sinceParam(spec) || null : null }, { replace: true }),
    [patch],
  );
  const markSeen = useCallback(() => {
    if (subject) write(subject, markSeenState(Date.now()));
  }, [subject]);
  return {
    spec: r.spec,
    from: r.from,
    label: r.label,
    fallback: r.fallback,
    lastVisit: lastVisit === null ? null : new Date(lastVisit),
    setSince,
    markSeen,
  };
}

/** The `new=1` table filter. */
export function useNewOnly(): [boolean, (on: boolean) => void] {
  const { params, patch } = useUrlState();
  const on = params.get(NEW_PARAM) === '1';
  const set = useCallback((v: boolean) => patch({ [NEW_PARAM]: v ? '1' : null }, { replace: true }), [patch]);
  return [on, set];
}
