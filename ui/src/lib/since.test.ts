import { describe, expect, it } from 'vitest';

import { msToTs } from './format';
import {
  DEFAULT_SINCE_MS,
  isNew,
  lastVisitOf,
  markSeenState,
  resolveSince,
  sinceLink,
  sinceParam,
  touchVisit,
  VISIT_GAP_MS,
} from './since';

const NOW = Date.UTC(2026, 11, 5, 12, 0, 0);
const H = 3600_000;

describe('visit tracking', () => {
  it('starts with no previous visit', () => {
    expect(touchVisit(null, NOW)).toEqual({ prev: null, last: NOW });
    expect(lastVisitOf(null, NOW)).toBeNull();
  });

  it('keeps the cut-off while the current visit goes on', () => {
    let s = touchVisit({ prev: NOW - 48 * H, last: NOW - 5 * 60_000 }, NOW);
    expect(s.prev).toBe(NOW - 48 * H);
    // Browsing for an hour, one page every 10 minutes: the diff is not erased.
    for (let t = 10; t <= 60; t += 10) s = touchVisit(s, NOW + t * 60_000);
    expect(s.prev).toBe(NOW - 48 * H);
    expect(s.last).toBe(NOW + 60 * 60_000);
  });

  it('starts a new visit after a gap: the previous visit ends at its last activity', () => {
    const s = touchVisit({ prev: NOW - 48 * H, last: NOW - 3 * H }, NOW);
    expect(s).toEqual({ prev: NOW - 3 * H, last: NOW });
    // Read without writing gives the same answer.
    expect(lastVisitOf({ prev: NOW - 48 * H, last: NOW - 3 * H }, NOW)).toBe(NOW - 3 * H);
    expect(lastVisitOf({ prev: NOW - 48 * H, last: NOW - VISIT_GAP_MS + 1 }, NOW)).toBe(NOW - 48 * H);
  });

  it('"mark as seen" moves the cut-off to now and survives the current visit', () => {
    const s = touchVisit(markSeenState(NOW), NOW + 10 * 60_000);
    expect(s.prev).toBe(NOW);
  });
});

describe('resolveSince', () => {
  it('uses the last visit by default', () => {
    const r = resolveSince(null, NOW, NOW - 26 * H);
    expect(r.spec).toBe('lastvisit');
    expect(r.from.getTime()).toBe(NOW - 26 * H);
    expect(r.label).toMatch(/^your last visit \(\d{4}-\d\d-\d\d \d\d:\d\d\)$/);
    expect(r.fallback).toBe(false);
    expect(resolveSince('lastvisit', NOW, NOW - H).from.getTime()).toBe(NOW - H);
  });

  it('falls back to 7 days when no visit is known', () => {
    const r = resolveSince(null, NOW, null);
    expect(r.from.getTime()).toBe(NOW - DEFAULT_SINCE_MS);
    expect(r.fallback).toBe(true);
    expect(r.label).toBe('7 days ago');
  });

  it('reads relative spans', () => {
    expect(resolveSince('24h', NOW, null).from.getTime()).toBe(NOW - 24 * H);
    expect(resolveSince('24h', NOW, null).label).toBe('24 hours ago');
    expect(resolveSince('7d', NOW, NOW - H).from.getTime()).toBe(NOW - 7 * 24 * H);
    expect(resolveSince('1d', NOW, null).label).toBe('1 day ago');
  });

  it('reads an ISO date-time, and ignores invalid or future ones', () => {
    const iso = new Date(NOW - 5 * H).toISOString();
    expect(resolveSince(iso, NOW, null).from.getTime()).toBe(NOW - 5 * H);
    expect(resolveSince(iso, NOW, null).spec).toBe(iso);
    expect(resolveSince('garbage', NOW, NOW - H).spec).toBe('lastvisit');
    expect(resolveSince(new Date(NOW + H).toISOString(), NOW, NOW - H).from.getTime()).toBe(NOW - H);
    expect(resolveSince('0h', NOW, NOW - H).spec).toBe('lastvisit');
  });
});

describe('isNew', () => {
  const from = new Date(NOW - 24 * H);
  it('compares first-seen with the cut-off', () => {
    expect(isNew(msToTs(NOW - H), from)).toBe(true);
    expect(isNew(msToTs(NOW - 24 * H), from)).toBe(true);
    expect(isNew(msToTs(NOW - 25 * H), from)).toBe(false);
    expect(isNew(NOW - H, from)).toBe(true);
    expect(isNew(new Date(NOW - 48 * H), from)).toBe(false);
  });
  it('never calls unknown dates new', () => {
    expect(isNew(undefined, from)).toBe(false);
    expect(isNew(msToTs(0), from)).toBe(false);
    expect(isNew(msToTs(NOW), null)).toBe(false);
  });
});

describe('links', () => {
  it('keeps the default out of the URL', () => {
    expect(sinceParam('lastvisit')).toBe('');
    expect(sinceParam('24h')).toBe('24h');
    expect(sinceLink('/devices', 'lastvisit')).toBe('/devices?new=1');
    expect(sinceLink('/flows?view=table&q=class%3Athird_party', '7d')).toBe(
      '/flows?view=table&q=class%3Athird_party&since=7d&new=1',
    );
    expect(sinceLink('/map?lens=new', '24h', false)).toBe('/map?lens=new&since=24h');
  });
});
