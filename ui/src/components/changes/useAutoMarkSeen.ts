import type { RefObject } from 'react';
import { useEffect, useRef, useState } from 'react';

import { useMarkSeen } from '@/api/changes';

import { autoMarkThrough } from './feed';

/** How long the top of the feed must stay in view before it counts as seen. */
export const SEEN_DWELL_MS = 1500;

/**
 * Moves the cursor when the person has looked at the top of the whole feed for a moment
 * (design §9: "when the Changes page is scrolled to the top"). Never with a narrowing filter:
 * unseen changes hidden by it must stay unseen.
 */
export function useAutoMarkSeen(p: {
  siteId: string | undefined;
  topId: string | undefined;
  seenThrough: string | undefined;
  filtered: boolean;
  sentinel: RefObject<Element | null>;
}) {
  const mark = useMarkSeen();
  const [atTop, setAtTop] = useState(true);
  const [visible, setVisible] = useState(() =>
    typeof document === 'undefined' ? true : document.visibilityState !== 'hidden',
  );
  const { sentinel } = p;
  const hasTop = !!p.topId;

  useEffect(() => {
    const el = sentinel.current;
    // jsdom and old browsers: no observer, the top is what the page opens on.
    if (!el || typeof IntersectionObserver === 'undefined') return;
    const io = new IntersectionObserver((entries) => setAtTop(entries.some((e) => e.isIntersecting)));
    io.observe(el);
    return () => io.disconnect();
  }, [sentinel, hasTop]);

  useEffect(() => {
    const on = () => setVisible(document.visibilityState !== 'hidden');
    document.addEventListener('visibilitychange', on);
    return () => document.removeEventListener('visibilitychange', on);
  }, []);

  const through = autoMarkThrough({ ...p, atTop, visible });
  const done = useRef('');
  const { mutate } = mark;
  const siteId = p.siteId;
  useEffect(() => {
    if (!through || !siteId || done.current === `${siteId}|${through}`) return;
    const t = window.setTimeout(() => {
      done.current = `${siteId}|${through}`;
      mutate({ siteId, throughId: through });
    }, SEEN_DWELL_MS);
    return () => window.clearTimeout(t);
  }, [through, siteId, mutate]);

  return mark;
}
