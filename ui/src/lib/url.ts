/** All view state lives in the URL so that every view can be shared as a link. */
import { useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router';

import type { TimeWindow } from './time';
import { parseWindow } from './time';

export type ParamPatch = Record<string, string | null | undefined>;

/** Parameters that follow the user from page to page. */
export const GLOBAL_PARAMS = ['site', 'win'] as const;

export function useUrlState() {
  const [params, setParams] = useSearchParams();
  const patch = useCallback(
    (p: ParamPatch, opts?: { replace?: boolean }) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(p)) {
            if (v === null || v === undefined || v === '') next.delete(k);
            else next.set(k, v);
          }
          return next;
        },
        { replace: opts?.replace ?? false },
      );
    },
    [setParams],
  );
  return { params, patch };
}

export function useTimeWindow(): TimeWindow {
  const [params] = useSearchParams();
  const raw = params.get('win');
  // Recomputed at most once a minute for presets (parseWindow snaps to the minute).
  const minute = Math.floor(Date.now() / 60_000);
  return useMemo(() => parseWindow(raw, minute * 60_000), [raw, minute]);
}

/** Query string carrying the global parameters, for navigation links. */
export function useGlobalSearch(extra?: ParamPatch): string {
  const [params] = useSearchParams();
  const next = new URLSearchParams();
  for (const k of GLOBAL_PARAMS) {
    const v = params.get(k);
    if (v) next.set(k, v);
  }
  for (const [k, v] of Object.entries(extra ?? {})) if (v) next.set(k, v);
  const s = next.toString();
  return s ? `?${s}` : '';
}

export function parseList(raw: string | null): string[] {
  return raw ? raw.split(',').filter(Boolean) : [];
}

/**
 * A comma-separated list of keys for a URL parameter, escaped only where needed (`%` and the
 * comma). URLSearchParams encodes the value once more, so a key is encoded once in the link
 * (`gx=prefix%3A1%3Aoffice-b`, not `prefix%253A1%253Aoffice-b`). Null when empty.
 */
export function formatKeyList(keys: Iterable<string>): string | null {
  return [...keys].map((k) => k.replace(/%/g, '%25').replace(/,/g, '%2C')).join(',') || null;
}

/** Reads `formatKeyList`, and the fully encoded lists of older links. */
export function parseKeyList(raw: string | null): string[] {
  return parseList(raw).map((k) => {
    try {
      return decodeURIComponent(k);
    } catch {
      return k;
    }
  });
}
