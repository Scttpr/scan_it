/**
 * TanStack Query hooks over `scanit.v1.ChangeService`: the change feed, the per-user unseen
 * counts and the "mark as seen" cursor (docs/design/change-history.md §7, §9).
 *
 * The cursor lives on the server, per user and site, so it follows the person across
 * browsers. Query keys start with `change…`: like every other cached response they are
 * dropped when the signed-in identity changes (App `Root`, `createQueryClient`).
 */
import { Code } from '@connectrpc/connect';
import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';

import type { Change, CountChangesResponse } from '@/gen/scanit/v1/changes_pb';
import { msToTs } from '@/lib/format';

import { useApi } from './context';
import { isCode } from './queries';

/** Rows per ListChanges page on the Changes page (server default 100, max 500). */
export const CHANGE_PAGE_SIZE = 100;
/** The server caps `total` and the unseen counts here ("10,000+"). */
export const CHANGE_TOTAL_CAP = 10_000;

export function useChangeCounts(siteId: string | undefined, enabled = true) {
  const { changes } = useApi();
  return useQuery<CountChangesResponse>({
    queryKey: ['change-counts', siteId],
    queryFn: ({ signal }) => changes.countChanges({ siteId: siteId! }, { signal }),
    enabled: !!siteId && enabled,
    staleTime: 30_000,
    refetchInterval: 60_000,
  });
}

/** False only when the server answered that it has no change feed (an older server). */
export function changeFeedAvailable(error: unknown): boolean {
  return !isCode(error, Code.Unimplemented);
}

export interface ChangesParams {
  siteId: string | undefined;
  /** ListChanges filter: `kind:`, `severity:`, `zone:`, `field:`, `device:`, `backfilled:`. */
  filter: string;
  unseenOnly?: boolean;
  /** Bounds on `occurred_at` (ms); omitted = no bound. */
  window?: { from: number; to: number };
  /** Device history (subject or peer). */
  deviceId?: string;
  pageSize?: number;
  enabled?: boolean;
}

function request(p: ChangesParams, pageToken: string) {
  return {
    siteId: p.siteId!,
    filter: p.filter,
    unseenOnly: !!p.unseenOnly,
    window: p.window ? { from: msToTs(p.window.from), to: msToTs(p.window.to) } : undefined,
    deviceId: p.deviceId ?? '',
    pageSize: p.pageSize ?? CHANGE_PAGE_SIZE,
    pageToken,
  };
}

const changesKey = (p: ChangesParams) => [
  'changes',
  p.siteId,
  p.filter,
  !!p.unseenOnly,
  p.window?.from ?? 0,
  p.window?.to ?? 0,
  p.deviceId ?? '',
  p.pageSize ?? CHANGE_PAGE_SIZE,
];

/** The feed, newest first (by id = recording order), paged with the server's keyset token. */
export function useChanges(p: ChangesParams) {
  const { changes } = useApi();
  return useInfiniteQuery({
    queryKey: changesKey(p),
    queryFn: ({ pageParam, signal }) => changes.listChanges(request(p, pageParam), { signal }),
    initialPageParam: '',
    getNextPageParam: (last) => last.nextPageToken || undefined,
    enabled: !!p.siteId && (p.enabled ?? true),
    placeholderData: keepPreviousData,
    // Digest rows are replaced (new id) as their hour fills: re-read rather than trust old pages.
    staleTime: 30_000,
    refetchInterval: 60_000,
  });
}

/** One page of the feed (home strip): no paging. */
export function useChangePage(p: ChangesParams) {
  const { changes } = useApi();
  return useQuery({
    queryKey: [...changesKey(p), 'page'],
    queryFn: ({ signal }) => changes.listChanges(request(p, ''), { signal }),
    enabled: !!p.siteId && (p.enabled ?? true),
    placeholderData: keepPreviousData,
    staleTime: 30_000,
    refetchInterval: 60_000,
  });
}

/**
 * Moves the caller's cursor: `throughId` = the newest change the person has seen (empty =
 * the newest of the site). The server never moves it backwards. Counts and lists refresh.
 */
export function useMarkSeen() {
  const { changes } = useApi();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (p: { siteId: string; throughId?: string }) =>
      changes.markChangesSeen({ siteId: p.siteId, throughId: p.throughId ?? '' }),
    onSuccess: (res, p) => {
      qc.setQueryData<CountChangesResponse>(['change-counts', p.siteId], (old) =>
        old && old.seenThrough !== res.seenThrough && old.latestId === res.seenThrough
          ? {
              ...old,
              seenThrough: res.seenThrough,
              unseen: 0,
              unseenCritical: 0,
              unseenWarning: 0,
              unseenNotice: 0,
            }
          : old,
      );
      return Promise.all([
        qc.invalidateQueries({ queryKey: ['change-counts', p.siteId] }),
        qc.invalidateQueries({ queryKey: ['changes', p.siteId] }),
      ]);
    },
  });
}

/** Triage states of TriageChanges; "" clears. "expected" hides the change from the default feed. */
export type TriageState = '' | 'acknowledged' | 'expected' | 'investigating';

/** Triage of changes (operator). Lists and counts refresh: "expected" leaves the default feed. */
export function useTriageChanges() {
  const { changes } = useApi();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (p: { ids: string[]; state: TriageState; reason?: string }) =>
      changes.triageChanges({ ids: p.ids, state: p.state, reason: p.reason ?? '' }),
    onSuccess: () =>
      Promise.all([
        qc.invalidateQueries({ queryKey: ['changes'] }),
        qc.invalidateQueries({ queryKey: ['change-counts'] }),
      ]),
  });
}

export type { Change };
