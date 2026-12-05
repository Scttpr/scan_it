/**
 * Data for "What's new".
 *
 * - The home strip reads the server's change feed (ChangeService): what is unseen by this
 *   person (their cursor), or what happened in a span (24 h, 7 d), plus the unseen counts.
 * - The tables' "New since…" filter and the map's New lens need the items themselves: they
 *   read devices and conversations first seen after the cut-off, newest first and stopped at
 *   the cut-off (`first_seen desc`), so the result is complete without reading the whole site.
 */
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useMemo } from 'react';

import { changeFeedAvailable, useChangeCounts, useChangePage } from '@/api/changes';
import { useApi } from '@/api/context';
import { useZones } from '@/api/queries';
import type { SeverityKey } from '@/components/changes/feed';
import { badgeCounts, compareIds, severityCounts, severityMeta } from '@/components/changes/feed';
import type { Change } from '@/gen/scanit/v1/changes_pb';
import type { Conversation, DeviceSummary, ExternalEndpoint } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import type { SinceSpec } from '@/lib/since';
import { isNew } from '@/lib/since';
import { useSite } from '@/lib/site';

import type { WhatsNew } from './whatsNew';
import { summarizeChanges } from './whatsNew';

/** Upper bounds: beyond them the tables say "at least". */
export const NEW_DEVICE_LIMIT = 5_000;
export const NEW_CONVERSATION_LIMIT = 10_000;
/** Changes read for the home strip (one ListChanges page, the server maximum). */
export const STRIP_CHANGE_LIMIT = 500;

export interface NewDeviceSet {
  devices: DeviceSummary[];
  capped: boolean;
}

/** Devices first seen at or after `from`, matching `filter`, newest first. */
export function useNewDevices(p: {
  siteId: string | undefined;
  filter: string;
  from: Date | null;
  enabled?: boolean;
}) {
  const { query } = useApi();
  const fromMs = p.from?.getTime() ?? 0;
  return useQuery({
    queryKey: ['new-devices', p.siteId, p.filter, fromMs],
    queryFn: async ({ signal }): Promise<NewDeviceSet> => {
      const out: DeviceSummary[] = [];
      let token = '';
      for (;;) {
        const res = await query.listDevices(
          {
            siteId: p.siteId!,
            filter: p.filter,
            orderBy: 'first_seen desc',
            pageSize: 500,
            pageToken: token,
          },
          { signal },
        );
        const fresh = res.devices.filter((d) => isNew(d.firstSeen, p.from));
        out.push(...fresh);
        token = res.nextPageToken;
        if (!token || fresh.length < res.devices.length) return { devices: out, capped: false };
        if (out.length >= NEW_DEVICE_LIMIT) return { devices: out, capped: true };
      }
    },
    enabled: !!p.siteId && !!p.from && (p.enabled ?? true),
    staleTime: 60_000,
    placeholderData: keepPreviousData,
  });
}

export interface NewConversationSet {
  conversations: Conversation[];
  devices: Map<string, DeviceSummary>;
  externals: Map<string, ExternalEndpoint>;
  capped: boolean;
}

/**
 * Conversations first seen at or after `from`. The window runs from the cut-off to now: a
 * conversation that started after the cut-off was active in it.
 */
export function useNewConversations(p: {
  siteId: string | undefined;
  filter: string;
  from: Date | null;
  enabled?: boolean;
}) {
  const { query } = useApi();
  const fromMs = p.from?.getTime() ?? 0;
  return useQuery({
    queryKey: ['new-conversations', p.siteId, p.filter, fromMs],
    queryFn: async ({ signal }): Promise<NewConversationSet> => {
      const out: NewConversationSet = {
        conversations: [],
        devices: new Map(),
        externals: new Map(),
        capped: false,
      };
      const window = { from: msToTs(fromMs), to: msToTs(Math.max(Date.now(), fromMs + 60_000)) };
      let token = '';
      for (;;) {
        const res = await query.listConversations(
          {
            siteId: p.siteId!,
            filter: p.filter,
            orderBy: 'first_seen desc',
            pageSize: 1000,
            pageToken: token,
            window,
          },
          { signal },
        );
        const fresh = res.conversations.filter((c) => isNew(c.firstSeen, p.from));
        out.conversations.push(...fresh);
        for (const d of res.devices) out.devices.set(d.id, d);
        for (const e of res.externals) out.externals.set(e.id, e);
        token = res.nextPageToken;
        if (!token || fresh.length < res.conversations.length) return out;
        if (out.conversations.length >= NEW_CONVERSATION_LIMIT) return { ...out, capped: true };
      }
    },
    enabled: !!p.siteId && !!p.from && (p.enabled ?? true),
    staleTime: 60_000,
    placeholderData: keepPreviousData,
  });
}

export type WhatsNewState =
  | { status: 'loading' }
  | { status: 'unavailable' }
  | { status: 'error'; error: unknown; retry: () => void }
  | {
      status: 'ready';
      data: WhatsNew;
      /** Per severity: the server's unseen counts for "last visit", else counted on the rows. */
      severities: Record<SeverityKey, number>;
      /** The worst changes (warning and above), worst then newest first. */
      top: Change[];
      /** Changes in scope (capped by the server at 10,000). */
      total: number;
      capped: boolean;
      fetching: boolean;
    };

const HOUR = 3600_000;

export function useWhatsNew(since: { spec: SinceSpec; from: Date | null }): WhatsNewState {
  const { siteId } = useSite();
  const zones = useZones(siteId);
  const lastVisit = since.spec === 'lastvisit';
  const counts = useChangeCounts(siteId);
  // A span reads what happened from the cut-off on (the upper bound moves once an hour, so the
  // query key stays stable).
  const fromMs = since.from?.getTime() ?? 0;
  const window =
    !lastVisit && fromMs ? { from: fromMs, to: Math.ceil(Date.now() / HOUR) * HOUR + HOUR } : undefined;
  const page = useChangePage({
    siteId,
    filter: '',
    unseenOnly: lastVisit,
    window,
    pageSize: STRIP_CHANGE_LIMIT,
    enabled: lastVisit || !!window,
  });
  const queries = [zones, counts, page];

  const rows = page.data?.changes;
  const data = useMemo(
    () => (rows && zones.data ? summarizeChanges(rows, zones.data) : undefined),
    [rows, zones.data],
  );
  const top = useMemo(
    () =>
      (rows ?? [])
        .filter((c) => severityMeta(c.severity).rank >= 3)
        .sort((a, b) => b.severity - a.severity || compareIds(b.id, a.id))
        .slice(0, 3),
    [rows],
  );
  const unavailable = queries.find((q) => q.isError && !changeFeedAvailable(q.error));
  if (unavailable) return { status: 'unavailable' };
  const failed = queries.find((q) => q.isError);
  if (failed)
    return {
      status: 'error',
      error: failed.error,
      retry: () => queries.forEach((q) => q.isError && void q.refetch()),
    };
  if (!data || !rows || (lastVisit && !counts.data)) return { status: 'loading' };
  const b = badgeCounts(counts.data);
  const severities: Record<SeverityKey, number> = lastVisit
    ? {
        critical: b.critical,
        warning: b.warning,
        notice: b.notice,
        info: Math.max(0, (counts.data?.unseen ?? 0) - b.total),
      }
    : severityCounts(rows);
  const total = page.data?.total ?? rows.length;
  return {
    status: 'ready',
    data,
    severities,
    top,
    total: lastVisit ? Math.max(total, counts.data?.unseen ?? 0) : total,
    capped: total > rows.length,
    fetching: queries.some((q) => q.isFetching),
  };
}
