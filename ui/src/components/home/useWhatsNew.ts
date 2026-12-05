/**
 * Data for "What's new": items first seen after a cut-off, read newest first and stopped at
 * the cut-off, so the result is complete without reading the whole site.
 *
 * There is no first-seen filter key on the server (`seen:` is last seen), but ListDevices and
 * ListConversations sort by `first_seen`: paging `first_seen desc` until the first older row
 * gives exactly the new items. Shared with the tables' "New since" filter (same query keys).
 */
import { useQuery } from '@tanstack/react-query';
import { keepPreviousData } from '@tanstack/react-query';
import { useMemo } from 'react';

import { useApi } from '@/api/context';
import { useZones } from '@/api/queries';
import type { Conversation, DeviceSummary, ExternalEndpoint } from '@/gen/scanit/v1/query_pb';
import { msToTs, tsToMs } from '@/lib/format';
import { isNew } from '@/lib/since';
import { useSite } from '@/lib/site';

import type { WhatsNew } from './whatsNew';
import { summarizeNew } from './whatsNew';

/** Upper bounds: beyond them the strip says "at least". */
export const NEW_DEVICE_LIMIT = 5_000;
export const NEW_CONVERSATION_LIMIT = 10_000;
export const KNOWN_EXTERNAL_LIMIT = 20_000;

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

/**
 * External endpoints with a conversation that started before `from` and was still active
 * after it: oldest first, stopped at the cut-off.
 */
export function useKnownExternals(p: { siteId: string | undefined; from: Date | null; enabled?: boolean }) {
  const { query } = useApi();
  const fromMs = p.from?.getTime() ?? 0;
  return useQuery({
    queryKey: ['known-externals', p.siteId, fromMs],
    queryFn: async ({ signal }): Promise<{ ids: Set<string>; capped: boolean }> => {
      const ids = new Set<string>();
      const window = { from: msToTs(fromMs), to: msToTs(Math.max(Date.now(), fromMs + 60_000)) };
      let token = '';
      let rows = 0;
      for (;;) {
        const res = await query.listConversations(
          {
            siteId: p.siteId!,
            filter: 'external:true',
            orderBy: 'first_seen',
            pageSize: 1000,
            pageToken: token,
            window,
          },
          { signal },
        );
        let reached = false;
        for (const c of res.conversations) {
          if ((tsToMs(c.firstSeen) ?? 0) >= fromMs) {
            reached = true;
            break;
          }
          if (c.dstExternalId) ids.add(c.dstExternalId);
        }
        rows += res.conversations.length;
        token = res.nextPageToken;
        if (!token || reached) return { ids, capped: false };
        if (rows >= KNOWN_EXTERNAL_LIMIT) return { ids, capped: true };
      }
    },
    enabled: !!p.siteId && !!p.from && (p.enabled ?? true),
    staleTime: 60_000,
    placeholderData: keepPreviousData,
  });
}

export type WhatsNewState =
  | { status: 'loading' }
  | { status: 'error'; error: unknown; retry: () => void }
  | { status: 'ready'; data: WhatsNew; capped: boolean; fetching: boolean };

export function useWhatsNew(from: Date | null): WhatsNewState {
  const { siteId } = useSite();
  const zones = useZones(siteId);
  const devices = useNewDevices({ siteId, filter: '', from });
  const convs = useNewConversations({ siteId, filter: '', from });
  const hasExternal = !!convs.data?.conversations.some((c) => c.dstExternalId);
  const known = useKnownExternals({ siteId, from, enabled: hasExternal });
  const queries = [zones, devices, convs, ...(hasExternal ? [known] : [])];

  const data = useMemo(
    () =>
      from && zones.data && devices.data && convs.data && (!hasExternal || known.data)
        ? summarizeNew({
            from,
            zones: zones.data,
            devices: devices.data.devices,
            conversations: convs.data.conversations,
            convDevices: convs.data.devices,
            externals: convs.data.externals,
            knownExternals: known.data?.ids ?? new Set(),
          })
        : undefined,
    [from, zones.data, devices.data, convs.data, known.data, hasExternal],
  );
  const failed = queries.find((q) => q.isError);
  if (failed)
    return {
      status: 'error',
      error: failed.error,
      retry: () => queries.forEach((q) => q.isError && void q.refetch()),
    };
  if (!data) return { status: 'loading' };
  return {
    status: 'ready',
    data,
    capped: !!devices.data?.capped || !!convs.data?.capped || !!known.data?.capped,
    fetching: queries.some((q) => q.isFetching),
  };
}
