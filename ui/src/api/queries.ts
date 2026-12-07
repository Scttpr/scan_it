/** TanStack Query hooks over the Connect clients. Filters are passed to the server verbatim. */
import { Code, ConnectError } from '@connectrpc/connect';
import {
  keepPreviousData,
  MutationCache,
  QueryCache,
  QueryClient,
  useInfiniteQuery,
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';

import type { CollectorMode, Job } from '@/gen/scanit/v1/collector_pb';
import type { MaintenanceWindow, WindowRequirement } from '@/gen/scanit/v1/maintenance_pb';
import type { Identifier } from '@/gen/scanit/v1/model_pb';
import type {
  Conversation,
  DeviceSummary,
  ExternalEndpoint,
  GetGraphResponse,
  GetGraphSummaryResponse,
  Zone,
} from '@/gen/scanit/v1/query_pb';
import { GraphLayer } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import type { TimeWindow } from '@/lib/time';

import type { User } from './backend';
import { useApi } from './context';

const NO_RETRY = new Set([
  Code.InvalidArgument,
  Code.Unauthenticated,
  Code.PermissionDenied,
  Code.NotFound,
  Code.FailedPrecondition,
  Code.Unimplemented,
]);

export function isCode(error: unknown, code: Code): boolean {
  return error instanceof ConnectError && error.code === code;
}

export function createQueryClient(): QueryClient {
  // Session expired: drop every cached response (the next person to sign in on this browser
  // must not see them), then re-check /auth/me, which shows the login page. The URL is kept, so
  // signing in again returns to the same view. Reads and writes alike.
  const onError = (error: unknown) => {
    if (isCode(error, Code.Unauthenticated)) {
      forgetSession(client);
      void client.invalidateQueries({ queryKey: ['me'] });
    }
  };
  // Something was not found (a device purged or merged meanwhile, say): the device panels
  // open elsewhere ask again rather than show it until a reload. Device reads themselves
  // are left out, so a missing device does not loop.
  const gone = (error: unknown) => {
    if (isCode(error, Code.NotFound)) void client.invalidateQueries({ queryKey: ['device'] });
  };
  const client: QueryClient = new QueryClient({
    queryCache: new QueryCache({
      onError: (error, query) => {
        onError(error);
        if (query.queryKey[0] !== 'device') gone(error);
      },
    }),
    mutationCache: new MutationCache({
      onError: (error) => {
        onError(error);
        gone(error);
      },
    }),
    defaultOptions: {
      queries: {
        staleTime: 30_000,
        refetchOnWindowFocus: false,
        retry: (count, error) => !(error instanceof ConnectError && NO_RETRY.has(error.code)) && count < 2,
      },
    },
  });
  return client;
}

/** Drops every cached response except `me` itself (F-45). */
export function forgetSession(client: QueryClient) {
  client.removeQueries({ predicate: (q) => q.queryKey[0] !== 'me' });
}

const identityOf = (u: User | null | undefined) => (u ? `${u.subject}|${u.role}` : '');

export function useMe() {
  const { backend } = useApi();
  const qc = useQueryClient();
  return useQuery({
    queryKey: ['me'],
    queryFn: async () => {
      const next = await backend.auth.me();
      // Nothing fetched under one identity or role may be shown under another (sign-out, expired
      // session, another account signed in from another tab). The cache is emptied here, before
      // the new identity is published, so the next user's pages never mount on the old data.
      // The first answer of the tab has nothing to forget (and removing would cancel first fetches).
      const prev = qc.getQueryData<User | null>(['me']);
      if (prev !== undefined && identityOf(prev) !== identityOf(next)) forgetSession(qc);
      return next;
    },
    staleTime: 60_000,
    retry: 1,
  });
}

export function useSites() {
  const { query } = useApi();
  return useQuery({
    queryKey: ['sites'],
    queryFn: async () => (await query.listSites({})).sites,
    staleTime: 5 * 60_000,
  });
}

export function useZones(siteId: string | undefined) {
  const { query } = useApi();
  return useQuery({
    queryKey: ['zones', siteId],
    queryFn: async () => (await query.listZones({ siteId: siteId! })).zones,
    enabled: !!siteId,
    staleTime: 60_000,
  });
}

export type LayerKey = 'p' | 'i' | 'e';
export const LAYER_ENUM: Record<LayerKey, GraphLayer> = {
  p: GraphLayer.PHYSICAL,
  i: GraphLayer.INTERNAL_FLOWS,
  e: GraphLayer.EXTERNAL_FLOWS,
};
/** Filtered maps that GetGraphSummary cannot answer (device terms) are drawn from GetGraph up to this size. */
export const MAX_GRAPH_NODES = 5_000;

export interface GraphParams {
  siteId: string | undefined;
  filter: string;
  layers: readonly LayerKey[];
  window: TimeWindow;
  enabled?: boolean;
}

export function useGraph(p: GraphParams) {
  const { query } = useApi();
  return useQuery<GetGraphResponse>({
    queryKey: ['graph', p.siteId, p.filter, [...p.layers].sort().join(''), p.window.from, p.window.to],
    queryFn: async ({ signal }) => {
      const res = await query.getGraph(
        {
          siteId: p.siteId!,
          filter: p.filter,
          layers: p.layers.map((l) => LAYER_ENUM[l]),
          window: { from: msToTs(p.window.from), to: msToTs(p.window.to) },
          maxNodes: MAX_GRAPH_NODES,
        },
        { signal },
      );
      return res;
    },
    enabled: !!p.siteId && p.layers.length > 0 && (p.enabled ?? true),
    placeholderData: keepPreviousData,
  });
}

/** Rows asked of GetGraphSummary: zone pairs plus zone-to-organisation pairs of a large site. */
export const SUMMARY_MAX_ROWS = 5000;

/** The overview: grouped in the database, cost independent of the number of devices. */
export function useGraphSummary(p: {
  siteId: string | undefined;
  filter: string;
  window: TimeWindow;
  enabled?: boolean;
}) {
  const { query } = useApi();
  return useQuery<GetGraphSummaryResponse>({
    queryKey: ['graph-summary', p.siteId, p.filter, p.window.from, p.window.to],
    queryFn: ({ signal }) =>
      query.getGraphSummary(
        {
          siteId: p.siteId!,
          filter: p.filter,
          window: { from: msToTs(p.window.from), to: msToTs(p.window.to) },
          maxRows: SUMMARY_MAX_ROWS,
        },
        { signal },
      ),
    enabled: !!p.siteId && (p.enabled ?? true),
    placeholderData: keepPreviousData,
  });
}

/** Nodes asked for one zone (or one other piece of detail) of the map. */
export const PART_MAX_NODES = 10_000;

export interface GraphPartSpec {
  /** Stable id, e.g. `z:<zone id>` or `d:<device id>`. */
  id: string;
  filter: string;
  zoneId?: string;
}

/** Detail merged into the overview: each expanded zone, the selection, the focus. Cached per filter. */
export function useGraphParts(p: {
  siteId: string | undefined;
  layers: readonly LayerKey[];
  window: TimeWindow;
  parts: readonly GraphPartSpec[];
}) {
  const { query } = useApi();
  const layerKey = [...p.layers].sort().join('');
  return useQueries({
    queries: p.parts.map((part) => ({
      queryKey: ['graph', p.siteId, part.filter, layerKey, p.window.from, p.window.to, PART_MAX_NODES],
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        query.getGraph(
          {
            siteId: p.siteId!,
            filter: part.filter,
            layers: p.layers.map((l) => LAYER_ENUM[l]),
            window: { from: msToTs(p.window.from), to: msToTs(p.window.to) },
            maxNodes: PART_MAX_NODES,
          },
          { signal },
        ),
      enabled: !!p.siteId && p.layers.length > 0,
      staleTime: 60_000,
    })),
  });
}
export const DEVICE_PAGE_SIZE = 200;

export function useDevicesInfinite(p: { siteId: string | undefined; filter: string; orderBy: string }) {
  const { query } = useApi();
  return useInfiniteQuery({
    queryKey: ['devices', p.siteId, p.filter, p.orderBy],
    queryFn: ({ pageParam, signal }) =>
      query.listDevices(
        {
          siteId: p.siteId!,
          filter: p.filter,
          orderBy: p.orderBy,
          pageSize: DEVICE_PAGE_SIZE,
          pageToken: pageParam,
        },
        { signal },
      ),
    initialPageParam: '',
    getNextPageParam: (last) => last.nextPageToken || undefined,
    enabled: !!p.siteId,
    placeholderData: keepPreviousData,
  });
}

/** Fetches every page of the current result, for export. Bounded so a huge site cannot exhaust memory. */
export function useFetchAllDevices() {
  const { query } = useApi();
  return async (
    p: { siteId: string; filter: string; orderBy: string },
    limit = 100_000,
  ): Promise<DeviceSummary[]> => {
    const out: DeviceSummary[] = [];
    let token = '';
    do {
      const res = await query.listDevices({
        siteId: p.siteId,
        filter: p.filter,
        orderBy: p.orderBy,
        pageSize: 1000,
        pageToken: token,
      });
      out.push(...res.devices);
      token = res.nextPageToken;
    } while (token && out.length < limit);
    return out;
  };
}

export const CONVERSATION_PAGE_SIZE = 200;

export interface ConversationParams {
  siteId: string | undefined;
  filter: string;
  window: TimeWindow;
  /** Server-side order, e.g. "bytes desc". */
  orderBy: string;
}

/** Paged, server-sorted conversations for the Flows table. */
export function useConversationsInfinite(p: ConversationParams) {
  const { query } = useApi();
  return useInfiniteQuery({
    queryKey: ['conversations', p.siteId, p.filter, p.orderBy, p.window.from, p.window.to],
    queryFn: ({ pageParam, signal }) =>
      query.listConversations(
        {
          siteId: p.siteId!,
          filter: p.filter,
          orderBy: p.orderBy,
          pageSize: CONVERSATION_PAGE_SIZE,
          pageToken: pageParam,
          window: { from: msToTs(p.window.from), to: msToTs(p.window.to) },
        },
        { signal },
      ),
    initialPageParam: '',
    getNextPageParam: (last) => last.nextPageToken || undefined,
    enabled: !!p.siteId,
    placeholderData: keepPreviousData,
  });
}

export interface ConversationSet {
  conversations: Conversation[];
  devices: Map<string, DeviceSummary>;
  externals: Map<string, ExternalEndpoint>;
  total: number;
  /** True when the server holds more than was fetched. */
  capped: boolean;
}

/** Walks every page of ListConversations, up to `limit` rows. */
export function useFetchAllConversations() {
  const { query } = useApi();
  return async (
    p: Omit<ConversationParams, 'siteId'> & { siteId: string },
    limit: number,
    signal?: AbortSignal,
  ): Promise<ConversationSet> => {
    const out: ConversationSet = {
      conversations: [],
      devices: new Map(),
      externals: new Map(),
      total: 0,
      capped: false,
    };
    let token = '';
    do {
      const res = await query.listConversations(
        {
          siteId: p.siteId,
          filter: p.filter,
          orderBy: p.orderBy,
          pageSize: 1000,
          pageToken: token,
          window: { from: msToTs(p.window.from), to: msToTs(p.window.to) },
        },
        { signal },
      );
      out.conversations.push(...res.conversations);
      for (const d of res.devices) out.devices.set(d.id, d);
      for (const e of res.externals) out.externals.set(e.id, e);
      out.total = res.total;
      token = res.nextPageToken;
    } while (token && out.conversations.length < limit);
    out.capped = token !== '';
    return out;
  };
}

/** Every conversation matching a filter (bounded): for views that aggregate client-side. */
export function useAllConversations(p: ConversationParams & { limit: number; enabled?: boolean }) {
  const fetchAll = useFetchAllConversations();
  return useQuery({
    queryKey: ['conversations-all', p.siteId, p.filter, p.orderBy, p.window.from, p.window.to, p.limit],
    queryFn: ({ signal }) => fetchAll({ ...p, siteId: p.siteId! }, p.limit, signal),
    enabled: !!p.siteId && (p.enabled ?? true),
    placeholderData: keepPreviousData,
  });
}

export function useDevice(id: string | undefined) {
  const { query } = useApi();
  return useQuery({
    queryKey: ['device', id],
    queryFn: async ({ signal }) => (await query.getDevice({ id: id! }, { signal })).device ?? null,
    enabled: !!id,
    // Back to the tab: a device merged or purged meanwhile must not stay on screen.
    refetchOnWindowFocus: 'always',
  });
}

export function useConversation(id: string | undefined, window: TimeWindow) {
  const { query } = useApi();
  return useQuery({
    queryKey: ['conversation', id, window.from, window.to],
    queryFn: ({ signal }) =>
      query.getConversation(
        { id: id!, window: { from: msToTs(window.from), to: msToTs(window.to) }, bucketSeconds: 0 },
        { signal },
      ),
    enabled: !!id,
  });
}

export function useSearch(siteId: string | undefined, text: string) {
  const { query } = useApi();
  const q = text.trim();
  return useQuery({
    queryKey: ['search', siteId, q],
    queryFn: async ({ signal }) =>
      (await query.search({ siteId: siteId!, query: q, limit: 20 }, { signal })).hits,
    enabled: !!siteId && q.length >= 2,
    placeholderData: keepPreviousData,
    staleTime: 10_000,
  });
}

// ------------------------------------------------------------------------------ review queue

export function useMergeCandidates(siteId: string | undefined, enabled = true) {
  const { admin } = useApi();
  return useQuery({
    queryKey: ['merge-candidates', siteId],
    queryFn: () => admin.listMergeCandidates({ siteId: siteId!, pageSize: 200, pageToken: '' }),
    enabled: !!siteId && enabled,
    refetchInterval: 60_000,
  });
}

export function useIdentityMutations() {
  const { admin } = useApi();
  const qc = useQueryClient();
  const refresh = () =>
    Promise.all(
      [
        'merge-candidates',
        'devices',
        'device',
        'graph',
        'graph-summary',
        'conversations',
        'conversations-all',
      ].map((k) => qc.invalidateQueries({ queryKey: [k] })),
    );
  return {
    merge: useMutation({
      mutationFn: (p: { keepId: string; mergeId: string; reason: string }) => admin.mergeDevices(p),
      onSuccess: refresh,
    }),
    dismiss: useMutation({
      mutationFn: (p: { id: string; reason: string }) => admin.dismissMergeCandidate(p),
      onSuccess: refresh,
    }),
    split: useMutation({
      mutationFn: (p: { deviceId: string; identifiers: Identifier[]; reason: string }) =>
        admin.splitDevice(p),
      onSuccess: refresh,
    }),
    undoMerge: useMutation({
      mutationFn: (p: { decisionId?: string; deviceId?: string; reason: string }) =>
        admin.undoMerge({ decisionId: p.decisionId ?? '', deviceId: p.deviceId ?? '', reason: p.reason }),

      onSuccess: refresh,
    }),
    resolveSighting: useMutation({
      mutationFn: (p: { id: string; apply: boolean; reason: string }) => admin.resolveQuarantinedSighting(p),
      onSuccess: () => Promise.all([refresh(), qc.invalidateQueries({ queryKey: ['quarantine'] })]),
    }),
  };
}

export function useQuarantine(siteId: string | undefined, enabled = true) {
  const { admin } = useApi();
  return useQuery({
    queryKey: ['quarantine', siteId],
    queryFn: () => admin.listQuarantinedSightings({ siteId: siteId!, pageSize: 200, pageToken: '' }),
    enabled: !!siteId && enabled,
    refetchInterval: 60_000,
  });
}

// ------------------------------------------------------------------------------ admin

export function useCollectors(siteId: string | undefined, enabled = true) {
  const { admin } = useApi();
  return useQuery({
    queryKey: ['collectors', siteId],
    queryFn: async () => (await admin.listCollectors({ siteId: siteId! })).collectors,
    enabled: !!siteId && enabled,
    refetchInterval: 30_000,
  });
}

// The jobs of the collectors of one site.
export function useJobs(siteId: string | undefined, enabled = true) {
  const { admin } = useApi();
  return useQuery({
    queryKey: ['jobs', siteId],
    queryFn: async () =>
      (await admin.listJobs({ collectorId: '', siteId: siteId!, pageSize: 200, pageToken: '' })).jobs,
    enabled: !!siteId && enabled,
    refetchInterval: 15_000,
  });
}

export function useAdminMutations() {
  const { admin } = useApi();
  const qc = useQueryClient();
  return {
    createSite: useMutation({
      mutationFn: (name: string) => admin.createSite({ name }),
      onSuccess: () => qc.invalidateQueries({ queryKey: ['sites'] }),
    }),
    upsertZone: useMutation({
      mutationFn: (zone: Zone) => admin.upsertZone({ zone }),
      onSuccess: () =>
        Promise.all([
          qc.invalidateQueries({ queryKey: ['zones'] }),
          qc.invalidateQueries({ queryKey: ['graph'] }),
        ]),
    }),
    createToken: useMutation({
      mutationFn: (p: { siteId: string; zoneId: string; ttlSeconds: number; modes: CollectorMode[] }) =>
        admin.createEnrolmentToken(p),
    }),
    revokeCollector: useMutation({
      mutationFn: (id: string) => admin.revokeCollector({ id }),
      onSuccess: () => qc.invalidateQueries({ queryKey: ['collectors'] }),
    }),
    createJob: useMutation({
      mutationFn: (p: { collectorId: string; job: Job }) => admin.createJob(p),
      onSuccess: () => qc.invalidateQueries({ queryKey: ['jobs'] }),
    }),
  };
}

// ------------------------------------------------------------------------------ maintenance windows

/** Windows of a site and each zone's state (requirement, open now, next). Viewer. */
export function useMaintenance(siteId: string | undefined, enabled = true) {
  const { maintenance } = useApi();
  return useQuery({
    queryKey: ['maintenance', siteId],
    queryFn: () => maintenance.listMaintenanceWindows({ siteId: siteId! }),
    enabled: !!siteId && enabled,
    // "Open now" changes with the clock.
    refetchInterval: 60_000,
  });
}

export function useMaintenanceMutations() {
  const { maintenance } = useApi();
  const qc = useQueryClient();
  const refresh = () => qc.invalidateQueries({ queryKey: ['maintenance'] });
  return {
    upsert: useMutation({
      mutationFn: (window: MaintenanceWindow) => maintenance.upsertMaintenanceWindow({ window }),
      onSuccess: refresh,
    }),
    remove: useMutation({
      mutationFn: (id: string) => maintenance.deleteMaintenanceWindow({ id }),
      onSuccess: refresh,
    }),
    setRequirement: useMutation({
      mutationFn: (p: { zoneId: string; requirement: WindowRequirement }) =>
        maintenance.setZoneWindowRequirement(p),
      onSuccess: refresh,
    }),
  };
}
