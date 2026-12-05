/**
 * Data for the home page: the cheapest calls that answer each question, shared with the
 * pages the answers link to through the react-query cache.
 *
 *   - GetGraphSummary (zone rows + unfolded third-party conversations, the map overview's call):
 *     OT <-> internet, the zone model, third-party reach, device kinds;
 *   - ListZones + ListCollectors: unmonitored zones;
 *   - ListDevices `provisional:true` with one row: the weakly identified count;
 *   - merge candidates + quarantine (the rail badge's calls): the review queue;
 *   - the physical layer of GetGraph (the device panel's blast-radius call): single points of
 *     failure — skipped on very large sites.
 */
import { Code } from '@connectrpc/connect';
import { useQuery } from '@tanstack/react-query';
import { useMemo } from 'react';

import { useApi } from '@/api/context';
import type { User } from '@/api/backend';
import {
  isCode,
  useCollectors,
  useGraph,
  useGraphSummary,
  useMergeCandidates,
  useQuarantine,
  useZones,
} from '@/api/queries';
import { buildMatrix } from '@/components/flows/matrix';
import { buildAccessPaths } from '@/lib/remoteAccess';
import { useSite } from '@/lib/site';
import { useTimeWindow } from '@/lib/url';

import type {
  Answer,
  InventoryAnswer,
  MonitoringAnswer,
  OtInternetAnswer,
  RemoteAnswer,
  ReviewAnswer,
  SpofAnswer,
  ZoneModelAnswer,
} from './answers';
import {
  inventory,
  monitoring,
  otInternet,
  remoteReach,
  reviewQueue,
  singlePoints,
  zoneModel,
} from './answers';

/** Above this many devices the cabling of the whole site is not read for a card. */
export const SPOF_MAX_DEVICES = 5_000;

export type CardState<A extends Answer = Answer> =
  | { status: 'loading' }
  | { status: 'hidden' }
  | { status: 'error'; error: unknown; retry: () => void }
  | { status: 'skipped'; reason: string }
  | { status: 'ready'; answer: A; note?: string };

interface QueryLike {
  isLoading: boolean;
  isError: boolean;
  error: unknown;
  refetch: () => unknown;
}

function stateOf<A extends Answer>(
  q: readonly QueryLike[],
  make: () => A | undefined,
  note?: string,
): CardState<A> {
  const failed = q.find((x) => x.isError);
  if (failed) {
    if (isCode(failed.error, Code.PermissionDenied)) return { status: 'hidden' };
    return {
      status: 'error',
      error: failed.error,
      retry: () => q.forEach((x) => x.isError && void x.refetch()),
    };
  }
  if (q.some((x) => x.isLoading)) return { status: 'loading' };
  const answer = make();
  return answer ? { status: 'ready', answer, note } : { status: 'loading' };
}

export interface HomeAnswers {
  otInternet: CardState<OtInternetAnswer>;
  remote: CardState<RemoteAnswer>;
  zoneModel: CardState<ZoneModelAnswer>;
  monitoring: CardState<MonitoringAnswer>;
  inventory: CardState<InventoryAnswer>;
  spof: CardState<SpofAnswer>;
  review: CardState<ReviewAnswer>;
}

export function useHomeAnswers(user: Pick<User, 'role'>): HomeAnswers {
  const { siteId } = useSite();
  const { query } = useApi();
  const window = useTimeWindow();
  const canReview = user.role !== 'viewer';

  const summary = useGraphSummary({ siteId, filter: '', window });
  const zones = useZones(siteId);
  const collectors = useCollectors(siteId);
  const merges = useMergeCandidates(siteId, canReview);
  const quarantine = useQuarantine(siteId, canReview);
  const weak = useQuery({
    queryKey: ['home-weak', siteId],
    queryFn: ({ signal }) =>
      query.listDevices(
        { siteId: siteId!, filter: 'provisional:true', pageSize: 1, pageToken: '', orderBy: '' },
        { signal },
      ),
    enabled: !!siteId,
    staleTime: 60_000,
  });
  const siteDevices = (zones.data ?? []).reduce((s, z) => s + z.deviceCount, 0);
  const cablingOk = zones.isSuccess && siteDevices <= SPOF_MAX_DEVICES;
  // Same key as the device panel's blast radius: opening a switch afterwards is instant.
  const cabling = useGraph({ siteId, filter: '', layers: ['p'], window, enabled: cablingOk });

  const data = summary.data;
  const matrix = useMemo(
    () =>
      data &&
      buildMatrix({
        zones: data.zones,
        flows: data.flows,
        thirdParty: data.thirdParty,
        thirdPartyDevices: data.thirdPartyDevices,
      }),
    [data],
  );
  const paths = useMemo(
    () =>
      data &&
      buildAccessPaths(
        data.thirdParty,
        new Map(data.thirdPartyDevices.map((d) => [d.id, d])),
        new Map(data.thirdPartyExternals.map((e) => [e.id, e])),
        new Map(data.zones.map((z) => [z.id, z])),
      ),
    [data],
  );
  const spof = useMemo(
    () => cabling.data && singlePoints(cabling.data.devices, cabling.data.links),
    [cabling.data],
  );
  const truncated = data?.truncated ? 'Only the largest zone pairs were read.' : undefined;

  return {
    otInternet: stateOf([summary], () => matrix && otInternet(matrix), truncated),
    zoneModel: stateOf([summary], () => matrix && zoneModel(matrix), truncated),
    remote: stateOf([summary], () => paths && remoteReach(paths)),
    monitoring: stateOf(
      [zones, collectors],
      () => zones.data && monitoring(zones.data, collectors.data ?? []),
    ),
    inventory: stateOf(
      [zones, weak],
      () => zones.data && inventory(zones.data, weak.data?.total, data?.zoneKinds),
    ),
    spof:
      zones.isSuccess && !cablingOk
        ? {
            status: 'skipped',
            reason: `This site has ${siteDevices.toLocaleString('en')} devices: open a switch on the map to see its blast radius.`,
          }
        : stateOf(
            [zones, cabling],
            () => spof,
            cabling.data?.truncated
              ? 'The site is larger than the cabling read: counts may be low.'
              : undefined,
          ),
    review: canReview
      ? stateOf([merges, quarantine], () =>
          merges.data && quarantine.data ? reviewQueue(merges.data.total, quarantine.data.total) : undefined,
        )
      : { status: 'hidden' },
  };
}
