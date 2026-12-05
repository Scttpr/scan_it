import { Code } from '@connectrpc/connect';
import { useMemo } from 'react';

import { isCode, useDevicesInfinite, useFetchAllDevices, useZones } from '@/api/queries';
import { deviceKindLabel, deviceKindSlug, sourceLabel, sourceSlug } from '@/api/labels';
import { DEVICE_COMPACT, DEVICE_PRESETS, deviceColumns, WEAK_ID_HINT } from '@/components/columns';
import type { Sort } from '@/components/DataTable';
import { DataTable } from '@/components/DataTable';
import { DetailHost } from '@/components/DetailHost';
import type { FacetDef } from '@/components/QueryBar';
import { ExampleQueries, QueryBar } from '@/components/QueryBar';
import { EmptyState, ErrorState, errorMessage, LoadingState } from '@/components/ui';
import { countValues } from '@/lib/filter/facets';
import { useSite } from '@/lib/site';
import { useGlobalSearch, useUrlState } from '@/lib/url';
import { buildVocabulary } from '@/lib/vocab';
import { useNavigate } from 'react-router';

export function parseSort(raw: string | null, fallback: Sort | null): Sort | null {
  if (raw === 'none') return null;
  if (!raw) return fallback;
  const desc = raw.startsWith('-');
  return { id: desc ? raw.slice(1) : raw, desc };
}
export const encodeSort = (s: Sort | null): string => (s ? `${s.desc ? '-' : ''}${s.id}` : 'none');

/** Recently active devices first: named, live equipment rather than stale address-only rows. */
const DEFAULT_SORT: Sort = { id: 'last_seen', desc: true };
/** Column id -> ListDevices order_by field, where they differ. */
const DEVICE_ORDER: Record<string, string> = { status: 'provisional' };
const PREFER_KEYS = [
  'zone',
  'kind',
  'vendor',
  'name',
  'ip',
  'provisional',
  'seen',
  'source',
  'model',
  'speaks',
];

export function DevicesPage() {
  const { siteId } = useSite();
  const { params, patch } = useUrlState();
  const navigate = useNavigate();
  const global = useGlobalSearch();
  const q = params.get('q') ?? '';
  const sort = parseSort(params.get('sort'), DEFAULT_SORT);
  const orderBy = sort ? `${DEVICE_ORDER[sort.id] ?? sort.id}${sort.desc ? ' desc' : ''}` : '';
  const zones = useZones(siteId);
  const devices = useDevicesInfinite({ siteId, filter: q, orderBy });
  const fetchAll = useFetchAllDevices();
  const rows = useMemo(() => devices.data?.pages.flatMap((p) => p.devices) ?? [], [devices.data]);
  const total = devices.data?.pages[0]?.total;
  const columns = useMemo(() => deviceColumns(zones.data ?? []), [zones.data]);
  const vocabulary = useMemo(() => buildVocabulary({ zones: zones.data, devices: rows }), [zones.data, rows]);
  const filterError =
    devices.isError &&
    (isCode(devices.error, Code.InvalidArgument) || isCode(devices.error, Code.PermissionDenied))
      ? errorMessage(devices.error)
      : undefined;
  const sel = params.get('sel') ?? '';
  const facets = useMemo<FacetDef[]>(() => {
    const zoneName = new Map((zones.data ?? []).map((z) => [z.id, z.name]));
    return [
      { key: 'zone', label: 'Zone', hint: 'Zone', options: countValues(rows, (d) => zoneName.get(d.zoneId)) },
      {
        key: 'kind',
        label: 'Kind',
        hint: 'Device kind',
        options: countValues(
          rows,
          (d) => deviceKindSlug(d.kind),
          (v) => deviceKindLabel(rows.find((d) => deviceKindSlug(d.kind) === v)!.kind),
        ),
      },
      { key: 'vendor', label: 'Vendor', hint: 'Manufacturer', options: countValues(rows, (d) => d.vendor) },
      {
        key: 'source',
        label: 'Seen by',
        hint: 'What observed the device',
        options: countValues(
          rows,
          (d) => d.sources.map(sourceSlug),
          (v) => {
            const src = rows.flatMap((d) => d.sources).find((x) => sourceSlug(x) === v);
            return src === undefined ? v : sourceLabel(src);
          },
        ),
      },
      {
        key: 'provisional',
        label: 'Weakly identified',
        toggle: 'true',
        hint: WEAK_ID_HINT,
        options: countValues(rows, (d) => (d.provisional ? 'true' : null)),
      },
    ];
  }, [rows, zones.data]);
  const partial = total !== undefined && total > rows.length;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <h1 className="sr-only">Devices</h1>
      <QueryBar
        value={q}
        onSubmit={(v) => patch({ q: v || null })}
        vocabulary={vocabulary}
        error={filterError}
        busy={devices.isFetching && !devices.isFetchingNextPage}
        placeholder="Filter devices: zone:ot kind:plc vendor:siemens …  (or pick below)"
        facets={facets}
        facetNote={
          partial ? `Counts cover the ${rows.length.toLocaleString()} devices loaded so far` : undefined
        }
        preferKeys={PREFER_KEYS}
      />
      <div className="relative flex min-h-0 flex-1 flex-col">
        <div
          className={
            sel ? 'mr-[min(30rem,92vw)] flex min-h-0 flex-1 flex-col' : 'flex min-h-0 flex-1 flex-col'
          }
        >
          {devices.isLoading ? (
            <LoadingState label="Loading devices…" />
          ) : devices.isError && !filterError ? (
            <ErrorState
              error={devices.error}
              title="Could not load devices"
              onRetry={() => void devices.refetch()}
            />
          ) : filterError && !rows.length ? (
            <EmptyState title="The filter is not valid">
              Fix the filter above, or start from an example.
              <ExampleQueries onPick={(v) => patch({ q: v })} />
            </EmptyState>
          ) : rows.length === 0 ? (
            <EmptyState title={q ? 'No device matches this filter' : 'No devices yet'}>
              {q
                ? 'Try a wider filter. Examples:'
                : 'Devices appear here once a collector reports observations.'}
              {q && <ExampleQueries onPick={(v) => patch({ q: v })} />}
            </EmptyState>
          ) : (
            <DataTable
              label="Devices"
              noun="device"
              rows={rows}
              columns={columns}
              rowKey={(d) => d.id}
              sort={sort}
              onSortChange={(s) =>
                patch(
                  {
                    sort:
                      s && s.id === DEFAULT_SORT.id && s.desc === DEFAULT_SORT.desc ? null : encodeSort(s),
                  },
                  { replace: true },
                )
              }
              manualSort
              storageKey="devices"
              presets={DEVICE_PRESETS}
              compactColumns={DEVICE_COMPACT}
              compact={!!sel}
              exportName="devices"
              total={total}
              selectedKey={sel.startsWith('d:') ? sel.slice(2) : undefined}
              onRowClick={(d) => patch({ sel: `d:${d.id}`, tab: null })}
              onEndReached={() => {
                if (devices.hasNextPage && !devices.isFetchingNextPage) void devices.fetchNextPage();
              }}
              loadingMore={devices.isFetchingNextPage}
              fetchAll={siteId ? () => fetchAll({ siteId, filter: q, orderBy }) : undefined}
            />
          )}
        </div>
        <DetailHost
          map={{
            showOnMap: (id) =>
              navigate(`/map${global}${global ? '&' : '?'}sel=${encodeURIComponent(`d:${id}`)}`),
          }}
        />
      </div>
    </div>
  );
}
