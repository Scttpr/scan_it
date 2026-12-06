import { Code } from '@connectrpc/connect';
import { useMemo } from 'react';

import { isCode, useDevicesInfinite, useFetchAllDevices, useZones } from '@/api/queries';
import { deviceKindLabel, deviceKindSlug, sourceLabel, sourceSlug } from '@/api/labels';
import { DEVICE_COMPACT, DEVICE_PRESETS, deviceColumns, WEAK_ID_HINT } from '@/components/columns';
import type { Sort } from '@/components/DataTable';
import { DataTable } from '@/components/DataTable';
import { DetailHost } from '@/components/DetailHost';
import { useNewDevices } from '@/components/home/useWhatsNew';
import { NewSinceChip, NothingNew } from '@/components/NewSinceChip';
import type { FacetDef } from '@/components/QueryBar';
import { ExampleQueries, QueryBar } from '@/components/QueryBar';
import { EmptyState, ErrorState, errorMessage, LoadingState } from '@/components/ui';
import { countValues } from '@/lib/filter/facets';
import { useNewOnly, useSince } from '@/lib/since';
import { useSite } from '@/lib/site';
import { useGlobalSearch, useUrlState } from '@/lib/url';
import { buildVocabulary } from '@/lib/vocab';
import { useNavigate } from 'react-router';

export function parseSort(raw: string | null, fallback: Sort | null): Sort | null {
  // 'none' came from older links: an unordered list is never what anyone wants.
  if (!raw || raw === 'none') return fallback;
  const desc = raw.startsWith('-');
  return { id: desc ? raw.slice(1) : raw, desc };
}
/** A cleared sort (third click on a header) encodes to nothing: back to the page's default. */
export const encodeSort = (s: Sort | null): string => (s ? `${s.desc ? '-' : ''}${s.id}` : '');

/** Recently active devices first: named, live equipment rather than stale address-only rows. */
const DEFAULT_SORT: Sort = { id: 'last_seen', desc: true };
/** With "New since…": the newest first. */
const NEW_SORT: Sort = { id: 'first_seen', desc: true };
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
  const since = useSince();
  const [onlyNew, setOnlyNew] = useNewOnly();
  const defaultSort = onlyNew ? NEW_SORT : DEFAULT_SORT;
  const sort = parseSort(params.get('sort'), defaultSort);
  const orderBy = sort ? `${DEVICE_ORDER[sort.id] ?? sort.id}${sort.desc ? ' desc' : ''}` : '';
  const zones = useZones(siteId);
  const paged = useDevicesInfinite({ siteId: onlyNew ? undefined : siteId, filter: q, orderBy });
  // Devices first seen after the cut-off, complete (newest first, stopped at the cut-off):
  // counted for the chip, listed when the chip is on.
  const fresh = useNewDevices({ siteId, filter: q, from: since.from });
  const devices = onlyNew ? fresh : paged;
  const fetchAll = useFetchAllDevices();
  const pagedRows = useMemo(() => paged.data?.pages.flatMap((p) => p.devices) ?? [], [paged.data]);
  const rows = useMemo(
    () => (onlyNew ? (fresh.data?.devices ?? []) : pagedRows),
    [onlyNew, fresh.data, pagedRows],
  );
  const total = onlyNew ? undefined : paged.data?.pages[0]?.total;
  const columns = useMemo(() => deviceColumns(zones.data ?? [], since.from), [zones.data, since.from]);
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
  const newChip = (
    <NewSinceChip
      since={since}
      on={onlyNew}
      onToggle={setOnlyNew}
      count={fresh.data?.devices.length}
      capped={fresh.data?.capped}
    />
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <h1 className="sr-only">Devices</h1>
      <QueryBar
        value={q}
        onSubmit={(v) => patch({ q: v || null })}
        vocabulary={vocabulary}
        error={filterError}
        busy={devices.isFetching && !paged.isFetchingNextPage}
        placeholder="Filter devices: zone:ot kind:plc vendor:siemens …  (or pick below)"
        facets={facets}
        facetNote={
          partial ? `Counts cover the ${rows.length.toLocaleString()} devices loaded so far` : undefined
        }
        preferKeys={PREFER_KEYS}
        facetLead={newChip}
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
            // Scrolls on its own: the examples are taller than a phone screen.
            <div className="min-h-0 flex-1 overflow-auto">
              <EmptyState title="The filter is not valid">
                Fix the filter above, or start from an example.
                <ExampleQueries onPick={(v) => patch({ q: v })} />
              </EmptyState>
            </div>
          ) : rows.length === 0 && onlyNew ? (
            <NothingNew
              what="device"
              label={since.label}
              filtered={!!q}
              onShowAll={() => setOnlyNew(false)}
            />
          ) : rows.length === 0 ? (
            <div className="min-h-0 flex-1 overflow-auto">
              <EmptyState title={q ? 'No device matches this filter' : 'No devices yet'}>
                {q
                  ? 'Try a wider filter. Examples:'
                  : 'Devices appear here once a collector reports observations.'}
                {q && <ExampleQueries onPick={(v) => patch({ q: v })} />}
              </EmptyState>
            </div>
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
                    sort: s && s.id === defaultSort.id && s.desc === defaultSort.desc ? null : encodeSort(s),
                  },
                  { replace: true },
                )
              }
              manualSort={!onlyNew}
              storageKey="devices"
              presets={DEVICE_PRESETS}
              compactColumns={DEVICE_COMPACT}
              compact={!!sel}
              exportName="devices"
              total={total}
              selectedKey={sel.startsWith('d:') ? sel.slice(2) : undefined}
              onRowClick={(d) => patch({ sel: `d:${d.id}`, tab: null })}
              onEndReached={() => {
                if (!onlyNew && paged.hasNextPage && !paged.isFetchingNextPage) void paged.fetchNextPage();
              }}
              loadingMore={!onlyNew && paged.isFetchingNextPage}
              fetchAll={siteId && !onlyNew ? () => fetchAll({ siteId, filter: q, orderBy }) : undefined}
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
