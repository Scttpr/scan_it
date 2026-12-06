/**
 * Remote access: which third parties can reach what, and what they did.
 *
 * Two views of the same third-party paths (built from `class:third_party` conversations in
 * `lib/remoteAccess.ts`):
 *   - by path: one collapsible line per vendor path (vendor → entry point → hops → devices
 *     reached, W when OT writes were observed), writes first; expand for the detail and the
 *     session timeline; "Show path on map" draws it with the third-party lens;
 *   - by device reached: "who can reach this device?", one row per internal device.
 * The filter is the shared QueryBar, applied in the browser (`filterPaths`).
 */
import { KeyRound, Route, Server } from 'lucide-react';
import { useMemo, useState } from 'react';

import type { User } from '@/api/backend';
import { deviceKindLabel, deviceKindSlug } from '@/api/labels';
import { useAllConversations, useZones } from '@/api/queries';
import { AccessPathRow } from '@/components/assess/AccessPathRow';
import { DeviceAccessTable } from '@/components/assess/DeviceAccessTable';
import { DetailHost } from '@/components/DetailHost';
import { PageBody, PageFrame, Segmented, VerdictTile } from '@/components/page/PageFrame';
import type { FacetDef } from '@/components/QueryBar';
import { QueryBar } from '@/components/QueryBar';
import { EmptyState, ErrorState, LoadingState } from '@/components/ui';
import { countValues } from '@/lib/filter/facets';
import {
  accessByDevice,
  buildAccessPaths,
  filterPaths,
  otDevicesTouched,
  pathFilterError,
} from '@/lib/remoteAccess';
import { useSite } from '@/lib/site';
import { windowLabel } from '@/lib/time';
import { useTimeWindow, useUrlState } from '@/lib/url';

const LIMIT = 5000;
const PREFER_KEYS = ['vendor', 'tool', 'zone', 'kind', 'name', 'account'];

export function RemoteAccessPage({ user }: { user: User }) {
  const { siteId } = useSite();
  const window = useTimeWindow();
  const zones = useZones(siteId);
  const { params, patch } = useUrlState();
  const q = params.get('q') ?? '';
  const view = params.get('view') === 'device' ? 'device' : 'path';
  const [openKeys, setOpenKeys] = useState<ReadonlySet<string>>(new Set());
  const convs = useAllConversations({
    siteId,
    filter: 'class:third_party',
    window,
    orderBy: 'last_seen desc',
    limit: LIMIT,
  });
  const paths = useMemo(() => {
    const d = convs.data;
    if (!d) return [];
    return buildAccessPaths(
      d.conversations,
      d.devices,
      d.externals,
      new Map((zones.data ?? []).map((z) => [z.id, z])),
    );
  }, [convs.data, zones.data]);
  const filterError = useMemo(
    () => (zones.data ? pathFilterError(q, zones.data) : undefined),
    [q, zones.data],
  );
  const shown = useMemo(() => (filterError ? [] : filterPaths(paths, q)), [paths, q, filterError]);
  const devices = useMemo(() => accessByDevice(shown), [shown]);

  const reachedDevs = useMemo(() => paths.flatMap((p) => p.reached), [paths]);
  const facets = useMemo<FacetDef[]>(
    () => [
      {
        key: 'vendor',
        label: 'Vendor',
        hint: 'Third party (organisation of the vendor endpoint)',
        options: countValues(paths, (p) => p.organisation),
      },
      { key: 'tool', label: 'Tool', hint: 'Remote-access tool', options: countValues(paths, (p) => p.tools) },
      {
        key: 'zone',
        label: 'Zone reached',
        hint: 'Zone of an entry point or a device reached',
        options: countValues(paths, (p) =>
          [...p.entries, ...p.reached].map((d) => d.zone?.name ?? '').filter(Boolean),
        ),
      },
      {
        key: 'kind',
        label: 'Kind reached',
        hint: 'Kind of a device on the path',
        options: countValues(
          paths,
          (p) =>
            [...p.entries, ...p.reached].filter((d) => d.device).map((d) => deviceKindSlug(d.device!.kind)),
          (v) => {
            const d = [...paths.flatMap((p) => p.entries), ...reachedDevs].find(
              (x) => x.device && deviceKindSlug(x.device.kind) === v,
            );
            return d?.device ? deviceKindLabel(d.device.kind) : v;
          },
        ),
      },
    ],
    [paths, reachedDevs],
  );
  const vocabulary = useMemo(
    () => ({
      vendor: [...new Set(paths.map((p) => p.organisation))],
      tool: [...new Set(paths.flatMap((p) => p.tools))],
      account: [...new Set(paths.flatMap((p) => p.accounts))],
      zone: (zones.data ?? []).map((z) => z.name),
      name: [
        ...new Set(
          [...paths.flatMap((p) => p.entries), ...reachedDevs]
            .map((d) => d.device?.displayName ?? '')
            .filter(Boolean),
        ),
      ],
    }),
    [paths, reachedDevs, zones.data],
  );

  const vendors = new Set(paths.filter((p) => !p.unattributed).map((p) => p.organisation)).size;
  const reachedOt = otDevicesTouched(paths);
  // Entry points count: the third party reaches them first (as on the "By device reached" view).
  const reachedAll = new Set([...paths.flatMap((p) => p.entries), ...reachedDevs].map((r) => r.id)).size;
  const withWrites = paths.filter((p) => p.writes).length;
  const toggle = (key: string) => {
    const next = new Set(openKeys);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    setOpenKeys(next);
  };
  const ready = !convs.isLoading && !convs.isError && paths.length > 0;

  return (
    <PageFrame
      icon={<KeyRound />}
      title="Remote access"
      question={`Which third parties can reach what inside the site, and what they did — ${windowLabel(window).toLowerCase()}.`}
      actions={
        <Segmented
          label="View"
          value={view}
          onChange={(v) => patch({ view: v === 'path' ? null : v }, { replace: true })}
          options={[
            {
              value: 'path',
              label: (
                <>
                  <Route size={14} aria-hidden /> By vendor path
                </>
              ),
              title: 'What can each third party reach?',
            },
            {
              value: 'device',
              label: (
                <>
                  <Server size={14} aria-hidden /> By device reached
                </>
              ),
              title: 'Who can reach this device?',
            },
          ]}
        />
      }
      filter={
        ready ? (
          <QueryBar
            value={q}
            onSubmit={(v) => patch({ q: v || null })}
            vocabulary={vocabulary}
            error={filterError}
            placeholder="Filter paths: vendor:siemens tool:teamviewer zone:ot-cell-1 kind:plc …  (or pick below)"
            facets={facets}
            preferKeys={PREFER_KEYS}
          />
        ) : undefined
      }
      aside={<DetailHost />}
    >
      <PageBody>
        {convs.isLoading ? (
          <LoadingState label="Loading third-party access…" />
        ) : convs.isError ? (
          <ErrorState
            error={convs.error}
            title="Could not load third-party access"
            onRetry={() => void convs.refetch()}
          />
        ) : paths.length === 0 ? (
          <EmptyState
            title="No third-party access in this time window"
            icon={<KeyRound size={28} strokeWidth={1.5} />}
          >
            No conversation was classified as third-party access (VPN and firewall logs, remote-access tools).
            Widen the time window, or check that VPN and firewall logs are collected.
          </EmptyState>
        ) : (
          <>
            <dl className="grid grid-cols-2 gap-2 sm:grid-cols-5" aria-label="Summary">
              <VerdictTile label="Access paths" value={paths.length} />
              <VerdictTile label="Third parties" value={vendors} />
              <VerdictTile label="Internal devices reached" value={reachedAll} />
              <VerdictTile label="OT devices reached" value={reachedOt} tone={reachedOt ? 'warn' : 'ok'} />
              <VerdictTile
                label="Paths with OT writes"
                value={withWrites}
                tone={withWrites ? 'danger' : 'ok'}
              />
            </dl>
            {convs.data?.capped && (
              <p className="mt-2 text-xs text-warn">
                Only the {LIMIT.toLocaleString()} most recent third-party conversations were read; older paths
                may be missing.
              </p>
            )}
            <p className="mt-4 mb-2 text-xs text-muted" aria-live="polite">
              {view === 'path'
                ? `${shown.length} of ${paths.length} paths · writes to OT first · click a line for the detail`
                : `${devices.length} device${devices.length === 1 ? '' : 's'} reachable by ${shown.length === paths.length ? 'a third party' : 'the paths matching the filter'} · written devices first`}
            </p>
            {filterError ? (
              <EmptyState title="The filter is not valid">
                Fix the filter above, or{' '}
                <button
                  type="button"
                  className="font-medium text-accent hover:underline"
                  onClick={() => patch({ q: null })}
                >
                  clear it
                </button>
                .
              </EmptyState>
            ) : shown.length === 0 ? (
              <EmptyState title="No path matches this filter">
                Clear the filter or pick another vendor.
              </EmptyState>
            ) : view === 'path' ? (
              <ol className="flex flex-col gap-1.5" aria-label="Third-party access paths">
                {shown.map((p) => (
                  <li key={p.key}>
                    <AccessPathRow
                      path={p}
                      user={user}
                      expanded={openKeys.has(p.key) || shown.length === 1}
                      onToggle={() => toggle(p.key)}
                    />
                  </li>
                ))}
              </ol>
            ) : (
              <DeviceAccessTable rows={devices} />
            )}
          </>
        )}
      </PageBody>
    </PageFrame>
  );
}
