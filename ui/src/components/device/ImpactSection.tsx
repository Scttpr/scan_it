/** Blast radius: what breaks if this device fails. */
import { Cable, CheckCircle2, Map as MapIcon, Zap } from 'lucide-react';
import type { ReactNode } from 'react';
import { useState } from 'react';

import { deviceKindLabel } from '@/api/labels';
import { ZoneBadge } from '@/components/bits';
import { LoadingState } from '@/components/ui';
import type { DeviceSummary, Zone } from '@/gen/scanit/v1/query_pb';
import { cn } from '@/lib/cn';
import type { ParamPatch } from '@/lib/url';

import type { Peer } from './dependencies';
import { countBy } from './impact';
import { KindIcon } from './KindIcon';
import { actionClass, MapLink } from './MapLink';

const LIST_SHOWN = 12;

interface Common {
  deviceId: string;
  name: string;
  zones: ReadonlyMap<string, Zone>;
  onOpenDevice: (id: string) => void;
  onMap?: (p: ParamPatch) => void;
}

/** Infrastructure: devices that lose their only cabled path. */
export function InfraImpact({
  cutOff,
  neighbours,
  loading,
  truncated,
  ...c
}: Common & { cutOff: DeviceSummary[]; neighbours: number; loading: boolean; truncated: boolean }) {
  if (loading) return <LoadingState label="Working out the blast radius…" className="py-4" />;
  const n = cutOff.length;
  return (
    <ImpactCard
      count={n}
      tone={n ? 'danger' : 'ok'}
      headline={
        n ? (
          <>
            device{n === 1 ? '' : 's'} lose{n === 1 ? 's' : ''} their only cabled path if <b>{c.name}</b>{' '}
            fails
          </>
        ) : neighbours ? (
          <>No device depends only on {c.name}: every cabled neighbour has another path.</>
        ) : (
          <>No cabling is known for {c.name}, so its blast radius cannot be worked out.</>
        )
      }
      note={
        <>
          From LLDP / CDP and MAC-table cabling: {neighbours} device{neighbours === 1 ? '' : 's'} cabled to
          it. Devices with a redundant path are not counted.
          {truncated && ' The site is larger than the cabling loaded: the count may be low.'}
        </>
      }
      mapLink={
        <MapLink
          params={{
            lens: 'cabling',
            focus: c.deviceId,
            hops: '2',
            dir: null,
            path: null,
            sel: `d:${c.deviceId}`,
          }}
          onMap={c.onMap}
          className={actionClass()}
        >
          <MapIcon size={14} aria-hidden /> Show impact on map
        </MapLink>
      }
    >
      {n > 0 && <DeviceList devices={cutOff} zones={c.zones} onOpen={c.onOpenDevice} />}
    </ImpactCard>
  );
}

/** Endpoint: who depends on it, and whether it hangs on a single cable. */
export function EndpointImpact({
  dependents,
  uplinks,
  onOpenPeer,
  ...c
}: Common & { dependents: Peer[]; uplinks: DeviceSummary[]; onOpenPeer: (p: Peer) => void }) {
  const n = dependents.length;
  const internal = dependents.filter((p) => p.type === 'device');
  const kinds = countBy(internal, (p) => (p.device ? deviceKindLabel(p.device.kind) : 'Unknown'));
  const outside = n - internal.length;
  return (
    <ImpactCard
      count={n}
      tone={n ? 'warn' : 'ok'}
      headline={
        n ? (
          <>
            {n === 1 ? 'peer depends' : 'peers depend'} on <b>{c.name}</b>: they open connections to it and
            lose that service if it fails
          </>
        ) : (
          <>Nothing initiates connections to {c.name} in this time window: no known consumer depends on it.</>
        )
      }
      note={
        uplinks.length === 1 ? (
          <span>
            <Cable size={12} aria-hidden className="mr-1 inline align-[-2px] text-warn" />
            Single cabled path through{' '}
            <button
              type="button"
              className="rounded font-medium text-fg underline decoration-border-strong underline-offset-2"
              onClick={() => c.onOpenDevice(uplinks[0]!.id)}
            >
              {uplinks[0]!.displayName || uplinks[0]!.id}
            </button>
            : if it fails, {c.name} is cut off too.
          </span>
        ) : uplinks.length > 1 ? (
          <>Cabled to {uplinks.length} devices: no single cable to lose.</>
        ) : undefined
      }
      mapLink={
        <MapLink
          params={{ focus: c.deviceId, dir: 'in', hops: '3', path: null, lens: null, sel: `d:${c.deviceId}` }}
          onMap={c.onMap}
          className={actionClass()}
        >
          <MapIcon size={14} aria-hidden /> Show impact on map
        </MapLink>
      }
    >
      {n > 0 && (
        <div className="flex flex-col gap-1.5">
          <ul className="flex flex-wrap gap-1" aria-label="Dependents by kind">
            {kinds.map(([k, v]) => (
              <li key={k} className="rounded bg-surface-3 px-1.5 text-xs">
                <b className="tabular-nums">{v}</b> {k}
              </li>
            ))}
            {outside > 0 && (
              <li className="rounded bg-surface-3 px-1.5 text-xs">
                <b className="tabular-nums">{outside}</b> external
              </li>
            )}
          </ul>
          <ul className="flex flex-wrap gap-1">
            {dependents.slice(0, LIST_SHOWN).map((p) => (
              <li key={p.key}>
                <Chip onClick={() => onOpenPeer(p)} kind={p.device?.kind}>
                  {p.name}
                </Chip>
              </li>
            ))}
            {n > LIST_SHOWN && (
              <li className="self-center text-xs text-muted">+{n - LIST_SHOWN} more above</li>
            )}
          </ul>
        </div>
      )}
    </ImpactCard>
  );
}

function ImpactCard({
  count,
  tone,
  headline,
  note,
  mapLink,
  children,
}: {
  count: number;
  tone: 'danger' | 'warn' | 'ok';
  headline: ReactNode;
  note?: ReactNode;
  mapLink: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="rounded-md border border-border bg-surface">
      <div className="flex items-start gap-3 px-3 py-2.5">
        {count > 0 ? (
          <span
            className={cn(
              'flex min-w-11 shrink-0 items-center justify-center gap-1 rounded-md px-1.5 py-1 text-xl font-semibold tabular-nums',
              tone === 'danger' ? 'bg-danger-soft text-danger' : 'bg-warn-soft text-warn',
            )}
          >
            <Zap size={14} aria-hidden />
            {count}
          </span>
        ) : (
          <CheckCircle2 size={20} aria-hidden className="mt-0.5 shrink-0 text-ok" />
        )}
        <div className="min-w-0 flex-1">
          <p className="text-sm leading-snug">{headline}</p>
          {note && <p className="mt-1 text-xs text-muted">{note}</p>}
        </div>
      </div>
      {children && <div className="border-t border-border px-3 py-2">{children}</div>}
      <div className="flex justify-end border-t border-border px-3 py-1.5">{mapLink}</div>
    </div>
  );
}

function Chip({ children, onClick, kind }: { children: ReactNode; onClick: () => void; kind?: number }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="inline-flex max-w-[14rem] items-center gap-1 rounded border border-border bg-surface px-1.5 py-0.5 text-xs hover:bg-surface-2"
    >
      {kind !== undefined && <KindIcon kind={kind} size={12} className="text-muted" />}
      <span className="truncate">{children}</span>
    </button>
  );
}

function DeviceList({
  devices,
  zones,
  onOpen,
}: {
  devices: DeviceSummary[];
  zones: ReadonlyMap<string, Zone>;
  onOpen: (id: string) => void;
}) {
  const [all, setAll] = useState(false);
  const kinds = countBy(devices, (d) => deviceKindLabel(d.kind));
  const byZone = countBy(devices, (d) => d.zoneId);
  const shown = all ? devices : devices.slice(0, LIST_SHOWN);
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex flex-wrap items-center gap-1">
        {byZone.map(([z, v]) => (
          <span key={z} className="inline-flex items-center gap-1">
            <ZoneBadge zone={zones.get(z)} />
            <span className="text-xs text-muted tabular-nums">×{v}</span>
          </span>
        ))}
      </div>
      <ul className="flex flex-wrap gap-1" aria-label="Cut-off devices by kind">
        {kinds.map(([k, v]) => (
          <li key={k} className="rounded bg-surface-3 px-1.5 text-xs">
            <b className="tabular-nums">{v}</b> {k}
          </li>
        ))}
      </ul>
      <ul className="flex flex-wrap gap-1" aria-label="Cut-off devices">
        {shown.map((d) => (
          <li key={d.id}>
            <Chip onClick={() => onOpen(d.id)} kind={d.kind}>
              {d.displayName || d.primaryIp || d.id}
            </Chip>
          </li>
        ))}
        {devices.length > LIST_SHOWN && (
          <li>
            <button
              type="button"
              aria-expanded={all}
              onClick={() => setAll(!all)}
              className="rounded px-1 py-0.5 text-xs text-muted underline underline-offset-2 hover:text-fg"
            >
              {all ? 'Show fewer' : `Show all ${devices.length}`}
            </button>
          </li>
        )}
      </ul>
    </div>
  );
}
