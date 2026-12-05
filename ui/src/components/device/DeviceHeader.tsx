/** "What is this?" in one glance, with the primary questions as actions. */
import {
  ArrowRightFromLine,
  ArrowRightToLine,
  ExternalLink,
  LocateFixed,
  MoreHorizontal,
  Route,
  Share2,
  Table2,
} from 'lucide-react';
import { Link } from 'react-router';

import { deviceKindLabel } from '@/api/labels';
import { Confidence, SeenFromOutsideBadge, Time, UnplacedBadge, ZoneBadge } from '@/components/bits';
import { Badge, Menu, MenuContent, MenuItem, MenuTrigger, Mono, Tooltip } from '@/components/ui';
import type { DeviceSummary, Zone } from '@/gen/scanit/v1/query_pb';
import { zoneTone } from '@/graph/palette';
import { cn } from '@/lib/cn';
import { formatTerm } from '@/lib/filter/tokenize';
import { tsToMs } from '@/lib/format';
import type { ParamPatch } from '@/lib/url';
import { useGlobalSearch, useUrlState } from '@/lib/url';

import { KindIcon } from './KindIcon';
import { actionClass, MapLink } from './MapLink';

const TONE_VAR: Record<string, string> = {
  it: 'var(--zone-it)',
  ot: 'var(--zone-ot)',
  dmz: 'var(--zone-dmz)',
  guest: 'var(--zone-guest)',
  unknown: 'var(--zone-unknown)',
};

/** Freshness of the last sighting: under an hour, under a day, older. */
function freshness(ms: number | undefined, now = Date.now()): 'live' | 'recent' | 'stale' {
  if (!ms) return 'stale';
  const age = now - ms;
  return age < 3_600_000 ? 'live' : age < 86_400_000 ? 'recent' : 'stale';
}

export interface HeaderActions {
  onShowOnMap?: () => void;
  onFocus?: () => void;
  onPathFrom?: () => void;
  onMap?: (p: ParamPatch) => void;
}

export function DeviceHeader({
  s,
  zone,
  canReview,
  kindConfidence,
  firmware,
  page,
  actions,
}: {
  s: DeviceSummary;
  zone: Zone | undefined;
  canReview: boolean;
  /** Confidence of the best "device kind" characteristic, 0..100. */
  kindConfidence?: number;
  firmware?: string;
  page?: boolean;
  actions: HeaderActions;
}) {
  const global = useGlobalSearch();
  const color = TONE_VAR[zoneTone(zone?.kind)] ?? TONE_VAR.unknown;
  const seen = tsToMs(s.lastSeen);
  const fresh = freshness(seen);
  const name = s.displayName || s.primaryIp || s.id;
  const flowsSearch = useGlobalSearch({ q: formatTerm('device', [s.id]) });
  // On the map, the isolation that is showing reads as pressed (a second press clears it).
  const { params } = useUrlState();
  const isolated = actions.onMap && params.get('focus') === s.id ? (params.get('dir') ?? 'both') : undefined;
  const iso = (dir: 'in' | 'out') =>
    isolated === dir
      ? { focus: null, dir: null, hops: null }
      : { focus: s.id, dir, path: null, sel: `d:${s.id}` };
  const vendorModel = [s.vendor, s.model].filter(Boolean).join(' · ');
  return (
    <header className={cn('relative shrink-0 border-b border-border px-4 pt-3 pb-3', page && 'px-5 pt-4')}>
      <p className="text-2xs font-semibold tracking-wide text-muted uppercase">Device</p>
      <div className="mt-1 flex items-start gap-3">
        <span
          className="flex size-10 shrink-0 items-center justify-center rounded-lg"
          style={{
            color: `color-mix(in srgb, ${color} 80%, var(--fg))`,
            background: `color-mix(in srgb, ${color} 14%, transparent)`,
            boxShadow: `inset 0 0 0 1px color-mix(in srgb, ${color} 35%, transparent)`,
          }}
        >
          <KindIcon kind={s.kind} size={20} />
        </span>
        <div className="min-w-0 flex-1">
          <h2
            className="line-clamp-2 text-lg leading-snug font-semibold break-words"
            title={name.length > 60 ? name : undefined}
          >
            {name}
          </h2>
          <p className="text-sm text-muted">
            <span className="font-medium text-fg">{deviceKindLabel(s.kind)}</span>
            {vendorModel && <> · {vendorModel}</>}
          </p>
        </div>
        {!page && (
          <Tooltip label="Open the full page">
            <Link
              to={{ pathname: `/devices/${encodeURIComponent(s.id)}`, search: global }}
              aria-label="Open the full page"
              className={cn(
                actionClass('ghost'),
                'absolute top-2 right-10 w-7 justify-center px-0 text-muted',
              )}
            >
              <ExternalLink size={15} aria-hidden />
            </Link>
          </Tooltip>
        )}
      </div>

      <div className="mt-2 flex flex-wrap items-center gap-1.5">
        {s.zoneId ? <ZoneBadge zone={zone} /> : <UnplacedBadge canReview={canReview} />}
        {zone && zone.purdueLevel >= 0 && (
          <Badge tone="ot" title={`Purdue level ${zone.purdueLevel}`}>
            Purdue L{zone.purdueLevel}
          </Badge>
        )}
        {s.provisional ? (
          <Badge tone="warn" title="Only weak identifiers (IP, hostname) are known for this device">
            Provisional identity
          </Badge>
        ) : (
          kindConfidence !== undefined && (
            <span
              className="inline-flex items-center gap-1 text-xs text-muted"
              title="Confidence in the device kind"
            >
              kind <Confidence value={kindConfidence} />
            </span>
          )
        )}
        {s.seenFromOutside && <SeenFromOutsideBadge />}
        <span className="inline-flex items-center gap-1.5 text-xs text-muted">
          <span
            aria-hidden
            className={cn(
              'size-2 rounded-full',
              fresh === 'live' ? 'bg-ok' : fresh === 'recent' ? 'bg-warn' : 'bg-border-strong',
            )}
          />
          last seen <Time ms={seen} />
        </span>
      </div>

      <dl className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs" aria-label="Key identifiers">
        <Ident label="IP" value={s.primaryIp} />
        <Ident label="MAC" value={s.primaryMac} />
        {(firmware || s.os) && <Ident label={firmware ? 'Firmware' : 'OS'} value={firmware || s.os} plain />}
      </dl>

      <div className="mt-3 flex flex-wrap items-center gap-1.5">
        <MapLink
          params={iso('in')}
          onMap={actions.onMap}
          pressed={isolated === 'in'}
          className={actionClass(isolated === 'in' ? 'pressed' : 'default')}
          title="Isolate upstream on the map: devices and zones that initiate connections to it"
        >
          <ArrowRightToLine size={14} aria-hidden className="text-accent" /> Who reaches it?
        </MapLink>
        <MapLink
          params={iso('out')}
          onMap={actions.onMap}
          pressed={isolated === 'out'}
          className={actionClass(isolated === 'out' ? 'pressed' : 'default')}
          title="Isolate downstream on the map: what it initiates connections to"
        >
          <ArrowRightFromLine size={14} aria-hidden className="text-accent" /> What it depends on
        </MapLink>
        <Link to={{ pathname: '/flows', search: flowsSearch }} className={actionClass('ghost')}>
          <Table2 size={14} aria-hidden /> Flows
        </Link>
        <Menu modal={false}>
          <MenuTrigger asChild>
            <button
              type="button"
              className={cn(actionClass('ghost'), 'px-1.5')}
              aria-label="More device actions"
            >
              <MoreHorizontal size={16} aria-hidden />
            </button>
          </MenuTrigger>
          <MenuContent align="end" className="min-w-56">
            {actions.onShowOnMap && (
              <MenuItem onSelect={actions.onShowOnMap}>
                <LocateFixed size={14} aria-hidden /> Show on map
              </MenuItem>
            )}
            {actions.onFocus ? (
              <MenuItem onSelect={actions.onFocus}>
                <Share2 size={14} aria-hidden /> Neighbourhood, both ways
              </MenuItem>
            ) : (
              <MenuItem asChild>
                <MapLink params={{ focus: s.id, sel: `d:${s.id}` }} className="w-full">
                  <Share2 size={14} aria-hidden /> Neighbourhood on the map
                </MapLink>
              </MenuItem>
            )}
            {actions.onPathFrom && (
              <MenuItem onSelect={actions.onPathFrom}>
                <Route size={14} aria-hidden /> Trace path from here…
              </MenuItem>
            )}
          </MenuContent>
        </Menu>
      </div>
    </header>
  );
}

function Ident({ label, value, plain }: { label: string; value: string; plain?: boolean }) {
  if (!value) return null;
  return (
    <div className="flex items-baseline gap-1">
      <dt className="text-muted">{label}</dt>
      <dd>{plain ? value : <Mono>{value}</Mono>}</dd>
    </div>
  );
}
