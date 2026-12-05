/** "Talks to it" / "It talks to": a device's dependencies grouped by zone, then peer. */
import {
  AlertTriangle,
  ArrowRightFromLine,
  ArrowRightToLine,
  Globe,
  ShieldAlert,
  Building2,
} from 'lucide-react';
import { useEffect, useState } from 'react';

import { deviceKindLabel } from '@/api/labels';
import { SIGHTINGS_HINT, Time } from '@/components/bits';
import type { Axis } from '@/components/flows/matrix';
import { Badge, Tooltip } from '@/components/ui';
import { cn } from '@/lib/cn';
import { PROTO_GUESSED_HINT, VOLUME_SAMPLED_HINT, WRITES_HINT, volumeText } from '@/lib/proto';
import type { Dependencies, Peer, Side, ZoneGroup } from './dependencies';
import { barFraction, worstRisk } from './dependencies';
import { KindIcon } from './KindIcon';
import type { ParamPatch } from '@/lib/url';
import { MapLink } from './MapLink';
import { setLinkHover } from '@/graph/linkHover';

const AXIS_COLOR: Record<Axis['kind'], string> = {
  ot: 'var(--zone-ot)',
  dmz: 'var(--zone-dmz)',
  it: 'var(--zone-it)',
  guest: 'var(--zone-guest)',
  unknown: 'var(--zone-unknown)',
  internet: 'var(--edge-internet)',
  third_party: 'var(--edge-third-party)',
};
const AXIS_KIND: Record<Axis['kind'], string> = {
  ot: 'OT',
  dmz: 'DMZ',
  it: 'IT',
  guest: 'Guest',
  unknown: '',
  internet: '',
  third_party: '',
};

export const SIDE_TEXT: Record<Side, { title: string; sub: string; question: string; empty: string }> = {
  upstream: {
    title: 'Talks to it',
    sub: 'upstream',
    question: 'Who reaches this?',
    empty: 'Nothing initiated a connection to it in this time window.',
  },
  downstream: {
    title: 'It talks to',
    sub: 'downstream',
    question: 'What does it depend on?',
    empty: 'It initiated no connection in this time window.',
  },
};

export function DependencySection({
  deps,
  deviceId,
  onOpenPeer,
  onMap,
  wide,
}: {
  deps: Dependencies;
  deviceId: string;
  onOpenPeer: (p: Peer) => void;
  onMap?: (p: ParamPatch) => void;
  wide?: boolean;
}) {
  // The map stops lighting a peer when the panel goes away.
  useEffect(() => () => setLinkHover(null), []);
  if (!deps.upstream.length && !deps.downstream.length)
    return (
      <p className="rounded-md border border-dashed border-border px-2.5 py-2 text-sm text-muted">
        No conversation to or from it in this time window. Network devices forward traffic without being an
        end of it; widen the time window to look further back.
      </p>
    );
  return (
    <div className={cn('grid gap-4', wide && 'lg:grid-cols-2 lg:gap-5')}>
      {(['upstream', 'downstream'] as const).map((side) => (
        <SideColumn
          key={side}
          side={side}
          groups={deps[side]}
          count={deps.peerCount[side]}
          max={deps.maxPeerBytes}
          deviceId={deviceId}
          onOpenPeer={onOpenPeer}
          onMap={onMap}
        />
      ))}
    </div>
  );
}

function SideColumn({
  side,
  groups,
  count,
  max,
  deviceId,
  onOpenPeer,
  onMap,
}: {
  side: Side;
  groups: ZoneGroup[];
  count: number;
  max: number;
  deviceId: string;
  onOpenPeer: (p: Peer) => void;
  onMap?: (p: ParamPatch) => void;
}) {
  const t = SIDE_TEXT[side];
  const Icon = side === 'upstream' ? ArrowRightToLine : ArrowRightFromLine;
  const flagged = groups.filter((g) => g.risks.length).length;
  return (
    <section aria-label={`${t.title} (${t.sub})`} className="min-w-0">
      <header className="mb-1.5 flex items-center gap-2">
        <Icon size={15} aria-hidden className="shrink-0 text-accent" />
        <h3 className="text-sm font-semibold">
          {t.title} <span className="font-normal text-muted">· {t.sub}</span>
        </h3>
        <span
          className="rounded bg-surface-3 px-1 text-2xs text-muted tabular-nums"
          aria-label={`${count} peers`}
        >
          {count}
        </span>
        {flagged > 0 && (
          <span className="inline-flex items-center gap-1 text-2xs font-medium text-danger">
            <AlertTriangle size={12} aria-hidden /> {flagged} flagged
          </span>
        )}
        <MapLink
          params={{
            focus: deviceId,
            dir: side === 'upstream' ? 'in' : 'out',
            path: null,
            sel: `d:${deviceId}`,
          }}
          onMap={onMap}
          className="ml-auto rounded text-xs text-muted underline decoration-border-strong underline-offset-2 hover:text-fg"
          title={`${t.question} Isolate on the map`}
        >
          on map
        </MapLink>
      </header>
      {groups.length === 0 ? (
        <p className="rounded-md border border-dashed border-border px-2.5 py-2 text-xs text-muted">
          {t.empty}
        </p>
      ) : (
        <ul className="flex flex-col gap-2">
          {groups.map((g) => (
            <li key={g.axis.id}>
              <GroupBlock group={g} side={side} max={max} deviceId={deviceId} onOpenPeer={onOpenPeer} />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

const PEERS_SHOWN = 5;

function GroupBlock({
  group: g,
  side,
  max,
  deviceId,
  onOpenPeer,
}: {
  group: ZoneGroup;
  side: Side;
  max: number;
  deviceId: string;
  onOpenPeer: (p: Peer) => void;
}) {
  const [all, setAll] = useState(false);
  const worst = worstRisk(g.risks);
  const shown = all ? g.peers : g.peers.slice(0, PEERS_SHOWN);
  const color = AXIS_COLOR[g.axis.kind];
  const outside = g.axis.kind === 'internet' || g.axis.kind === 'third_party';
  return (
    <div
      className={cn(
        'overflow-hidden rounded-md border bg-surface',
        worst === 'violation' ? 'border-danger/60' : worst === 'review' ? 'border-warn/60' : 'border-border',
      )}
    >
      <div
        className="flex items-center gap-1.5 border-b border-border px-2 py-1 text-xs"
        style={{ background: `color-mix(in srgb, ${color} 9%, transparent)` }}
      >
        <span aria-hidden className="h-2.5 w-1 shrink-0 rounded-full" style={{ background: color }} />
        {outside ? (
          g.axis.kind === 'third_party' ? (
            <ShieldAlert size={12} aria-hidden style={{ color }} />
          ) : (
            <Globe size={12} aria-hidden style={{ color }} />
          )
        ) : (
          <span className="font-semibold" style={{ color: `color-mix(in srgb, ${color} 75%, var(--fg))` }}>
            {AXIS_KIND[g.axis.kind]}
            {g.axis.kind === 'ot' && g.axis.level >= 0 && ` L${g.axis.level}`}
          </span>
        )}
        <span className="min-w-0 truncate font-medium">{g.axis.label}</span>
        {g.own && <span className="text-muted">(same zone)</span>}
        <span className="ml-auto text-muted tabular-nums">
          {g.peers.length}{' '}
          {outside
            ? g.peers.length === 1
              ? 'organisation'
              : 'organisations'
            : g.peers.length === 1
              ? 'device'
              : 'devices'}
        </span>
      </div>
      {g.risks.length > 0 && (
        <ul
          className={cn(
            'flex flex-col gap-0.5 border-b border-border px-2 py-1 text-xs',
            worst === 'violation' ? 'bg-danger-soft text-danger' : 'bg-warn-soft text-warn',
          )}
          aria-label="Zone crossing flags"
        >
          {g.risks.map((r) => (
            <li key={r.why} className="flex items-start gap-1">
              <AlertTriangle size={12} aria-hidden className="mt-0.5 shrink-0" />
              <span>
                <span className="font-semibold">{r.severity === 'violation' ? 'Violation' : 'Review'}:</span>{' '}
                {r.why}
              </span>
            </li>
          ))}
        </ul>
      )}
      <ul className="divide-y divide-border">
        {shown.map((p) => (
          <li key={p.key}>
            <PeerRow
              peer={p}
              side={side}
              max={max}
              onOpen={() => onOpenPeer(p)}
              onHover={(on) => setLinkHover(on ? { from: deviceId, to: p.id } : null)}
            />
          </li>
        ))}
      </ul>
      {g.peers.length > PEERS_SHOWN && (
        <button
          type="button"
          onClick={() => setAll(!all)}
          className="w-full border-t border-border px-2 py-1 text-left text-xs text-muted hover:bg-surface-2 hover:text-fg"
          aria-expanded={all}
        >
          {all ? 'Show fewer' : `Show ${g.peers.length - PEERS_SHOWN} more`}
        </button>
      )}
    </div>
  );
}

function PeerDetails({ peer: p, side }: { peer: Peer; side: Side }) {
  return (
    <div className="flex min-w-56 flex-col gap-1 py-0.5">
      <div className="font-semibold">
        {side === 'upstream' ? `${p.name} → this device` : `This device → ${p.name}`}
      </div>
      <table className="text-2xs">
        <tbody>
          {p.protos.slice(0, 8).map((x) => (
            <tr key={x.text}>
              <td className="pr-2 font-mono">{x.text}</td>
              <td className="pr-2 font-mono opacity-80">{x.ports.join(', ')}</td>
              <td className="pr-2 text-right tabular-nums">
                {x.bytes ? volumeText(x.bytes, x.sampled) : '—'}
              </td>
              <td className="text-right tabular-nums opacity-80">×{x.conversations}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {p.protos.length > 8 && <div className="opacity-80">+{p.protos.length - 8} more protocols</div>}
      <div className="opacity-80">
        {p.conversations.length} conversation{p.conversations.length === 1 ? '' : 's'} · last seen{' '}
        <Time ms={p.lastSeen} />
      </div>
      {p.tools.length > 0 && <div>Remote-access tool: {p.tools.join(', ')}</div>}
      {p.protos.some((x) => !x.decoded && x.text.endsWith('?')) && (
        <div className="opacity-80">“?” = {PROTO_GUESSED_HINT.toLowerCase()}</div>
      )}
      {p.sampled && <div className="opacity-80">≈ = {VOLUME_SAMPLED_HINT.toLowerCase()}</div>}
      {p.writes && <div className="font-semibold">W: {WRITES_HINT}</div>}
    </div>
  );
}

const CHIPS = 3;

function PeerRow({
  peer: p,
  side,
  max,
  onOpen,
  onHover,
}: {
  peer: Peer;
  side: Side;
  max: number;
  onOpen: () => void;
  /** Pointer or focus on the row: the map lights this peer and the edge to it. */
  onHover?: (on: boolean) => void;
}) {
  const frac = barFraction(p.bytes, max);
  const extra = p.protos.length - CHIPS;
  const sub = p.device
    ? deviceKindLabel(p.device.kind)
    : p.type === 'external'
      ? `${p.externals.length || 1} endpoint${p.externals.length > 1 ? 's' : ''}${p.externals[0]?.country ? ` · ${p.externals[0].country}` : ''}`
      : '';
  return (
    <Tooltip label={<PeerDetails peer={p} side={side} />} side="left">
      <button
        type="button"
        onClick={onOpen}
        onMouseEnter={() => onHover?.(true)}
        onMouseLeave={() => onHover?.(false)}
        onFocus={() => onHover?.(true)}
        onBlur={() => onHover?.(false)}
        aria-label={`${p.name}${sub ? `, ${sub}` : ''}: ${p.protos.map((x) => x.text).join(', ')}${p.writes ? ', writes to OT' : ''}`}
        className="group grid w-full grid-cols-[1rem_minmax(0,1fr)_5.5rem] items-center gap-x-2 px-2 py-1.5 text-left hover:bg-surface-2"
      >
        <span className="text-muted">
          {p.device ? (
            <KindIcon kind={p.device.kind} />
          ) : p.type === 'external' ? (
            <Building2 size={14} aria-hidden />
          ) : null}
        </span>
        <span className="min-w-0">
          <span className="flex min-w-0 items-center gap-1.5">
            <span className="truncate text-sm font-medium group-hover:underline">{p.name}</span>
            {p.writes && (
              <span
                className="shrink-0 rounded-full bg-danger px-1 text-[10px] leading-4 font-extrabold text-surface"
                title={WRITES_HINT}
              >
                W
              </span>
            )}
            {p.thirdParty && p.type === 'device' && (
              <Badge tone="third_party" className="h-4 px-1">
                3rd party
              </Badge>
            )}
            <span className="truncate text-2xs text-muted">{sub}</span>
          </span>
          <span className="mt-0.5 flex flex-wrap items-center gap-1">
            {p.protos.slice(0, CHIPS).map((x) => (
              <span
                key={x.text}
                className={cn(
                  'rounded border px-1 font-mono text-[11px] leading-4',
                  x.decoded
                    ? 'border-border-strong text-fg'
                    : 'border-dashed border-border-strong text-muted',
                )}
              >
                {x.text}
              </span>
            ))}
            {extra > 0 && <span className="text-[11px] text-muted">+{extra}</span>}
          </span>
        </span>
        <span className="flex flex-col items-end gap-1">
          <span className="text-xs text-muted tabular-nums">
            {p.sightingsOnly ? (
              <span title={SIGHTINGS_HINT}>seen ×{p.sightings.toLocaleString()}</span>
            ) : (
              volumeText(p.bytes, p.sampled)
            )}
          </span>
          <span aria-hidden className="h-1 w-full overflow-hidden rounded-full bg-surface-3">
            <span
              className="block h-full rounded-full"
              style={{
                width: `${Math.round(frac * 100)}%`,
                background: p.thirdParty ? 'var(--edge-third-party)' : 'var(--edge-internal)',
              }}
            />
          </span>
        </span>
      </button>
    </Tooltip>
  );
}
