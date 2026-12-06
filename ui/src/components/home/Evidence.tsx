/** The small pictures under each home answer: crossings, paths, a tiny matrix, bars. */
import { ArrowLeft, ArrowRight, Check } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';

import { ZoneBadge } from '@/components/bits';
import { Badge } from '@/components/ui';
import { cellKey } from '@/components/flows/matrix';
import { cn } from '@/lib/cn';

import type {
  InventoryAnswer,
  MonitoringAnswer,
  OtInternetAnswer,
  RemoteAnswer,
  SpofAnswer,
  ZoneModelAnswer,
} from './answers';
import { cellLink, matrixLink, plural, zoneMapLink } from './answers';
import { useWithGlobal } from './QuestionCard';

const ROW =
  'flex min-w-0 items-center gap-2 rounded-md border border-border px-2 py-1 text-sm hover:border-border-strong hover:bg-surface-2';

function More({ n, children }: { n: number; children?: ReactNode }) {
  if (n <= 0) return null;
  return <li className="px-2 text-xs text-muted">{children ?? `+ ${n} more`}</li>;
}

function W() {
  return (
    <Badge tone="danger" title="Writes to an industrial device were observed">
      <span className="font-bold">W</span>
    </Badge>
  );
}

// ------------------------------------------------------------------ OT <-> internet

export function CrossingList({ a }: { a: OtInternetAnswer }) {
  const to = useWithGlobal();
  if (!a.crossings.length) return null;
  const shown = a.crossings.slice(0, 3);
  return (
    <ul className="flex flex-col gap-1" aria-label="OT zones talking to the outside">
      {shown.map((x) => (
        <li key={cellKey(x.cell.src, x.cell.dst)}>
          <Link to={to(cellLink(x.src, x.dst))} className={ROW}>
            {x.zone.zone ? <ZoneBadge zone={x.zone.zone} /> : <span>{x.zone.label}</span>}
            {x.inbound ? (
              <ArrowLeft size={14} className="shrink-0 text-danger" aria-label="started from" />
            ) : (
              <ArrowRight size={14} className="shrink-0 text-danger" aria-label="reaches" />
            )}
            {x.outside.kind === 'third_party' ? (
              <Badge tone="third_party">Third party</Badge>
            ) : (
              <Badge tone="internet">Internet</Badge>
            )}
            {x.inbound && <span className="text-2xs font-medium text-danger">inbound</span>}
            {x.cell.writes && <W />}
            <span className="ml-auto shrink-0 text-xs text-muted tabular-nums">
              {plural(x.cell.conversations, 'conv.', 'conv.')}
            </span>
          </Link>
        </li>
      ))}
      <More n={a.crossings.length - shown.length} />
    </ul>
  );
}

// ------------------------------------------------------------------ third parties

export function PathChips({ a }: { a: RemoteAnswer }) {
  const to = useWithGlobal();
  if (!a.chips.length) return null;
  const shown = a.chips.slice(0, 3);
  return (
    <ul className="flex flex-col gap-1" aria-label="Third-party access paths">
      {shown.map((c) => (
        <li key={c.key}>
          <Link to={to(c.to)} className={ROW} title="Draw this path on the map">
            <Badge tone="third_party" className="max-w-[9rem]">
              <span className="truncate">{c.vendor}</span>
            </Badge>
            <ArrowRight size={13} className="shrink-0 text-muted" aria-hidden />
            <span className="min-w-0 truncate text-xs">{c.entry}</span>
            <span className="ml-auto flex shrink-0 items-center gap-1">
              {c.writes && <W />}
              {c.controllers > 0 ? (
                <Badge tone="warn">{plural(c.controllers, 'PLC')}</Badge>
              ) : c.ot > 0 ? (
                <Badge tone="ot">{c.ot} OT</Badge>
              ) : (
                <span className="text-xs text-muted">no OT</span>
              )}
            </span>
          </Link>
        </li>
      ))}
      <More n={a.chips.length - shown.length} />
    </ul>
  );
}

// ------------------------------------------------------------------ zone model

const AXIS_DOT: Record<string, string> = {
  ot: 'bg-zone-ot',
  dmz: 'bg-zone-dmz',
  it: 'bg-zone-it',
  guest: 'bg-zone-guest',
  unknown: 'bg-zone-unknown',
  internet: 'bg-edge-internet',
  third_party: 'bg-edge-third-party',
};

/** Every zone pair as a square: red = against the model, amber = worth a look, grey = traffic. */
export function MiniMatrix({ a }: { a: ZoneModelAnswer }) {
  const to = useWithGlobal();
  const { axes, cells } = a.matrix;
  const size = axes.length > 12 ? 9 : 13;
  const all = [...a.violations, ...a.reviews];
  // Three crossings in a narrow card, five with their reason when the card is wide (container query).
  const flagged = all.slice(0, 5);
  const label = new Map(axes.map((x) => [x.id, x.label]));
  return (
    <div className="@container flex items-start gap-3">
      <div className="flex shrink-0 flex-col items-start gap-1">
        <Link
          to={to(matrixLink())}
          aria-label="Open the zone matrix"
          className="shrink-0 rounded p-1 hover:bg-surface-2"
          title="Rows start the conversation, columns answer it"
        >
          <div
            aria-hidden
            className="grid gap-px"
            style={{ gridTemplateColumns: `4px repeat(${axes.length}, ${size}px)` }}
          >
            <span />
            {axes.map((c) => (
              <span key={c.id} className={cn('h-1 rounded-full', AXIS_DOT[c.kind])} />
            ))}
            {axes.map((r) => (
              <MatrixRow key={r.id} r={r.id} kind={r.kind} axes={axes} cells={cells} size={size} />
            ))}
          </div>
        </Link>
        <MatrixKey />
      </div>
      {flagged.length > 0 ? (
        <ul className="flex min-w-0 flex-1 flex-col gap-1" aria-label="Crossings to check">
          {flagged.map((c, i) => {
            const v = c.risks.some((r) => r.severity === 'violation');
            return (
              <li key={cellKey(c.src, c.dst)} className={i >= 3 ? 'hidden @2xl:block' : undefined}>
                <Link
                  to={to(matrixLink(c))}
                  className={cn(ROW, 'py-0.5')}
                  title={c.risks.map((r) => r.why).join('; ')}
                >
                  <span
                    aria-hidden
                    className={cn('h-2 w-2 shrink-0 rounded-sm', v ? 'bg-danger' : 'bg-warn')}
                  />
                  <span className="min-w-0 truncate text-xs">
                    <span className="font-medium">{label.get(c.src)}</span>
                    <span className="text-muted"> → </span>
                    <span className="font-medium">{label.get(c.dst)}</span>
                    <span className="hidden text-muted @2xl:inline"> — {c.risks[0]!.why}</span>
                  </span>
                  <span
                    className={cn('ml-auto shrink-0 text-2xs font-medium', v ? 'text-danger' : 'text-warn')}
                  >
                    {v ? 'violation' : 'review'}
                  </span>
                </Link>
              </li>
            );
          })}
          {all.length > 3 && <li className="px-2 text-xs text-muted @2xl:hidden">+ {all.length - 3} more</li>}
          {all.length > 5 && (
            <li className="hidden px-2 text-xs text-muted @2xl:block">+ {all.length - 5} more</li>
          )}
        </ul>
      ) : (
        <p className="flex items-center gap-1.5 text-xs text-muted">
          <Check size={13} className="text-ok" aria-hidden /> Traffic stays in the band the Purdue model
          allows.
        </p>
      )}
    </div>
  );
}

function MatrixRow({
  r,
  kind,
  axes,
  cells,
  size,
}: {
  r: string;
  kind: string;
  axes: ZoneModelAnswer['matrix']['axes'];
  cells: ZoneModelAnswer['matrix']['cells'];
  size: number;
}) {
  return (
    <>
      <span className={cn('w-1 rounded-full', AXIS_DOT[kind])} />
      {axes.map((c) => {
        const cell = cells.get(cellKey(r, c.id));
        const v = cell?.risks.some((x) => x.severity === 'violation');
        const tone = !cell?.conversations
          ? 'bg-surface-2'
          : v
            ? 'bg-danger'
            : cell.risks.length
              ? 'bg-warn'
              : (LEVEL[cell.level] ?? 'bg-border-strong');
        return <span key={c.id} className={cn('rounded-[2px]', tone)} style={{ height: size }} />;
      })}
    </>
  );
}

const LEVEL: Record<number, string> = {
  1: 'bg-border',
  2: 'bg-border',
  3: 'bg-border-strong',
  4: 'bg-border-strong',
  5: 'bg-muted',
};

// ------------------------------------------------------------------ monitoring

export function ZoneWatchList({ a }: { a: MonitoringAnswer }) {
  const to = useWithGlobal();
  const list = [...a.zones].sort((x, y) => Number(y.tone === 'danger') - Number(x.tone === 'danger'));
  return (
    <ul className="flex flex-wrap gap-1" aria-label="Zones">
      {list.map((z) => (
        <li key={z.zone.id}>
          <Link
            to={to(zoneMapLink(z.zone))}
            title={`${z.zone.name}: ${z.label.toLowerCase()} · ${plural(z.devices, 'device')}`}
            className={cn(
              'inline-flex h-6 items-center gap-1.5 rounded-full border px-2 text-xs hover:bg-surface-2',
              z.tone === 'danger' ? 'border-danger/50 font-medium text-fg' : 'border-border text-muted',
            )}
          >
            <span
              aria-hidden
              className={cn(
                'h-1.5 w-1.5 rounded-full',
                z.tone === 'danger' ? 'bg-danger' : z.tone === 'neutral' ? 'bg-border-strong' : 'bg-ok',
              )}
            />
            {z.zone.name}
            <span className="sr-only">, {z.label}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

// ------------------------------------------------------------------ single points of failure

export function SpofBars({ a }: { a: SpofAnswer }) {
  const to = useWithGlobal();
  if (!a.top.length) return null;
  const max = Math.max(...a.top.map((s) => s.cutOff));
  return (
    <ul className="flex flex-col gap-1.5" aria-label="Devices whose failure cuts others off">
      {a.top.map((s) => {
        const name = s.device.displayName || s.device.primaryIp || s.device.id;
        return (
          <li key={s.device.id}>
            <Link to={to(s.to)} className="group block rounded px-1 py-0.5 hover:bg-surface-2">
              <span className="flex items-baseline gap-2 text-xs">
                <span className="min-w-0 truncate font-medium group-hover:underline">{name}</span>
                <span className="ml-auto shrink-0 text-muted tabular-nums">
                  {plural(s.cutOff, 'device')} cut off
                  {s.critical > 0 && <span className="font-medium text-warn"> · {s.critical} critical</span>}
                </span>
              </span>
              <span aria-hidden className="mt-0.5 flex h-1.5 overflow-hidden rounded-full bg-surface-3">
                <span className="h-full bg-warn" style={{ width: `${(s.critical / max) * 100}%` }} />
                <span
                  className="h-full bg-border-strong"
                  style={{ width: `${((s.cutOff - s.critical) / max) * 100}%` }}
                />
              </span>
            </Link>
          </li>
        );
      })}
    </ul>
  );
}

// ------------------------------------------------------------------ inventory

const KIND_BAR: Record<string, string> = {
  ot: 'bg-zone-ot',
  dmz: 'bg-zone-dmz',
  it: 'bg-zone-it',
  guest: 'bg-zone-guest',
  unknown: 'bg-zone-unknown',
};

export function InventoryBars({ a }: { a: InventoryAnswer }) {
  if (!a.total) return null;
  const weakPct = a.weak !== undefined ? (a.weak / a.total) * 100 : undefined;
  return (
    <div className="flex flex-col gap-2.5">
      <div>
        <div aria-hidden className="flex h-2 gap-px overflow-hidden rounded-full">
          {a.byZoneKind.map((k) => (
            <span
              key={k.kind}
              className={KIND_BAR[k.kind]}
              style={{ width: `${(k.devices / a.total) * 100}%` }}
            />
          ))}
        </div>
        <ul
          className="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-muted"
          aria-label="Devices by zone kind"
        >
          {a.byZoneKind.map((k) => (
            <li key={k.kind} className="flex items-center gap-1">
              <span aria-hidden className={cn('h-2 w-2 rounded-sm', KIND_BAR[k.kind])} />
              {k.label}{' '}
              <span className="font-medium text-fg tabular-nums">{k.devices.toLocaleString('en')}</span>
            </li>
          ))}
          {a.controllers > 0 && (
            <li className="text-muted">
              · <span className="font-medium text-fg tabular-nums">{a.controllers}</span> PLC / RTU
            </li>
          )}
        </ul>
      </div>
      {weakPct !== undefined && (
        <div className="text-xs">
          <div className="flex items-baseline justify-between text-muted">
            <span>Identity strength</span>
            <span className="tabular-nums">
              <span className={cn('font-medium', a.weak ? 'text-warn' : 'text-ok')}>
                {Math.round(weakPct)}% weak
              </span>
            </span>
          </div>
          <div aria-hidden className="mt-0.5 flex h-1.5 overflow-hidden rounded-full bg-ok/30">
            <span className="h-full bg-warn" style={{ width: `${weakPct}%` }} />
          </div>
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ review

export function ReviewSplit({ merges, quarantined }: { merges: number; quarantined: number }) {
  return (
    <dl className="grid grid-cols-2 gap-2 text-xs">
      <div className="rounded-md bg-surface-2 px-2 py-1.5">
        <dt className="text-muted">Possible duplicates</dt>
        <dd className="text-base font-semibold tabular-nums">{merges}</dd>
      </div>
      <div className="rounded-md bg-surface-2 px-2 py-1.5">
        <dt className="text-muted">Out-of-zone sightings</dt>
        <dd className="text-base font-semibold tabular-nums">{quarantined}</dd>
      </div>
    </dl>
  );
}

function MatrixKey() {
  const item = (cls: string, label: string) => (
    <span className="flex items-center gap-1">
      <span aria-hidden className={cn('h-2 w-2 rounded-[2px]', cls)} />
      {label}
    </span>
  );
  return (
    <span className="flex gap-2 px-1 text-2xs text-muted">
      {item('bg-danger', 'against')}
      {item('bg-warn', 'look')}
      {item('bg-border-strong', 'traffic')}
    </span>
  );
}
