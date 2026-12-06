/**
 * Zone x zone conversation matrix (rows initiate, columns respond), with policy-crossing
 * markers. A WAI-ARIA grid: one tab stop, arrow keys move, Enter lists the conversations.
 */
import { AlertTriangle, ChevronRight, Eye } from 'lucide-react';
import type { CSSProperties, KeyboardEvent } from 'react';
import { useEffect, useMemo, useRef, useState } from 'react';

import { Badge } from '@/components/ui';
import type { Tone } from '@/components/ui';
import { cn } from '@/lib/cn';
import { formatBytes } from '@/lib/format';
import { PROTO_GUESSED_HINT, volumeText, WRITES_HINT } from '@/lib/proto';

import type { Axis, AxisKind, Cell, Matrix } from './matrix';
import { cellKey, VOLUME_LEVELS } from './matrix';

/** Fill strength per volume level: one hue, lightness only, so it survives colour blindness. */
const FILL = [0, 9, 17, 26, 36, 48];
export const fillFor = (level: number) =>
  level ? `color-mix(in srgb, var(--chart-out) ${FILL[level]}%, var(--surface))` : undefined;

const KIND_TONE: Record<AxisKind, Tone> = {
  ot: 'ot',
  dmz: 'dmz',
  it: 'it',
  unknown: 'neutral',
  guest: 'guest',
  internet: 'internet',
  third_party: 'third_party',
};

function kindTag(a: Axis): string {
  switch (a.kind) {
    case 'ot':
      return a.level >= 0 ? `OT L${a.level}` : 'OT';
    case 'dmz':
      return 'DMZ';
    case 'it':
      return 'IT';
    case 'guest':
      return 'Guest';
    case 'unknown':
      return 'Zone';
    default:
      return 'Outside';
  }
}

export function AxisLabel({ axis, compact }: { axis: Axis; compact?: boolean }) {
  return (
    <span className={cn('flex min-w-0 items-center gap-1.5', compact && 'gap-1')}>
      <Badge tone={KIND_TONE[axis.kind]} className="shrink-0">
        {kindTag(axis)}
      </Badge>
      <span className="truncate font-medium" title={axis.label}>
        {axis.label}
      </span>
    </span>
  );
}

const hasViolation = (c: Cell) => c.risks.some((r) => r.severity === 'violation');

function RiskIcon({ cell, size = 13 }: { cell: Cell; size?: number }) {
  if (!cell.risks.length) return null;
  return hasViolation(cell) ? (
    <AlertTriangle size={size} className="text-danger" aria-hidden strokeWidth={2.4} />
  ) : (
    <Eye size={size} className="text-warn" aria-hidden strokeWidth={2.4} />
  );
}

function describe(cell: Cell | undefined, src: Axis, dst: Axis): string {
  const head = `${src.label} to ${dst.label}`;
  if (!cell?.conversations) return `${head}: no conversation`;
  const parts = [
    `${cell.conversations.toLocaleString()} conversation${cell.conversations === 1 ? '' : 's'}`,
    cell.bytes > 0 ? volumeText(cell.bytes, cell.sampled) : 'no byte count',
  ];
  if (cell.protos.length) parts.push(`top protocols ${cell.protos.map((p) => p.name).join(', ')}`);
  if (cell.writes) parts.push('writes to OT');
  if (cell.thirdParty) parts.push(`${cell.thirdParty} on a third-party path`);
  for (const r of cell.risks)
    parts.push(`${r.severity === 'violation' ? 'violation' : 'to review'}: ${r.why}`);
  return `${head}: ${parts.join(', ')}`;
}

export interface FlowMatrixProps {
  matrix: Matrix;
  onDrill: (src: Axis, dst: Axis) => void;
  /** Cell to highlight (the one last drilled into). */
  selected?: { src: string; dst: string } | null;
}

export function FlowMatrix({ matrix, onDrill, selected }: FlowMatrixProps) {
  const { axes, cells } = matrix;
  const n = axes.length;
  const initial = useMemo(() => {
    if (selected) {
      const r = axes.findIndex((a) => a.id === selected.src);
      const c = axes.findIndex((a) => a.id === selected.dst);
      if (r >= 0 && c >= 0) return { r, c };
    }
    return { r: 0, c: 0 };
  }, [axes, selected]);
  const [focus, setFocus] = useState(initial);
  const [hover, setHover] = useState<{ r: number; c: number } | null>(null);
  const [focusWithin, setFocusWithin] = useState(false);
  const cellRefs = useRef(new Map<string, HTMLTableCellElement>());
  const wrapRef = useRef<HTMLDivElement>(null);
  const pendingFocus = useRef(false);

  useEffect(() => setFocus(initial), [initial]);
  useEffect(() => {
    if (!pendingFocus.current) return;
    pendingFocus.current = false;
    cellRefs.current.get(`${focus.r}:${focus.c}`)?.focus();
  }, [focus]);

  const move = (r: number, c: number) => {
    pendingFocus.current = true;
    setHover(null);
    setFocus({ r: Math.max(0, Math.min(n - 1, r)), c: Math.max(0, Math.min(n - 1, c)) });
  };

  const onKeyDown = (e: KeyboardEvent<HTMLTableElement>) => {
    const { r, c } = focus;
    const keys: Record<string, () => void> = {
      ArrowUp: () => move(r - 1, c),
      ArrowDown: () => move(r + 1, c),
      ArrowLeft: () => move(r, c - 1),
      ArrowRight: () => move(r, c + 1),
      Home: () => (e.ctrlKey ? move(0, 0) : move(r, 0)),
      End: () => (e.ctrlKey ? move(n - 1, n - 1) : move(r, n - 1)),
      PageUp: () => move(0, c),
      PageDown: () => move(n - 1, c),
      Enter: () => drill(r, c),
      ' ': () => drill(r, c),
    };
    const f = keys[e.key];
    if (!f) return;
    e.preventDefault();
    f();
  };

  const drill = (r: number, c: number) => {
    const src = axes[r]!;
    const dst = axes[c]!;
    if (cells.get(cellKey(src.id, dst.id))?.conversations) onDrill(src, dst);
  };

  // Group boundaries (OT | DMZ | IT | guest | outside) get a stronger rule.
  const groupStart = (i: number) => i > 0 && axes[i]!.kind !== axes[i - 1]!.kind;
  const tip = hover ?? (focusWithin ? focus : null);
  const tipCell = tip ? cells.get(cellKey(axes[tip.r]!.id, axes[tip.c]!.id)) : undefined;
  const tipEl = tip ? cellRefs.current.get(`${tip.r}:${tip.c}`) : undefined;

  return (
    // On a phone the matrix keeps readable cells and scrolls sideways in its own region; from
    // sm up it fits the width (and its header row stays sticky against the page).
    <div
      role="region"
      aria-label="Zone matrix, scrolls sideways"
      className="max-sm:overflow-x-auto"
      style={{ '--matrix-min': `${8 + n * 2.75}rem` } as CSSProperties}
    >
      <div ref={wrapRef} className="relative max-sm:min-w-[var(--matrix-min)]">
        <table
          role="grid"
          aria-label="Conversations between zones: rows initiate, columns respond"
          aria-rowcount={n + 1}
          aria-colcount={n + 1}
          className="w-full table-fixed border-separate border-spacing-0 text-sm"
          onKeyDown={onKeyDown}
          onFocus={() => setFocusWithin(true)}
          onBlur={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setFocusWithin(false);
          }}
          onMouseLeave={() => setHover(null)}
        >
          <colgroup>
            <col className="w-[13.5rem] max-sm:w-32" />
            {axes.map((a) => (
              <col key={a.id} />
            ))}
          </colgroup>
          <thead>
            <tr>
              <th
                scope="col"
                className="sticky top-0 z-10 border-b border-border-strong bg-surface px-2 pb-2 text-left align-bottom text-2xs font-normal text-muted"
              >
                <span className="block">From (initiates) ↓</span>
                <span className="block">To (responds) →</span>
              </th>
              {axes.map((a, i) => (
                <th
                  key={a.id}
                  scope="col"
                  className={cn(
                    'sticky top-0 z-10 border-b border-border-strong bg-surface px-1 pb-2 text-left align-bottom text-xs font-normal',
                    groupStart(i) && 'border-l-2 border-l-border-strong',
                  )}
                >
                  <span className="flex flex-col items-start gap-0.5">
                    <Badge tone={KIND_TONE[a.kind]}>{kindTag(a)}</Badge>
                    <span className="w-full truncate font-medium" title={a.label}>
                      {a.label}
                    </span>
                  </span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {axes.map((src, r) => (
              <tr key={src.id}>
                <th
                  scope="row"
                  className={cn(
                    'border-b border-border bg-surface px-2 text-left text-xs font-normal',
                    groupStart(r) && 'border-t-2 border-t-border-strong',
                  )}
                >
                  <AxisLabel axis={src} />
                </th>
                {axes.map((dst, c) => {
                  const cell = cells.get(cellKey(src.id, dst.id));
                  const active = focus.r === r && focus.c === c;
                  const isSel = selected?.src === src.id && selected?.dst === dst.id;
                  const empty = !cell?.conversations;
                  const diag = src.id === dst.id;
                  return (
                    <td
                      key={dst.id}
                      ref={(el) => {
                        if (el) cellRefs.current.set(`${r}:${c}`, el);
                        else cellRefs.current.delete(`${r}:${c}`);
                      }}
                      role="gridcell"
                      tabIndex={active ? 0 : -1}
                      aria-label={describe(cell, src, dst)}
                      aria-disabled={empty || undefined}
                      aria-selected={isSel || undefined}
                      onMouseEnter={() => setHover({ r, c })}
                      onClick={() => {
                        setFocus({ r, c });
                        drill(r, c);
                      }}
                      className={cn(
                        'relative h-12 border-b border-l border-border p-0 align-top outline-none',
                        'focus-visible:z-[2] focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-inset',
                        groupStart(c) && 'border-l-2 border-l-border-strong',
                        groupStart(r) && 'border-t-2 border-t-border-strong',
                        empty
                          ? 'cursor-default'
                          : 'cursor-pointer hover:brightness-[0.97] dark:hover:brightness-110',
                        diag && empty && 'bg-surface-2',
                      )}
                      style={{ background: fillFor(cell?.level ?? 0) }}
                    >
                      <CellBody cell={cell} diag={diag} />
                      {cell?.risks.length ? (
                        <span
                          aria-hidden
                          className={cn(
                            'pointer-events-none absolute inset-0',
                            hasViolation(cell)
                              ? 'shadow-[inset_0_0_0_2px_var(--danger)]'
                              : 'shadow-[inset_0_0_0_2px_var(--warn)] [border-style:dashed]',
                          )}
                        />
                      ) : null}
                      {isSel && (
                        <span
                          aria-hidden
                          className="pointer-events-none absolute inset-0.5 rounded-sm outline-2 outline-offset-0 outline-fg outline-dashed"
                        />
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
        {tip && tipCell?.conversations && tipEl && wrapRef.current ? (
          <CellTip
            cell={tipCell}
            src={axes[tip.r]!}
            dst={axes[tip.c]!}
            anchor={tipEl}
            wrap={wrapRef.current}
          />
        ) : null}
      </div>
    </div>
  );
}

function CellBody({ cell, diag }: { cell: Cell | undefined; diag: boolean }) {
  if (!cell?.conversations)
    return (
      <span className="flex h-full items-center justify-center text-xs text-muted/60" aria-hidden>
        {diag ? '' : '·'}
      </span>
    );
  return (
    <span className="flex h-full flex-col justify-between px-2 py-1" aria-hidden>
      <span className="flex items-start justify-between gap-1">
        <span className="text-sm font-semibold tabular-nums">{cell.conversations.toLocaleString()}</span>
        <span className="flex items-center gap-0.5">
          {cell.writes && (
            <span className="rounded-sm bg-danger px-1 text-2xs leading-4 font-bold text-surface">W</span>
          )}
          <RiskIcon cell={cell} />
        </span>
      </span>
      <span className="truncate text-2xs text-fg/80 tabular-nums">
        {cell.bytes > 0 ? volumeText(cell.bytes, cell.sampled) : 'no bytes'}
      </span>
    </span>
  );
}

function CellTip({
  cell,
  src,
  dst,
  anchor,
  wrap,
}: {
  cell: Cell;
  src: Axis;
  dst: Axis;
  anchor: HTMLElement;
  wrap: HTMLElement;
}) {
  const a = anchor.getBoundingClientRect();
  const w = wrap.getBoundingClientRect();
  const width = 288;
  // Below the cell, flipped to the left edge when it would overflow the matrix.
  let left = a.left - w.left;
  if (left + width > w.width) left = Math.max(0, a.right - w.left - width);
  const top = a.bottom - w.top + 4;
  return (
    <div
      role="presentation"
      className="pointer-events-none absolute z-30 rounded-md border border-border-strong bg-surface p-3 text-xs shadow-pop animate-in"
      style={{ left, top, width }}
    >
      <div className="mb-2 flex items-center gap-1 font-medium">
        <span className="truncate">{src.label}</span>
        <ChevronRight size={12} aria-hidden className="shrink-0 text-muted" />
        <span className="truncate">{dst.label}</span>
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
        <dt className="text-muted">Conversations</dt>
        <dd className="tabular-nums">{cell.conversations.toLocaleString()}</dd>
        <dt className="text-muted">Volume</dt>
        <dd className="tabular-nums">
          {cell.bytes > 0 ? volumeText(cell.bytes, cell.sampled) : 'no byte count'}
        </dd>
        <dt className="text-muted">Flows</dt>
        <dd className="tabular-nums">{cell.flows.toLocaleString()}</dd>
        {cell.protos.length > 0 && (
          <>
            <dt className="text-muted">Top protocols</dt>
            <dd className="font-mono">
              {cell.protos.map((p, i) => (
                <span
                  key={p.name}
                  className={p.decoded ? undefined : 'text-muted'}
                  title={p.decoded ? undefined : PROTO_GUESSED_HINT}
                >
                  {i > 0 && ', '}
                  {p.name}
                  {p.decoded ? '' : '?'}
                </span>
              ))}
            </dd>
          </>
        )}
        {cell.thirdParty > 0 && (
          <>
            <dt className="text-muted">Third-party path</dt>
            <dd>
              {cell.thirdParty.toLocaleString()} conversation{cell.thirdParty === 1 ? '' : 's'}
            </dd>
          </>
        )}
      </dl>
      {cell.writes && (
        <p className="mt-2 flex items-start gap-1.5 text-danger" title={WRITES_HINT}>
          <span className="rounded-sm bg-danger px-1 text-2xs leading-4 font-bold text-surface">W</span>
          Writes to OT devices observed
        </p>
      )}
      {cell.risks.length > 0 && (
        <ul className="mt-2 space-y-1 border-t border-border pt-2">
          {cell.risks.map((r) => (
            <li
              key={r.why}
              className={cn(
                'flex items-start gap-1.5',
                r.severity === 'violation' ? 'text-danger' : 'text-warn',
              )}
            >
              {r.severity === 'violation' ? (
                <AlertTriangle size={13} aria-hidden className="mt-px shrink-0" />
              ) : (
                <Eye size={13} aria-hidden className="mt-px shrink-0" />
              )}
              <span>
                <span className="font-semibold">{r.severity === 'violation' ? 'Violation' : 'Review'}:</span>{' '}
                {r.why}
              </span>
            </li>
          ))}
        </ul>
      )}
      <p className="mt-2 text-2xs text-muted">Click or press Enter to list these conversations</p>
    </div>
  );
}

/** Volume scale and marker key. */
export function MatrixLegend({ maxBytes }: { maxBytes: number }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-2xs text-muted">
      <span className="flex items-center gap-1.5">
        Volume
        <span className="flex" aria-hidden>
          {Array.from({ length: VOLUME_LEVELS }, (_, i) => (
            <span
              key={i}
              className="h-3 w-5 border border-border first:rounded-l-sm last:rounded-r-sm"
              style={{ background: fillFor(i + 1) }}
            />
          ))}
        </span>
        <span>log scale, up to {formatBytes(maxBytes)}</span>
      </span>
      <span className="flex items-center gap-1">
        <AlertTriangle size={12} className="text-danger" aria-hidden strokeWidth={2.4} /> crosses a policy
        boundary
      </span>
      <span className="flex items-center gap-1">
        <Eye size={12} className="text-warn" aria-hidden strokeWidth={2.4} /> worth a review
      </span>
      <span className="flex items-center gap-1">
        <span className="rounded-sm bg-danger px-1 leading-4 font-bold text-surface" aria-hidden>
          W
        </span>
        writes to OT
      </span>
    </div>
  );
}
