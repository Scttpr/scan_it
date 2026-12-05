import type { LucideIcon } from 'lucide-react';
import {
  ArrowLeftRight,
  ArrowRightFromLine,
  ArrowRightToLine,
  ChevronRight,
  Focus,
  MousePointerClick,
  Route,
  X,
} from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';

import { Kbd, Popover, PopoverContent, PopoverTrigger } from '@/components/ui';
import type { Lens } from '@/graph/lens';
import type { ProtoChip } from '@/graph/protoFilter';
import { protoChipText } from '@/graph/protoFilter';
import type { FocusDir } from '@/graph/neighbourhood';
import { MAX_HOPS } from '@/graph/neighbourhood';
import { cn } from '@/lib/cn';

import { LENS_ICON } from './LensBar';

export const DIR_TEXT: Record<FocusDir, { label: string; question: string; icon: LucideIcon }> = {
  in: {
    label: 'Upstream',
    question: 'Who reaches this? Devices and zones that initiate connections to it',
    icon: ArrowRightToLine,
  },
  out: {
    label: 'Downstream',
    question: 'What does it depend on? What it initiates connections to',
    icon: ArrowRightFromLine,
  },
  both: { label: 'Both', question: 'Everything connected to it, cabling included', icon: ArrowLeftRight },
};

export interface ContextBarProps {
  lens: Lens;
  onHome: () => void;
  focus?: {
    label: string;
    /** The device is folded into this zone or cluster at the current level of detail. */
    via?: string;
    dir: FocusDir;
    hops: number;
    upstream: number;
    downstream: number;
    /** Directional walks follow flows only: disabled when the lens draws cabling only. */
    directional: boolean;
  };
  onDir: (dir: FocusDir) => void;
  onHops: (hops: number) => void;
  onClearFocus: () => void;
  /** undefined = no path asked; null = asked but not connected. */
  path?: { labels: string[]; hops: number } | null;
  onClearPath: () => void;
  pathFrom?: string;
  onCancelPathFrom: () => void;
  selection?: { label: string; canIsolate: boolean };
  onIsolate: (dir: FocusDir) => void;
  onTrace: () => void;
  /**
   * "Writes only": isolates the flows on which writes to OT devices were observed. Shown
   * when the view has some (`targets` = devices written to), or while it is on.
   */
  writes?: { targets: number; on: boolean; onToggle: () => void };
  /** "New" lens: the cut-off, what is new since then, and a way to change the cut-off. */
  newSince?: {
    /** Reads after "since": "your last visit (2026-12-04 18:20)", "24 hours ago". */
    label: string;
    /** undefined while loading. */
    devices?: number;
    conversations?: number;
    capped: boolean;
    spec: string;
    choices: ReadonlyArray<{ spec: string; label: string }>;
    onPick: (spec: string) => void;
    /** The new devices as a table (Devices page, `new=1`). */
    listHref: string;
  };
  /** Protocol quick filter: chips for the protocols on screen, writing `proto:` to the filter. */
  protocols?: {
    items: ProtoChip[];
    active: readonly string[];
    onToggle: (proto: string) => void;
    onClear: () => void;
  };
}

const Sep = () => <ChevronRight size={14} className="shrink-0 text-muted" aria-hidden />;

function Seg({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return (
    <div
      role="group"
      aria-label={label}
      className={cn('flex items-center gap-px rounded-md border border-border bg-surface-2 p-px', className)}
    >
      {children}
    </div>
  );
}

function SegButton({
  pressed,
  onClick,
  title,
  disabled,
  children,
}: {
  pressed: boolean;
  onClick: () => void;
  title?: string;
  disabled?: boolean;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-pressed={pressed}
      title={title}
      disabled={disabled}
      onClick={onClick}
      className={cn(
        'flex h-6 items-center gap-1 rounded-[5px] px-1.5 text-xs whitespace-nowrap outline-none focus-visible:ring-2 focus-visible:ring-focus disabled:opacity-40',
        pressed ? 'bg-accent text-accent-fg font-medium' : 'text-muted hover:bg-surface-3 hover:text-fg',
      )}
    >
      {children}
    </button>
  );
}

function Action({
  icon: Icon,
  onClick,
  children,
  title,
}: {
  icon: LucideIcon;
  onClick: () => void;
  children: ReactNode;
  title?: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      className="flex h-6 items-center gap-1 rounded-md border border-border bg-surface px-1.5 text-xs font-medium whitespace-nowrap text-fg outline-none hover:border-accent hover:bg-accent-soft focus-visible:ring-2 focus-visible:ring-focus"
    >
      <Icon size={13} aria-hidden className="text-accent" />
      {children}
    </button>
  );
}

function Close({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button
      type="button"
      aria-label={label}
      title={`${label} (Esc)`}
      onClick={onClick}
      className="ml-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-muted outline-none hover:bg-surface-3 hover:text-fg focus-visible:ring-2 focus-visible:ring-focus"
    >
      <X size={14} aria-hidden />
    </button>
  );
}

const Chip = ({ children, title }: { children: ReactNode; title?: string }) => (
  <b
    title={title}
    className="max-w-[16rem] truncate rounded bg-surface-3 px-1.5 py-0.5 text-xs font-semibold text-fg"
  >
    {children}
  </b>
);

const CHIPS_SHOWN = 6;

/** "Protocols: s7comm · modbus · opcua …": one click isolates a kind of traffic. */
function ProtoChips({ items, active, onToggle, onClear }: NonNullable<ContextBarProps['protocols']>) {
  if (!items.length && !active.length) return null;
  // Active ones stay in view even when they are not among the busiest.
  const head = items.slice(0, CHIPS_SHOWN);
  for (const a of active)
    if (!head.some((c) => c.proto === a))
      head.push(items.find((c) => c.proto === a) ?? { proto: a, guessed: false, bytes: 0, edges: 0 });
  const rest = items.filter((c) => !head.includes(c));
  const chip = (c: ProtoChip) => {
    const on = active.includes(c.proto);
    const others = active.filter((a) => a !== c.proto);
    const title = on
      ? `Showing only ${active.join(', ')} traffic. Click to drop ${c.proto}`
      : [
          `Show only ${c.proto} traffic${active.length ? ` (with ${active.join(', ')})` : ''}`,
          c.edges ? `${c.edges} edge${c.edges === 1 ? '' : 's'} on screen` : '',
          c.guessed ? 'guessed from the port number' : '',
        ]
          .filter(Boolean)
          .join(' · ');
    return (
      <button
        key={c.proto}
        type="button"
        aria-pressed={on}
        aria-label={`${protoChipText(c)}${on && others.length ? `, with ${others.join(', ')}` : ''}`}
        onClick={() => onToggle(c.proto)}
        title={title}
        className={cn(
          'h-6 rounded-full border px-2 font-mono text-[11px] whitespace-nowrap outline-none focus-visible:ring-2 focus-visible:ring-focus',
          on
            ? 'border-accent bg-accent font-semibold text-accent-fg'
            : cn(
                'bg-surface text-fg hover:border-accent hover:bg-accent-soft',
                c.guessed ? 'border-dashed border-border-strong' : 'border-border',
              ),
        )}
      >
        {protoChipText(c)}
      </button>
    );
  };
  return (
    <div role="group" aria-label="Show only a protocol" className="flex flex-wrap items-center gap-1">
      <span className="pr-0.5 text-xs text-muted">Protocols</span>
      {head.map(chip)}
      {rest.length > 0 && (
        <Popover>
          <PopoverTrigger asChild>
            <button
              type="button"
              aria-label={`${rest.length} more protocols`}
              className="h-6 rounded-full px-1.5 text-xs text-muted outline-none hover:bg-surface-3 hover:text-fg focus-visible:ring-2 focus-visible:ring-focus"
            >
              +{rest.length}
            </button>
          </PopoverTrigger>
          <PopoverContent align="end" className="flex max-w-80 flex-wrap gap-1">
            {rest.map(chip)}
          </PopoverContent>
        </Popover>
      )}
      {active.length > 0 && <Close label="Show every protocol" onClick={onClear} />}
    </div>
  );
}

/** The map's write marker: a "W" in a disc (shape and letter, not colour alone). */
export const WriteGlyph = ({ inverted }: { inverted?: boolean }) => (
  <span
    aria-hidden
    className={cn(
      'inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[9px] font-extrabold',
      inverted ? 'bg-accent-fg text-accent' : 'bg-fg text-bg',
    )}
  >
    W
  </span>
);

function WritesToggle({ targets, on, onToggle }: NonNullable<ContextBarProps['writes']>) {
  const n = `${targets} device${targets === 1 ? '' : 's'} written to`;
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onToggle}
      title={
        on
          ? 'Showing only the flows that write to OT devices. Click to show every flow'
          : `Show only the flows that write to OT devices (values or state changed, not only read) · ${n}`
      }
      className={cn(
        'flex h-6 items-center gap-1.5 rounded-full border pr-2 pl-1 text-xs whitespace-nowrap outline-none focus-visible:ring-2 focus-visible:ring-focus',
        on
          ? 'border-accent bg-accent font-semibold text-accent-fg'
          : 'border-border bg-surface text-fg hover:border-accent hover:bg-accent-soft',
      )}
    >
      <WriteGlyph inverted={on} />
      Writes only
      <span className={cn('tabular-nums', on ? 'opacity-85' : 'text-muted')}>{targets}</span>
    </button>
  );
}

function NewSince(n: NonNullable<ContextBarProps['newSince']>) {
  const known = n.devices !== undefined && n.conversations !== undefined;
  const nothing = known && n.devices === 0 && n.conversations === 0;
  const more = n.capped ? '+' : '';
  return (
    <>
      <span className="text-xs text-muted">since {n.label}</span>
      <Seg label="New since">
        {n.choices.map((c) => (
          <SegButton key={c.spec} pressed={n.spec === c.spec} onClick={() => n.onPick(c.spec)}>
            {c.label}
          </SegButton>
        ))}
      </Seg>
      <span className="text-xs tabular-nums" role="status">
        {!known ? (
          <span className="text-muted">Looking for new items…</span>
        ) : nothing ? (
          <span className="text-muted">Nothing new: try a longer span</span>
        ) : (
          <>
            <b className="font-semibold">
              {n.devices}
              {more} new device{n.devices === 1 ? '' : 's'}
            </b>
            <span className="text-muted"> · </span>
            <b className="font-semibold">
              {n.conversations}
              {more} new conversation{n.conversations === 1 ? '' : 's'}
            </b>
          </>
        )}
      </span>
      {known && !!n.devices && (
        <Link
          to={n.listHref}
          className="rounded text-xs text-accent underline-offset-2 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-focus"
        >
          List them
        </Link>
      )}
    </>
  );
}

/**
 * One line at the top of the canvas saying what the map shows now, breadcrumb style
 * (Lens › focus › direction · hops), with a one-click way out at every level.
 */
export function ContextBar(p: ContextBarProps) {
  const { icon: LensIcon, color } = LENS_ICON[p.lens.key];
  const atHome = !p.focus && p.path === undefined && !p.pathFrom && !p.selection;
  let tail: ReactNode;
  if (p.pathFrom) {
    tail = (
      <>
        <Sep />
        <Route size={14} aria-hidden className="shrink-0 text-accent" />
        <span className="text-xs">
          Trace from <Chip>{p.pathFrom}</Chip>
        </span>
        <span className="flex items-center gap-1 text-xs text-muted">
          <MousePointerClick size={13} aria-hidden /> click the destination
        </span>
        <Close label="Cancel the trace" onClick={p.onCancelPathFrom} />
      </>
    );
  } else if (p.path !== undefined) {
    tail = (
      <>
        <Sep />
        <Route size={14} aria-hidden className="shrink-0 text-accent" />
        {p.path ? (
          <span className="flex min-w-0 flex-wrap items-center gap-1 text-xs">
            {p.path.labels.map((l, i) => (
              <span key={`${i}-${l}`} className="flex items-center gap-1">
                {i > 0 && <span className="text-muted">→</span>}
                <Chip>{l}</Chip>
              </span>
            ))}
            <span className="text-muted tabular-nums">
              · {p.path.hops} hop{p.path.hops === 1 ? '' : 's'}
            </span>
          </span>
        ) : (
          <span className="text-xs text-warn">
            No path over the visible edges: try another lens or widen the filter
          </span>
        )}
        <Close label="Clear the path" onClick={p.onClearPath} />
      </>
    );
  } else if (p.focus) {
    const f = p.focus;
    tail = (
      <>
        <Sep />
        <Focus size={14} aria-hidden className="shrink-0 text-accent" />
        <Chip title={f.via ? `${f.label}, shown inside ${f.via}` : f.label}>{f.label}</Chip>
        {f.via && <span className="text-xs text-muted">in {f.via}</span>}
        <Sep />
        <Seg label="Direction">
          {(['in', 'both', 'out'] as const).map((d) => {
            const { label, question, icon: Icon } = DIR_TEXT[d];
            const count = d === 'in' ? f.upstream : d === 'out' ? f.downstream : undefined;
            const off = d !== 'both' && !f.directional;
            return (
              <SegButton
                key={d}
                pressed={f.dir === d}
                onClick={() => p.onDir(d)}
                disabled={off}
                title={off ? 'Cabling has no direction: pick a flow lens' : question}
              >
                <Icon size={12} aria-hidden />
                {label}
                {count !== undefined && <span className="tabular-nums opacity-80">{count}</span>}
              </SegButton>
            );
          })}
        </Seg>
        <Seg label="Depth">
          {Array.from({ length: MAX_HOPS }, (_, i) => i + 1).map((h) => (
            <SegButton
              key={h}
              pressed={f.hops === h}
              onClick={() => p.onHops(h)}
              title={`${h} hop${h > 1 ? 's' : ''} away`}
            >
              {h}
            </SegButton>
          ))}
          <span className="px-1 text-xs text-muted">hop{f.hops > 1 ? 's' : ''}</span>
        </Seg>
        <span className="text-xs text-muted tabular-nums" role="status">
          {f.upstream} upstream · {f.downstream} downstream
        </span>
        <Close label="Show everything" onClick={p.onClearFocus} />
      </>
    );
  } else if (p.selection) {
    const s = p.selection;
    tail = (
      <>
        <Sep />
        <Chip>{s.label}</Chip>
        {s.canIsolate && (
          <>
            <Action icon={Focus} onClick={() => p.onIsolate('both')} title="Show only its neighbourhood">
              Isolate
            </Action>
            <Action icon={ArrowRightToLine} onClick={() => p.onIsolate('in')} title={DIR_TEXT.in.question}>
              Who reaches this?
            </Action>
            <Action
              icon={ArrowRightFromLine}
              onClick={() => p.onIsolate('out')}
              title={DIR_TEXT.out.question}
            >
              What does it depend on?
            </Action>
          </>
        )}
        <Action icon={Route} onClick={p.onTrace} title="Then click the destination on the map">
          Trace path…
        </Action>
      </>
    );
  }
  return (
    <nav
      aria-label="Map context"
      className="flex min-h-7 w-full max-w-full flex-wrap items-center gap-1.5 text-sm"
    >
      <button
        type="button"
        onClick={p.onHome}
        disabled={atHome}
        title={atHome ? p.lens.question : `Back to the ${p.lens.label} lens`}
        className="flex h-6 items-center gap-1.5 rounded-md px-1.5 text-xs font-semibold text-fg outline-none enabled:hover:bg-surface-3 focus-visible:ring-2 focus-visible:ring-focus disabled:cursor-default"
      >
        <LensIcon size={14} aria-hidden style={{ color }} />
        {p.lens.label}
      </button>
      {p.newSince && <NewSince {...p.newSince} />}
      {tail ??
        (!p.newSince && (
          <span className="hidden items-center gap-1 pr-1 text-xs text-muted sm:flex">
            {p.lens.question}
            <span aria-hidden>·</span>
            right-click a node for actions, <Kbd>Esc</Kbd> steps back
          </span>
        ))}
      <div className="ml-auto flex flex-wrap items-center gap-2">
        {p.writes && (p.writes.targets > 0 || p.writes.on) && <WritesToggle {...p.writes} />}
        {p.protocols && <ProtoChips {...p.protocols} />}
      </div>
    </nav>
  );
}
