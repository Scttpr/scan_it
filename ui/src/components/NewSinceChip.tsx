/**
 * "New since…" quick filter for the tables: a toggle (URL `new=1`) and the cut-off choice
 * (URL `since`). Not a filter term: the server has no first-seen key, the page keeps the new
 * items itself (see `useNewDevices` / `useNewConversations`).
 */
import { Check, CheckCheck, ChevronDown, Sparkles } from 'lucide-react';

import { Menu, MenuContent, MenuItem, MenuLabel, MenuTrigger } from '@/components/ui';
import { cn } from '@/lib/cn';
import { formatDateTime } from '@/lib/format';
import type { UseSince } from '@/lib/since';
import { NEW_PARAM, SINCE_CHOICES, SINCE_PARAM, sinceParam } from '@/lib/since';
import { useUrlState } from '@/lib/url';

/** Short chip label for a cut-off. */
export function newSinceLabel(s: Pick<UseSince, 'spec' | 'fallback' | 'from'>): string {
  if (s.spec === 'lastvisit') return s.fallback ? 'New in 7 d' : 'New since last visit';
  if (s.spec === '24h') return 'New in 24 h';
  if (s.spec === '7d') return 'New in 7 d';
  return `New since ${s.from ? formatDateTime(s.from.getTime()) : s.spec}`;
}

const CHIP =
  'inline-flex h-7 items-center gap-1 border text-xs font-medium whitespace-nowrap transition-colors';

export function NewSinceChip({
  since,
  on,
  onToggle,
  count,
  capped,
}: {
  since: UseSince;
  on: boolean;
  onToggle: (on: boolean) => void;
  /** Items first seen after the cut-off, when known. */
  count?: number;
  capped?: boolean;
}) {
  const { patch } = useUrlState();
  const label = newSinceLabel(since);
  const tone = on
    ? 'border-accent bg-accent-soft text-fg'
    : 'border-border-strong bg-surface text-fg hover:bg-surface-2';
  const hint = `Only items first seen after ${since.from ? formatDateTime(since.from.getTime()) : '…'}${
    since.spec === 'lastvisit' && !since.fallback ? ' (your last visit)' : ''
  }`;
  return (
    <span className="inline-flex" data-testid="new-since-chip">
      <button
        type="button"
        aria-pressed={on}
        title={hint}
        onClick={() => onToggle(!on)}
        className={cn(CHIP, 'rounded-l-full border-r-0 pr-2 pl-2.5', tone)}
      >
        <Sparkles size={12} className="text-accent" aria-hidden />
        {label}
        {count !== undefined && count > 0 && (
          <span className="text-muted tabular-nums">
            {count.toLocaleString('en')}
            {capped && '+'}
          </span>
        )}
      </button>
      <Menu>
        <MenuTrigger asChild>
          <button
            type="button"
            aria-label="New since when?"
            className={cn(CHIP, 'rounded-r-full pr-2 pl-1.5', tone, on && 'border-l-accent/40')}
          >
            <ChevronDown size={13} className="text-muted" aria-hidden />
          </button>
        </MenuTrigger>
        <MenuContent className="w-52">
          <MenuLabel>New since</MenuLabel>
          {SINCE_CHOICES.map((c) => (
            <MenuItem
              key={c.spec}
              onSelect={() =>
                patch({ [SINCE_PARAM]: sinceParam(c.spec) || null, [NEW_PARAM]: '1' }, { replace: true })
              }
            >
              <span className="w-4">{since.spec === c.spec && <Check size={13} aria-hidden />}</span>
              {c.spec === 'lastvisit'
                ? `Your last visit${since.lastVisit ? ` (${formatDateTime(since.lastVisit.getTime())})` : ''}`
                : c.spec === '24h'
                  ? 'The last 24 hours'
                  : 'The last 7 days'}
            </MenuItem>
          ))}
        </MenuContent>
      </Menu>
    </span>
  );
}

/** Empty table under "New since…": a good state, said in green, with the way back. */
export function NothingNew({
  what,
  label,
  filtered,
  onShowAll,
}: {
  /** Singular noun, e.g. "device". */
  what: string;
  /** Cut-off label from `useSince` ("your last visit (…)", "24 hours ago"). */
  label: string;
  filtered: boolean;
  onShowAll: () => void;
}) {
  return (
    <div className="flex flex-1 items-start justify-center p-8" data-testid="nothing-new">
      <div className="flex max-w-md flex-col items-center gap-2 rounded-lg border border-ok/40 bg-ok-soft px-6 py-5 text-center">
        <CheckCheck size={22} className="text-ok" aria-hidden />
        <p className="text-sm font-semibold text-fg">
          No new {what}
          {filtered ? ' matching this filter' : ''} since {label}
        </p>
        <button type="button" onClick={onShowAll} className="text-sm font-medium text-accent hover:underline">
          Show every {what}
        </button>
      </div>
    </div>
  );
}
