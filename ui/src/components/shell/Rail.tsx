/**
 * The main navigation rail: pages grouped by intent (Explore, Assess, Act), Help and Admin at
 * the bottom. Expanded it shows group headings and labels; collapsed it is an icon strip with
 * tooltips. Every link keeps its plain label as accessible name ("Map", "Devices"…).
 */
import { ChevronsLeft, ChevronsRight, Network } from 'lucide-react';
import { Link, useLocation } from 'react-router';

import { Kbd, Tooltip } from '@/components/ui';
import { cn } from '@/lib/cn';
import { useGlobalSearch } from '@/lib/url';

import type { NavPage } from './nav';
import { NAV_GROUPS, pageFor, visiblePages } from './nav';

/** A count on a rail entry. `tone` is the colour of the main number; `extra` a quieter second one. */
export interface RailBadge {
  count: number;
  tone: 'danger' | 'warn' | 'accent';
  /** Read by screen readers after the link name, e.g. "3 critical, 9 unseen changes". */
  label: string;
  /** Shown after the main count when expanded, e.g. the other unseen changes. */
  extra?: number;
}

const BADGE_SOLID: Record<RailBadge['tone'], string> = {
  danger: 'bg-danger text-surface',
  warn: 'bg-warn text-surface',
  accent: 'bg-accent text-accent-fg',
};
const BADGE_SOFT: Record<RailBadge['tone'], string> = {
  danger: 'bg-danger text-surface',
  warn: 'bg-warn-soft text-warn',
  accent: 'bg-accent-soft text-accent',
};

const short = (n: number) => (n > 99 ? '99+' : String(n));

function RailLink({ page, collapsed, badge }: { page: NavPage; collapsed: boolean; badge?: RailBadge }) {
  const search = useGlobalSearch();
  const { pathname } = useLocation();
  // Computed here, not with NavLink's className callback: the Tooltip trigger (Radix Slot)
  // merges class names as strings and would drop a callback.
  const isActive = pageFor(pathname)?.to === page.to;
  const Icon = page.icon;
  const count = badge?.count ? short(badge.count) : '';
  const link = (
    <Link
      to={{ pathname: page.to, search }}
      aria-current={isActive ? 'page' : undefined}
      className={cn(
        'relative flex h-8 w-full items-center gap-2.5 rounded-md text-sm transition-colors',
        collapsed ? 'justify-center' : 'px-2.5',
        isActive
          ? 'bg-accent-soft font-semibold text-fg'
          : 'font-medium text-muted hover:bg-surface-3 hover:text-fg',
      )}
    >
      {isActive && (
        <span
          aria-hidden
          className={cn('absolute top-1.5 bottom-1.5 left-0 w-[3px] rounded-r-full bg-accent')}
        />
      )}
      <span aria-hidden className={cn('relative', isActive && 'text-accent')}>
        <Icon size={17} strokeWidth={isActive ? 2.25 : 2} />
        {collapsed && count && (
          <span
            className={cn(
              'absolute -top-1.5 -right-2 min-w-4 rounded-full px-1 text-center text-[10px] leading-4 font-semibold tabular-nums ring-2 ring-surface',
              BADGE_SOLID[badge!.tone],
            )}
          >
            {count}
          </span>
        )}
      </span>
      <span className={cn(collapsed ? 'sr-only' : 'min-w-0 flex-1 truncate')}>{page.label}</span>
      {!collapsed && count && (
        <span aria-hidden className="flex shrink-0 items-center gap-0.5">
          <span
            className={cn(
              'min-w-5 rounded-full px-1 text-center text-2xs leading-5 font-semibold tabular-nums',
              BADGE_SOFT[badge!.tone],
            )}
          >
            {count}
          </span>
          {!!badge!.extra && (
            <span className="min-w-5 rounded-full bg-surface-3 px-1 text-center text-2xs leading-5 font-medium text-muted tabular-nums">
              {badge!.extra > 99 ? '99+' : `+${badge!.extra}`}
            </span>
          )}
        </span>
      )}
      {!!badge?.count && <span className="sr-only">, {badge.label}</span>}
    </Link>
  );
  return (
    <Tooltip
      side="right"
      label={
        <span className="flex max-w-60 flex-col gap-0.5 py-0.5">
          <span className="flex items-center gap-2 font-semibold">
            {page.label}
            <span className="ml-auto font-mono text-2xs opacity-70">g {page.key}</span>
          </span>
          <span className="opacity-80">{page.question}</span>
        </span>
      }
    >
      {link}
    </Tooltip>
  );
}

export function Rail({
  collapsed,
  onToggle,
  canReview,
  toReview,
  changes,
}: {
  collapsed: boolean;
  onToggle: () => void;
  canReview: boolean;
  toReview: number;
  /** Unseen changes worth a badge (info left out); critical ones are drawn in red. */
  changes?: { critical: number; warning: number; total: number };
}) {
  const badgeFor = (to: string): RailBadge | undefined => {
    if (to === '/review' && toReview)
      return { count: toReview, tone: 'warn', label: `${toReview} to review` };
    if (to === '/changes' && changes?.total) {
      const { critical, warning, total } = changes;
      const label = `${critical ? `${critical} critical, ` : ''}${total} unseen ${total === 1 ? 'change' : 'changes'}`;
      // Critical first and in red: the number that should make someone click.
      if (critical) return { count: critical, tone: 'danger', label, extra: total - critical || undefined };
      return { count: total, tone: warning ? 'warn' : 'accent', label };
    }
    return undefined;
  };
  const pages = visiblePages(canReview);
  const top = NAV_GROUPS.filter((g) => g.id !== 'more');
  return (
    <nav
      aria-label="Main"
      className={cn(
        'flex shrink-0 flex-col border-r border-border bg-surface py-2 transition-[width] duration-150',
        collapsed ? 'w-14 px-2' : 'w-52 px-3',
      )}
    >
      <div className={cn('mb-3 flex h-8 items-center gap-2', collapsed ? 'justify-center' : 'px-1')}>
        <span
          className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-fg text-bg"
          aria-hidden
        >
          <Network size={16} />
        </span>
        {!collapsed && <span className="text-base font-semibold tracking-tight">scanit</span>}
      </div>
      <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto overflow-x-hidden">
        {top.map((g) => {
          const items = pages.filter((p) => p.group === g.id);
          if (!items.length) return null;
          return (
            <div key={g.id} role="group" aria-labelledby={`nav-${g.id}`} className="flex flex-col gap-0.5">
              <div
                id={`nav-${g.id}`}
                className={cn(
                  'px-2.5 pb-0.5 text-2xs font-semibold tracking-wider text-muted uppercase',
                  collapsed && 'sr-only',
                )}
              >
                {g.label}
              </div>
              {collapsed && g.id !== top[0]!.id && <div aria-hidden className="mx-2 mb-1 h-px bg-border" />}
              {items.map((p) => (
                <RailLink key={p.to} page={p} collapsed={collapsed} badge={badgeFor(p.to)} />
              ))}
            </div>
          );
        })}
      </div>
      <div className="mt-2 flex flex-col gap-0.5 border-t border-border pt-2">
        {pages
          .filter((p) => p.group === 'more')
          .map((p) => (
            <RailLink key={p.to} page={p} collapsed={collapsed} />
          ))}
        <Tooltip
          side="right"
          label={
            <span className="flex items-center gap-2">
              {collapsed ? 'Expand sidebar' : 'Collapse sidebar'} <Kbd>[</Kbd>
            </span>
          }
        >
          <button
            type="button"
            onClick={onToggle}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-expanded={!collapsed}
            className={cn(
              'flex h-8 w-full items-center gap-2.5 rounded-md text-sm font-medium text-muted hover:bg-surface-3 hover:text-fg',
              collapsed ? 'justify-center' : 'px-2.5',
            )}
          >
            {collapsed ? <ChevronsRight size={17} aria-hidden /> : <ChevronsLeft size={17} aria-hidden />}
            {!collapsed && <span>Collapse</span>}
          </button>
        </Tooltip>
      </div>
    </nav>
  );
}
