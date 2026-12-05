import type { ReactNode } from 'react';
import { Link } from 'react-router';

import type { ParamPatch } from '@/lib/url';
import { useGlobalSearch } from '@/lib/url';
import { cn } from '@/lib/cn';

/**
 * Opens the map with the given parameters (team URL contract: focus / dir / hops / sel / q).
 * On the map itself (`onMap` given) the current URL is patched, so the panel and the rest of
 * the view stay; elsewhere it is a link to /map.
 */
export function MapLink({
  params,
  onMap,
  className,
  children,
  title,
  pressed,
}: {
  params: ParamPatch;
  onMap?: (p: ParamPatch) => void;
  className?: string;
  children: ReactNode;
  title?: string;
  /** On the map: the view this button sets is the one showing. */
  pressed?: boolean;
}) {
  const clean = Object.fromEntries(
    Object.entries(params).filter((e): e is [string, string] => typeof e[1] === 'string' && e[1] !== ''),
  );
  const search = useGlobalSearch(clean);
  if (onMap)
    return (
      <button
        type="button"
        className={className}
        title={title}
        aria-pressed={pressed}
        onClick={() => onMap(params)}
      >
        {children}
      </button>
    );
  return (
    <Link to={{ pathname: '/map', search }} className={className} title={title}>
      {children}
    </Link>
  );
}

/** Button look for links and buttons in the panel (same as `Button size="sm"`). */
export const actionClass = (variant: 'default' | 'primary' | 'ghost' | 'pressed' = 'default') =>
  cn(
    'inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border px-2 text-sm font-medium whitespace-nowrap transition-colors select-none',
    variant === 'primary' && 'border-transparent bg-accent text-accent-fg hover:opacity-90',
    variant === 'default' && 'border-border-strong bg-surface text-fg hover:bg-surface-2',
    variant === 'ghost' && 'border-transparent text-fg hover:bg-surface-3',
    variant === 'pressed' && 'border-accent bg-accent-soft text-fg shadow-[inset_0_-2px_0_var(--accent)]',
  );
