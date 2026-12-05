import { ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';
import { useEffect, useId, useRef } from 'react';

import { cn } from '@/lib/cn';

/** A collapsible block of secondary detail: one line when closed, its content when open. */
export function DetailSection({
  title,
  count,
  summary,
  open,
  onToggle,
  scrollOnMount,
  children,
}: {
  title: string;
  count?: number;
  /** One line shown next to the title (what is inside, or why it is empty / hidden). */
  summary?: ReactNode;
  open: boolean;
  onToggle: () => void;
  /** Bring it into view when the panel opens on it (a shared link to this section). */
  scrollOnMount?: boolean;
  children: ReactNode;
}) {
  const id = useId();
  const ref = useRef<HTMLElement>(null);
  useEffect(() => {
    if (scrollOnMount) ref.current?.scrollIntoView?.({ block: 'start' });
    // Only when it first appears.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <section
      ref={ref}
      aria-labelledby={`${id}-h`}
      className="scroll-mt-2 border-b border-border last:border-b-0"
    >
      <h3 id={`${id}-h`} className="m-0">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={`${id}-c`}
          onClick={onToggle}
          className="flex w-full items-center gap-2 px-1 py-2 text-left hover:bg-surface-2"
        >
          <ChevronRight
            size={14}
            aria-hidden
            className={cn('shrink-0 text-muted transition-transform', open && 'rotate-90')}
          />
          <span className="text-sm font-medium">{title}</span>
          {count !== undefined && (
            <span className="rounded bg-surface-3 px-1 text-2xs text-muted tabular-nums">{count}</span>
          )}
          {summary && <span className="ml-auto min-w-0 truncate pl-2 text-xs text-muted">{summary}</span>}
        </button>
      </h3>
      {open && (
        <div id={`${id}-c`} className="px-1 pt-1 pb-4">
          {children}
        </div>
      )}
    </section>
  );
}
