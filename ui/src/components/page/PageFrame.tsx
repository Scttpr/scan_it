/**
 * The frame shared by the "assess" and "act" pages (Remote access, Coverage, Review, Admin):
 * one header (icon, title, the question the page answers, primary actions), an optional
 * filter slot (the same QueryBar as Devices and Flows) and tab strip, then a scrolling body
 * at one width and padding, with room for the detail slide-over on the right.
 *
 * Every page using it starts at the same place and keeps the same width, so moving between
 * them does not make the content jump.
 */
import type { ReactNode } from 'react';

import type { VerdictTone } from '@/components/assess/logic';
import { cn } from '@/lib/cn';
import { useUrlState } from '@/lib/url';

export interface PageFrameProps {
  icon?: ReactNode;
  title: string;
  /** One line: the question this page answers. */
  question: ReactNode;
  /** Primary actions, right-aligned in the header. */
  actions?: ReactNode;
  /** A filter bar (QueryBar) under the header, full width. */
  filter?: ReactNode;
  /** A tab strip or segmented control under the header (and filter). */
  tabs?: ReactNode;
  /** The detail slide-over (DetailHost); the body leaves room for it while `sel` is set. */
  aside?: ReactNode;
  /** Rendered instead of the scrolling body (e.g. a Tabs root needing its own layout). */
  children: ReactNode;
  /** Body without the scroll container, for pages that manage their own scrolling. */
  bare?: boolean;
  className?: string;
}

/** The content width every framed page uses. */
export const PAGE_BODY = 'w-full max-w-[96rem] px-4 py-4';

export function PageFrame({
  icon,
  title,
  question,
  actions,
  filter,
  tabs,
  aside,
  children,
  bare,
  className,
}: PageFrameProps) {
  const { params } = useUrlState();
  const panel = !!aside && !!params.get('sel');
  return (
    <div className={cn('relative flex min-h-0 flex-1 flex-col', className)}>
      <header className="flex flex-wrap items-start gap-x-3 gap-y-2 border-b border-border bg-surface px-4 pt-3 pb-2.5">
        {/* On a phone the actions wrap under the title instead of pushing the page sideways. */}
        <div className="min-w-[min(100%,16rem)] flex-1">
          <h1 className="flex items-center gap-2 text-base leading-6 font-semibold">
            {icon && (
              <span className="text-muted [&_svg]:size-4" aria-hidden>
                {icon}
              </span>
            )}
            {title}
          </h1>
          <p className="mt-0.5 truncate text-sm text-muted" data-testid="page-question">
            {question}
          </p>
        </div>
        {actions && <div className="flex shrink-0 flex-wrap items-center gap-2 pt-0.5">{actions}</div>}
      </header>
      {filter}
      {tabs && <div className="bg-surface">{tabs}</div>}
      <div className={cn('flex min-h-0 flex-1 flex-col', panel && 'mr-[min(30rem,92vw)]')}>
        {bare ? children : <div className="min-h-0 flex-1 overflow-auto">{children}</div>}
      </div>
      {aside}
    </div>
  );
}

/** The body column of a framed page. */
export function PageBody({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn(PAGE_BODY, className)}>{children}</div>;
}

export type { VerdictTone };

const VERDICT_TEXT: Record<VerdictTone, string> = {
  danger: 'text-danger',
  warn: 'text-warn',
  ok: 'text-ok',
  neutral: 'text-fg',
};
const VERDICT_BORDER: Record<VerdictTone, string> = {
  danger: 'border-danger/60',
  warn: 'border-warn/50',
  ok: 'border-border',
  neutral: 'border-border',
};

/**
 * One fact of a page verdict: a number and what it means. Colour follows the shared
 * semantics: red = risk or violation, amber = needs attention or uncertain, green = good,
 * grey = neutral. The number is never the only cue (the label says it).
 */
export function VerdictTile({
  label,
  value,
  tone = 'neutral',
  detail,
}: {
  label: string;
  value: ReactNode;
  tone?: VerdictTone;
  detail?: ReactNode;
}) {
  return (
    <div className={cn('min-w-0 rounded-md border bg-surface px-3 py-2', VERDICT_BORDER[tone])}>
      <dt className="text-2xs text-muted">{label}</dt>
      <dd className={cn('text-xl leading-7 font-semibold tabular-nums', VERDICT_TEXT[tone])}>{value}</dd>
      {detail && <dd className="truncate text-2xs text-muted">{detail}</dd>}
    </div>
  );
}

/**
 * A two-or-three-way view switch (radio group) for a page header. Keyboard as for native radios:
 * one tab stop, arrow keys move the choice.
 */
export function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: ReadonlyArray<{ value: T; label: ReactNode; title?: string }>;
  onChange: (v: T) => void;
}) {
  return (
    <div
      role="radiogroup"
      aria-label={label}
      className="inline-flex h-7 max-w-full items-center rounded-md border border-border bg-surface-2 p-0.5"
      onKeyDown={(e) => {
        const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
        if (!step) return;
        e.preventDefault();
        const i = options.findIndex((o) => o.value === value);
        const next = options[(i + step + options.length) % options.length]!;
        onChange(next.value);
        e.currentTarget.querySelectorAll<HTMLButtonElement>('[role=radio]')[options.indexOf(next)]?.focus();
      }}
    >
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          tabIndex={value === o.value ? 0 : -1}
          title={o.title}
          onClick={() => onChange(o.value)}
          className={cn(
            'inline-flex h-full items-center gap-1.5 rounded px-2 text-sm whitespace-nowrap',
            value === o.value ? 'bg-surface font-medium text-fg shadow-sm' : 'text-muted hover:text-fg',
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}
