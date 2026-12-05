/**
 * One question of the home page: the question, a big answer in the shared verdict colours,
 * one sentence of explanation, a small picture of the evidence and one primary action.
 * Loading, error, skipped and "hidden for your role" states keep the question visible.
 */
import { ArrowRight, EyeOff, RotateCw } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';

import { cn } from '@/lib/cn';
import { errorMessage } from '@/components/ui';
import { useGlobalSearch } from '@/lib/url';

import type { Answer, VerdictTone } from './answers';
import type { CardState } from './useHomeAnswers';

export const TONE_TEXT: Record<VerdictTone, string> = {
  danger: 'text-danger',
  warn: 'text-warn',
  ok: 'text-ok',
  neutral: 'text-fg',
};

const TONE_PILL: Record<VerdictTone, { label: string; className: string }> = {
  danger: { label: 'Risk', className: 'bg-danger-soft text-danger' },
  warn: { label: 'Check', className: 'bg-warn-soft text-warn' },
  ok: { label: 'Fine', className: 'bg-ok-soft text-ok' },
  neutral: { label: 'Info', className: 'bg-surface-3 text-muted' },
};

const TONE_EDGE: Record<VerdictTone, string> = {
  danger: 'before:bg-danger',
  warn: 'before:bg-warn',
  ok: 'before:bg-ok',
  neutral: 'before:bg-border-strong',
};

/** Resolves an in-app link (`/flows?view=matrix`) with the global parameters (site, window). */
export function useWithGlobal(): (to: string) => { pathname: string; search: string } {
  const global = useGlobalSearch();
  return (to: string) => {
    const [pathname = '/', q = ''] = to.split('?');
    const params = new URLSearchParams(q);
    new URLSearchParams(global).forEach((v, k) => {
      if (!params.has(k)) params.set(k, v);
    });
    const s = params.toString();
    return { pathname, search: s ? `?${s}` : '' };
  };
}

export function QuestionCard<A extends Answer>({
  id,
  icon,
  question,
  state,
  children,
  className,
}: {
  id: string;
  icon: ReactNode;
  question: string;
  state: CardState<A>;
  /** The evidence picture, from the answer. */
  children?: (a: A) => ReactNode;
  className?: string;
}) {
  const withGlobal = useWithGlobal();
  const titleId = `q-${id}`;
  const ready = state.status === 'ready' ? state.answer : undefined;
  const tone = ready?.tone ?? 'neutral';
  return (
    <article
      aria-labelledby={titleId}
      aria-busy={state.status === 'loading' || undefined}
      data-testid={`card-${id}`}
      data-tone={ready ? tone : state.status}
      className={cn(
        'relative flex min-w-0 flex-col overflow-hidden rounded-lg border bg-surface shadow-xs',
        "before:absolute before:inset-x-0 before:top-0 before:h-[3px] before:content-['']",
        ready ? TONE_EDGE[tone] : 'before:bg-transparent',
        ready && tone === 'danger'
          ? 'border-danger/45'
          : ready && tone === 'warn'
            ? 'border-warn/45'
            : 'border-border',
        className,
      )}
    >
      <header className="flex items-start gap-2 px-4 pt-4">
        <span className="mt-0.5 text-muted [&_svg]:size-4" aria-hidden>
          {icon}
        </span>
        <h2 id={titleId} className="min-w-0 flex-1 text-[15px] leading-5 font-semibold text-fg">
          {question}
        </h2>
        {ready && (
          <span
            className={cn(
              'shrink-0 rounded px-1.5 text-2xs leading-5 font-semibold tracking-wide uppercase',
              TONE_PILL[tone].className,
            )}
          >
            {TONE_PILL[tone].label}
          </span>
        )}
      </header>

      {state.status === 'loading' && <CardSkeleton />}
      {state.status === 'hidden' && (
        <div className="flex flex-1 flex-col items-start gap-1 px-4 pt-3 pb-4 text-sm text-muted">
          <span className="flex items-center gap-1.5 font-medium">
            <EyeOff size={14} aria-hidden /> Hidden for your role
          </span>
          <span className="text-xs">Operators and admins see this answer.</span>
        </div>
      )}
      {state.status === 'skipped' && (
        <p className="flex-1 px-4 pt-3 pb-4 text-sm text-muted">{state.reason}</p>
      )}
      {state.status === 'error' && (
        <div className="flex flex-1 flex-col items-start gap-2 px-4 pt-3 pb-4 text-sm">
          <span className="text-danger">Could not get the answer: {errorMessage(state.error)}</span>
          <button
            type="button"
            onClick={state.retry}
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border-strong px-2 text-sm font-medium hover:bg-surface-2"
          >
            <RotateCw size={13} aria-hidden /> Retry
          </button>
        </div>
      )}
      {ready && (
        <>
          <div className="px-4 pt-2">
            <p className="flex flex-wrap items-baseline gap-x-2" data-testid="answer">
              {ready.verdict && (
                <span className={cn('text-2xl leading-9 font-semibold', TONE_TEXT[tone])}>
                  {ready.verdict} ·
                </span>
              )}
              <span
                className={cn(
                  'text-[2rem] leading-9 font-semibold tracking-tight tabular-nums',
                  TONE_TEXT[tone],
                )}
              >
                {ready.value}
              </span>
              <span className="text-sm font-medium text-fg">{ready.unit}</span>
            </p>
            <p className="mt-1 text-sm leading-5 text-muted">{ready.explain}</p>
            {state.status === 'ready' && state.note && <p className="mt-1 text-xs text-warn">{state.note}</p>}
          </div>
          <div className="min-h-0 flex-1 px-4 pt-3">{children?.(ready)}</div>
          <footer className="mt-3 flex items-center gap-3 border-t border-border px-4 py-2.5">
            <Link
              to={withGlobal(ready.action.to)}
              className="inline-flex h-8 max-w-full min-w-0 items-center gap-1.5 rounded-md bg-accent px-3 text-sm font-medium whitespace-nowrap text-accent-fg hover:opacity-90"
            >
              <span className="truncate">{ready.action.label}</span>
              <ArrowRight size={14} className="shrink-0" aria-hidden />
            </Link>
            {ready.secondary && (
              <Link
                to={withGlobal(ready.secondary.to)}
                className="min-w-0 truncate text-sm font-medium text-muted [flex-shrink:4] underline-offset-2 hover:text-fg hover:underline"
              >
                {ready.secondary.label}
              </Link>
            )}
          </footer>
        </>
      )}
    </article>
  );
}

function CardSkeleton() {
  return (
    <div className="flex flex-1 flex-col gap-2 px-4 pt-3 pb-4" aria-hidden>
      <div className="h-8 w-28 animate-pulse rounded bg-surface-3" />
      <div className="h-3 w-full animate-pulse rounded bg-surface-3" />
      <div className="h-3 w-3/4 animate-pulse rounded bg-surface-3" />
      <div className="mt-2 h-14 w-full animate-pulse rounded bg-surface-2" />
    </div>
  );
}
