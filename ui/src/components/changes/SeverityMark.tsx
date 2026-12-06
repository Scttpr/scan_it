/**
 * Severity of a change, drawn with colour AND shape so it reads without colour vision:
 * critical = octagon, warning = triangle, notice = dotted circle, info = small hollow circle.
 */
import { Circle, CircleDot, TriangleAlert } from 'lucide-react';

import type { ChangeSeverity } from '@/gen/scanit/v1/changes_pb';
import { cn } from '@/lib/cn';
import { formatAtLeast } from '@/lib/format';

import type { SeverityKey } from './feed';
import { severityMeta } from './feed';

export const SEVERITY_TEXT: Record<SeverityKey, string> = {
  critical: 'text-danger',
  warning: 'text-warn',
  notice: 'text-accent',
  info: 'text-muted',
};

export const SEVERITY_SOFT: Record<SeverityKey, string> = {
  critical: 'bg-danger-soft text-danger',
  warning: 'bg-warn-soft text-warn',
  notice: 'bg-accent-soft text-accent',
  info: 'bg-surface-3 text-muted',
};

export function SeverityIcon({ severity, size = 16 }: { severity: SeverityKey; size?: number }) {
  if (severity === 'critical')
    // A filled octagon (stop sign) with the mark cut out: the one shape that is solid.
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden>
        <polygon points="7.9,2 16.1,2 22,7.9 22,16.1 16.1,22 7.9,22 2,16.1 2,7.9" fill="currentColor" />
        <path d="M12 7v6" stroke="var(--surface)" strokeWidth="2.6" strokeLinecap="round" />
        <circle cx="12" cy="16.9" r="1.45" fill="var(--surface)" />
      </svg>
    );
  if (severity === 'warning') return <TriangleAlert size={size} strokeWidth={2.25} aria-hidden />;
  if (severity === 'notice') return <CircleDot size={size} aria-hidden />;
  return <Circle size={Math.round(size * 0.7)} aria-hidden />;
}

/** The marker at the start of a feed row: icon plus the severity as text for screen readers. */
export function SeverityMark({
  severity,
  size = 16,
  className,
  title,
}: {
  severity: ChangeSeverity | SeverityKey;
  size?: number;
  className?: string;
  title?: string;
}) {
  const m = severityMeta(severity);
  return (
    <span
      className={cn('inline-flex shrink-0 items-center justify-center', SEVERITY_TEXT[m.key], className)}
      title={title ?? m.label}
      data-severity={m.key}
    >
      <SeverityIcon severity={m.key} size={size} />
      <span className="sr-only">{m.label}:</span>
    </span>
  );
}

/** "3 critical" as a tinted pill with the same shape. */
export function SeverityPill({
  severity,
  count,
  capped,
  className,
}: {
  severity: SeverityKey;
  count: number;
  /** The server stopped counting: `count` is a lower bound. */
  capped?: boolean;
  className?: string;
}) {
  const m = severityMeta(severity);
  return (
    <span
      className={cn(
        'inline-flex h-6 items-center gap-1 rounded-full px-2 text-xs font-medium tabular-nums',
        count ? SEVERITY_SOFT[m.key] : 'bg-surface-3 text-muted',
        className,
      )}
      data-severity={m.key}
    >
      <SeverityIcon severity={m.key} size={12} />
      {formatAtLeast(count, capped)} {count === 1 && !capped ? m.one : m.many}
    </span>
  );
}
