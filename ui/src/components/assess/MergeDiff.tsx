/**
 * A merge candidate as a compact side-by-side diff: the two records as columns, the
 * identifiers they share first, then only the fields where they differ; fields on which
 * they agree are folded into one line, fields neither knows are left out.
 */
import { Check, PanelRightOpen } from 'lucide-react';
import type { ReactNode } from 'react';

import { identifierKindLabel } from '@/api/labels';
import { Badge, Button, Mono } from '@/components/ui';
import type { DeviceSummary, MergeCandidate } from '@/gen/scanit/v1/query_pb';
import { cn } from '@/lib/cn';

import type { DiffRow } from './logic';

export function MergeDiff({
  candidate: c,
  rows,
  onOpen,
}: {
  candidate: MergeCandidate;
  rows: readonly DiffRow[];
  onOpen: (d: DeviceSummary) => void;
}) {
  const a = c.deviceA;
  const b = c.deviceB;
  if (!a || !b) return null;
  const differ = rows.filter((r) => !r.same && !r.empty);
  const agree = rows.filter((r) => r.same);
  const name = (d: DeviceSummary) => d.displayName || d.primaryIp || d.id;
  const head = (d: DeviceSummary) => (
    <div className="flex min-w-0 flex-wrap items-center gap-1">
      {/* Names wrap rather than truncate: on a phone two columns leave a few letters. */}
      <span className="min-w-0 text-sm font-semibold [overflow-wrap:anywhere] max-sm:basis-full">
        {name(d)}
      </span>
      {d.provisional && (
        <Badge tone="warn" className="shrink-0">
          weak ID
        </Badge>
      )}
      <Button
        size="sm"
        variant="ghost"
        className="ml-auto h-6 shrink-0 px-1.5"
        onClick={() => onOpen(d)}
        aria-label={`Open ${name(d)} in the panel`}
      >
        <PanelRightOpen size={13} aria-hidden />
        {/* Icon only on a phone: two device columns leave no room for the word. */}
        <span className="hidden sm:inline">Open</span>
      </Button>
    </div>
  );
  const cell = (v: string, mono: boolean | undefined, changed: boolean): ReactNode => (
    <div
      className={cn(
        'min-w-0 rounded px-1.5 py-0.5 [overflow-wrap:anywhere]',
        changed && v && 'bg-surface-2',
        !v && 'text-muted',
      )}
      title={v || undefined}
    >
      {v ? mono ? <Mono>{v}</Mono> : v : 'unknown'}
    </div>
  );

  return (
    <div className="grid max-w-5xl grid-cols-[4.5rem_minmax(0,1fr)_minmax(0,1fr)] items-center sm:grid-cols-[7rem_minmax(0,1fr)_minmax(0,1fr)] gap-x-2 gap-y-0.5 text-xs">
      <div />
      {head(a)}
      {head(b)}
      <div className="py-0.5 text-muted">Shared</div>
      <div className="col-span-2 flex flex-wrap gap-1 py-0.5">
        {c.sharedIdentifiers.length ? (
          c.sharedIdentifiers.map((i, k) => (
            <Badge key={k} tone="accent">
              {identifierKindLabel(i.kind)} <Mono>{i.value}</Mono>
            </Badge>
          ))
        ) : (
          <span className="text-muted">no identifier in common</span>
        )}
      </div>
      {differ.map((r) => (
        <div key={r.label} className="contents">
          <div className="flex items-center gap-1 py-0.5 text-muted">
            <span className="font-bold text-warn" title="The two records differ" aria-hidden>
              ≠
            </span>
            <span className="sr-only">Differs: </span>
            {r.label}
          </div>
          {cell(r.a, r.mono, true)}
          {cell(r.b, r.mono, true)}
        </div>
      ))}
      {agree.length > 0 && (
        <>
          <div className="py-0.5 text-muted">Agree on</div>
          <div className="col-span-2 flex flex-wrap gap-x-3 gap-y-0.5 py-0.5">
            {agree.map((r) => (
              <span
                key={r.label}
                className="inline-flex min-w-0 items-center gap-1"
                title={`${r.label}: ${r.a}`}
              >
                <Check size={12} className="shrink-0 text-ok" aria-hidden />
                <span className="text-muted">{r.label}</span>
                <span className="max-w-[16rem] truncate">{r.mono ? <Mono>{r.a}</Mono> : r.a}</span>
              </span>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
