/** The Flows page's matrix view: GetGraphSummary folded into zone x zone cells. */
import { Code } from '@connectrpc/connect';
import { AlertTriangle, ArrowRight, Eye, ShieldCheck } from 'lucide-react';
import { useMemo, useState } from 'react';

import { isCode, useGraphSummary } from '@/api/queries';
import { Banner, EmptyState, ErrorState, errorMessage, LoadingState } from '@/components/ui';
import { cn } from '@/lib/cn';
import type { TimeWindow } from '@/lib/time';

import { FlowMatrix, MatrixLegend } from './FlowMatrix';
import type { Axis, Cell } from './matrix';
import { buildMatrix } from './matrix';

/** Crossings listed before "+ n more": the matrix itself must stay above the fold at 900px. */
const CHIPS = 4;

export function useFlowMatrix(p: {
  siteId: string | undefined;
  filter: string;
  window: TimeWindow;
  enabled?: boolean;
}) {
  const summary = useGraphSummary(p);
  const matrix = useMemo(
    () =>
      summary.data
        ? buildMatrix({
            zones: summary.data.zones,
            flows: summary.data.flows,
            thirdParty: summary.data.thirdParty,
            thirdPartyDevices: summary.data.thirdPartyDevices,
          })
        : undefined,
    [summary.data],
  );
  const filterError =
    summary.isError &&
    (isCode(summary.error, Code.InvalidArgument) || isCode(summary.error, Code.PermissionDenied))
      ? errorMessage(summary.error)
      : undefined;
  return { summary, matrix, filterError };
}

export interface FlowMatrixViewProps {
  data: ReturnType<typeof useFlowMatrix>;
  filter: string;
  onDrill: (src: Axis, dst: Axis) => void;
  selected?: { src: string; dst: string } | null;
}

export function FlowMatrixView({ data, filter, onDrill, selected }: FlowMatrixViewProps) {
  const { summary, matrix, filterError } = data;
  const [allChips, setAllChips] = useState(false);

  if (summary.isLoading) return <LoadingState label="Loading the zone matrix…" />;
  if (summary.isError && !filterError)
    return (
      <ErrorState
        error={summary.error}
        title="Could not load the zone matrix"
        onRetry={() => void summary.refetch()}
      />
    );
  if (!matrix) return null;
  if (matrix.cells.size === 0)
    return (
      <EmptyState title={filter ? 'Nothing matches this filter' : 'No flows in this time window'}>
        {filter
          ? 'Try a wider filter or time window.'
          : 'Flows come from flow export (NetFlow, sFlow, IPFIX), Zeek sensors and host agents.'}
      </EmptyState>
    );

  const axisById = new Map(matrix.axes.map((a) => [a.id, a]));
  const violations = matrix.flagged.filter((c) => c.risks.some((r) => r.severity === 'violation')).length;
  const reviews = matrix.flagged.length - violations;
  const total = [...matrix.cells.values()].reduce((s, c) => s + c.conversations, 0);
  const pairs = [...matrix.cells.values()].filter((c) => c.src !== c.dst).length;

  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <div className="mx-auto flex max-w-[96rem] flex-col gap-3 p-4">
        {summary.data?.truncated && (
          <Banner tone="warn">
            Only the largest zone pairs are shown; narrow the filter or the time window to see them all.
          </Banner>
        )}
        <section
          aria-labelledby="crossings-title"
          className={cn(
            'rounded-lg border bg-surface p-3',
            violations ? 'border-danger/40' : reviews ? 'border-warn/40' : 'border-border',
          )}
        >
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <h2 id="crossings-title" className="flex items-center gap-2 text-base font-semibold">
              {matrix.flagged.length ? (
                <AlertTriangle size={17} className={violations ? 'text-danger' : 'text-warn'} aria-hidden />
              ) : (
                <ShieldCheck size={17} className="text-ok" aria-hidden />
              )}
              {matrix.flagged.length
                ? `${matrix.flagged.length} boundary crossing${matrix.flagged.length === 1 ? '' : 's'} to review`
                : 'No boundary crossing'}
            </h2>
            <p className="text-sm text-muted">
              {violations > 0 && (
                <span className="font-medium text-danger">{violations} against the zone model</span>
              )}
              {violations > 0 && reviews > 0 && ' · '}
              {reviews > 0 && <span className="font-medium text-warn">{reviews} worth a look</span>}
              {(violations > 0 || reviews > 0) && ' · '}
              {total.toLocaleString()} conversations between {pairs} zone pairs
            </p>
          </div>
          {matrix.flagged.length > 0 && (
            <ul className="mt-2 flex flex-wrap gap-1.5" aria-label="Boundary crossings">
              {(allChips ? matrix.flagged : matrix.flagged.slice(0, CHIPS)).map((c) => (
                <CrossingChip
                  key={`${c.src}>${c.dst}`}
                  cell={c}
                  src={axisById.get(c.src)!}
                  dst={axisById.get(c.dst)!}
                  onClick={() => onDrill(axisById.get(c.src)!, axisById.get(c.dst)!)}
                />
              ))}
              {matrix.flagged.length > CHIPS && (
                <li>
                  <button
                    type="button"
                    aria-expanded={allChips}
                    onClick={() => setAllChips(!allChips)}
                    className="h-7 rounded-md px-2 text-xs font-medium text-accent hover:bg-surface-2"
                  >
                    {allChips ? 'Show fewer' : `+ ${matrix.flagged.length - CHIPS} more`}
                  </button>
                </li>
              )}
            </ul>
          )}
        </section>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs text-muted">
            Zones in Purdue order (OT cells first, then supervision, DMZ, IT, guest, outside): traffic that
            follows the model stays near the diagonal.
          </p>
          <MatrixLegend maxBytes={matrix.maxBytes} />
        </div>
        <div className="rounded-lg border border-border bg-surface p-2">
          <FlowMatrix matrix={matrix} onDrill={onDrill} selected={selected} />
        </div>
      </div>
    </div>
  );
}

function CrossingChip({
  cell,
  src,
  dst,
  onClick,
}: {
  cell: Cell;
  src: Axis;
  dst: Axis;
  onClick: () => void;
}) {
  const violation = cell.risks.some((r) => r.severity === 'violation');
  const why = cell.risks[0]!.why;
  return (
    <li>
      <button
        type="button"
        onClick={onClick}
        title={cell.risks.map((r) => r.why).join('\n')}
        className={cn(
          'flex h-7 max-w-full items-center gap-1.5 rounded-md border px-2 text-xs hover:bg-surface-2',
          violation ? 'border-danger/45 bg-danger-soft/50' : 'border-warn/45 bg-warn-soft/50',
        )}
      >
        {violation ? (
          <AlertTriangle size={13} className="shrink-0 text-danger" aria-hidden />
        ) : (
          <Eye size={13} className="shrink-0 text-warn" aria-hidden />
        )}
        <span className="font-medium">{src.label}</span>
        <ArrowRight size={12} className="shrink-0 text-muted" aria-label="to" />
        <span className="font-medium">{dst.label}</span>
        {cell.writes && (
          <span
            className="rounded-sm bg-danger px-1 text-2xs leading-4 font-bold text-surface"
            title="Writes to OT"
          >
            W
          </span>
        )}
        <span className="truncate text-muted">· {why}</span>
        <span className="sr-only">
          , {violation ? 'violation' : 'to review'}, {cell.conversations} conversations
        </span>
      </button>
    </li>
  );
}
