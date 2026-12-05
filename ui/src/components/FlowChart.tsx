/**
 * Bytes out / bytes in over time, as mirrored bars around one shared axis (same unit and
 * scale on both sides). Dependency-free SVG. Identity is never colour alone: the legend
 * names each series and the direction (above / below the axis) encodes it too.
 */
import { useMemo, useState } from 'react';

import type { FlowBucket } from '@/gen/scanit/v1/query_pb';
import { formatBytes, formatDateTime, toNumber, tsToMs } from '@/lib/format';

const W = 420;
const H = 170;
const M = { top: 8, right: 8, bottom: 20, left: 54 };

export function FlowChart({ buckets }: { buckets: readonly FlowBucket[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const [table, setTable] = useState(false);
  const data = useMemo(
    () =>
      buckets.map((b) => ({
        t: tsToMs(b.start) ?? 0,
        out: toNumber(b.bytesOut),
        inn: toNumber(b.bytesIn),
        flows: toNumber(b.flows),
      })),
    [buckets],
  );
  const max = Math.max(1, ...data.map((d) => Math.max(d.out, d.inn)));
  const innerW = W - M.left - M.right;
  const innerH = H - M.top - M.bottom;
  const mid = M.top + innerH / 2;
  const half = innerH / 2 - 2;
  const step = data.length ? innerW / data.length : innerW;
  const barW = Math.max(1, Math.min(14, step - (step > 4 ? 2 : 0.5)));
  const scale = (v: number) => (v / max) * half;
  const h = hover !== null ? data[hover] : undefined;
  const ticks = data.length ? [0, Math.floor(data.length / 2), data.length - 1] : [];

  if (!data.length)
    return <p className="py-6 text-center text-sm text-muted">No traffic recorded in this time window.</p>;

  return (
    <figure className="m-0">
      <div className="mb-1 flex items-center gap-3 text-xs">
        <span className="flex items-center gap-1.5">
          <span
            className="inline-block h-2.5 w-2.5 rounded-sm"
            style={{ background: 'var(--chart-out)' }}
            aria-hidden
          />{' '}
          Bytes out ↑ <span className="text-muted">(source → destination)</span>
        </span>
        <span className="flex items-center gap-1.5">
          <span
            className="inline-block h-2.5 w-2.5 rounded-sm"
            style={{ background: 'var(--chart-in)' }}
            aria-hidden
          />{' '}
          Bytes in ↓
        </span>
        <button
          type="button"
          className="ml-auto rounded px-1 text-muted underline hover:text-fg"
          aria-pressed={table}
          onClick={() => setTable(!table)}
        >
          {table ? 'Show chart' : 'Show as table'}
        </button>
      </div>
      {table ? (
        <div className="max-h-48 overflow-auto rounded border border-border">
          <table className="w-full text-xs tabular-nums">
            <thead className="sticky top-0 bg-surface-2 text-left text-muted">
              <tr>
                <th className="px-2 py-1 font-medium">Bucket start</th>
                <th className="px-2 py-1 text-right font-medium">Out</th>
                <th className="px-2 py-1 text-right font-medium">In</th>
                <th className="px-2 py-1 text-right font-medium">Flows</th>
              </tr>
            </thead>
            <tbody>
              {data.map((d) => (
                <tr key={d.t} className="border-t border-border">
                  <td className="px-2 py-0.5">{formatDateTime(d.t)}</td>
                  <td className="px-2 py-0.5 text-right">{formatBytes(d.out)}</td>
                  <td className="px-2 py-0.5 text-right">{formatBytes(d.inn)}</td>
                  <td className="px-2 py-0.5 text-right">{d.flows}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="relative">
          <svg
            viewBox={`0 0 ${W} ${H}`}
            className="block h-auto w-full"
            role="img"
            aria-label={`Traffic over time in ${data.length} buckets. Peak ${formatBytes(max)} per bucket. Use "Show as table" for the values.`}
            onMouseLeave={() => setHover(null)}
            onMouseMove={(e) => {
              const rect = e.currentTarget.getBoundingClientRect();
              const x = ((e.clientX - rect.left) / rect.width) * W - M.left;
              const i = Math.floor(x / step);
              setHover(i >= 0 && i < data.length ? i : null);
            }}
          >
            {[1, 0.5, -0.5, -1].map((f) => (
              <line
                key={f}
                x1={M.left}
                x2={W - M.right}
                y1={mid - f * half}
                y2={mid - f * half}
                stroke="var(--border)"
                strokeWidth="1"
              />
            ))}
            {[1, 0, -1].map((f) => (
              <text
                key={f}
                x={M.left - 6}
                y={mid - f * half + 3.5}
                textAnchor="end"
                fontSize="10"
                fill="var(--muted)"
              >
                {f === 0 ? '0' : formatBytes(max)}
              </text>
            ))}
            {h && hover !== null && (
              <rect
                x={M.left + hover * step}
                y={M.top}
                width={step}
                height={innerH}
                fill="var(--surface-3)"
              />
            )}
            {data.map((d, i) => {
              const x = M.left + i * step + (step - barW) / 2;
              const ho = scale(d.out);
              const hi = scale(d.inn);
              const r = Math.min(2, barW / 2);
              return (
                <g key={d.t}>
                  {ho > 0.3 && (
                    <path d={barPath(x, mid - 1, barW, -Math.max(1, ho), r)} fill="var(--chart-out)" />
                  )}
                  {hi > 0.3 && (
                    <path d={barPath(x, mid + 1, barW, Math.max(1, hi), r)} fill="var(--chart-in)" />
                  )}
                </g>
              );
            })}
            <line
              x1={M.left}
              x2={W - M.right}
              y1={mid}
              y2={mid}
              stroke="var(--border-strong)"
              strokeWidth="1"
            />
            {ticks.map((i, k) => (
              <text
                key={i}
                x={M.left + i * step + step / 2}
                y={H - 5}
                textAnchor={k === 0 ? 'start' : k === ticks.length - 1 ? 'end' : 'middle'}
                fontSize="10"
                fill="var(--muted)"
              >
                {formatDateTime(data[i]!.t).slice(5)}
              </text>
            ))}
          </svg>
          {h && hover !== null && (
            <div
              className="pointer-events-none absolute top-1 z-10 rounded-md border border-border bg-surface px-2 py-1 text-xs shadow-pop tabular-nums"
              style={
                hover > data.length / 2
                  ? { right: `${100 - ((M.left + hover * step) / W) * 100 + 1}%` }
                  : { left: `${((M.left + (hover + 1) * step) / W) * 100 + 1}%` }
              }
            >
              <div className="font-medium">{formatDateTime(h.t)}</div>
              <div>Out {formatBytes(h.out)}</div>
              <div>In {formatBytes(h.inn)}</div>
              <div className="text-muted">{h.flows} flows</div>
            </div>
          )}
        </div>
      )}
    </figure>
  );
}

/** Bar anchored on the axis with a rounded data end. `h` is negative for bars going up. */
function barPath(x: number, y: number, w: number, h: number, r: number): string {
  const s = Math.sign(h);
  const rr = Math.min(r, Math.abs(h));
  return `M${x} ${y}V${y + h - s * rr}Q${x} ${y + h} ${x + rr} ${y + h}H${x + w - rr}Q${x + w} ${y + h} ${x + w} ${y + h - s * rr}V${y}Z`;
}
