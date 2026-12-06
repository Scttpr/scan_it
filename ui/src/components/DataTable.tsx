/**
 * Virtualised, sortable table with a column chooser and CSV / JSON export.
 * TanStack Table owns the column model, visibility and sorting state; TanStack Virtual
 * windows the rows. Sorting is either delegated to the server (`manualSort`) or done
 * here on the rows already in memory.
 *
 * Wide tables: the first column stays put while the rest scrolls sideways, a "more columns"
 * button shows what is off to the right, and `compact` (a side panel is open) narrows the
 * table to `compactColumns` until the user asks for their own columns again.
 */
import type {
  ColumnDef,
  ColumnVisibilityState as VisibilityState,
  SortingState,
} from '@tanstack/react-table';
import { columnVisibilityFeature, rowSortingFeature, tableFeatures, useTable } from '@tanstack/react-table';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDown, ArrowUp, ChevronRight, ChevronsUpDown, Columns3, Download } from 'lucide-react';
import type { ReactNode } from 'react';
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';

import {
  Button,
  Menu,
  MenuCheckboxItem,
  MenuContent,
  MenuItem,
  MenuLabel,
  MenuSeparator,
  MenuTrigger,
  Spinner,
} from '@/components/ui';
import { cn } from '@/lib/cn';
import type { CellValue, ExportColumn } from '@/lib/csv';
import { downloadText, toCsv, toJson } from '@/lib/csv';
import { loadJson, saveJson } from '@/lib/storage';
import { prefersReducedMotion } from '@/lib/theme';

export interface Column<T> {
  id: string;
  header: string;
  /** Plain value: used for export and client-side sorting. */
  value: (row: T) => CellValue;
  /** Client-side sort key when it differs from the exported value. */
  sortValue?: (row: T) => CellValue;
  /** Optional richer rendering. Must render API strings as text. */
  cell?: (row: T, ctx: CellContext) => ReactNode;
  width: number;
  /** Narrower width used while the table is compact (side panel open). */
  compactWidth?: number;
  align?: 'right';
  sortable?: boolean;
  defaultHidden?: boolean;
  mono?: boolean;
}

export interface CellContext {
  /** The table is narrowed (side panel open): render the short form. */
  compact: boolean;
}

export interface Sort {
  id: string;
  desc: boolean;
}

export interface DataTableProps<T> {
  label: string;
  rows: readonly T[];
  columns: readonly Column<T>[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedKey?: string;
  sort: Sort | null;
  onSortChange: (sort: Sort | null) => void;
  /** True when the server sorts (rows arrive ordered). */
  manualSort?: boolean;
  /** Persists the column choice under this key. */
  storageKey: string;
  /** Total on the server, when it differs from rows.length (paged results). */
  total?: number;
  onEndReached?: () => void;
  loadingMore?: boolean;
  /** Export base name, e.g. "devices". */
  exportName: string;
  /** Fetches the complete result for export when not everything is loaded. */
  fetchAll?: () => Promise<readonly T[]>;
  noun: string;
  toolbar?: ReactNode;
  /** Named column sets offered at the top of the Columns menu. */
  presets?: readonly ColumnPreset[];
  /** Columns shown while `compact` (a side panel takes the room). */
  compactColumns?: readonly string[];
  compact?: boolean;
}

export interface ColumnPreset {
  label: string;
  columns: readonly string[];
}

const ROW_H = 32;
const features = tableFeatures({ columnVisibilityFeature, rowSortingFeature });

function compare(a: CellValue, b: CellValue): number {
  if (a === b) return 0;
  if (a === null || a === undefined || a === '') return 1;
  if (b === null || b === undefined || b === '') return -1;
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (typeof a === 'bigint' && typeof b === 'bigint') return a < b ? -1 : 1;
  if (typeof a === 'boolean' && typeof b === 'boolean') return a ? -1 : 1;
  if (typeof a === 'number' && typeof b !== 'number') return -1;
  if (typeof b === 'number' && typeof a !== 'number') return 1;
  return String(a).localeCompare(String(b), 'en', { numeric: true, sensitivity: 'base' });
}

// The focus ring of a keyboard-focused row, drawn on its cells: an outline on <tr> is not painted
// in a separated-borders table, and the background change alone is too faint (WCAG 2.4.7).
const ROW_FOCUS_MID = 'group-focus-visible:shadow-[inset_0_2px_0_var(--focus),inset_0_-2px_0_var(--focus)]';
const ROW_FOCUS_FIRST =
  'group-focus-visible:shadow-[inset_2px_0_0_var(--focus),inset_0_2px_0_var(--focus),inset_0_-2px_0_var(--focus)]';
const ROW_FOCUS_LAST =
  'group-focus-visible:shadow-[inset_-2px_0_0_var(--focus),inset_0_2px_0_var(--focus),inset_0_-2px_0_var(--focus)]';

export function DataTable<T extends object>(props: DataTableProps<T>) {
  const { rows, columns, sort, manualSort, storageKey, total, onEndReached } = props;
  const scrollRef = useRef<HTMLDivElement>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState('');
  const [visibility, setVisibility] = useState<VisibilityState>(() => {
    const stored = loadJson<Record<string, boolean>>(`columns.${storageKey}`, {});
    const v: VisibilityState = {};
    for (const c of columns) v[c.id] = typeof stored[c.id] === 'boolean' ? stored[c.id]! : !c.defaultHidden;
    return v;
  });
  useEffect(() => saveJson(`columns.${storageKey}`, visibility), [storageKey, visibility]);

  // Compact while a panel is open, unless the user asked for their own columns meanwhile.
  const [ownColumns, setOwnColumns] = useState(false);
  const [wasCompact, setWasCompact] = useState(!!props.compact);
  if (wasCompact !== !!props.compact) {
    setWasCompact(!!props.compact);
    if (!props.compact) setOwnColumns(false);
  }
  const compactSet = props.compactColumns?.filter((id) => columns.some((c) => c.id === id));
  const isCompact = !!props.compact && !!compactSet?.length && !ownColumns;
  const shownVisibility = useMemo<VisibilityState>(() => {
    if (!isCompact || !compactSet) return visibility;
    const v: VisibilityState = {};
    for (const c of columns) v[c.id] = compactSet.includes(c.id);
    return v;
    // compactSet is derived from props each render; its content is what matters.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isCompact, visibility, columns, compactSet?.join(',')]);
  const applyPreset = (ids: readonly string[] | null) => {
    const v: VisibilityState = {};
    for (const c of columns) v[c.id] = ids ? ids.includes(c.id) : true;
    setVisibility(v);
    setOwnColumns(true);
  };

  const sorted = useMemo(() => {
    if (manualSort || !sort) return rows;
    const col = columns.find((c) => c.id === sort.id);
    if (!col) return rows;
    const sign = sort.desc ? -1 : 1;
    const key = col.sortValue ?? col.value;
    return [...rows].sort((a, b) => compare(key(a), key(b)) * sign);
  }, [rows, columns, sort, manualSort]);

  const defs = useMemo<ColumnDef<typeof features, T>[]>(
    () =>
      columns.map((c) => ({
        id: c.id,
        header: c.header,
        accessorFn: (row: T) => c.value(row),
        enableSorting: c.sortable !== false,
        meta: c,
      })),
    [columns],
  );
  const sorting: SortingState = sort ? [{ id: sort.id, desc: sort.desc }] : [];
  const table = useTable({
    features,
    data: sorted as T[],
    columns: defs,
    state: { sorting, columnVisibility: shownVisibility },
    manualSorting: true,
    enableSortingRemoval: true,
    getRowId: (row: T) => props.rowKey(row),
    onColumnVisibilityChange: (u) => {
      setVisibility((old: VisibilityState) =>
        typeof u === 'function' ? u(isCompact ? shownVisibility : old) : u,
      );
      setOwnColumns(true);
    },
    onSortingChange: (u) => {
      const next = typeof u === 'function' ? u(sorting) : u;
      props.onSortChange(next[0] ? { id: next[0].id, desc: next[0].desc } : null);
    },
  });

  const visible = table.getVisibleLeafColumns().map((c) => {
    const col = columns.find((x) => x.id === c.id)!;
    return isCompact && col.compactWidth ? { ...col, width: col.compactWidth } : col;
  });
  const tableRows = table.getRowModel().rows;
  const virt = useVirtualizer({
    count: tableRows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_H,
    overscan: 12,
  });
  const items = virt.getVirtualItems();
  const padTop = items.length ? items[0]!.start : 0;
  const padBottom = items.length ? virt.getTotalSize() - items[items.length - 1]!.end : 0;
  const lastIndex = items.length ? items[items.length - 1]!.index : -1;
  useEffect(() => {
    if (onEndReached && lastIndex >= 0 && lastIndex >= tableRows.length - 20) onEndReached();
  }, [lastIndex, tableRows.length, onEndReached]);

  const doExport = async (format: 'csv' | 'json') => {
    setExporting(true);
    setExportError('');
    try {
      const all =
        props.fetchAll && total !== undefined && total > rows.length ? await props.fetchAll() : sorted;
      const cols: ExportColumn<T>[] = visible.map((c) => ({ header: c.header, value: c.value }));
      const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-');
      if (format === 'csv')
        downloadText(`scanit-${props.exportName}-${stamp}.csv`, 'text/csv', toCsv(all, cols));
      else downloadText(`scanit-${props.exportName}-${stamp}.json`, 'application/json', toJson(all, cols));
    } catch (e) {
      setExportError(e instanceof Error ? e.message : 'Export failed');
    } finally {
      setExporting(false);
    }
  };

  const width = visible.reduce((a, c) => a + c.width, 0);
  const count = total ?? rows.length;

  // Sideways scrolling: shadow under the pinned column, count of columns off to the right.
  const [edge, setEdge] = useState({ scrolled: false, hiddenRight: 0 });
  const widthsKey = visible.map((c) => c.width).join(',');
  const measure = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const right = el.scrollLeft + el.clientWidth;
    const widths = widthsKey ? widthsKey.split(',').map(Number) : [];
    const sum = widths.reduce((a, w) => a + w, 0);
    // The table stretches to 100%: widths only hold when it overflows.
    const scale = sum < el.clientWidth ? el.clientWidth / Math.max(1, sum) : 1;
    let x = 0;
    let hiddenRight = 0;
    for (const w of widths) {
      if (x + (w * scale) / 2 > right) hiddenRight++;
      x += w * scale;
    }
    const scrolled = el.scrollLeft > 2;
    setEdge((e) =>
      e.scrolled === scrolled && e.hiddenRight === hiddenRight ? e : { scrolled, hiddenRight },
    );
  }, [widthsKey]);
  useLayoutEffect(() => {
    measure();
    const el = scrollRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [measure]);
  const scrollRight = () => {
    const el = scrollRef.current;
    if (el)
      el.scrollBy({
        left: Math.max(200, el.clientWidth * 0.6),
        behavior: prefersReducedMotion() ? 'auto' : 'smooth',
      });
  };

  const cellCtx: CellContext = { compact: isCompact };
  const narrow = !!props.compact;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex h-10 items-center gap-2 border-b border-border bg-surface px-3">
        <p className="min-w-0 truncate text-sm whitespace-nowrap tabular-nums" role="status">
          <span className="font-semibold">{count.toLocaleString()}</span> {props.noun}
          {count !== 1 ? 's' : ''}
          {total !== undefined && total > rows.length && (
            <span className="text-muted"> · {rows.length.toLocaleString()} loaded</span>
          )}
        </p>
        {props.loadingMore && <Spinner />}
        {props.toolbar}
        <div className="flex-1" />
        {isCompact && (
          <button
            type="button"
            className="shrink-0 text-xs whitespace-nowrap text-muted hover:text-fg hover:underline"
            onClick={() => setOwnColumns(true)}
            title="A panel is open, so only the key columns are shown. Show every chosen column."
          >
            Key columns · show all
          </button>
        )}
        {edge.hiddenRight > 0 && (
          <button
            type="button"
            onClick={scrollRight}
            className="hidden h-7 shrink-0 items-center gap-0.5 rounded-md px-1.5 text-xs font-medium whitespace-nowrap text-accent hover:bg-surface-3 sm:inline-flex"
            title="Scroll right (or Shift + mouse wheel over the table)"
          >
            {edge.hiddenRight} more column{edge.hiddenRight === 1 ? '' : 's'}
            <ChevronRight size={13} aria-hidden />
          </button>
        )}
        {exportError && <span className="text-xs text-danger">{exportError}</span>}
        <Menu>
          <MenuTrigger asChild>
            <Button size="sm" aria-label="Columns" title="Choose columns">
              <Columns3 size={14} aria-hidden />
              {!narrow && <span className="hidden sm:inline">Columns</span>}
            </Button>
          </MenuTrigger>
          <MenuContent align="end" className="max-h-[min(32rem,80vh)] overflow-auto">
            {props.presets?.length ? (
              <>
                <MenuLabel>Column sets</MenuLabel>
                {props.presets.map((p) => (
                  <MenuItem key={p.label} onSelect={() => applyPreset(p.columns)}>
                    {p.label}
                    <span className="ml-auto pl-3 text-2xs text-muted tabular-nums">
                      {p.columns.filter((id) => columns.some((c) => c.id === id)).length}
                    </span>
                  </MenuItem>
                ))}
                <MenuItem onSelect={() => applyPreset(null)}>
                  All columns
                  <span className="ml-auto pl-3 text-2xs text-muted tabular-nums">{columns.length}</span>
                </MenuItem>
                <MenuSeparator />
              </>
            ) : null}
            <MenuLabel>
              {isCompact ? 'Visible columns (panel open: key columns)' : 'Visible columns'}
            </MenuLabel>
            {table.getAllLeafColumns().map((c) => (
              <MenuCheckboxItem
                key={c.id}
                checked={c.getIsVisible()}
                disabled={c.getIsVisible() && visible.length === 1}
                onCheckedChange={(v) => c.toggleVisibility(!!v)}
                onSelect={(e) => e.preventDefault()}
              >
                {columns.find((x) => x.id === c.id)?.header}
              </MenuCheckboxItem>
            ))}
          </MenuContent>
        </Menu>
        <Menu>
          <MenuTrigger asChild>
            <Button size="sm" disabled={exporting || count === 0} aria-label="Export" title="Export">
              {exporting ? <Spinner /> : <Download size={14} aria-hidden />}
              {!narrow && <span className="hidden sm:inline">Export</span>}
            </Button>
          </MenuTrigger>
          <MenuContent align="end">
            <MenuLabel>
              {count.toLocaleString()} {props.noun}s, visible columns
            </MenuLabel>
            <MenuItem onSelect={() => void doExport('csv')}>CSV (spreadsheet-safe)</MenuItem>
            <MenuItem onSelect={() => void doExport('json')}>JSON</MenuItem>
          </MenuContent>
        </Menu>
      </div>
      <div className="relative flex min-h-0 flex-1 flex-col">
        <div ref={scrollRef} onScroll={measure} className="relative min-h-0 flex-1 overflow-auto bg-surface">
          <table
            aria-label={props.label}
            aria-rowcount={count + 1}
            className="border-separate border-spacing-0 text-sm"
            style={{ tableLayout: 'fixed', width, minWidth: '100%' }}
          >
            <colgroup>
              {visible.map((c) => (
                <col key={c.id} style={{ width: c.width }} />
              ))}
            </colgroup>
            <thead>
              <tr>
                {table.getHeaderGroups()[0]?.headers.map((h, hi) => {
                  const col = columns.find((x) => x.id === h.column.id)!;
                  const dir = h.column.getIsSorted();
                  const canSort = h.column.getCanSort();
                  return (
                    <th
                      key={h.id}
                      scope="col"
                      aria-sort={
                        dir === 'asc'
                          ? 'ascending'
                          : dir === 'desc'
                            ? 'descending'
                            : canSort
                              ? 'none'
                              : undefined
                      }
                      className={cn(
                        'sticky top-0 z-10 h-8 border-b border-border bg-surface-2 px-0 text-xs font-medium text-muted',
                        col.align === 'right' ? 'text-right' : 'text-left',
                        hi === 0 && 'left-0 z-20',
                        hi === 0 &&
                          edge.scrolled &&
                          'shadow-[inset_-1px_0_0_var(--border),6px_0_8px_-6px_rgb(0_0_0/0.25)]',
                      )}
                    >
                      {canSort ? (
                        <button
                          type="button"
                          className={cn(
                            'flex h-8 w-full items-center gap-1 px-3 hover:text-fg',
                            col.align === 'right' && 'justify-end',
                            dir && 'text-fg',
                          )}
                          onClick={() => h.column.toggleSorting()}
                          title={`Sort by ${col.header}`}
                        >
                          <span className="truncate">{col.header}</span>
                          {dir === 'asc' ? (
                            <ArrowUp size={12} aria-hidden />
                          ) : dir === 'desc' ? (
                            <ArrowDown size={12} aria-hidden />
                          ) : (
                            <ChevronsUpDown size={12} className="opacity-40" aria-hidden />
                          )}
                        </button>
                      ) : (
                        <span className="block truncate px-3">{col.header}</span>
                      )}
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody>
              {padTop > 0 && (
                <tr aria-hidden>
                  <td colSpan={visible.length} style={{ height: padTop, padding: 0 }} />
                </tr>
              )}
              {items.map((vi) => {
                const row = tableRows[vi.index]!;
                const data = row.original;
                const key = props.rowKey(data);
                const active = key === props.selectedKey;
                return (
                  <tr
                    key={key}
                    aria-rowindex={vi.index + 2}
                    aria-selected={props.onRowClick ? active : undefined}
                    tabIndex={props.onRowClick ? 0 : undefined}
                    className={cn(
                      'group h-8 outline-none',
                      props.onRowClick &&
                        'cursor-pointer focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent',
                    )}
                    onClick={() => props.onRowClick?.(data)}
                    onKeyDown={(e) => {
                      if (!props.onRowClick) return;
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        props.onRowClick(data);
                      } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                        e.preventDefault();
                        const sib =
                          e.key === 'ArrowDown'
                            ? e.currentTarget.nextElementSibling
                            : e.currentTarget.previousElementSibling;
                        if (sib instanceof HTMLElement && sib.tabIndex === 0) sib.focus();
                      }
                    }}
                  >
                    {visible.map((c, ci) => (
                      <td
                        key={c.id}
                        className={cn(
                          'truncate border-b border-border px-3',
                          c.align === 'right' && 'text-right tabular-nums',
                          c.mono && 'font-mono text-xs',
                          active
                            ? 'bg-accent-soft'
                            : props.onRowClick
                              ? 'bg-surface group-hover:bg-surface-2 group-focus-visible:bg-surface-3'
                              : 'bg-surface',
                          props.onRowClick &&
                            (ci === 0
                              ? ROW_FOCUS_FIRST
                              : ci === visible.length - 1
                                ? ROW_FOCUS_LAST
                                : ROW_FOCUS_MID),
                          ci === 0 && 'sticky left-0 z-[1]',
                          ci === 0 &&
                            edge.scrolled &&
                            'shadow-[inset_-1px_0_0_var(--border),6px_0_8px_-6px_rgb(0_0_0/0.25)]',
                        )}
                      >
                        {c.cell ? c.cell(data, cellCtx) : displayValue(c.value(data))}
                      </td>
                    ))}
                  </tr>
                );
              })}
              {padBottom > 0 && (
                <tr aria-hidden>
                  <td colSpan={visible.length} style={{ height: padBottom, padding: 0 }} />
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {edge.hiddenRight > 0 && (
          <div
            aria-hidden
            className="pointer-events-none absolute top-0 right-0 bottom-0 z-20 w-6 bg-gradient-to-l from-surface to-transparent"
          />
        )}
      </div>
    </div>
  );
}

function displayValue(v: CellValue): ReactNode {
  if (v === null || v === undefined || v === '') return <span className="text-muted">—</span>;
  if (typeof v === 'boolean') return v ? 'yes' : 'no';
  if (typeof v === 'number') return v.toLocaleString();
  return String(v);
}
