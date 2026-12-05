/**
 * CSV / JSON export. Values originate from scanned devices and are untrusted:
 * cells that a spreadsheet would interpret as a formula are neutralised.
 */
export type CellValue = string | number | boolean | bigint | null | undefined;

const FORMULA_START = /^[=+\-@\t\r]/;

export function escapeCsvCell(value: CellValue): string {
  if (value === null || value === undefined) return '';
  let s = typeof value === 'string' ? value : String(value);
  // Numbers we produced ourselves are safe; strings are not, even if they look numeric.
  if (typeof value === 'string' && FORMULA_START.test(s)) s = `'${s}`;
  if (/[",\r\n]/.test(s) || s !== s.trim()) s = `"${s.replace(/"/g, '""')}"`;
  return s;
}

export interface ExportColumn<T> {
  header: string;
  value: (row: T) => CellValue;
}

export function toCsv<T>(rows: readonly T[], columns: readonly ExportColumn<T>[]): string {
  const lines = [columns.map((c) => escapeCsvCell(c.header)).join(',')];
  for (const row of rows) lines.push(columns.map((c) => escapeCsvCell(c.value(row))).join(','));
  return lines.join('\r\n') + '\r\n';
}

export function toJson<T>(rows: readonly T[], columns: readonly ExportColumn<T>[]): string {
  const out = rows.map((row) => {
    const o: Record<string, string | number | boolean | null> = {};
    for (const c of columns) {
      const v = c.value(row);
      o[c.header] = v === undefined || v === null ? null : typeof v === 'bigint' ? v.toString() : v;
    }
    return o;
  });
  return JSON.stringify(out, null, 2);
}

/** Triggers a client-side download; no network request is made. */
export function downloadText(filename: string, mime: string, text: string): void {
  const blob = new Blob([text], { type: `${mime};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
