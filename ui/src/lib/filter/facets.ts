/**
 * Facets: clickable shortcuts for `key:value` terms. Counting runs on data already loaded in
 * the page; toggling edits the query text so the URL (`q`) stays the single source of truth.
 * Within one key, several values are OR (`kind:plc,hmi`), as in the filter language.
 */
import type { FilterToken, FilterValue } from './tokenize';
import { formatValue, tokenize } from './tokenize';

export interface FacetOption {
  /** Value written in the query (`zone:<value>`). */
  value: string;
  /** Human label; defaults to the value. */
  label?: string;
  /** Rows of the loaded data carrying the value; undefined when not counted. */
  count?: number;
}

const norm = (v: string) => v.trim().toLowerCase();

/**
 * Counts each value once per row (a row may carry several, e.g. sources). Values compare
 * case-insensitively; the first spelling met is kept. Sorted by count, then label.
 */
export function countValues<T>(
  rows: readonly T[],
  get: (row: T) => string | readonly string[] | null | undefined,
  label?: (value: string) => string,
): FacetOption[] {
  const acc = new Map<string, FacetOption>();
  for (const row of rows) {
    const raw = get(row);
    const list = raw === null || raw === undefined ? [] : typeof raw === 'string' ? [raw] : raw;
    const seen = new Set<string>();
    for (const v of list) {
      const k = norm(v);
      if (!k || seen.has(k)) continue;
      seen.add(k);
      const o = acc.get(k);
      if (o) o.count = (o.count ?? 0) + 1;
      else acc.set(k, { value: v, label: label?.(v), count: 1 });
    }
  }
  return [...acc.values()].sort(
    (a, b) =>
      (b.count ?? 0) - (a.count ?? 0) ||
      (a.label ?? a.value).localeCompare(b.label ?? b.value, 'en', { numeric: true }),
  );
}

const termTokens = (query: string, key: string, negated: boolean) =>
  tokenize(query).filter((t) => t.key === key && t.negated === negated);

/** Values of the key the query requires (non-negated terms), as written. */
export function selectedValues(query: string, key: string): string[] {
  return termTokens(query, key, false).flatMap((t) => t.values.filter((v) => v.text).map((v) => v.text));
}

export function hasValue(query: string, key: string, value: string): boolean {
  const n = norm(value);
  return termTokens(query, key, false).some((t) => t.values.some((v) => !v.prefix && norm(v.text) === n));
}

function rebuild(t: FilterToken, values: readonly FilterValue[]): string {
  return `${t.negated ? '!' : ''}${t.key}:${values.map((v) => formatValue(v.text, v.prefix)).join(',')}`;
}

/** Replaces the source range of each token by its rewrite ('' drops it). */
function rewrite(query: string, edits: ReadonlyArray<{ t: FilterToken; text: string }>): string {
  let out = query;
  for (const e of [...edits].sort((a, b) => b.t.start - a.t.start))
    out = out.slice(0, e.t.start) + e.text + out.slice(e.t.end);
  return out.replace(/\s+/g, ' ').trim();
}

/** Removes the value from every term of the key (dropping terms left empty). */
export function removeValue(query: string, key: string, value: string, negated = false): string {
  const n = norm(value);
  const edits = termTokens(query, key, negated)
    .filter((t) => t.values.some((v) => norm(v.text) === n))
    .map((t) => {
      const rest = t.values.filter((v) => norm(v.text) !== n);
      return { t, text: rest.length ? rebuild(t, rest) : '' };
    });
  return edits.length ? rewrite(query, edits) : query.trim();
}

/**
 * Adds the value as an alternative of the key (OR into the first `key:` term, or a new term),
 * or removes it when the query already requires it. An exclusion of the same value (`!key:v`)
 * is lifted when the value is added.
 */
export function toggleValue(query: string, key: string, value: string): string {
  if (hasValue(query, key, value)) return removeValue(query, key, value);
  const q = removeValue(query, key, value, true);
  const first = termTokens(q, key, false)[0];
  const add: FilterValue = { text: value, prefix: false, start: 0, end: 0 };
  if (first) return rewrite(q, [{ t: first, text: rebuild(first, [...first.values, add]) }]);
  const term = `${key}:${formatValue(value, false)}`;
  return q ? `${q} ${term}` : term;
}

/**
 * Options to show for one facet: counted values first, then values the query selects but the
 * data no longer shows, then values remembered from earlier (wider) results, uncounted.
 */
export function mergeOptions(
  counted: readonly FacetOption[],
  selected: readonly string[],
  remembered: readonly FacetOption[] = [],
): FacetOption[] {
  const out: FacetOption[] = [...counted];
  const have = new Set(counted.map((o) => norm(o.value)));
  for (const s of selected) {
    if (have.has(norm(s))) continue;
    have.add(norm(s));
    const r = remembered.find((o) => norm(o.value) === norm(s));
    out.push({ value: s, label: r?.label, count: 0 });
  }
  for (const r of remembered) {
    if (have.has(norm(r.value))) continue;
    have.add(norm(r.value));
    out.push({ value: r.value, label: r.label });
  }
  return out;
}
