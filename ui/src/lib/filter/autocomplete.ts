import type { KeyInfo } from './keys';
import { FILTER_KEYS, KEY_BY_NAME, KEY_EXAMPLES } from './keys';
import { tokenize } from './tokenize';

/** Values learnt from data already loaded in the UI (zones, vendors, protocols…). */
export type Vocabulary = Partial<Record<string, readonly string[]>>;

export interface Suggestion {
  label: string;
  detail?: string;
  /** Text that replaces [from, to) in the input. */
  insert: string;
  kind: 'key' | 'value';
  /** For keys: a few example values ("ot, office"). */
  example?: string;
}

export interface Completion {
  from: number;
  to: number;
  items: Suggestion[];
}

const MAX_ITEMS = 12;

function quote(v: string): string {
  return /[\s",]/.test(v) ? `"${v.replace(/(["\\])/g, '\\$1')}"` : v;
}

function rank(candidates: readonly string[], typed: string): string[] {
  const t = typed.toLowerCase();
  const starts: string[] = [];
  const contains: string[] = [];
  for (const c of candidates) {
    const lc = c.toLowerCase();
    if (lc === t) continue;
    if (lc.startsWith(t)) starts.push(c);
    else if (t && lc.includes(t)) contains.push(c);
  }
  return [...starts, ...contains];
}

/** Suggestions for the token under the caret. Returns null when there is nothing useful to offer. */
/** Keys the role may use: viewers are refused `domain:`, `tool:` and `account:` by the server. */
export const keysFor = (role?: string) =>
  FILTER_KEYS.filter((k) => !k.minRole || (role !== undefined && role !== 'viewer'));

/** Example values for a key: loaded data first, then static values, then a canned example. */
export function keyExample(k: KeyInfo, vocab: Vocabulary = {}): string | undefined {
  const pool = (vocab[k.key] ?? []).filter(Boolean);
  if (pool.length) return pool.slice(0, 3).join(', ');
  if (k.values?.length) return k.values.slice(0, 3).join(', ');
  return KEY_EXAMPLES[k.key];
}

/** Keys in the page's preferred order (`prefer`), the others after, in their usual order. */
function ordered(keys: readonly KeyInfo[], prefer?: readonly string[]): KeyInfo[] {
  if (!prefer?.length) return [...keys];
  const rank = (k: KeyInfo) => {
    const i = prefer.indexOf(k.key);
    return i < 0 ? prefer.length : i;
  };
  return [...keys].sort((a, b) => rank(a) - rank(b));
}

export function complete(
  input: string,
  caret: number,
  vocab: Vocabulary = {},
  role?: string,
  /** Keys to offer first on an empty input (the page's most useful ones). */
  prefer?: readonly string[],
): Completion | null {
  const keys = ordered(role === undefined ? FILTER_KEYS : keysFor(role), prefer);
  const tokens = tokenize(input);
  const tok = tokens.find((t) => caret >= t.start && caret <= t.end);

  if (!tok) {
    // Caret in whitespace or empty input: offer every key.
    return {
      from: caret,
      to: caret,
      items: keys.slice(0, MAX_ITEMS).map((k) => ({
        label: `${k.key}:`,
        detail: k.hint,
        insert: `${k.key}:`,
        kind: 'key' as const,
        example: keyExample(k, vocab),
      })),
    };
  }

  if (tok.key === undefined || tok.valueStart === undefined || caret < tok.valueStart) {
    // Typing a key (or a bare word that may become one).
    if (tok.key !== undefined) return null;
    const bang = tok.negated ? '!' : '';
    const typed = input.slice(tok.start + bang.length, caret).toLowerCase();
    if (!/^[a-z_]*$/.test(typed)) return null;
    const items = keys
      .filter((k) => k.key.startsWith(typed))
      .slice(0, MAX_ITEMS)
      .map((k) => ({
        label: `${bang}${k.key}:`,
        detail: k.hint,
        insert: `${bang}${k.key}:`,
        kind: 'key' as const,
      }));
    return items.length ? { from: tok.start, to: tok.end, items } : null;
  }

  // Typing a value: complete the comma-separated segment under the caret.
  const info = KEY_BY_NAME.get(tok.key);
  if (!info) return null;
  const seg = tok.values.find((v) => caret >= v.start && caret <= v.end) ?? tok.values[tok.values.length - 1];
  if (!seg) return null;
  const typed = input.slice(seg.start, caret).replace(/^"/, '');
  const already = new Set(tok.values.filter((v) => v !== seg).map((v) => v.text.toLowerCase()));
  const pool = [...(info.values ?? []), ...(vocab[tok.key] ?? [])];
  const seen = new Set<string>();
  const unique = pool.filter((v) => {
    const lc = v.toLowerCase();
    if (!v || seen.has(lc) || already.has(lc)) return false;
    seen.add(lc);
    return true;
  });
  const items = rank(unique, typed)
    .slice(0, MAX_ITEMS)
    .map((v) => ({ label: v, insert: quote(v), kind: 'value' as const }));
  return items.length ? { from: seg.start, to: seg.end, items } : null;
}

/** Applies a suggestion; returns the new text and caret position. */
export function applySuggestion(
  input: string,
  c: Completion,
  s: Suggestion,
): { text: string; caret: number } {
  const before = input.slice(0, c.from);
  const after = input.slice(c.to);
  // After a value, add a space so the next term can be typed straight away.
  const tail = s.kind === 'value' && !/^[\s,]/.test(after) ? ' ' : '';
  const text = before + s.insert + tail + after;
  return { text, caret: before.length + s.insert.length + tail.length };
}
