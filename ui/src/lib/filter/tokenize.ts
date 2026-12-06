import { KEY_BY_NAME } from './keys';

/**
 * Tokenizer for the filter language:
 *   key:value terms separated by spaces (AND), `!` negates, commas are OR within a term,
 *   quotes allow spaces, bare words are free text, `*` suffix is a prefix match.
 * It never rejects input: the server is the authority on validity. Tokens carry their
 * source range so the query bar can colour them and autocomplete can replace them.
 */
export interface FilterValue {
  text: string;
  /** `*` suffix. */
  prefix: boolean;
  start: number;
  end: number;
}

export interface FilterToken {
  start: number;
  end: number;
  raw: string;
  negated: boolean;
  /** Undefined for free-text words. */
  key?: string;
  /** Position just after the colon, when there is a key. */
  valueStart?: number;
  values: FilterValue[];
  /** Client-side hint only (unknown key, unterminated quote, empty value). */
  problem?: string;
}

function isSpace(c: string | undefined): boolean {
  return c === ' ' || c === '\t' || c === '\n';
}

const HOW_TO_COMBINE = 'exclude with a minus (-kind:plc), list alternatives with a comma (kind:plc,hmi)';
const PARENS = `Parentheses are not supported: ${HOW_TO_COMBINE}`;

const sawQuoteIn = (input: string, from: number, to: number) => input.slice(from, to).includes('"');

/** Boolean syntax the language does not have (the server refuses it with the same advice). */
function unsupportedSyntax(word: string, negated: boolean): string | undefined {
  if (!negated && (word === 'AND' || word === '&&'))
    return `${word} is not needed: terms are always combined with AND`;
  if (!negated && (word === 'OR' || word === '||' || word === 'NOT'))
    return `${word} is not supported: ${HOW_TO_COMBINE}`;
  if (word.startsWith('(') || word.endsWith(')')) return PARENS;
  return undefined;
}

export function tokenize(input: string): FilterToken[] {
  const tokens: FilterToken[] = [];
  let i = 0;
  const n = input.length;
  while (i < n) {
    while (i < n && isSpace(input[i])) i++;
    if (i >= n) break;
    const start = i;
    let negated = false;
    // `!` or `-` negates, as on the server (internal/filter), when a term follows.
    if ((input[i] === '!' || input[i] === '-') && i + 1 < n && !isSpace(input[i + 1])) {
      negated = true;
      i++;
    }
    // Scan to the end of the token, honouring quotes.
    let key: string | undefined;
    let valueStart: number | undefined;
    const values: FilterValue[] = [];
    let problem: string | undefined;
    let buf = '';
    let segStart = i;
    let quoted = false;
    let sawQuote = false;
    const pushValue = (end: number) => {
      let text = buf;
      let prefix = false;
      if (!sawQuote && text.length > 1 && text.endsWith('*')) {
        prefix = true;
        text = text.slice(0, -1);
      } else if (!sawQuote && text === '*') {
        prefix = true;
        text = '';
      }
      values.push({ text, prefix, start: segStart, end });
      buf = '';
      sawQuote = false;
    };
    while (i < n) {
      const c = input[i]!;
      if (quoted) {
        if (c === '\\' && i + 1 < n && (input[i + 1] === '"' || input[i + 1] === '\\')) {
          buf += input[i + 1];
          i += 2;
          continue;
        }
        if (c === '"') {
          quoted = false;
          i++;
          continue;
        }
        buf += c;
        i++;
        continue;
      }
      if (isSpace(c)) break;
      if (c === '"') {
        quoted = true;
        sawQuote = true;
        i++;
        continue;
      }
      if (c === ':' && key === undefined && values.length === 0 && !sawQuote && /^[a-z_]+$/i.test(buf)) {
        key = buf.toLowerCase();
        buf = '';
        i++;
        valueStart = i;
        segStart = i;
        continue;
      }
      if (c === ',' && key !== undefined) {
        pushValue(i);
        i++;
        segStart = i;
        continue;
      }
      buf += c;
      i++;
    }
    if (quoted) problem = 'Unterminated quote';
    pushValue(i);
    if (key !== undefined) {
      if (!KEY_BY_NAME.has(key)) problem ??= `Unknown key "${key}"`;
      else if (values.some((v) => v.text === '' && !v.prefix)) problem ??= 'Missing value';
    } else if (negated && values[0]?.text === '' && !values[0]?.prefix) {
      problem ??= 'Nothing to negate';
    } else if (!sawQuoteIn(input, start, i)) {
      problem ??= unsupportedSyntax(input.slice(start, i), negated);
    }
    if (key !== undefined && !sawQuoteIn(input, valueStart!, i) && input[valueStart!] === '(')
      problem ??= PARENS;
    tokens.push({ start, end: i, raw: input.slice(start, i), negated, key, valueStart, values, problem });
  }
  return tokens;
}

function quoteIfNeeded(v: string): string {
  return /[\s",]/.test(v) || v === '' ? `"${v.replace(/(["\\])/g, '\\$1')}"` : v;
}

/** One value as written in a term: quoted when needed, `*` kept outside the quotes. */
export function formatValue(text: string, prefix = false): string {
  return prefix ? `${text ? quoteIfNeeded(text) : ''}*` : quoteIfNeeded(text);
}

/** Builds one term, quoting values that need it. */
export function formatTerm(key: string, values: readonly string[], negated = false): string {
  return `${negated ? '!' : ''}${key}:${values.map(quoteIfNeeded).join(',')}`;
}

/** Adds a term to a query unless an identical one is already present. */
export function appendTerm(query: string, term: string): string {
  const q = query.trim();
  if (tokenize(q).some((t) => t.raw === term)) return q;
  return q ? `${q} ${term}` : term;
}

/** Removes the token at the given index. */
export function removeToken(query: string, index: number): string {
  const toks = tokenize(query);
  const t = toks[index];
  if (!t) return query;
  return (query.slice(0, t.start) + query.slice(t.end)).replace(/\s+/g, ' ').trim();
}

export function hasFlowTerms(query: string): boolean {
  return tokenize(query).some((t) => t.key !== undefined && KEY_BY_NAME.get(t.key)?.scope === 'flow');
}
