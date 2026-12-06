/**
 * Filter input for the map and the tables. The text is sent to the server verbatim; the
 * client only tokenizes it for colouring, hints and autocomplete.
 */
import { ChevronDown, History, ListFilter, Search, Star, Trash2, X } from 'lucide-react';
import type { ReactNode } from 'react';
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';

import {
  Button,
  InlineError,
  Kbd,
  Menu,
  MenuCheckboxItem,
  MenuContent,
  MenuLabel,
  MenuTrigger,
  Mono,
  Popover,
  PopoverClose,
  PopoverContent,
  PopoverTrigger,
  Spinner,
} from '@/components/ui';
import { cn } from '@/lib/cn';
import type { Completion, Vocabulary } from '@/lib/filter/autocomplete';
import { applySuggestion, complete } from '@/lib/filter/autocomplete';
import { useMe } from '@/api/queries';
import type { FacetOption } from '@/lib/filter/facets';
import { hasValue, mergeOptions, selectedValues, toggleValue } from '@/lib/filter/facets';
import { EXAMPLE_QUERIES, KEY_BY_NAME, OT_EXAMPLE_QUERIES } from '@/lib/filter/keys';
import type { FilterToken } from '@/lib/filter/tokenize';
import { removeToken, tokenize } from '@/lib/filter/tokenize';
import { loadJson, saveJson } from '@/lib/storage';

const HISTORY_KEY = 'queryHistory';
const SAVED_KEY = 'savedQueries';
const MAX_HISTORY = 20;

/**
 * A list kept in local storage per signed-in user: query text can name accounts, domains or
 * devices, so one person's history must not show up for the next person on the same browser.
 */
function useStoredList(base: string) {
  const subject = useMe().data?.subject ?? 'anonymous';
  const key = `${base}.${subject}`;
  const read = () => {
    const v = loadJson<unknown>(key, []);
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').slice(0, 50) : [];
  };
  const [state, setState] = useState<{ key: string; list: string[] }>(() => ({ key, list: read() }));
  const list = state.key === key ? state.list : read();
  const update = (next: string[]) => {
    setState({ key, list: next });
    saveJson(key, next);
  };
  return [list, update] as const;
}

/** Renders the query with coloured tokens. Used as the mirror under the input and in lists. */
export function HighlightedQuery({ text, tokens }: { text: string; tokens?: FilterToken[] }) {
  const toks = tokens ?? tokenize(text);
  const out: ReactNode[] = [];
  let pos = 0;
  toks.forEach((t, i) => {
    if (t.start > pos) out.push(text.slice(pos, t.start));
    const flow = t.key !== undefined && KEY_BY_NAME.get(t.key)?.scope === 'flow';
    const bang = t.negated ? 1 : 0;
    out.push(
      <span
        key={i}
        className={cn(t.problem && 'underline decoration-warn decoration-wavy underline-offset-4')}
        data-problem={t.problem ? '' : undefined}
      >
        {t.negated && <span className="font-semibold text-danger">{text[t.start]}</span>}
        {t.key !== undefined && t.valueStart !== undefined ? (
          <>
            <span className={cn('font-medium', flow ? 'text-edge-internal' : 'text-accent')}>
              {text.slice(t.start + bang, t.valueStart)}
            </span>
            <span>{text.slice(t.valueStart, t.end)}</span>
          </>
        ) : (
          <span className="text-muted italic">{text.slice(t.start + bang, t.end)}</span>
        )}
      </span>,
    );
    pos = t.end;
  });
  if (pos < text.length) out.push(text.slice(pos));
  return <>{out}</>;
}

export function ExampleQueries({ onPick }: { onPick: (q: string) => void }) {
  const group = (title: string, list: typeof EXAMPLE_QUERIES) => (
    <li>
      <p className="mt-2 mb-1 text-2xs font-semibold tracking-wide text-muted uppercase">{title}</p>
      <ul className="flex flex-col items-stretch gap-1" aria-label={title}>
        {list.map((ex) => (
          <li key={ex.query}>
            <button
              type="button"
              onClick={() => onPick(ex.query)}
              className="flex w-full flex-wrap items-baseline gap-x-3 gap-y-0.5 rounded-md border border-border bg-surface px-2.5 py-1.5 text-left hover:bg-surface-2"
            >
              <span className="min-w-0 font-mono text-xs break-all">
                <HighlightedQuery text={ex.query} />
              </span>
              <span className="ml-auto text-right text-xs text-muted">{ex.label}</span>
            </button>
          </li>
        ))}
      </ul>
    </li>
  );
  return (
    <ul className="mt-1 flex flex-col items-stretch text-left">
      {group('Industrial (OT)', OT_EXAMPLE_QUERIES)}
      {group('General', EXAMPLE_QUERIES)}
    </ul>
  );
}

export interface QueryBarProps {
  value: string;
  onSubmit: (query: string) => void;
  vocabulary?: Vocabulary;
  /** Error returned by the server for the committed query. */
  error?: string;
  busy?: boolean;
  placeholder?: string;
  /** Result summary shown on the right, e.g. "214 devices". */
  summary?: ReactNode;
  /**
   * Facet shortcuts shown under the input, with the active terms as removable chips.
   * Omitted: the bar is the plain input (map).
   */
  facets?: readonly FacetDef[];
  /** Where facet counts come from, e.g. "Counted on the 200 loaded devices". */
  facetNote?: string;
  /** Keys offered first when the empty input is focused. */
  preferKeys?: readonly string[];
  /** Extra quick filter shown first in the facet row (e.g. "New since…", which is not a filter term). */
  facetLead?: ReactNode;
}

/** One facet: a key with the values found in the loaded data. */
export interface FacetDef {
  key: string;
  label: string;
  options: readonly FacetOption[];
  /** On/off facet for one value (e.g. `provisional:true`), shown as a toggle chip. */
  toggle?: string;
  /** Tooltip explaining the facet. */
  hint?: string;
}

export function QueryBar({
  value,
  onSubmit,
  vocabulary,
  error,
  busy,
  placeholder,
  summary,
  facets,
  facetNote,
  preferKeys,
  facetLead,
}: QueryBarProps) {
  const [draft, setDraft] = useState(value);
  const [caret, setCaret] = useState(value.length);
  const [focused, setFocused] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const [active, setActive] = useState(-1);
  const inputRef = useRef<HTMLInputElement>(null);
  const mirrorRef = useRef<HTMLDivElement>(null);
  const listId = useId();
  const errId = useId();
  const [history, setHistory] = useStoredList(HISTORY_KEY);
  const [saved, setSaved] = useStoredList(SAVED_KEY);

  // Follow external changes (back/forward, example picked elsewhere).
  useEffect(() => {
    setDraft(value);
  }, [value]);

  // Put the caret after an accepted suggestion once React has written the new value.
  const pendingCaret = useRef<number | null>(null);
  useLayoutEffect(() => {
    if (pendingCaret.current === null) return;
    const c = pendingCaret.current;
    pendingCaret.current = null;
    inputRef.current?.focus();
    inputRef.current?.setSelectionRange(c, c);
  }, [draft]);

  const role = useMe().data?.role;
  const tokens = useMemo(() => tokenize(draft), [draft]);
  const completion: Completion | null = useMemo(
    () => (focused && !dismissed ? complete(draft, caret, vocabulary, role, preferKeys) : null),
    [draft, caret, vocabulary, focused, dismissed, role, preferKeys],
  );
  const showExamples = focused && !dismissed && draft.trim() === '';
  const items = completion?.items ?? [];
  const problem = tokens.find((t) => t.problem)?.problem;
  const open = items.length > 0 || showExamples;

  const submit = (q: string) => {
    const query = q.trim().replace(/\s+/g, ' ');
    setDraft(query);
    setDismissed(true);
    setActive(-1);
    if (query) setHistory([query, ...history.filter((h) => h !== query)].slice(0, MAX_HISTORY));
    onSubmit(query);
  };

  const accept = (i: number) => {
    const s = items[i];
    if (!s || !completion) return;
    const r = applySuggestion(draft, completion, s);
    setDraft(r.text);
    setCaret(r.caret);
    setActive(-1);
    pendingCaret.current = r.caret;
  };

  const syncCaret = () => setCaret(inputRef.current?.selectionStart ?? draft.length);
  const dirty = draft.trim() !== value.trim();
  const current = value.trim();
  const isSaved = !!current && saved.includes(current);
  const onboarding = draft.trim() === '' && items.length > 0;

  return (
    <div className="border-b border-border bg-surface px-3 py-2">
      <div className="flex flex-wrap items-center gap-2 sm:flex-nowrap">
        <div className="relative min-w-0 flex-1">
          <div
            className={cn(
              'flex h-9 items-center gap-2 rounded-md border bg-bg px-2.5',
              error ? 'border-danger' : focused ? 'border-focus ring-1 ring-focus' : 'border-border-strong',
            )}
          >
            {busy ? <Spinner /> : <Search size={14} className="shrink-0 text-muted" aria-hidden />}
            <div className="relative h-full min-w-0 flex-1 font-mono text-[12.5px]">
              <div
                ref={mirrorRef}
                aria-hidden
                className="pointer-events-none absolute inset-0 flex items-center overflow-hidden whitespace-pre"
              >
                <span>
                  <HighlightedQuery text={draft} tokens={tokens} />
                </span>
              </div>
              <input
                ref={inputRef}
                role="combobox"
                aria-label="Filter"
                aria-expanded={open}
                aria-controls={listId}
                aria-autocomplete="list"
                aria-activedescendant={active >= 0 ? `${listId}-${active}` : undefined}
                aria-invalid={!!error}
                aria-describedby={error ? errId : undefined}
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="off"
                value={draft}
                placeholder={placeholder ?? 'Filter: zone:ot kind:plc !vendor:siemens proto:modbus …'}
                className="absolute inset-0 h-full w-full bg-transparent text-transparent caret-fg outline-none placeholder:font-sans placeholder:text-muted"
                onChange={(e) => {
                  setDraft(e.target.value);
                  setCaret(e.target.selectionStart ?? e.target.value.length);
                  setDismissed(false);
                  setActive(-1);
                }}
                onFocus={() => {
                  setFocused(true);
                  setDismissed(false);
                  syncCaret();
                }}
                onBlur={() => setFocused(false)}
                onClick={syncCaret}
                onKeyUp={(e) => {
                  if (e.key.startsWith('Arrow') || e.key === 'Home' || e.key === 'End') syncCaret();
                }}
                onScroll={(e) => {
                  if (mirrorRef.current) mirrorRef.current.scrollLeft = e.currentTarget.scrollLeft;
                }}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowDown' && items.length) {
                    e.preventDefault();
                    setActive((active + 1) % items.length);
                  } else if (e.key === 'ArrowUp' && items.length) {
                    e.preventDefault();
                    setActive(active <= 0 ? items.length - 1 : active - 1);
                  } else if (
                    e.key === 'Tab' &&
                    items.length &&
                    !e.shiftKey &&
                    draft.slice(0, caret).trim() !== '' &&
                    !/\s$/.test(draft.slice(0, caret))
                  ) {
                    e.preventDefault();
                    accept(Math.max(0, active));
                  } else if (e.key === 'Enter') {
                    e.preventDefault();
                    if (active >= 0) accept(active);
                    else submit(draft);
                  } else if (e.key === 'Escape') {
                    if (open) {
                      e.preventDefault();
                      setDismissed(true);
                      setActive(-1);
                    }
                  }
                }}
              />
            </div>
            {draft && (
              <button
                type="button"
                aria-label="Clear filter"
                className="rounded p-0.5 text-muted hover:bg-surface-3 hover:text-fg"
                onClick={() => {
                  submit('');
                  inputRef.current?.focus();
                }}
              >
                <X size={14} aria-hidden />
              </button>
            )}
            {dirty && (
              <span className="hidden shrink-0 items-center gap-1 text-2xs text-muted sm:flex">
                <Kbd>Enter</Kbd> to apply
              </span>
            )}
          </div>

          {open && (
            <div className="absolute top-full right-0 left-0 z-40 mt-1 overflow-hidden rounded-lg border border-border bg-surface shadow-pop">
              {onboarding && (
                <p className="px-3 pt-2 text-2xs font-semibold tracking-wide text-muted uppercase">
                  Filter by — pick a key, then a value
                </p>
              )}
              <ul id={listId} role="listbox" aria-label="Suggestions" className="max-h-72 overflow-auto p-1">
                {items.map((s, i) => (
                  <li
                    key={`${s.kind}-${s.label}`}
                    id={`${listId}-${i}`}
                    role="option"
                    aria-selected={i === active}
                    className={cn(
                      'flex h-7 cursor-pointer items-center gap-3 rounded px-2',
                      i === active && 'bg-surface-3',
                    )}
                    // mousedown, not click: keep focus in the input.
                    onMouseDown={(e) => {
                      e.preventDefault();
                      accept(i);
                    }}
                    onMouseEnter={() => setActive(i)}
                  >
                    <Mono
                      className={cn(
                        s.kind === 'key' && 'font-medium text-accent',
                        onboarding && 'w-24 shrink-0',
                      )}
                    >
                      {s.label}
                    </Mono>
                    {s.detail && <span className="min-w-0 truncate text-xs text-muted">{s.detail}</span>}
                    {s.example && (
                      <span className="ml-auto shrink-0 truncate pl-2 font-mono text-2xs text-muted">
                        e.g. <span className="text-fg">{s.example}</span>
                      </span>
                    )}
                  </li>
                ))}
              </ul>
              {showExamples && (
                <div className="border-t border-border p-2">
                  <p className="px-1 text-2xs font-semibold tracking-wide text-muted uppercase">Examples</p>
                  <ul>
                    {[...OT_EXAMPLE_QUERIES.slice(0, 2), ...EXAMPLE_QUERIES.slice(0, 4)].map((ex) => (
                      <li key={ex.query}>
                        <button
                          type="button"
                          tabIndex={-1}
                          className="flex h-7 w-full items-center gap-3 rounded px-1 text-left hover:bg-surface-3"
                          onMouseDown={(e) => {
                            e.preventDefault();
                            submit(ex.query);
                          }}
                        >
                          <span className="font-mono text-xs whitespace-nowrap">
                            <HighlightedQuery text={ex.query} />
                          </span>
                          <span className="ml-auto truncate text-xs text-muted">{ex.label}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              <div className="flex items-center gap-3 border-t border-border bg-surface-2 px-2 py-1 text-2xs text-muted">
                <span>
                  <Kbd>↑</Kbd> <Kbd>↓</Kbd> choose
                </span>
                <span>
                  <Kbd>Tab</Kbd> complete
                </span>
                <span>
                  <Kbd>Enter</Kbd> apply
                </span>
                <span className="ml-auto">
                  space = AND · comma = OR · <Mono>!</Mono> = NOT · <Mono>*</Mono> = prefix
                </span>
              </div>
            </div>
          )}
        </div>

        <Button
          className="h-9"
          pressed={isSaved}
          disabled={!current}
          title={
            !current
              ? 'Type a filter to save it as a view'
              : isSaved
                ? 'Remove from saved views'
                : 'Save this filter as a view'
          }
          onClick={() => setSaved(isSaved ? saved.filter((s) => s !== current) : [current, ...saved])}
        >
          <Star size={14} aria-hidden className={cn(isSaved && 'fill-current text-accent')} />
          <span className="hidden md:inline">{isSaved ? 'Saved' : 'Save view'}</span>
        </Button>
        <Popover>
          <PopoverTrigger asChild>
            <Button
              className="h-9"
              title="Saved views and recent filters"
              aria-label="Views: saved and recent filters"
            >
              <History size={15} aria-hidden />
              <span className="hidden md:inline">Views</span>
              {saved.length > 0 && (
                <span className="rounded bg-surface-3 px-1 text-2xs tabular-nums">{saved.length}</span>
              )}
            </Button>
          </PopoverTrigger>
          <PopoverContent align="end" className="w-[26rem] p-2">
            <div className="flex items-center justify-between px-1 pb-1">
              <p className="text-2xs font-semibold tracking-wide text-muted uppercase">Saved views</p>
              <Button
                size="sm"
                variant="ghost"
                disabled={!value.trim() || saved.includes(value.trim())}
                onClick={() => setSaved([value.trim(), ...saved])}
              >
                <Star size={13} aria-hidden /> Save current
              </Button>
            </div>
            <QueryList
              items={saved}
              empty="No saved views yet. Run a filter, then “Save view”."
              onPick={submit}
              onRemove={(q) => setSaved(saved.filter((s) => s !== q))}
            />
            <div className="mt-2 flex items-center justify-between border-t border-border px-1 pt-2 pb-1">
              <p className="text-2xs font-semibold tracking-wide text-muted uppercase">Recent</p>
              <Button size="sm" variant="ghost" disabled={!history.length} onClick={() => setHistory([])}>
                Clear
              </Button>
            </div>
            <QueryList
              items={history}
              empty="Queries you run appear here."
              onPick={submit}
              onRemove={(q) => setHistory(history.filter((h) => h !== q))}
            />
          </PopoverContent>
        </Popover>
        {summary && (
          <div className="w-full text-xs text-muted tabular-nums sm:w-auto sm:shrink-0">{summary}</div>
        )}
      </div>
      {facets && (
        <FacetRow
          query={value}
          facets={facets}
          note={facetNote}
          lead={facetLead}
          onChange={(q) => {
            setDraft(q);
            onSubmit(q);
          }}
          onMore={() => {
            setDismissed(false);
            inputRef.current?.focus();
          }}
        />
      )}
      {error ? (
        <InlineError message={error} className="mt-1.5" />
      ) : (
        problem &&
        !focused && (
          <p className="mt-1 text-xs text-warn">Hint: {problem}. The server decides what is valid.</p>
        )
      )}
      {error && <span id={errId} className="sr-only">{`Filter error: ${error}`}</span>}
    </div>
  );
}

function QueryList({
  items,
  empty,
  onPick,
  onRemove,
}: {
  items: string[];
  empty: string;
  onPick: (q: string) => void;
  onRemove: (q: string) => void;
}) {
  if (!items.length) return <p className="px-1 py-2 text-xs text-muted">{empty}</p>;
  return (
    <ul className="max-h-48 overflow-auto">
      {items.map((q) => (
        <li key={q} className="group flex items-center gap-1">
          <PopoverClose asChild>
            <button
              type="button"
              className="h-7 min-w-0 flex-1 truncate rounded px-1 text-left font-mono text-xs hover:bg-surface-3"
              onClick={() => onPick(q)}
            >
              <HighlightedQuery text={q} />
            </button>
          </PopoverClose>
          <button
            type="button"
            aria-label={`Remove ${q}`}
            className="rounded p-1 text-muted hover:bg-surface-3 hover:text-fg"
            onClick={() => onRemove(q)}
          >
            <Trash2 size={13} aria-hidden />
          </button>
        </li>
      ))}
    </ul>
  );
}

const CHIP =
  'inline-flex h-7 items-center gap-1 rounded-full border px-2.5 text-xs font-medium whitespace-nowrap transition-colors';

/**
 * Facet buttons (values with counts from the loaded data) and the active terms as chips.
 * Every change rewrites the committed query; nothing is kept here but remembered values.
 */
function FacetRow({
  query,
  facets,
  note,
  lead,
  onChange,
  onMore,
}: {
  query: string;
  facets: readonly FacetDef[];
  note?: string;
  lead?: ReactNode;
  onChange: (q: string) => void;
  onMore: () => void;
}) {
  // Values seen in earlier (wider) results stay offered after a narrowing filter, uncounted.
  const memory = useRef(new Map<string, Map<string, FacetOption>>());
  const merged = useMemo(
    () =>
      facets.map((f) => {
        let mem = memory.current.get(f.key);
        if (!mem) memory.current.set(f.key, (mem = new Map()));
        const remembered = [...mem.values()];
        for (const o of f.options) if (mem.size < 300) mem.set(o.value.toLowerCase(), o);
        return { ...f, options: mergeOptions(f.options, selectedValues(query, f.key), remembered) };
      }),
    [facets, query],
  );
  const tokens = useMemo(() => tokenize(query), [query]);
  return (
    <div className="mt-2 flex flex-wrap items-center gap-1.5" role="group" aria-label="Quick filters">
      {lead}
      {merged.map((f) =>
        f.toggle !== undefined ? (
          <FacetToggle key={f.key} facet={f} value={f.toggle} query={query} onChange={onChange} />
        ) : (
          <FacetMenu key={f.key} facet={f} query={query} note={note} onChange={onChange} />
        ),
      )}
      <button
        type="button"
        onClick={onMore}
        className={cn(CHIP, 'border-transparent text-muted hover:bg-surface-3 hover:text-fg')}
        title="Show every filter key with examples"
      >
        <ListFilter size={13} aria-hidden /> More filters
      </button>
      {tokens.length > 0 && (
        <>
          <span className="mx-1 h-5 w-px bg-border" aria-hidden />
          <ul className="flex flex-wrap items-center gap-1.5" aria-label="Active filters">
            {tokens.map((t, i) => (
              <li
                key={`${i}-${t.raw}`}
                className={cn(
                  'inline-flex h-7 items-center gap-1 rounded-full border pr-1 pl-2.5 font-mono text-xs',
                  t.problem ? 'border-warn bg-warn-soft' : 'border-accent/40 bg-accent-soft',
                )}
              >
                <HighlightedQuery text={t.raw} />
                <button
                  type="button"
                  aria-label={`Remove filter ${t.raw}`}
                  className="rounded-full p-0.5 text-muted hover:bg-surface hover:text-fg"
                  onClick={() => onChange(removeToken(query, i))}
                >
                  <X size={12} aria-hidden />
                </button>
              </li>
            ))}
          </ul>
          {tokens.length > 1 && (
            <button
              type="button"
              className="ml-1 text-xs font-medium text-accent hover:underline"
              onClick={() => onChange('')}
            >
              Clear all
            </button>
          )}
        </>
      )}
    </div>
  );
}

function FacetToggle({
  facet,
  value,
  query,
  onChange,
}: {
  facet: FacetDef;
  value: string;
  query: string;
  onChange: (q: string) => void;
}) {
  const on = hasValue(query, facet.key, value);
  const count = facet.options.find((o) => o.value.toLowerCase() === value.toLowerCase())?.count;
  return (
    <button
      type="button"
      aria-pressed={on}
      title={facet.hint}
      onClick={() => onChange(toggleValue(query, facet.key, value))}
      className={cn(
        CHIP,
        on
          ? 'border-accent bg-accent-soft text-fg'
          : 'border-border-strong bg-surface text-fg hover:bg-surface-2',
      )}
    >
      {facet.label}
      {count !== undefined && count > 0 && (
        <span className="text-muted tabular-nums">{count.toLocaleString()}</span>
      )}
    </button>
  );
}

function FacetMenu({
  facet,
  query,
  note,
  onChange,
}: {
  facet: FacetDef;
  query: string;
  note?: string;
  onChange: (q: string) => void;
}) {
  const selected = selectedValues(query, facet.key);
  const label = (o: FacetOption) => o.label ?? o.value;
  const first = facet.options.find((o) => o.value.toLowerCase() === selected[0]?.toLowerCase());
  return (
    <Menu>
      <MenuTrigger asChild>
        <button
          type="button"
          title={facet.hint}
          className={cn(
            CHIP,
            selected.length
              ? 'border-accent bg-accent-soft text-fg'
              : 'border-border-strong bg-surface text-fg hover:bg-surface-2',
          )}
        >
          {selected.length === 1 ? (
            <span className="flex min-w-0 items-baseline">
              {facet.label}:
              <span className="ml-1 max-w-32 truncate font-normal">{first ? label(first) : selected[0]}</span>
            </span>
          ) : (
            facet.label
          )}
          {selected.length > 1 ? (
            <span className="rounded-full bg-accent px-1.5 text-2xs text-accent-fg tabular-nums">
              {selected.length}
            </span>
          ) : null}
          <ChevronDown size={13} className="text-muted" aria-hidden />
        </button>
      </MenuTrigger>
      <MenuContent className="max-h-[min(24rem,70vh)] w-64 overflow-auto">
        <MenuLabel>{facet.hint ?? facet.label}</MenuLabel>
        {facet.options.length === 0 && (
          <p className="px-2 py-1.5 text-xs text-muted">No value in the loaded data.</p>
        )}
        {facet.options.map((o) => (
          <MenuCheckboxItem
            key={o.value}
            checked={hasValue(query, facet.key, o.value)}
            onCheckedChange={() => onChange(toggleValue(query, facet.key, o.value))}
            onSelect={(e) => e.preventDefault()}
          >
            <span className="min-w-0 flex-1 truncate">{label(o)}</span>
            {o.count !== undefined && (
              <span className={cn('text-xs tabular-nums', o.count ? 'text-muted' : 'text-muted/60')}>
                {o.count.toLocaleString()}
              </span>
            )}
          </MenuCheckboxItem>
        ))}
        <p className="mt-1 border-t border-border px-2 pt-1.5 pb-1 text-2xs text-muted">
          Adds <Mono>{facet.key}:</Mono> to the filter. Several values = any of them.
          {note ? ` ${note}.` : ''}
        </p>
      </MenuContent>
    </Menu>
  );
}
