/**
 * What the command palette offers, as plain data: grouped results for a query, and the
 * actions on a device, zone or external endpoint. The component only renders and runs them.
 * Every action is a URL (view state lives in the URL) or a named local command.
 */
import { formatTerm } from '@/lib/filter/tokenize';
import { LENSES } from '@/graph/lens';
import { zoneNodeId } from '@/graph/model';

import { HOME_QUESTIONS } from '@/components/home/questions';

import type { NavPage } from './nav';

export type EntityKind = 'device' | 'zone' | 'external';

/** A thing found by search (or remembered as recent). Plain data: it is stored as JSON. */
export interface PaletteEntity {
  kind: EntityKind;
  id: string;
  title: string;
  detail?: string;
  /** Zones are filtered by name, not id. */
  name?: string;
  /** What matched, when it is not the title (an address, a MAC…). */
  hint?: string;
}

export type LocalCommand =
  | { type: 'theme'; value: 'light' | 'dark' | 'system' }
  | { type: 'rail' }
  | { type: 'shortcuts' }
  | { type: 'tour' }
  /** Change parameters of the current URL (time window): stays on the page. */
  | { type: 'patch'; params: Record<string, string | null> }
  /** A map lens: patched in place on the map, or opens the map with it. */
  | { type: 'lens'; params: Record<string, string | null> };

export interface PaletteItem {
  id: string;
  title: string;
  detail?: string;
  hint?: string;
  icon: string;
  /** Where to go (path + query, without the global parameters). */
  to?: string;
  command?: LocalCommand;
  /** Set on search results: → lists its actions. */
  entity?: PaletteEntity;
}

export interface PaletteGroup {
  id: string;
  label: string;
  items: PaletteItem[];
}

const enc = encodeURIComponent;

/** Map URL contract (team brief): sel=d:<id> selects; focus=<id>&dir=in|out isolates. */
export function entityActions(e: PaletteEntity): PaletteItem[] {
  const base = `${e.kind}:${e.id}`;
  if (e.kind === 'device') {
    const sel = `sel=${enc(`d:${e.id}`)}`;
    return [
      { id: `${base}:map`, icon: 'map', title: 'Show on map', to: `/map?${sel}` },
      {
        id: `${base}:in`,
        icon: 'upstream',
        title: 'Who reaches it?',
        detail: 'Isolate on map, upstream',
        to: `/map?${sel}&focus=${enc(e.id)}&dir=in`,
      },
      {
        id: `${base}:out`,
        icon: 'downstream',
        title: 'What does it reach?',
        detail: 'Isolate on map, downstream',
        to: `/map?${sel}&focus=${enc(e.id)}&dir=out`,
      },
      { id: `${base}:page`, icon: 'device', title: 'Open device page', to: `/devices/${enc(e.id)}` },
      {
        id: `${base}:flows`,
        icon: 'flows',
        title: 'Show its flows',
        to: `/flows?q=${enc(formatTerm('device', [e.id]))}`,
      },
    ];
  }
  if (e.kind === 'zone') {
    const term = enc(formatTerm('zone', [e.name ?? e.title]));
    return [
      {
        id: `${base}:map`,
        icon: 'map',
        title: 'Show zone on map',
        detail: 'Opened, with its devices',
        to: `/map?sel=${enc(`z:${e.id}`)}&x=${enc(e.id)}`,
      },
      {
        id: `${base}:neigh`,
        icon: 'upstream',
        title: 'Which zones talk to it?',
        detail: 'Isolate on map',
        to: `/map?focus=${enc(zoneNodeId(e.id))}`,
      },
      { id: `${base}:flows`, icon: 'flows', title: 'Flows of this zone', to: `/flows?q=${term}` },
      { id: `${base}:devices`, icon: 'device', title: 'Devices in this zone', to: `/devices?q=${term}` },
    ];
  }
  const q = enc(formatTerm('endpoint', [e.id]));
  return [
    {
      id: `${base}:ext`,
      icon: 'external',
      title: 'Open in External',
      to: `/external?q=${q}&sel=${enc(`x:${e.id}`)}`,
    },
    { id: `${base}:map`, icon: 'map', title: 'Show on map', to: `/map?sel=${enc(`x:${e.id}`)}` },
    { id: `${base}:flows`, icon: 'flows', title: 'Who talks to it?', detail: 'Flows', to: `/flows?q=${q}` },
  ];
}

/** The item for a search result: its default action is the first one. */
export function entityItem(e: PaletteEntity, idPrefix = 'hit'): PaletteItem {
  const first = entityActions(e)[0]!;
  return {
    id: `${idPrefix}:${e.kind}:${e.id}`,
    icon: e.kind,
    title: e.title,
    detail: e.detail,
    hint: e.hint,
    to: first.to,
    entity: e,
  };
}

export interface ActionContext {
  theme: 'light' | 'dark' | 'system';
  railCollapsed: boolean;
}

/** Commands that are not about one thing. */
export function globalActions(ctx: ActionContext): PaletteItem[] {
  // Same parameters as picking the lens on the map (MapPage `pickLens`); focus and path stay.
  const lenses: PaletteItem[] = LENSES.map((l) => ({
    id: `lens:${l.key}`,
    icon: 'lens',
    title: `Lens: ${l.label}`,
    detail: l.question,
    command: {
      type: 'lens',
      params: { lens: l.key === 'overview' ? null : l.key, layers: null, z: null, c: null, o: null, x: null },
    },
  }));
  const win = (preset: '1h' | '24h' | '7d', label: string): PaletteItem => ({
    id: `win:${preset}`,
    icon: 'time',
    title: `Time window: ${label}`,
    // 24h is the default and is written as no parameter.
    command: { type: 'patch', params: { win: preset === '24h' ? null : preset } },
  });
  const nextTheme = ctx.theme === 'dark' ? 'light' : 'dark';
  return [
    ...lenses,
    win('1h', 'last hour'),
    win('24h', 'last 24 hours'),
    win('7d', 'last 7 days'),
    {
      id: 'theme',
      icon: 'theme',
      title: `Switch to ${nextTheme} theme`,
      command: { type: 'theme', value: nextTheme },
    },
    ...(ctx.theme !== 'system'
      ? [
          {
            id: 'theme:system',
            icon: 'theme',
            title: 'Follow the system theme',
            command: { type: 'theme', value: 'system' } as const,
          },
        ]
      : []),
    {
      id: 'rail',
      icon: 'rail',
      title: ctx.railCollapsed ? 'Expand the sidebar' : 'Collapse the sidebar',
      hint: '[',
      command: { type: 'rail' },
    },
    {
      id: 'shortcuts',
      icon: 'keyboard',
      title: 'Keyboard shortcuts',
      hint: '?',
      command: { type: 'shortcuts' },
    },
    { id: 'tour', icon: 'tour', title: 'Show the orientation tips again', command: { type: 'tour' } },
  ];
}

export function pageItems(pages: readonly NavPage[]): PaletteItem[] {
  return pages.map((p) => ({
    id: `page:${p.to}`,
    icon: `page:${p.to}`,
    title: p.label,
    detail: p.question,
    hint: `g ${p.key}`,
    to: p.to,
  }));
}

/** Every word of the query appears in the haystack (case-insensitive). */
export function matches(q: string, ...hay: Array<string | undefined>): boolean {
  const text = hay.filter(Boolean).join(' ').toLowerCase();
  return q
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((w) => text.includes(w));
}

export interface BuildInput {
  text: string;
  hits: readonly PaletteEntity[];
  recents: readonly PaletteEntity[];
  pages: readonly NavPage[];
  actions: readonly PaletteItem[];
}

const MAX_PER_GROUP = 6;

/**
 * Groups in display order. Empty query: recent things, pages, actions. With a query: search
 * hits by kind, then matching pages and actions; a query that looks like a filter
 * (`kind:plc`) is offered as a filter on the map and the flows table first.
 */
export function buildGroups({ text, hits, recents, pages, actions }: BuildInput): PaletteGroup[] {
  const q = text.trim();
  const groups: PaletteGroup[] = [];
  const push = (id: string, label: string, items: PaletteItem[]) => {
    if (items.length) groups.push({ id, label, items });
  };
  if (!q) {
    push(
      'recent',
      'Recent',
      recents.slice(0, MAX_PER_GROUP).map((e) => entityItem(e, 'recent')),
    );
    push('pages', 'Pages', pageItems(pages));
    push('actions', 'Actions', [...actions]);
    return groups;
  }
  if (/^!?-?[a-z]+:\S/i.test(q)) {
    push('filter', 'Filter', [
      { id: 'filter:map', icon: 'map', title: `Filter the map: ${q}`, to: `/map?q=${enc(q)}` },
      { id: 'filter:flows', icon: 'flows', title: `Filter flows: ${q}`, to: `/flows?q=${enc(q)}` },
      { id: 'filter:devices', icon: 'device', title: `Filter devices: ${q}`, to: `/devices?q=${enc(q)}` },
    ]);
  }
  const byKind = (k: EntityKind) =>
    hits
      .filter((h) => h.kind === k)
      .slice(0, MAX_PER_GROUP)
      .map((e) => entityItem(e));
  push('devices', 'Devices', byKind('device'));
  push('zones', 'Zones', byKind('zone'));
  push('external', 'External endpoints', byKind('external'));
  push('questions', 'Questions', questionItems(q, pages));
  push(
    'pages',
    'Pages',
    pageItems(pages.filter((p) => matches(q, p.label, p.question, p.keywords, 'go to page'))),
  );
  push(
    'actions',
    'Actions',
    actions.filter((a) => matches(q, a.title, a.detail)),
  );
  return groups;
}

/** Recent list after using an entity: most recent first, no duplicates, bounded. */
export function pushRecent(list: readonly PaletteEntity[], e: PaletteEntity, max = 8): PaletteEntity[] {
  return [e, ...list.filter((r) => !(r.kind === e.kind && r.id === e.id))].slice(0, max);
}

/**
 * The home page's questions matching a query ("internet", "vendor", "single point…"), each
 * going straight to the view that answers it. Questions about pages the user cannot open
 * (Review for viewers) are left out.
 */
export function questionItems(q: string, pages: readonly NavPage[]): PaletteItem[] {
  const words = q.trim();
  if (!words) return [];
  const label = (to: string) => pages.find((p) => p.to !== '/' && to.startsWith(p.to))?.label;
  return HOME_QUESTIONS.filter((h) => !h.operatorsOnly || pages.some((p) => p.to === '/review'))
    .filter((h) => matches(words, h.question, h.keywords, 'ask question'))
    .map((h) => ({
      id: `ask:${h.id}`,
      icon: 'page:/',
      title: h.question,
      detail: label(h.to) ? `Answered in ${label(h.to)} · live answer on Home` : 'Live answer on Home',
      to: h.to,
    }));
}
