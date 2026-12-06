/**
 * The universal "go to / do" box (Ctrl K). Results are grouped (devices, zones, external
 * endpoints, pages, actions); → on a device or zone lists what can be done with it (show
 * or isolate it on the map, open its page, its flows). What it offers is computed in
 * `shell/paletteModel.ts`; this component renders a WAI-ARIA combobox over a grouped listbox.
 */
import {
  ArrowDownToLine,
  ArrowLeft,
  ArrowUpFromLine,
  Box,
  ChevronRight,
  Clock,
  CornerDownLeft,
  Filter,
  Globe,
  Keyboard,
  LayoutGrid,
  Layers,
  Lightbulb,
  Map as MapIcon,
  Moon,
  PanelLeft,
  Search,
  Shapes,
  Sparkles,
} from 'lucide-react';
import { Dialog as RDialog } from 'radix-ui';
import type { ReactNode } from 'react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';

import { deviceKindLabel, zoneKindLabel } from '@/api/labels';
import { useSearch, useZones } from '@/api/queries';
import { NAV_PAGES, visiblePages } from '@/components/shell/nav';
import type { LocalCommand, PaletteEntity, PaletteGroup, PaletteItem } from '@/components/shell/paletteModel';
import { buildGroups, entityActions, globalActions, pushRecent } from '@/components/shell/paletteModel';
import { Kbd, Spinner, useReturnFocus } from '@/components/ui';
import { cn } from '@/lib/cn';
import { useSite } from '@/lib/site';
import { loadJson, saveJson } from '@/lib/storage';
import { useTheme } from '@/lib/theme';
import { useGlobalSearch, useUrlState } from '@/lib/url';

const ICONS: Record<string, ReactNode> = {
  device: <Box size={15} />,
  zone: <LayoutGrid size={15} />,
  external: <Globe size={15} />,
  map: <MapIcon size={15} />,
  upstream: <ArrowDownToLine size={15} />,
  downstream: <ArrowUpFromLine size={15} />,
  flows: <Shapes size={15} />,
  lens: <Layers size={15} />,
  time: <Clock size={15} />,
  theme: <Moon size={15} />,
  rail: <PanelLeft size={15} />,
  keyboard: <Keyboard size={15} />,
  tour: <Lightbulb size={15} />,
  filter: <Filter size={15} />,
};
for (const p of NAV_PAGES) {
  const Icon = p.icon;
  ICONS[`page:${p.to}`] = <Icon size={15} />;
}

const recentKey = (siteId: string | undefined) => `palette.recent.${siteId ?? ''}`;

export function CommandPalette({
  open,
  onOpenChange,
  canReview,
  railCollapsed,
  onCommand,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  canReview: boolean;
  railCollapsed: boolean;
  /** Local commands the shell owns (sidebar, shortcuts overlay, orientation tips). */
  onCommand: (c: LocalCommand) => void;
}) {
  const [text, setText] = useState('');
  const onCloseAutoFocus = useReturnFocus(open);
  const [active, setActive] = useState(0);
  /** The device / zone whose actions are listed (→ on a result). */
  const [scope, setScope] = useState<PaletteEntity | null>(null);
  const [recents, setRecents] = useState<PaletteEntity[]>([]);
  const { siteId } = useSite();
  const search = useSearch(siteId, scope ? '' : text);
  const zones = useZones(siteId);
  const navigate = useNavigate();
  const location = useLocation();
  const global = useGlobalSearch();
  const { patch } = useUrlState();
  const { choice, setChoice } = useTheme();
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (open) {
      setText('');
      setActive(0);
      setScope(null);
      setRecents(loadJson<PaletteEntity[]>(recentKey(siteId), []));
    }
  }, [open, siteId]);

  const hits = useMemo<PaletteEntity[]>(() => {
    // OT cells are often built alike (same names, same addresses): the zone tells them apart.
    const zoneName = new Map((zones.data ?? []).map((z) => [z.id, z.name]));
    return (text.trim().length >= 2 ? (search.data ?? []) : []).flatMap((h): PaletteEntity[] => {
      const t = h.target;
      if (t.case === 'device') {
        const d = t.value;
        const title = d.displayName || d.primaryIp || d.id;
        return [
          {
            kind: 'device',
            id: d.id,
            title,
            detail: [
              deviceKindLabel(d.kind),
              zoneName.get(d.zoneId),
              d.vendor,
              d.primaryIp !== title && d.primaryIp,
            ]
              .filter(Boolean)
              .join(' · '),
            hint: h.matched && h.matched !== title && h.matched !== d.primaryIp ? h.matched : undefined,
          },
        ];
      }
      if (t.case === 'zone') {
        const z = t.value;
        return [
          {
            kind: 'zone',
            id: z.id,
            title: z.name,
            name: z.name,
            detail: `${zoneKindLabel(z.kind)} · ${z.deviceCount} devices`,
          },
        ];
      }
      if (t.case === 'external') {
        const e = t.value;
        return [
          {
            kind: 'external',
            id: e.id,
            title: e.domain || e.ip,
            detail: [e.domain && e.ip, e.asOrg, e.country].filter(Boolean).join(' · '),
          },
        ];
      }
      return [];
    });
  }, [search.data, text, zones.data]);

  const groups = useMemo<PaletteGroup[]>(() => {
    if (scope) {
      const q = text.trim().toLowerCase();
      return [
        {
          id: 'scope',
          label: scope.title,
          items: entityActions(scope).filter(
            (a) => !q || `${a.title} ${a.detail ?? ''}`.toLowerCase().includes(q),
          ),
        },
      ];
    }
    return buildGroups({
      text,
      hits,
      recents,
      pages: visiblePages(canReview),
      actions: globalActions({ theme: choice, railCollapsed }),
    });
  }, [scope, text, hits, recents, canReview, choice, railCollapsed]);

  const flat = useMemo(() => groups.flatMap((g) => g.items), [groups]);
  const idx = Math.min(active, Math.max(0, flat.length - 1));
  const current = flat[idx];

  // Keep the highlighted option in view while moving with the keyboard.
  useEffect(() => {
    if (!current) return;
    const el = listRef.current?.querySelector<HTMLElement>(`[data-id="${CSS.escape(current.id)}"]`);
    el?.scrollIntoView({ block: 'nearest' });
  }, [current]);

  const go = (to: string) => {
    const [path, query = ''] = to.split('?');
    const params = new URLSearchParams(global);
    for (const [k, v] of new URLSearchParams(query)) params.set(k, v);
    const s = params.toString();
    navigate(`${path}${s ? `?${s}` : ''}`);
  };

  const remember = (e: PaletteEntity) => {
    const next = pushRecent(loadJson<PaletteEntity[]>(recentKey(siteId), []), e);
    saveJson(recentKey(siteId), next);
  };

  const run = (item: PaletteItem | undefined) => {
    if (!item) return;
    const entity = item.entity ?? scope;
    if (entity) remember(entity);
    onOpenChange(false);
    const c = item.command;
    if (c?.type === 'theme') setChoice(c.value);
    else if (c?.type === 'patch') patch(c.params);
    else if (c?.type === 'lens') {
      if (location.pathname === '/map') patch(c.params);
      else {
        const p = Object.entries(c.params).filter((e): e is [string, string] => !!e[1]);
        go(`/map${p.length ? `?${new URLSearchParams(p).toString()}` : ''}`);
      }
    } else if (c) onCommand(c);
    else if (item.to) go(item.to);
  };

  const enter = (item: PaletteItem | undefined) => {
    if (!item?.entity) return false;
    setScope(item.entity);
    setText('');
    setActive(0);
    return true;
  };

  const placeholder = scope
    ? 'Filter actions…'
    : 'Search devices, addresses, zones, domains, or type a command…';

  return (
    <RDialog.Root open={open} onOpenChange={onOpenChange}>
      <RDialog.Portal>
        <RDialog.Overlay className="fixed inset-0 z-50 bg-black/40 animate-in" />
        <RDialog.Content
          aria-describedby="cmdk-help"
          onCloseAutoFocus={onCloseAutoFocus}
          onOpenAutoFocus={(e) => {
            e.preventDefault();
            inputRef.current?.focus();
          }}
          className="fixed top-[12vh] left-1/2 z-50 flex w-[calc(100vw-2rem)] max-w-2xl -translate-x-1/2 flex-col overflow-hidden rounded-xl border border-border bg-surface shadow-pop animate-in"
        >
          <RDialog.Title className="sr-only">Search and commands</RDialog.Title>
          <div className="flex items-center gap-2 border-b border-border px-3">
            {search.isFetching ? <Spinner /> : <Search size={16} className="text-muted" aria-hidden />}
            {scope && (
              <button
                type="button"
                onClick={() => {
                  setScope(null);
                  setActive(0);
                  inputRef.current?.focus();
                }}
                className="inline-flex max-w-48 shrink-0 items-center gap-1 rounded-md bg-accent-soft px-1.5 py-0.5 text-sm font-medium"
                aria-label={`Back to all results (leave ${scope.title})`}
              >
                <ArrowLeft size={13} aria-hidden />
                <span className="truncate">{scope.title}</span>
              </button>
            )}
            <input
              ref={inputRef}
              role="combobox"
              aria-expanded={flat.length > 0}
              aria-controls="cmdk-list"
              aria-autocomplete="list"
              aria-activedescendant={current ? `cmdk-${current.id}` : undefined}
              aria-label="Search or run a command"
              value={text}
              placeholder={placeholder}
              spellCheck={false}
              autoComplete="off"
              className="h-12 min-w-0 flex-1 bg-transparent text-base outline-none placeholder:text-muted"
              onChange={(e) => {
                setText(e.target.value);
                setActive(0);
              }}
              onKeyDown={(e) => {
                const n = Math.max(1, flat.length);
                if (e.key === 'ArrowDown') {
                  e.preventDefault();
                  setActive((idx + 1) % n);
                } else if (e.key === 'ArrowUp') {
                  e.preventDefault();
                  setActive((idx - 1 + n) % n);
                } else if (e.key === 'Home' && e.ctrlKey) {
                  e.preventDefault();
                  setActive(0);
                } else if (e.key === 'End' && e.ctrlKey) {
                  e.preventDefault();
                  setActive(flat.length - 1);
                } else if (e.key === 'Enter') {
                  e.preventDefault();
                  run(current);
                } else if (
                  (e.key === 'ArrowRight' || e.key === 'Tab') &&
                  !scope &&
                  current?.entity &&
                  e.currentTarget.selectionStart === text.length
                ) {
                  e.preventDefault();
                  enter(current);
                } else if (
                  scope &&
                  (e.key === 'ArrowLeft' || e.key === 'Backspace') &&
                  e.currentTarget.selectionStart === 0 &&
                  e.currentTarget.selectionEnd === 0
                ) {
                  e.preventDefault();
                  setScope(null);
                  setActive(0);
                }
              }}
            />
            <Kbd>Esc</Kbd>
          </div>
          <div
            ref={listRef}
            id="cmdk-list"
            role="listbox"
            aria-label={scope ? `Actions for ${scope.title}` : 'Results'}
            className="max-h-[56vh] overflow-auto p-1.5"
          >
            {search.isError && (
              <div role="presentation" className="px-3 py-2 text-sm text-danger">
                Search failed. Pages and actions are still available.
              </div>
            )}
            {flat.length === 0 && !search.isFetching && (
              <div role="presentation" className="px-3 py-8 text-center text-sm text-muted">
                Nothing matches “{text}”.
              </div>
            )}
            {groups.map((g) => (
              <div key={g.id} role="group" aria-labelledby={`cmdk-g-${g.id}`} className="mb-1 last:mb-0">
                <div
                  id={`cmdk-g-${g.id}`}
                  role="presentation"
                  className="flex items-center gap-1.5 px-2.5 pt-2 pb-1 text-2xs font-semibold tracking-wide text-muted uppercase"
                >
                  {g.id === 'recent' && <Clock size={11} aria-hidden />}
                  {g.id === 'scope' && <Sparkles size={11} aria-hidden />}
                  {g.label}
                </div>
                {g.items.map((item) => {
                  const selected = item === current;
                  return (
                    <div
                      key={item.id}
                      id={`cmdk-${item.id}`}
                      data-id={item.id}
                      role="option"
                      aria-selected={selected}
                      className={cn(
                        'group flex min-h-10 cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-1.5',
                        selected ? 'bg-accent-soft' : 'hover:bg-surface-2',
                      )}
                      onMouseMove={() => {
                        if (!selected) setActive(flat.indexOf(item));
                      }}
                      onClick={() => run(item)}
                    >
                      <span
                        className={cn(
                          'flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border',
                          selected ? 'bg-surface text-accent' : 'bg-surface-2 text-muted',
                        )}
                        aria-hidden
                      >
                        {ICONS[item.icon] ?? <Search size={15} />}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-medium">{item.title}</span>
                        {item.detail && (
                          <span className="block truncate text-xs text-muted">{item.detail}</span>
                        )}
                      </span>
                      {item.hint && (
                        <span className="shrink-0 font-mono text-2xs text-muted" aria-hidden={!item.entity}>
                          {item.hint}
                        </span>
                      )}
                      {item.entity && (
                        // Pointer shortcut for → (the keyboard path); hidden from the accessibility tree.
                        <span
                          aria-hidden
                          className={cn(
                            'inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-2xs text-muted hover:bg-surface-3 hover:text-fg',
                            !selected && 'opacity-0 group-hover:opacity-100',
                          )}
                          onClick={(e) => {
                            e.stopPropagation();
                            enter(item);
                            inputRef.current?.focus();
                          }}
                        >
                          Actions <ChevronRight size={12} aria-hidden />
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>
            ))}
          </div>
          <div
            id="cmdk-help"
            className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border bg-surface-2 px-3 py-2 text-2xs text-muted"
          >
            <span className="inline-flex items-center gap-1">
              <Kbd>↑</Kbd>
              <Kbd>↓</Kbd> move
            </span>
            <span className="inline-flex items-center gap-1">
              <Kbd>
                <CornerDownLeft size={10} className="inline" aria-hidden />
              </Kbd>{' '}
              {current?.entity ? 'show on map' : 'run'}
            </span>
            {scope ? (
              <span className="inline-flex items-center gap-1">
                <Kbd>←</Kbd> back
              </span>
            ) : (
              <span className="inline-flex items-center gap-1">
                <Kbd>→</Kbd> actions for a device or zone
              </span>
            )}
            <span className="ml-auto">
              Tip: type a filter like <span className="font-mono">kind:plc</span>
            </span>
          </div>
        </RDialog.Content>
      </RDialog.Portal>
    </RDialog.Root>
  );
}
