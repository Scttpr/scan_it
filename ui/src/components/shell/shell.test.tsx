import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router';
import { describe, expect, it } from 'vitest';

import type { User } from '@/api/backend';
import { AppShell } from '@/components/AppShell';
import { currentLocation, mockBackend, renderApp } from '@/test/render';

import { NAV_PAGES, pageFor, visiblePages } from './nav';
import type { PaletteEntity } from './paletteModel';
import { buildGroups, entityActions, globalActions, pushRecent } from './paletteModel';
import { createShortcutMatcher, isEditableTarget, SEQUENCE_MS } from './shortcuts';

const plc: PaletteEntity = { kind: 'device', id: 'dev-plc-1', title: 'plc-c1-01', detail: 'PLC' };
const zone: PaletteEntity = { kind: 'zone', id: 'zone-ot1', title: 'ot-cell-1', name: 'ot-cell-1' };
const ext: PaletteEntity = { kind: 'external', id: 'ext-1', title: 'example.com' };
const actions = globalActions({ theme: 'light', railCollapsed: false });

describe('navigation model', () => {
  it('groups pages by intent and hides review from viewers', () => {
    expect(NAV_PAGES.filter((p) => p.group === 'explore').map((p) => p.label)).toEqual([
      'Home',
      'Map',
      'Devices',
      'Flows',
      'External',
    ]);
    expect(visiblePages(false).some((p) => p.to === '/review')).toBe(false);
    expect(visiblePages(true).some((p) => p.to === '/review')).toBe(true);
    expect(pageFor('/devices/dev-1')?.label).toBe('Devices');
    expect(new Set(NAV_PAGES.map((p) => p.key)).size).toBe(NAV_PAGES.length);
  });
});

describe('palette model', () => {
  it('groups search hits by kind, then pages and actions', () => {
    const groups = buildGroups({
      text: 'ot',
      hits: [ext, plc, zone],
      recents: [],
      pages: NAV_PAGES,
      actions,
    });
    expect(groups.map((g) => g.label)).toEqual([
      'Devices',
      'Zones',
      'External endpoints',
      'Questions',
      'Pages',
      'Actions',
    ]);
    expect(groups[0]!.items[0]!.to).toBe('/map?sel=d%3Adev-plc-1');
  });

  it('shows recent things, pages and actions for an empty query', () => {
    const groups = buildGroups({ text: '', hits: [], recents: [plc], pages: NAV_PAGES, actions });
    expect(groups.map((g) => g.id)).toEqual(['recent', 'pages', 'actions']);
    expect(groups[0]!.items[0]!.entity).toEqual(plc);
  });

  it('matches pages on their question and keywords, and drops empty groups', () => {
    const groups = buildGroups({ text: 'vendor', hits: [], recents: [], pages: NAV_PAGES, actions });
    expect(groups.find((g) => g.id === 'pages')!.items.map((i) => i.title)).toContain('Remote access');
    expect(groups.some((g) => g.id === 'devices')).toBe(false);
  });

  it('offers a filter-looking query as a filter on the map and flows', () => {
    const groups = buildGroups({ text: 'kind:plc', hits: [], recents: [], pages: NAV_PAGES, actions });
    expect(groups[0]!.id).toBe('filter');
    expect(groups[0]!.items.map((i) => i.to)).toEqual([
      '/map?q=kind%3Aplc',
      '/flows?q=kind%3Aplc',
      '/devices?q=kind%3Aplc',
    ]);
  });

  it('builds device actions on the map URL contract', () => {
    const urls = entityActions(plc).map((a) => a.to);
    expect(urls).toEqual([
      '/map?sel=d%3Adev-plc-1',
      '/map?sel=d%3Adev-plc-1&focus=dev-plc-1&dir=in',
      '/map?sel=d%3Adev-plc-1&focus=dev-plc-1&dir=out',
      '/devices/dev-plc-1',
      '/flows?q=device%3Adev-plc-1',
    ]);
  });

  it('builds zone actions with the zone name as filter', () => {
    const titles = entityActions(zone).map((a) => [a.title, a.to]);
    expect(titles).toContainEqual(['Show zone on map', '/map?sel=z%3Azone-ot1&x=zone-ot1']);
    expect(titles).toContainEqual(['Flows of this zone', '/flows?q=zone%3Aot-cell-1']);
  });

  it('offers lenses, time windows and theme as actions', () => {
    const ids = actions.map((a) => a.id);
    expect(ids).toEqual(expect.arrayContaining(['lens:overview', 'lens:ot', 'win:1h', 'win:7d', 'theme']));
    expect(actions.find((a) => a.id === 'win:24h')!.command).toEqual({
      type: 'patch',
      params: { win: null },
    });
  });

  it('keeps recent items unique, most recent first', () => {
    expect(pushRecent([zone, plc], plc).map((e) => e.id)).toEqual(['dev-plc-1', 'zone-ot1']);
    expect(pushRecent([zone, plc, ext], { ...ext, id: 'n' }, 3)).toHaveLength(3);
  });
});

describe('shortcut matcher', () => {
  it('runs g sequences within the delay only', () => {
    const m = createShortcutMatcher();
    expect(m({ key: 'g' }, 0)).toBeNull();
    expect(m({ key: 'm' }, 100)).toEqual({ type: 'go', to: '/map' });
    expect(m({ key: 'g' }, 1000)).toBeNull();
    expect(m({ key: 'f' }, 1000 + SEQUENCE_MS + 1)).toBeNull();
    expect(m({ key: 'g' }, 5000)).toBeNull();
    expect(m({ key: 'd' }, 5100)).toEqual({ type: 'go', to: '/devices' });
  });

  it('ignores plain keys while typing and with modifiers, but not Ctrl K', () => {
    const m = createShortcutMatcher();
    expect(m({ key: '/', editable: true }, 0)).toBeNull();
    expect(m({ key: 'g', editable: true }, 0)).toBeNull();
    expect(m({ key: 'm' }, 10)).toBeNull();
    expect(m({ key: '?', altKey: true }, 20)).toBeNull();
    expect(m({ key: 'k', ctrlKey: true, editable: true }, 30)).toEqual({ type: 'palette' });
    expect(m({ key: 'K', metaKey: true }, 40)).toEqual({ type: 'palette' });
    expect(m({ key: '?' }, 50)).toEqual({ type: 'help' });
    expect(m({ key: '/' }, 60)).toEqual({ type: 'filter' });
    expect(m({ key: '[' }, 70)).toEqual({ type: 'rail' });
  });

  it('knows which targets are text fields', () => {
    const input = document.createElement('input');
    const box = document.createElement('input');
    box.type = 'checkbox';
    expect(isEditableTarget(input)).toBe(true);
    expect(isEditableTarget(box)).toBe(false);
    expect(isEditableTarget(document.createElement('textarea'))).toBe(true);
    expect(isEditableTarget(document.createElement('button'))).toBe(false);
  });
});

function renderShell(route = '/devices?site=site-lyon', role: User['role'] = 'admin') {
  const user: User = { subject: role, email: '', role };
  return renderApp(
    <Routes>
      <Route element={<AppShell user={user} />}>
        <Route path="*" element={<input aria-label="Filter" />} />
      </Route>
    </Routes>,
    { route, backend: mockBackend(role) },
  );
}

describe('app shell', () => {
  it('shows the grouped rail, marks the current page and collapses with persistence', async () => {
    const user = userEvent.setup();
    renderShell();
    const nav = await screen.findByRole('navigation', { name: 'Main' });
    expect(within(nav).getByRole('group', { name: 'Explore' })).toBeInTheDocument();
    expect(within(nav).getByRole('link', { name: 'Devices' })).toHaveAttribute('aria-current', 'page');
    expect(within(nav).getByRole('link', { name: 'Map' })).not.toHaveAttribute('aria-current');
    await user.click(within(nav).getByRole('button', { name: /sidebar/ }));
    const collapsed = window.localStorage.getItem('scanit.shell.railCollapsed');
    // Links keep their names when only icons show.
    expect(within(nav).getByRole('link', { name: 'Map' })).toBeInTheDocument();
    await user.click(within(nav).getByRole('button', { name: /sidebar/ }));
    expect(window.localStorage.getItem('scanit.shell.railCollapsed')).not.toBe(collapsed);
  });

  it('navigates with g sequences, focuses the filter with / and leaves it with Esc', async () => {
    const user = userEvent.setup();
    renderShell();
    await screen.findByRole('textbox', { name: 'Filter' });
    await user.keyboard('gf');
    await waitFor(() => expect(currentLocation()).toBe('/flows?site=site-lyon'));
    await user.keyboard('/');
    const filter = screen.getByRole('textbox', { name: 'Filter' });
    expect(filter).toHaveFocus();
    // Typing in the field does not trigger shortcuts.
    await user.keyboard('gm');
    expect(currentLocation()).toBe('/flows?site=site-lyon');
    await user.keyboard('{Escape}');
    expect(filter).not.toHaveFocus();
    await user.keyboard('?');
    expect(await screen.findByRole('dialog', { name: 'Keyboard shortcuts' })).toBeInTheDocument();
  });

  it('finds a device and isolates it on the map from the palette, keyboard only', async () => {
    const user = userEvent.setup();
    renderShell();
    await screen.findByRole('textbox', { name: 'Filter' });
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    const box = await screen.findByRole('combobox', { name: 'Search or run a command' });
    await user.type(box, 'plc-c1-01');
    const devices = await screen.findByRole('group', { name: 'Devices' }, { timeout: 6000 });
    const first = within(devices).getAllByRole('option')[0]!;
    expect(first).toHaveAttribute('aria-selected', 'true');
    // Same-named devices of look-alike OT cells are told apart by their zone.
    expect(first).toHaveTextContent('ot-cell-1');
    expect(box).toHaveAttribute('aria-activedescendant', first.id);
    await user.keyboard('{ArrowRight}');
    const scope = await screen.findByRole('listbox', { name: /Actions for/ });
    expect(within(scope).getByRole('option', { name: /Who reaches it/ })).toBeInTheDocument();
    await user.keyboard('{ArrowDown}{Enter}');
    await waitFor(() =>
      expect(currentLocation()).toMatch(/^\/map\?site=site-lyon&sel=d%3A.+&focus=.+&dir=in$/),
    );
    // The device is now a recent item.
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(await screen.findByRole('group', { name: 'Recent' })).toHaveTextContent('plc-c1-01');
  }, 20000);

  it('does not offer review to viewers', async () => {
    renderShell('/map?site=site-lyon', 'viewer');
    const nav = await screen.findByRole('navigation', { name: 'Main' });
    expect(within(nav).queryByRole('link', { name: /Review/ })).toBeNull();
    expect(within(nav).getByRole('link', { name: 'Map' })).toBeInTheDocument();
  });
});
