import { create } from '@bufbuild/protobuf';
import { createClient } from '@connectrpc/connect';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it } from 'vitest';

import type { User } from '@/api/backend';
import { ChangeSchema, ChangeService } from '@/gen/scanit/v1/changes_pb';
import { DeviceKind, ZoneKind } from '@/gen/scanit/v1/model_pb';
import { msToTs } from '@/lib/format';
import { buildDataset } from '@/mock/dataset';
import { createMockServer } from '@/mock/server';
import { deviceStatus } from '@/components/columns';
import { DevicesPage } from '@/pages/DevicesPage';
import { FlowsPage } from '@/pages/FlowsPage';
import { HomePage } from '@/pages/HomePage';
import { currentLocation, mockBackend, renderApp, TEST_NOW } from '@/test/render';

import { summarizeChanges } from './whatsNew';

const H = 3600_000;

/** What the demo site's change feed says happened after `from`. */
async function lyonChanges(from: number) {
  const server = createMockServer(() => 'admin', TEST_NOW);
  const changes = createClient(ChangeService, server.transport);
  const res = await changes.listChanges({
    siteId: 'site-lyon',
    window: { from: msToTs(from), to: msToTs(TEST_NOW + H) },
    pageSize: 500,
  });
  const zones = server.dataset.zones.filter((z) => z.siteId === 'site-lyon');
  return { changes: res.changes, zones };
}

describe('summarizeChanges', () => {
  it('counts what the demo site gained in the last day', async () => {
    const { changes, zones } = await lyonChanges(TEST_NOW - 24 * H);
    const n = summarizeChanges(changes, zones);
    // eng-laptop-07 (OT) and cam-lobby-02 (office).
    expect(n.devices.total).toBe(2);
    expect(n.devices.ot).toBe(1);
    expect(n.devices.byKind[0]).toMatchObject({ label: 'Engineering station', ot: true, count: 1 });
    expect(n.devices.byZone.map((z) => z.label).sort()).toEqual(['office', 'ot-supervision']);

    // office -> ot-supervision (IT straight into OT) and ot-supervision -> ot-cell-1 with writes.
    expect(n.crossings.total).toBe(2);
    expect(n.crossings.violations).toBe(1);
    expect(n.crossings.reviews).toBe(1);
    expect(n.crossings.pairs[0]!.src.label).toBe('office');
    expect(n.crossings.pairs[0]!.risks[0]!.severity).toBe('violation');
    expect(n.crossings.pairs[1]!.risks.map((r) => r.why)).toContain('Writes to OT cross a zone boundary');

    // AnyDesk relay (from OT, third party) first, then the camera's cloud.
    expect(n.externals.total).toBe(2);
    expect(n.externals.fromOt).toBe(1);
    expect(n.externals.top.map((x) => x.e.domain)).toEqual([
      'relay-fr12.anydesk.example',
      'p2p.hik-connect.example',
    ]);

    expect(n.paths.total).toBe(1);
    expect(n.paths.top[0]).toMatchObject({ tool: 'anydesk', ot: true, peer: 'relay-fr12.anydesk.example' });
    expect(n.empty).toBe(false);
  });

  it('calls an empty feed empty and counts digests apart', () => {
    const digest = create(ChangeSchema, { id: '9', kind: 'digest', digestCount: 37, severity: 1 });
    const n = summarizeChanges([digest], []);
    expect(n).toMatchObject({
      devices: { total: 0 },
      crossings: { total: 0 },
      externals: { total: 0 },
      paths: { total: 0 },
      digested: 37,
      empty: true,
    });
  });

  it('flags industrial kinds as OT even outside OT zones and counts a device once', async () => {
    const { zones } = await lyonChanges(TEST_NOW - H);
    const office = zones.find((z) => z.kind === ZoneKind.IT)!;
    const plc = { id: 'x-plc', zoneId: office.id, kind: DeviceKind.PLC, displayName: 'plc-x' };
    const ev = (id: string) =>
      create(ChangeSchema, { id, kind: 'device.appeared', device: plc, severity: 3 });
    const n = summarizeChanges([ev('1'), ev('2')], zones);
    expect(n.devices.total).toBe(1);
    expect(n.devices.ot).toBe(1);
    expect(n.crossings.total).toBe(0);
  });
});

describe('home "Since your last visit" strip', () => {
  afterEach(() => window.localStorage.clear());

  it('shows the counts with links that keep the cut-off', async () => {
    const user: User = { subject: 'admin', email: '', role: 'admin' };
    renderApp(<HomePage user={user} />, {
      route: '/?site=site-lyon&since=24h',
      backend: mockBackend('admin'),
    });
    const strip = await screen.findByTestId('whats-new');
    expect(within(strip).getByRole('heading', { name: /New in the last 24 hours/ })).toBeInTheDocument();
    await waitFor(() => expect(strip).not.toHaveAttribute('aria-busy'), { timeout: 8000 });
    expect(within(strip).getByRole('group', { name: 'New since' })).toBeInTheDocument();
    expect(within(strip).getByRole('button', { name: '24 h' })).toHaveAttribute('aria-pressed', 'true');
    const tiles = ['devices', 'crossings', 'externals', 'paths'].map((id) => screen.getByTestId(`new-${id}`));
    expect(tiles.map((t) => t.dataset.count)).toEqual(['2', '2', '2', '1']);
    for (const t of tiles)
      expect(within(t).getAllByRole('link')[0]!.getAttribute('href')).toContain('since=24h');
    expect(within(tiles[0]!).getAllByRole('link')[0]!.getAttribute('href')).toMatch(/^\/devices\?.*new=1/);
    expect(within(tiles[1]!).getAllByRole('link')[0]!.getAttribute('href')).toMatch(/^\/map\?lens=new/);
    // The worst changes are listed, critical first.
    const worst = within(strip).getByRole('list', { name: 'Most important changes' });
    expect(within(worst).getAllByRole('link')[0]).toHaveTextContent(/Critical/);
  });

  it('by default counts what is unseen on the server, and "Mark all as seen" clears it', async () => {
    const user: User = { subject: 'admin', email: '', role: 'admin' };
    renderApp(<HomePage user={user} />, { route: '/?site=site-lyon', backend: mockBackend('admin') });
    const strip = await screen.findByTestId('whats-new');
    await waitFor(() => expect(strip).toHaveAttribute('data-state', 'ready'), { timeout: 8000 });
    expect(within(strip).getByRole('heading', { name: /Since your last visit/ })).toBeInTheDocument();
    expect(within(strip).getByTestId('whats-new-severity')).toHaveTextContent(/critical/);
    expect(
      within(strip)
        .getByRole('link', { name: /Open \d+ changes/ })
        .getAttribute('href'),
    ).toContain('/changes?unseen=1');
    await userEvent.setup().click(within(strip).getByRole('button', { name: 'Mark all as seen' }));
    await waitFor(() => expect(strip).toHaveAttribute('data-state', 'empty'), { timeout: 8000 });
    expect(
      within(strip).getByRole('heading', { name: /Nothing new since your last visit/ }),
    ).toBeInTheDocument();
  });
});

describe('"New since…" in the tables', () => {
  it('devices: lists only new devices, newest first, with the New badge', async () => {
    renderApp(<DevicesPage />, { route: '/devices?site=site-lyon&since=24h&new=1' });
    const table = await screen.findByRole('table', { name: 'Devices' }, { timeout: 8000 });
    // The table is virtualised (no rows in jsdom): its status line counts what it holds.
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/^3 devices$/));
    expect(within(table).getByRole('columnheader', { name: /First seen/ })).toHaveAttribute(
      'aria-sort',
      'descending',
    );
    const chip = screen.getByTestId('new-since-chip');
    const toggle = within(chip).getByRole('button', { name: /New in 24 h/ });
    expect(toggle).toHaveAttribute('aria-pressed', 'true');
    await userEvent.setup().click(toggle);
    await waitFor(() => expect(currentLocation()).not.toContain('new=1'));
  });

  it('external: keeps endpoints no older conversation reached', async () => {
    renderApp(<FlowsPage mode="external" />, { route: '/external?site=site-lyon&since=24h&new=1' });
    const table = await screen.findByRole('table', { name: 'External destinations' }, { timeout: 8000 });
    expect(within(table).getByRole('columnheader', { name: /Why look/ })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/^2 external endpoints$/));
  });

  it('flows: a cut-off with nothing after it is a good state', async () => {
    const iso = new Date(TEST_NOW - 60_000).toISOString();
    renderApp(<FlowsPage mode="flows" />, {
      route: `/flows?site=site-lyon&view=table&new=1&since=${encodeURIComponent(iso)}`,
    });
    expect(await screen.findByTestId('nothing-new', {}, { timeout: 8000 })).toHaveTextContent(
      /No new conversation since/,
    );
  });
});

describe('device status against the cut-off', () => {
  it('marks devices first seen after `since`, and keeps the 7-day rule without one', () => {
    const ds = buildDataset(TEST_NOW);
    const laptop = ds.devices.find((d) => d.displayName === 'eng-laptop-07')!;
    const old = ds.devices.find((d) => d.displayName === 'scada-01')!;
    expect(deviceStatus(laptop, TEST_NOW, new Date(TEST_NOW - 24 * H)).map((s) => s.id)).toContain('new');
    expect(deviceStatus(laptop, TEST_NOW, new Date(TEST_NOW - H)).map((s) => s.id)).not.toContain('new');
    expect(deviceStatus(laptop, TEST_NOW).map((s) => s.label)).toContain('New');
    expect(deviceStatus(old, TEST_NOW, new Date(TEST_NOW - 24 * H)).map((s) => s.id)).not.toContain('new');
  });
});
