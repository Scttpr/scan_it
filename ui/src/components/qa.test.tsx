import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { createClient } from '@connectrpc/connect';

import { AppShell } from '@/components/AppShell';
import { DetailHost } from '@/components/DetailHost';
import { Rail } from '@/components/shell/Rail';
import { encodeSort, parseSort } from '@/pages/DevicesPage';
import { QueryService } from '@/gen/scanit/v1/query_pb';
import { AdminPage } from '@/pages/AdminPage';
import { currentLocation, mockBackend, renderApp } from '@/test/render';

const admin = { subject: 'admin', email: '', role: 'admin' as const };

describe('zone editing', () => {
  it('keeps the Purdue level of an IT zone across an unrelated edit, and confirms the save', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin' });
    await user.click(await screen.findByRole('button', { name: 'Edit zone office' }));
    let dialog = await screen.findByRole('dialog');
    await user.selectOptions(within(dialog).getByRole('combobox', { name: 'Purdue level' }), 'Level 4');
    await user.click(within(dialog).getByRole('button', { name: 'Save zone' }));
    expect(await screen.findByRole('status', {}, { timeout: 3000 })).toHaveTextContent('Zone saved: office.');
    const row = await screen.findByRole('row', { name: /office/ });
    expect(row).toHaveTextContent('L4');

    // An unrelated change must not wipe it.
    await user.click(screen.getByRole('button', { name: 'Edit zone office' }));
    dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('combobox', { name: 'Purdue level' })).toHaveValue('4');
    await user.clear(within(dialog).getByRole('textbox', { name: 'CIDRs' }));
    await user.type(within(dialog).getByRole('textbox', { name: 'CIDRs' }), '10.10.0.0/23');
    await user.click(within(dialog).getByRole('button', { name: 'Save zone' }));
    await waitFor(() =>
      expect(screen.getByRole('row', { name: /office/ })).toHaveTextContent('10.10.0.0/23'),
    );
    expect(screen.getByRole('row', { name: /office/ })).toHaveTextContent('L4');
  });
});

describe('shell details', () => {
  it('caps the quieter rail count without a double plus', () => {
    renderApp(
      <Rail
        collapsed={false}
        onToggle={() => {}}
        canReview={false}
        toReview={0}
        changes={{ critical: 54, warning: 0, total: 400 }}
      />,
    );
    const link = screen.getByRole('link', { name: /Changes/ });
    expect(link).toHaveTextContent('5499+');
    expect(link).not.toHaveTextContent('+99+');
  });

  it('shows the initial of the account name, not of the provider prefix', () => {
    renderApp(<AppShell user={{ subject: 'local:zoe', email: '', role: 'viewer' }} />);
    expect(screen.getByRole('button', { name: 'Account: local:zoe' })).toHaveTextContent(/^z$/);
  });

  it('a cleared sort goes back to the default, never to an unordered list', () => {
    const fallback = { id: 'last_seen', desc: true };
    expect(encodeSort(null)).toBe('');
    expect(parseSort('none', fallback)).toEqual(fallback);
    expect(parseSort('-name', fallback)).toEqual({ id: 'name', desc: true });
  });
});

async function lyonDevice() {
  const backend = mockBackend('operator');
  const q = createClient(QueryService, backend.transport);
  const d = (await q.listDevices({ siteId: 'site-lyon', filter: 'kind:plc', pageSize: 1 })).devices[0]!;
  return { backend, d };
}

describe('cross-site device links', () => {
  it('switches to the device site when the link names none, even over a remembered site', async () => {
    window.localStorage.setItem('scanit.site.last', JSON.stringify('site-stress'));
    const { backend, d } = await lyonDevice();
    renderApp(<DetailHost />, { backend, route: `/devices?sel=d:${d.id}` });
    await waitFor(() => expect(currentLocation()).toContain('site=site-lyon'));
    expect(screen.queryByText(/belongs to site/)).not.toBeInTheDocument();
  });

  it('says so when the link names another site, and offers to switch', async () => {
    const user = userEvent.setup();
    const { backend, d } = await lyonDevice();
    renderApp(<DetailHost />, { backend, route: `/devices?site=site-stress&sel=d:${d.id}` });
    expect(await screen.findByText(/belongs to site Plant Lyon, not Stress test/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Switch to Plant Lyon' }));
    await waitFor(() => expect(currentLocation()).toContain('site=site-lyon'));
    expect(window.localStorage.getItem('scanit.site.last')).toBe('"site-lyon"');
  });
});
