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
import { ReviewPage } from '@/pages/ReviewPage';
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
    const row = await within(screen.getByRole('table', { name: 'Zones' })).findByRole('row', {
      name: /office/,
    });
    expect(row).toHaveTextContent('L4');

    // An unrelated change must not wipe it.
    await user.click(screen.getByRole('button', { name: 'Edit zone office' }));
    dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('combobox', { name: 'Purdue level' })).toHaveValue('4');
    await user.clear(within(dialog).getByRole('textbox', { name: 'CIDRs' }));
    await user.type(within(dialog).getByRole('textbox', { name: 'CIDRs' }), '10.10.0.0/23');
    await user.click(within(dialog).getByRole('button', { name: 'Save zone' }));
    await waitFor(() =>
      expect(
        within(screen.getByRole('table', { name: 'Zones' })).getByRole('row', { name: /office/ }),
      ).toHaveTextContent('10.10.0.0/23'),
    );
    expect(
      within(screen.getByRole('table', { name: 'Zones' })).getByRole('row', { name: /office/ }),
    ).toHaveTextContent('L4');
  });
});

describe('enrolment', () => {
  it('pre-ticks only passive modes for a passive-only zone; active ones are an explicit opt-in', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=enrolment&zone=zone-ot-cell1' });
    const scan = await screen.findByRole('checkbox', { name: /^scan/ });
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Zone' })).toHaveValue('zone-ot-cell1'));
    expect(scan).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: /^netgear/ })).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: /^sensor/ })).toBeChecked();
    expect(screen.queryByText(/is passive-only: a collector enrolled there/)).toBeNull();
    await user.click(scan);
    expect(scan).toBeChecked();
    expect(screen.getByText(/is passive-only: a collector enrolled there/)).toBeInTheDocument();
    // An ordinary zone keeps the usual set.
    await user.selectOptions(screen.getByRole('combobox', { name: 'Zone' }), 'office (IT)');
    expect(screen.getByRole('checkbox', { name: /^scan/ })).toBeChecked();
    expect(screen.getByRole('textbox', { name: 'Collector API address' })).toHaveAccessibleDescription(
      /Assumed/,
    );
  });
});

describe('quarantine queue', () => {
  it('explains why the tab count differs from the queue length', async () => {
    renderApp(<ReviewPage user={admin} />, { route: '/review?queue=quarantine' });
    const progress = await screen.findByText(/^Sighting 1 of \d+$/);
    const bar = progress.parentElement!;
    const tab = screen.getByRole('tab', { name: /Quarantined sightings/ });
    const reports = Number(tab.textContent!.replace(/\D/g, ''));
    const queued = Number(/of (\d+)/.exec(progress.textContent!)![1]);
    expect(reports).toBeGreaterThan(queued);
    expect(bar).toHaveTextContent(new RegExp(`${reports} reports in all · 2 in 1 competing claim below`));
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
    // Heard at once and first in the panel: an alert whose button takes the focus.
    expect(screen.getByRole('alert')).toHaveTextContent(/belongs to site Plant Lyon/);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Switch to Plant Lyon' })).toHaveFocus());
    await user.click(screen.getByRole('button', { name: 'Switch to Plant Lyon' }));
    await waitFor(() => expect(currentLocation()).toContain('site=site-lyon'));
    expect(window.localStorage.getItem('scanit.site.last')).toBe('"site-lyon"');
  });
});
