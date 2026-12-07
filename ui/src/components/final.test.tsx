/** Final QA round: purged devices, sign-in messages, confirmations, one-time passwords, retention. */
import { focusManager } from '@tanstack/react-query';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router';
import { describe, expect, it } from 'vitest';

import type { Backend } from '@/api/backend';
import { AppShell } from '@/components/AppShell';
import { DetailHost } from '@/components/DetailHost';
import { Toaster } from '@/components/ui/toast';
import { createMockServer } from '@/mock/server';
import { AdminPage } from '@/pages/AdminPage';
import { DevicePage } from '@/pages/DevicePage';
import { LoginPage } from '@/pages/LoginPage';
import { currentLocation, mockBackend, renderApp, TEST_NOW } from '@/test/render';

function adminBackend() {
  const server = createMockServer(() => 'admin', TEST_NOW);
  const backend: Backend = {
    mock: true,
    transport: server.transport,
    auth: {
      me: async () => ({ subject: 'admin', email: '', role: 'admin' }),
      login: async () => undefined,
      logout: async () => undefined,
    },
  };
  return { server, backend };
}

describe('a device that no longer exists', () => {
  it('says so in the side panel, without a retry, and closes', async () => {
    const user = userEvent.setup();
    renderApp(<DetailHost />, { route: '/devices?site=site-lyon&sel=d:dev-purged' });
    expect(await screen.findByText('This device no longer exists')).toBeInTheDocument();
    expect(screen.getByText(/merged or deleted/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Close this panel' }));
    expect(currentLocation()).not.toContain('sel=');
  });

  it('says so on the device page, with a way back to the list', async () => {
    renderApp(
      <Routes>
        <Route path="/devices/:id" element={<DevicePage />} />
      </Routes>,
      { route: '/devices/dev-purged?site=site-lyon' },
    );
    expect(await screen.findByText('This device no longer exists')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Back to all devices' })).toHaveAttribute(
      'href',
      '/devices?site=site-lyon',
    );
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument();
  });

  it('updates an open panel when the window gets the focus back after a purge', async () => {
    const { server, backend } = adminBackend();
    const d = server.dataset.devices.find((x) => x.siteId === 'site-lyon')!;
    renderApp(<DetailHost />, { backend, route: `/devices?site=site-lyon&sel=d:${d.id}` });
    expect(await screen.findByRole('heading', { name: d.displayName })).toBeInTheDocument();
    server.dataset.devices.splice(server.dataset.devices.indexOf(d), 1);
    act(() => {
      focusManager.setFocused(false);
      focusManager.setFocused(true);
    });
    expect(await screen.findByText('This device no longer exists')).toBeInTheDocument();
    focusManager.setFocused(undefined);
  });
});

describe('sign-in messages', () => {
  it('drops a single sign-on error once a password sign-in is tried', async () => {
    const user = userEvent.setup();
    window.history.pushState({}, '', '/?sso_error=refused');
    const b = mockBackend(null);
    b.auth.config = async () => ({ sso: true, ssoName: 'Example SSO', localLogin: 'all' });
    b.auth.startSso = async () => undefined;
    renderApp(<LoginPage />, { backend: b });
    expect(await screen.findByText(/cancelled or refused at Example SSO/)).toBeInTheDocument();
    await waitFor(() => expect(window.location.search).toBe(''));
    await user.type(screen.getByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'wrong');
    await user.click(screen.getByRole('button', { name: /^Sign in$/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password');
    expect(screen.queryByText(/cancelled or refused/)).not.toBeInTheDocument();
    window.history.pushState({}, '', '/');
  });
});

describe('confirmations', () => {
  it('confirms a changed password', async () => {
    const user = userEvent.setup();
    renderApp(
      <>
        <AppShell user={{ subject: 'admin', email: '', role: 'admin', kind: 'local' }} />
        <Toaster />
      </>,
    );
    await user.click(screen.getByRole('button', { name: 'Account: admin' }));
    await user.click(await screen.findByRole('menuitem', { name: /Change password/ }));
    const dialog = await screen.findByRole('dialog', { name: 'Change your password' });
    await user.type(within(dialog).getByLabelText('Current password'), 'demo');
    await user.type(within(dialog).getByLabelText('New password'), 'a brand new password');
    await user.type(within(dialog).getByLabelText('New password again'), 'a brand new password');
    await user.click(within(dialog).getByRole('button', { name: 'Change password' }));
    const notes = await screen.findByRole('region', { name: 'Notifications' });
    expect(await within(notes).findByText('Password changed')).toBeInTheDocument();
  });

  it('confirms a created job', async () => {
    const user = userEvent.setup();
    renderApp(
      <>
        <AdminPage user={{ subject: 'admin', email: '', role: 'admin' }} />
        <Toaster />
      </>,
      { route: '/admin?tab=jobs' },
    );
    await user.click(await screen.findByRole('button', { name: /New job/ }));
    const dialog = await screen.findByRole('dialog', { name: 'New job' });
    await within(dialog).findByRole('option', { name: 'col-servers' });
    await user.selectOptions(within(dialog).getByLabelText('Collector'), 'col-servers');
    await user.type(within(dialog).getByLabelText('Targets'), '10.20.0.1');
    await user.click(within(dialog).getByRole('button', { name: 'Create job' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    const notes = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notes).findByText('Job created')).toBeInTheDocument();
    expect(notes).toHaveTextContent('nmap scan of 1 target on col-servers');
  });
});

describe('admin details', () => {
  it('reminds to copy a one-time password before closing', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={{ subject: 'admin', email: '', role: 'admin' }} />, {
      route: '/admin?tab=users',
    });
    await user.click(await screen.findByRole('button', { name: /New local user/ }));
    const form = await screen.findByRole('dialog', { name: 'New local user' });
    await user.type(within(form).getByLabelText('User name'), 'Erin');
    await user.click(within(form).getByRole('button', { name: /Create user/ }));
    const shown = await screen.findByRole('dialog', { name: 'Account local:erin created' });
    expect(within(shown).getByText(/^[a-z2-9]{5}(-[a-z2-9]{5}){3}$/)).toHaveClass('font-mono', 'text-xl');
    expect(shown).toHaveTextContent('Copy it now: it cannot be shown again once this dialog is closed.');
  });

  it('gives the exact command to change each retention period', async () => {
    renderApp(<AdminPage user={{ subject: 'admin', email: '', role: 'admin' }} />, {
      route: '/admin?tab=retention',
    });
    const table = await screen.findByRole('table', { name: 'Retention periods' });
    const obs = within(table).getByRole('row', { name: 'Retention of observations' });
    expect(obs).toHaveTextContent('scanit-server admin retention set observations 30');
    expect(
      within(obs).getByRole('button', { name: 'Copy the command for observations' }),
    ).toBeInTheDocument();
  });
});
