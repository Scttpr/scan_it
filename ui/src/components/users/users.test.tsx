import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import type { Backend, User } from '@/api/backend';
import { App } from '@/App';
import { AppShell } from '@/components/AppShell';
import { AdminPage } from '@/pages/AdminPage';
import { LoginPage, ssoErrorMessage } from '@/pages/LoginPage';
import { mockBackend, renderApp } from '@/test/render';

import { passwordProblems } from './ChangePassword';

const admin: User = { subject: 'admin', email: '', role: 'admin', kind: 'local' };

function withSso(b: Backend): Backend {
  b.auth.config = async () => ({ sso: true, ssoName: 'Example SSO', localLogin: 'admins' });
  b.auth.startSso = async () => undefined;
  return b;
}

async function openActions(user: ReturnType<typeof userEvent.setup>, subject: string) {
  await user.click(await screen.findByRole('button', { name: `Actions for ${subject}` }));
  return screen.findByRole('menu');
}

describe('Users tab', () => {
  it('lists local and single sign-on accounts with their state', async () => {
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    const table = await screen.findByRole('table', { name: 'Users' });
    const dana = within(table).getByRole('row', { name: 'User oidc:dana' });
    expect(dana).toHaveTextContent('Single sign-on');
    expect(dana).toHaveTextContent('Dana Ops');
    expect(within(table).getByRole('row', { name: 'User local:former' })).toHaveTextContent('disabled');
    expect(within(table).getByRole('row', { name: 'User admin' })).toHaveTextContent('you');
  });

  it('never offers an admin to demote, disable, delete or reset themselves', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    const menu = await openActions(user, 'admin');
    for (const name of [/Change role/, /Reset password/, /Disable/, /Delete/])
      expect(within(menu).getByRole('menuitem', { name })).toHaveAttribute('aria-disabled', 'true');
  });

  it('a single sign-on account has neither role change nor password reset', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    const menu = await openActions(user, 'oidc:dana');
    expect(within(menu).queryByRole('menuitem', { name: /Change role/ })).not.toBeInTheDocument();
    expect(within(menu).queryByRole('menuitem', { name: /Reset password/ })).not.toBeInTheDocument();
    expect(within(menu).getByRole('menuitem', { name: /Disable/ })).not.toHaveAttribute('aria-disabled');
  });

  it('warns that deleting a single sign-on account does not ban its owner', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    const menu = await openActions(user, 'oidc:dana');
    await user.click(within(menu).getByRole('menuitem', { name: /Delete/ }));
    const dialog = await screen.findByRole('dialog', { name: /Delete oidc:dana/ });
    expect(dialog).toHaveTextContent('does not ban');
    expect(dialog).toHaveTextContent('Disable it instead');
  });

  it('creates a local user and shows its one-time password once, with a copy button', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    await user.click(await screen.findByRole('button', { name: /New local user/ }));
    const form = await screen.findByRole('dialog', { name: 'New local user' });
    await user.type(within(form).getByLabelText('User name'), 'Carol');
    await user.selectOptions(within(form).getByLabelText('Role'), 'operator');
    expect(within(form).getByText(/runs scan jobs/)).toBeInTheDocument();
    await user.click(within(form).getByRole('button', { name: /Create user/ }));
    const shown = await screen.findByRole('dialog', { name: 'Account local:carol created' });
    expect(within(shown).getByText(/^[a-z2-9]{5}(-[a-z2-9]{5}){3}$/)).toBeInTheDocument();
    expect(shown).toHaveTextContent('shown only now');
    expect(within(shown).getByRole('button', { name: 'Copy password' })).toBeInTheDocument();
    await user.click(within(shown).getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(screen.getByRole('status')).toHaveTextContent('Account local:carol created.');
    const row = await screen.findByRole('row', { name: 'User local:carol' });
    expect(row).toHaveTextContent('must change password');
    // the password is gone for good
    expect(screen.queryByText(/^[a-z2-9]{5}(-[a-z2-9]{5}){3}$/)).not.toBeInTheDocument();
  });

  it('reports a duplicate name in the dialog', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    await user.click(await screen.findByRole('button', { name: /New local user/ }));
    const form = await screen.findByRole('dialog', { name: 'New local user' });
    await user.type(within(form).getByLabelText('User name'), 'former');
    await user.click(within(form).getByRole('button', { name: /Create user/ }));
    expect(await within(form).findByRole('alert')).toHaveTextContent('already exists');
  });

  it('changes a role after confirmation, and resets a password with a one-time password', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    await user.click(
      within(await openActions(user, 'operator')).getByRole('menuitem', { name: /Change role/ }),
    );
    const dialog = await screen.findByRole('dialog', { name: 'Change the role of operator' });
    expect(dialog).toHaveTextContent('sessions end');
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'viewer');
    await user.click(within(dialog).getByRole('button', { name: 'Change role' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(screen.getByRole('status')).toHaveTextContent('operator is now viewer');
    // focus goes back to the row's actions button
    await waitFor(() => expect(screen.getByRole('button', { name: 'Actions for operator' })).toHaveFocus());

    await user.click(
      within(await openActions(user, 'viewer')).getByRole('menuitem', { name: /Reset password/ }),
    );
    const confirm = await screen.findByRole('dialog', { name: /Reset the password of viewer/ });
    await user.click(within(confirm).getByRole('button', { name: 'Reset password' }));
    expect(
      await screen.findByRole('dialog', { name: 'New one-time password for viewer' }),
    ).toBeInTheDocument();
  });

  it('asks before disabling, and explains that single sign-on is kept out too', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    await user.click(within(await openActions(user, 'oidc:dana')).getByRole('menuitem', { name: /Disable/ }));
    const dialog = await screen.findByRole('dialog', { name: 'Disable oidc:dana?' });
    expect(dialog).toHaveTextContent('even when the identity provider lets them through');
    await user.click(within(dialog).getByRole('button', { name: 'Disable account' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(await screen.findByRole('row', { name: 'User oidc:dana' })).toHaveTextContent('disabled');
  });

  it('is not shown to operators', async () => {
    renderApp(<AdminPage user={{ subject: 'op', email: '', role: 'operator' }} />, {
      route: '/admin?tab=users',
    });
    await screen.findByRole('tab', { name: 'Collectors' });
    expect(screen.queryByRole('tab', { name: 'Users' })).not.toBeInTheDocument();
  });
});

describe('sign-in with single sign-on', () => {
  it('offers the provider and keeps the password form for the break-glass admin', async () => {
    renderApp(<LoginPage />, { backend: withSso(mockBackend(null)) });
    expect(await screen.findByRole('button', { name: 'Sign in with Example SSO' })).toBeInTheDocument();
    expect(screen.getByRole('form', { name: 'Sign in with a scanit password' })).toBeInTheDocument();
    expect(screen.getByText(/reserved to administrators/)).toBeInTheDocument();
  });

  it('has no provider button when single sign-on is off', async () => {
    renderApp(<LoginPage />, { backend: mockBackend(null) });
    await screen.findByLabelText('Username');
    expect(screen.queryByRole('button', { name: /Sign in with/ })).not.toBeInTheDocument();
  });

  it('announces a refused single sign-on from a fixed message, and clears it from the address', async () => {
    window.history.pushState({}, '', '/?sso_error=denied');
    renderApp(<LoginPage />, { backend: withSso(mockBackend(null)) });
    expect(await screen.findByRole('alert')).toHaveTextContent(/not given any role in scanit/);
    expect(window.location.search).toBe('');
    // an unknown code never shows the URL's text
    expect(ssoErrorMessage('<script>', 'X')).toMatch(/^Single sign-on failed/);
    window.history.pushState({}, '', '/');
  });
});

describe('passwords', () => {
  it('checks the new password like the server', () => {
    expect(passwordProblems('', 'short', 'short')).toEqual({
      current: 'Enter your current password.',
      next: 'Use at least 12 characters.',
    });
    expect(passwordProblems('a long password!', 'a long password!', 'a long password!').next).toMatch(
      /different/,
    );
    expect(passwordProblems('old', 'a brand new password', 'a brand new passwort').confirm).toMatch(/differ/);
    expect(passwordProblems('old', 'a brand new password', 'a brand new password')).toEqual({});
  });

  it('forces a new password after a one-time password, then opens the app', async () => {
    const user = userEvent.setup();
    const b = mockBackend('admin');
    let pending = true;
    const me = b.auth.me;
    b.auth.me = async () => {
      const u = await me();
      return u && { ...u, mustChangePassword: pending, kind: 'local' };
    };
    window.history.pushState({}, '', '/help');
    render(<App backend={b} />);
    expect(await screen.findByRole('heading', { name: 'Choose a new password' })).toBeInTheDocument();
    expect(document.title).toBe('Choose a new password · scanit');
    await user.type(screen.getByLabelText('One-time password'), 'demo');
    await user.type(screen.getByLabelText('New password'), 'a brand new password');
    await user.type(screen.getByLabelText('New password again'), 'something else entirely');
    await user.click(screen.getByRole('button', { name: /Save and continue/ }));
    expect(screen.getByLabelText('New password again')).toHaveFocus();
    expect(screen.getByLabelText('New password again')).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByRole('alert')).toHaveTextContent('The two new passwords differ.');
    await user.clear(screen.getByLabelText('New password again'));
    await user.type(screen.getByLabelText('New password again'), 'a brand new password');
    pending = false;
    await user.click(screen.getByRole('button', { name: /Save and continue/ }));
    expect(
      await screen.findByRole('heading', { level: 1, name: /Help/ }, { timeout: 8000 }),
    ).toBeInTheDocument();
  });

  it('offers Change password in the account menu to local accounts only', async () => {
    const user = userEvent.setup();
    const { unmount } = renderApp(<AppShell user={{ ...admin }} />);
    await user.click(screen.getByRole('button', { name: 'Account: admin' }));
    await user.click(await screen.findByRole('menuitem', { name: /Change password/ }));
    const dialog = await screen.findByRole('dialog', { name: 'Change your password' });
    expect(dialog).toHaveTextContent('other sessions');
    await user.type(within(dialog).getByLabelText('Current password'), 'wrong');
    await user.type(within(dialog).getByLabelText('New password'), 'a brand new password');
    await user.type(within(dialog).getByLabelText('New password again'), 'a brand new password');
    await user.click(within(dialog).getByRole('button', { name: 'Change password' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('current password is wrong');
    unmount();

    renderApp(<AppShell user={{ subject: 'oidc:dana', email: '', role: 'operator', kind: 'oidc' }} />);
    await user.click(screen.getByRole('button', { name: 'Account: oidc:dana' }));
    await screen.findByRole('menuitem', { name: /Sign out/ });
    expect(screen.queryByRole('menuitem', { name: /Change password/ })).not.toBeInTheDocument();
  });
});
