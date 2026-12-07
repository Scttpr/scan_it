import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import type { Backend, User } from '@/api/backend';
import { App } from '@/App';
import { AppShell } from '@/components/AppShell';
import { AdminPage } from '@/pages/AdminPage';
import { LoginPage, ssoErrorMessage } from '@/pages/LoginPage';
import { createMockServer } from '@/mock/server';
import { mockBackend, renderApp, TEST_NOW } from '@/test/render';

import { passwordProblems } from './ChangePassword';

const admin: User = { subject: 'admin', email: '', role: 'admin', kind: 'local' };

/** An admin session on a mock server whose single sign-on roles come from the identity provider. */
function claimBackend(): Backend {
  const b = mockBackend('admin');
  b.transport = createMockServer(
    () => 'admin',
    TEST_NOW,
    () => 'admin',
    'claim',
  ).transport;
  return b;
}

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

  it('with roles from the identity provider, a single sign-on account has neither role change nor password reset', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users', backend: claimBackend() });
    expect(await screen.findByText(/its role comes from your identity provider/)).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: /Waiting for approval/ })).not.toBeInTheDocument();
    // a request left over from app mode: shown as role-less, can only be rejected, not counted
    const left = await screen.findByRole('list', { name: 'Without a role' });
    expect(within(left).getByRole('listitem', { name: 'Request of oidc:erin' })).toHaveTextContent(
      'Erin New',
    );
    expect(screen.queryByRole('button', { name: 'Approve oidc:erin' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reject oidc:erin' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Users' })).toBeInTheDocument();
    const menu = await openActions(user, 'oidc:dana');
    expect(within(menu).queryByRole('menuitem', { name: /Change role/ })).not.toBeInTheDocument();
    expect(within(menu).queryByRole('menuitem', { name: /Reset password/ })).not.toBeInTheDocument();
    expect(within(menu).getByRole('menuitem', { name: /Disable/ })).not.toHaveAttribute('aria-disabled');
  });

  it('with roles managed here, a single sign-on account has a role change but no password reset', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    expect(await screen.findByText(/roles for single sign-on accounts are managed here/)).toBeInTheDocument();
    const menu = await openActions(user, 'oidc:dana');
    expect(within(menu).queryByRole('menuitem', { name: /Reset password/ })).not.toBeInTheDocument();
    await user.click(within(menu).getByRole('menuitem', { name: /Change role/ }));
    const dialog = await screen.findByRole('dialog', { name: 'Change the role of oidc:dana' });
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'viewer');
    await user.click(within(dialog).getByRole('button', { name: 'Change role' }));
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('oidc:dana is now viewer'));
  });

  it('warns that deleting a single sign-on account does not ban its owner', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users', backend: claimBackend() });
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

  it('counts the requests waiting for approval on the tab and lists them apart', async () => {
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    const pending = await screen.findByRole('list', { name: 'Waiting for approval' });
    expect(screen.getByRole('tab', { name: 'Users 1 waiting for approval' })).toBeInTheDocument();
    const erin = within(pending).getByRole('listitem', { name: 'Request of oidc:erin' });
    expect(erin).toHaveTextContent('Erin New');
    expect(erin).toHaveTextContent('idp.example.com');
    // not in the accounts table until approved
    const table = screen.getByRole('table', { name: 'Users' });
    expect(within(table).queryByRole('row', { name: 'User oidc:erin' })).not.toBeInTheDocument();
  });

  it('approves with a role, and admin only after an explicit confirmation', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    await user.click(await screen.findByRole('button', { name: 'Approve oidc:erin' }));
    const dialog = await screen.findByRole('dialog', { name: 'Approve oidc:erin' });
    expect(within(dialog).getByLabelText('Role')).toHaveValue('viewer');
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'admin');
    const approve = within(dialog).getByRole('button', { name: 'Approve as admin' });
    expect(approve).toBeDisabled();
    await user.click(within(dialog).getByRole('checkbox', { name: /full administration/ }));
    expect(approve).toBeEnabled();
    // changing the role again asks again
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'operator');
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'admin');
    expect(within(dialog).getByRole('checkbox', { name: /full administration/ })).not.toBeChecked();
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'operator');
    await user.click(within(dialog).getByRole('button', { name: 'Approve as operator' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(screen.getByRole('status')).toHaveTextContent('oidc:erin is approved as operator');
    const row = await screen.findByRole('row', { name: 'User oidc:erin' });
    expect(row).toHaveTextContent('operator');
    expect(screen.getByText(/^No request\./)).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Users' })).toBeInTheDocument();
    // focus goes to the account's actions button, where the request now is
    await waitFor(() => expect(screen.getByRole('button', { name: 'Actions for oidc:erin' })).toHaveFocus());
  });

  it('rejects after saying exactly what happens: the account is kept, disabled', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    await user.click(await screen.findByRole('button', { name: 'Reject oidc:erin' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reject the request of oidc:erin?' });
    expect(dialog).toHaveTextContent('The account is kept and disabled');
    expect(dialog).toHaveTextContent('delete it (their next sign-in asks again)');
    await user.click(within(dialog).getByRole('button', { name: 'Reject request' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(screen.getByRole('status')).toHaveTextContent('The request of oidc:erin is rejected');
    const row = await screen.findByRole('row', { name: 'User oidc:erin' });
    expect(row).toHaveTextContent('rejected');
    expect(row).toHaveTextContent('none');
    // enabling puts the request back in the queue, as the dialog says
    await user.click(within(await openActions(user, 'oidc:erin')).getByRole('menuitem', { name: 'Enable' }));
    expect(await screen.findByRole('dialog', { name: 'Enable oidc:erin?' })).toHaveTextContent(
      'goes back to Waiting for approval',
    );
  });

  it('a rejected account has no role and no session: no Change role, no Sign out everywhere', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    await user.click(await screen.findByRole('button', { name: 'Reject oidc:erin' }));
    await user.click(await screen.findByRole('button', { name: 'Reject request' }));
    await screen.findByRole('row', { name: 'User oidc:erin' });
    const menu = await openActions(user, 'oidc:erin');
    expect(within(menu).queryByRole('menuitem', { name: /Sign out everywhere/ })).not.toBeInTheDocument();
    expect(within(menu).queryByRole('menuitem', { name: /Change role/ })).not.toBeInTheDocument();
  });

  it('rejects several requests at once, after one confirmation', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    const bulk = await screen.findByRole('button', { name: 'Reject selected (0)…' });
    expect(bulk).toBeDisabled();
    await user.click(screen.getByRole('checkbox', { name: 'Select the request of oidc:erin' }));
    expect(screen.getByRole('checkbox', { name: 'Select all (1)' })).toBeChecked();
    await user.click(screen.getByRole('checkbox', { name: 'Select all (1)' }));
    expect(screen.getByRole('checkbox', { name: 'Select the request of oidc:erin' })).not.toBeChecked();
    await user.click(screen.getByRole('checkbox', { name: 'Select all (1)' }));
    await user.click(screen.getByRole('button', { name: 'Reject selected (1)…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reject 1 request(s)?' });
    expect(dialog).toHaveTextContent('The accounts are kept and disabled');
    expect(dialog).toHaveTextContent('oidc:erin');
    await user.click(within(dialog).getByRole('button', { name: 'Reject 1 request(s)' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(screen.getByRole('status')).toHaveTextContent('1 request(s) rejected');
    expect(await screen.findByRole('row', { name: 'User oidc:erin' })).toHaveTextContent('rejected');
  });

  it('making an existing account admin needs the same explicit confirmation', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=users' });
    for (const subject of ['operator', 'oidc:dana']) {
      await user.click(
        within(await openActions(user, subject)).getByRole('menuitem', { name: /Change role/ }),
      );
      const dialog = await screen.findByRole('dialog', { name: `Change the role of ${subject}` });
      await user.selectOptions(within(dialog).getByLabelText('Role'), 'admin');
      const change = within(dialog).getByRole('button', { name: 'Change role' });
      expect(change).toBeDisabled();
      await user.click(within(dialog).getByRole('checkbox', { name: /full administration/ }));
      expect(change).toBeEnabled();
      await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
      await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    }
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
    expect(await screen.findByRole('alert')).toHaveTextContent(/not given access to scanit/);
    expect(window.location.search).toBe('');
    // an unknown code never shows the URL's text
    expect(ssoErrorMessage('<script>', 'X')).toMatch(/^Single sign-on failed/);
    expect(ssoErrorMessage('queue', 'X')).toMatch(/too many are waiting for approval/);
    window.history.pushState({}, '', '/');
  });
});

describe('a single sign-on waiting for approval', () => {
  function pendingBackend() {
    const b = withSso(mockBackend(null));
    let pending = true;
    const loggedOut = { count: 0 };
    b.auth.config = async () => ({
      sso: true,
      ssoName: 'Example SSO',
      localLogin: 'all',
      ...(pending && { ssoPending: { name: 'erin@example.com', displayName: 'Erin New' } }),
    });
    b.auth.logout = async () => {
      pending = false;
      loggedOut.count++;
      return {};
    };
    return { b, loggedOut };
  }

  it('says so with the name and the provider, takes the focus, and offers nothing else', async () => {
    window.history.pushState({}, '', '/?sso_pending=1');
    const { b } = pendingBackend();
    render(<App backend={b} />);
    const heading = await screen.findByRole('heading', { name: 'Waiting for approval' });
    await waitFor(() => expect(heading).toHaveFocus());
    expect(
      screen.getByText('Your account is waiting for an administrator to approve it.'),
    ).toBeInTheDocument();
    expect(screen.getByText('Erin New')).toBeInTheDocument();
    expect(screen.getByText('erin@example.com')).toBeInTheDocument();
    expect(screen.getByText('Example SSO')).toBeInTheDocument();
    expect(document.title).toBe('Waiting for approval · scanit');
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
    expect(screen.queryByRole('navigation')).not.toBeInTheDocument();
    // the address is cleaned, the state comes from the server
    expect(window.location.search).toBe('');
    window.history.pushState({}, '', '/');
  });

  it('signs out to the sign-in page', async () => {
    const user = userEvent.setup();
    const { b, loggedOut } = pendingBackend();
    renderApp(<LoginPage />, { backend: b });
    await user.click(await screen.findByRole('button', { name: /Sign out/ }));
    expect(await screen.findByRole('button', { name: 'Sign in with Example SSO' })).toBeInTheDocument();
    expect(loggedOut.count).toBe(1);
  });

  it('shows the page without names when only the address says so (cookie gone)', async () => {
    window.history.pushState({}, '', '/?sso_pending=1');
    renderApp(<LoginPage />, { backend: withSso(mockBackend(null)) });
    expect(await screen.findByRole('heading', { name: 'Waiting for approval' })).toBeInTheDocument();
    expect(screen.queryByText('Account')).not.toBeInTheDocument();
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
