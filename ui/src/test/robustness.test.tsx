/** Error, session and navigation behaviour of the whole app (mock backend). */
import { Code, ConnectError } from '@connectrpc/connect';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { createQueryClient } from '@/api/queries';
import { App } from '@/App';
import { errorMessage } from '@/components/ui';
import { mockBackend } from '@/test/render';

describe('error messages', () => {
  it('says the server cannot be reached instead of the browser string', () => {
    expect(errorMessage(new ConnectError('Failed to fetch', Code.Unknown))).toMatch(
      /Cannot reach the server/,
    );
    expect(errorMessage(new ConnectError('upstream connect error', Code.Unavailable))).toMatch(
      /Cannot reach the server/,
    );
    expect(errorMessage(new ConnectError('', Code.DeadlineExceeded))).toMatch(/too long/);
  });

  it('keeps the server reason of a refusal and of a bad request', () => {
    expect(errorMessage(new ConnectError('this action requires the admin role', Code.PermissionDenied))).toBe(
      'Your role does not allow this: this action requires the admin role',
    );
    expect(errorMessage(new ConnectError('unknown key "colour"', Code.InvalidArgument))).toBe(
      'unknown key "colour"',
    );
  });
});

describe('session', () => {
  it('keeps the signed-in app when a background re-check of the session fails', async () => {
    const backend = mockBackend('admin');
    const client = createQueryClient();
    window.history.pushState({}, '', '/help');
    render(<App backend={backend} client={client} />);
    await screen.findByRole('button', { name: 'Account: admin' }, { timeout: 8000 });
    backend.auth.me = () => Promise.reject(new Error('Server answered 502 to /auth/me'));
    await client.invalidateQueries({ queryKey: ['me'] }).catch(() => undefined);
    await waitFor(() => expect(client.getQueryState(['me'])?.status).toBe('error'), { timeout: 8000 });
    expect(screen.getByRole('button', { name: 'Account: admin' })).toBeInTheDocument();
    expect(screen.queryByText('Cannot reach the server')).toBeNull();
  }, 20000);

  it('signs out on a 401 from a write and returns to the same page after signing in', async () => {
    const user = userEvent.setup();
    const backend = mockBackend('admin');
    window.history.pushState({}, '', '/changes?site=site-lyon');
    render(<App backend={backend} />);
    const mark = await screen.findByRole('button', { name: /Mark all as seen/ }, { timeout: 8000 });
    await waitFor(() => expect(mark).toBeEnabled(), { timeout: 8000 });
    // The session ends on the server; the next call is a write.
    await backend.auth.logout();
    await user.click(mark);
    expect(await screen.findByText(/You are signed out/, {}, { timeout: 8000 })).toBeInTheDocument();
    expect(document.title).toBe('Sign in · scanit');
    expect(window.location.pathname).toBe('/changes');
    await user.type(screen.getByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'demo');
    await user.click(screen.getByRole('button', { name: /Sign in/ }));
    expect(
      await screen.findByRole('heading', { level: 1, name: /Changes/ }, { timeout: 8000 }),
    ).toBeInTheDocument();
  }, 30000);
});

describe('navigation', () => {
  it('titles each page and announces client-side navigation', async () => {
    const user = userEvent.setup();
    window.history.pushState({}, '', '/help');
    render(<App backend={mockBackend('viewer')} />);
    await screen.findByRole('heading', { level: 1 }, { timeout: 8000 });
    await waitFor(() => expect(document.title).toBe('Help · scanit'));
    await user.click(screen.getAllByRole('link', { name: 'Devices' })[0]!);
    await waitFor(() => expect(document.title).toBe('Devices · scanit'));
    const status = screen
      .getAllByRole('status')
      .find((s) => s.textContent === 'Devices' && s.className.includes('sr-only'));
    expect(status).toBeDefined();
  }, 20000);
});
