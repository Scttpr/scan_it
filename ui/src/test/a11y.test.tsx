/**
 * Automated accessibility checks (axe-core) of the whole app, shell included, on each page with
 * the mock backend. jsdom has no layout, so rules that need rendering (colour contrast, target
 * size, scrollable regions) are left to the browser audit; everything structural is checked here:
 * names, roles, landmarks, headings, labels, list and table semantics, ARIA validity.
 */
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { describe, expect, it } from 'vitest';

import type { User } from '@/api/backend';
import { App } from '@/App';
import { mockBackend } from '@/test/render';

// index.html sets the language; the jsdom document does not.
document.documentElement.lang = 'en';

const LAYOUT_RULES = ['color-contrast', 'target-size', 'scrollable-region-focusable'];

async function violations(): Promise<string[]> {
  const res = await axe.run(document, {
    runOnly: {
      type: 'tag',
      values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'],
    },
    rules: Object.fromEntries(LAYOUT_RULES.map((r) => [r, { enabled: false }])),
  });
  return res.violations.map(
    (v) =>
      `${v.id}: ${v.help}\n${v.nodes.map((n) => `    ${n.target.join(' ')}  ${n.html.slice(0, 120)}`).join('\n')}`,
  );
}

async function settle() {
  await screen.findByRole('heading', { level: 1 }, { timeout: 8000 });
  await waitFor(() => expect(screen.queryAllByText(/^Loading/)).toHaveLength(0), { timeout: 8000 });
}

const PAGES: Array<[string, User['role']]> = [
  ['/', 'admin'],
  ['/devices', 'admin'],
  ['/devices?sel=d:dev-zone-office-17', 'admin'],
  ['/devices/dev-zone-office-17', 'admin'],
  ['/flows', 'admin'],
  ['/external', 'admin'],
  ['/remote', 'operator'],
  ['/coverage', 'admin'],
  ['/changes', 'admin'],
  ['/review', 'admin'],
  ['/review?queue=quarantine', 'admin'],
  ['/admin?tab=zones', 'admin'],
  ['/admin?tab=collectors', 'admin'],
  ['/admin?tab=enrolment', 'admin'],
  ['/admin?tab=jobs', 'admin'],
  ['/admin?tab=users', 'admin'],
  ['/admin?tab=retention', 'admin'],
  ['/help', 'viewer'],
  ['/review', 'viewer'],
  ['/admin', 'viewer'],
  ['/remote', 'viewer'],
  ['/no-such-page', 'viewer'],
];

describe('axe: no WCAG 2.2 A/AA violations', () => {
  it('on the sign-in page', async () => {
    window.history.pushState({}, '', '/');
    render(<App backend={mockBackend(null)} />);
    await screen.findByLabelText('Username', {}, { timeout: 8000 });
    expect(await violations()).toEqual([]);
  });

  it('on the sign-in page with single sign-on and a refused sign-in', async () => {
    window.history.pushState({}, '', '/?sso_error=denied');
    const backend = mockBackend(null);
    backend.auth.config = async () => ({ sso: true, ssoName: 'Example SSO', localLogin: 'admins' });
    backend.auth.startSso = async () => undefined;
    render(<App backend={backend} />);
    await screen.findByRole('button', { name: 'Sign in with Example SSO' }, { timeout: 8000 });
    expect(await violations()).toEqual([]);
  });

  it('on the page of a single sign-on waiting for approval', async () => {
    window.history.pushState({}, '', '/?sso_pending=1');
    const backend = mockBackend(null);
    backend.auth.config = async () => ({
      sso: true,
      ssoName: 'Example SSO',
      localLogin: 'all',
      ssoPending: { name: 'erin@example.com', displayName: 'Erin New' },
    });
    backend.auth.startSso = async () => undefined;
    render(<App backend={backend} />);
    await screen.findByRole('heading', { name: 'Waiting for approval' }, { timeout: 8000 });
    expect(await violations()).toEqual([]);
  });

  it('on the approval of a single sign-on account as admin', async () => {
    window.history.pushState({}, '', '/admin?tab=users');
    render(<App backend={mockBackend('admin')} />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Approve oidc:erin' }, { timeout: 8000 }));
    const dialog = await screen.findByRole('dialog', { name: 'Approve oidc:erin' });
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'admin');
    expect(await violations()).toEqual([]);
  });

  it('on the forced password change', async () => {
    window.history.pushState({}, '', '/');
    const backend = mockBackend('viewer');
    backend.auth.me = async () => ({
      subject: 'local:new',
      email: '',
      role: 'viewer',
      mustChangePassword: true,
    });
    render(<App backend={backend} />);
    await screen.findByRole('heading', { name: 'Choose a new password' }, { timeout: 8000 });
    expect(await violations()).toEqual([]);
  });

  it.each(PAGES)(
    'on %s (%s)',
    async (path, role) => {
      window.history.pushState({}, '', path);
      render(<App backend={mockBackend(role)} />);
      await settle();
      expect(await violations()).toEqual([]);
    },
    20000,
  );

  it('on the map of a large site, with the zone groups open', async () => {
    // jsdom has no WebGL: Sigma reads WebGL2 constants when its module loads.
    const g = globalThis as { WebGL2RenderingContext?: unknown };
    g.WebGL2RenderingContext ??= new Proxy({}, { get: () => 0 });
    window.history.pushState({}, '', '/map?site=site-big');
    render(<App backend={mockBackend('admin')} />);
    await settle();
    await userEvent.click(await screen.findByRole('button', { name: /^Zone groups/ }, { timeout: 8000 }));
    await screen.findByLabelText('Group zones by');
    expect(await violations()).toEqual([]);
  }, 20000);
});
