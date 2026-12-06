import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import type { User } from '@/api/backend';
import { NAV_PAGES } from '@/components/shell/nav';
import { buildGroups, questionItems } from '@/components/shell/paletteModel';
import { createShortcutMatcher } from '@/components/shell/shortcuts';
import { HomePage } from '@/pages/HomePage';
import { mockBackend, renderApp } from '@/test/render';

const user = (role: User['role']): User => ({ subject: role, email: '', role });

async function loaded() {
  await waitFor(() => expect(document.querySelector('[aria-busy="true"]')).toBeNull(), { timeout: 5000 });
}

describe('home page', () => {
  it('answers every question from the mock site, with a verdict and an action', async () => {
    renderApp(<HomePage user={user('admin')} />, {
      route: '/?site=site-lyon',
      backend: mockBackend('admin'),
    });
    expect(
      screen.getByRole('heading', { name: 'Is anything in OT talking to the internet or third parties?' }),
    ).toBeInTheDocument();
    await loaded();

    const ot = screen.getByRole('article', {
      name: 'Is anything in OT talking to the internet or third parties?',
    });
    expect(ot).toHaveAttribute('data-tone', 'danger');
    expect(within(ot).getByTestId('answer')).toHaveTextContent(/Yes ·\s*\d+\s*OT zones? reach/);
    const matrix = within(ot).getByRole('link', { name: /zone matrix|these conversations/ });
    expect(matrix.getAttribute('href')).toMatch(/^\/flows\?view=/);
    // Global parameters follow the user.
    expect(matrix.getAttribute('href')).toContain('site=site-lyon');

    const remote = screen.getByRole('article', { name: 'Who can reach my controllers from outside?' });
    expect(within(remote).getByRole('list', { name: 'Third-party access paths' })).toBeInTheDocument();
    expect(within(remote).getByText('Siemens AG')).toBeInTheDocument();

    const watch = screen.getByRole('article', { name: 'Which zones are not monitored?' });
    expect(watch).toHaveAttribute('data-tone', 'danger');
    expect(within(watch).getByRole('link', { name: 'See the blind spots' })).toHaveAttribute(
      'href',
      '/coverage?site=site-lyon',
    );

    const review = screen.getByRole('article', { name: 'What needs my review?' });
    expect(review).toHaveAttribute('data-tone', 'warn');
    expect(within(review).getByRole('link', { name: 'Start reviewing' })).toBeInTheDocument();

    const spof = screen.getByRole('article', { name: 'Which switch would cut the most devices off?' });
    expect(within(spof).getByRole('link', { name: 'Show the blast radius' }).getAttribute('href')).toContain(
      'lens=cabling',
    );

    expect(
      screen.getByRole('article', { name: 'How many devices, and how well identified?' }),
    ).toHaveAttribute('data-tone', 'warn');
    expect(screen.getByTestId('home-summary')).toHaveTextContent(/\d+ risks?/);
  });

  it('hides the review queue from viewers and does not ask for it', async () => {
    renderApp(<HomePage user={user('viewer')} />, { backend: mockBackend('viewer') });
    const review = screen.getByRole('article', { name: 'What needs my review?' });
    expect(within(review).getByText('Hidden for your role')).toBeInTheDocument();
    await loaded();
    expect(
      screen.getByRole('article', { name: 'Is anything in OT talking to the internet or third parties?' }),
    ).toHaveAttribute('data-tone', 'danger');
    expect(within(review).queryByRole('link')).toBeNull();
  });
});

describe('home in the shell', () => {
  it('is the first page of the rail with a free g-key', () => {
    expect(NAV_PAGES[0]).toMatchObject({ to: '/', label: 'Home', key: 'o' });
    const keys = NAV_PAGES.map((p) => p.key);
    expect(new Set(keys).size).toBe(keys.length);
    const m = createShortcutMatcher();
    m({ key: 'g' }, 0);
    expect(m({ key: 'o' }, 10)).toEqual({ type: 'go', to: '/' });
  });

  it('offers the questions in the command palette', () => {
    const pages = NAV_PAGES.filter((p) => !p.operatorsOnly);
    const items = questionItems('internet', pages);
    expect(items[0]).toMatchObject({
      title: 'Is anything in OT talking to the internet or third parties?',
      to: '/map?lens=internet',
    });
    expect(questionItems('review queue', pages)).toEqual([]);
    expect(questionItems('review queue', NAV_PAGES)).toHaveLength(1);
    const groups = buildGroups({ text: 'vendor', hits: [], recents: [], pages, actions: [] });
    expect(groups.find((g) => g.id === 'questions')?.items[0]?.title).toBe(
      'Who can reach my controllers from outside?',
    );
    // An empty query lists pages, not questions.
    expect(buildGroups({ text: '', hits: [], recents: [], pages, actions: [] }).map((g) => g.id)).toEqual([
      'pages',
    ]);
  });
});
