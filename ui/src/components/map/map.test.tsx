import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { MapPage } from '@/pages/MapPage';
import { currentLocation, renderApp } from '@/test/render';

// jsdom has no WebGL: Sigma reads WebGL2 constants when its module loads.
const g = globalThis as { WebGL2RenderingContext?: unknown };
g.WebGL2RenderingContext ??= new Proxy({}, { get: () => 0 });

describe('map lenses and focus', () => {
  it('picks a lens from the segmented control and keeps it in the URL', async () => {
    const user = userEvent.setup();
    renderApp(<MapPage />, { route: '/map?site=site-lyon' });
    const group = await screen.findByRole('radiogroup', { name: 'Lens' });
    expect(within(group).getByRole('radio', { name: 'Overview' })).toBeChecked();
    await user.click(within(group).getByRole('radio', { name: 'Who talks to what' }));
    expect(currentLocation()).toContain('lens=talk');
    expect(within(group).getByRole('radio', { name: 'Who talks to what' })).toBeChecked();
    expect(await screen.findByRole('navigation', { name: 'Map context' })).toHaveTextContent(
      'Who talks to what',
    );
  });

  it('isolates upstream with counts, and Escape steps back out of the focus', async () => {
    const user = userEvent.setup();
    renderApp(<MapPage />, {
      route: '/map?site=site-lyon&focus=dev-zone-ot-cell1-2&dir=in&hops=2',
    });
    const bar = await screen.findByRole('navigation', { name: 'Map context' });
    await waitFor(() => expect(bar).toHaveTextContent(/\d+ upstream · \d+ downstream/), { timeout: 4000 });
    expect(within(bar).getByRole('button', { name: /Upstream/ })).toHaveAttribute('aria-pressed', 'true');
    expect(within(bar).getByRole('button', { name: '2' })).toHaveAttribute('aria-pressed', 'true');
    await user.click(within(bar).getByRole('button', { name: /Downstream/ }));
    expect(currentLocation()).toContain('dir=out');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(currentLocation()).not.toContain('focus='));
  });

  it('isolates one protocol from the context bar, through the filter', async () => {
    const user = userEvent.setup();
    renderApp(<MapPage />, { route: '/map?site=site-lyon&lens=talk' });
    const chips = await screen.findByRole('group', { name: 'Show only a protocol' }, { timeout: 4000 });
    const first = within(chips).getAllByRole('button', { pressed: false })[0]!;
    const proto = first.textContent!.replace(/\?$/, '');
    await user.click(first);
    expect(decodeURIComponent(currentLocation())).toContain(`q=proto:${proto}`);
  });

  it('isolates the write flows from the context bar', async () => {
    const user = userEvent.setup();
    renderApp(<MapPage />, { route: '/map?site=site-lyon&lens=ot' });
    const bar = await screen.findByRole('navigation', { name: 'Map context' });
    const toggle = await within(bar).findByRole('button', { name: /Writes only/ }, { timeout: 4000 });
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    await user.click(toggle);
    expect(currentLocation()).toContain('w=1');
    expect(within(bar).getByRole('button', { name: /Writes only/ })).toHaveAttribute('aria-pressed', 'true');
  });

  it('shows what is new since the cut-off under the New lens', async () => {
    const user = userEvent.setup();
    renderApp(<MapPage />, { route: '/map?site=site-lyon&lens=new&since=7d' });
    const group = await screen.findByRole('radiogroup', { name: 'Lens' });
    expect(within(group).getByRole('radio', { name: 'New' })).toBeChecked();
    const bar = await screen.findByRole('navigation', { name: 'Map context' });
    await waitFor(() => expect(bar).toHaveTextContent(/\d+ new devices? · \d+ new conversations?/), {
      timeout: 4000,
    });
    await user.click(
      within(within(bar).getByRole('group', { name: 'New since' })).getByRole('button', { name: '24 h' }),
    );
    expect(currentLocation()).toContain('since=24h');
  });
});
