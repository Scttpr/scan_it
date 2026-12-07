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

describe('zone groups on the map', () => {
  it('groups a large site automatically, opens a group from the list and keeps it in the URL', async () => {
    const user = userEvent.setup();
    renderApp(<MapPage />, { route: '/map?site=site-big' });
    const trigger = await screen.findByRole('button', { name: 'Zone groups, 1 folded' }, { timeout: 8000 });
    await user.click(trigger);
    const select = await screen.findByLabelText('Group zones by');
    expect(select).toHaveValue('auto');
    expect(screen.getByRole('option', { name: 'Automatic (name pattern · 1 group)' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Purdue level · 3 groups' })).toBeInTheDocument();
    const item = screen.getByRole('button', { name: /office-b001–049.*49 zones/ });
    expect(item).toHaveAttribute('aria-expanded', 'false');
    await user.click(item);
    // Encoded once: a shared link stays readable.
    expect(currentLocation()).toContain('gx=prefix%3A1%3Aoffice-b');
    await waitFor(() => expect(item).toHaveAttribute('aria-expanded', 'true'));
    // A group this large opens on its own, announced politely with the number of zones.
    expect(screen.getByText('Group office-b001–049 opened on its own: 49 zones shown.')).toBeInTheDocument();
    expect(currentLocation()).toContain('gf=prefix%3A1%3Aoffice-b');
    await user.keyboard('{Escape}');
    const back = await screen.findByRole('button', { name: 'Whole map' });
    expect(screen.getByText(/Only the group/)).toHaveTextContent('office-b001–049 (49 zones)');
    await user.click(back);
    await waitFor(() => expect(currentLocation()).not.toContain('gf='));
    expect(currentLocation()).toContain('gx=');
    await user.click(screen.getByRole('button', { name: /^Zone groups/ }));
    await user.click(await screen.findByRole('button', { name: 'Collapse all' }));
    await waitFor(() => expect(currentLocation()).not.toContain('gx='));
    expect(screen.getByText('All 1 groups folded.')).toBeInTheDocument();
    // Another dimension, kept in the URL; "Automatic" still names what it would pick.
    await user.selectOptions(screen.getByLabelText('Group zones by'), 'purdue');
    expect(currentLocation()).toContain('grp=purdue');
    expect(screen.getByRole('option', { name: 'Automatic (name pattern · 1 group)' })).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: /L4 · IT.*51 zones/ })).toBeInTheDocument();
    // "No grouping" turns it off.
    await user.selectOptions(screen.getByLabelText('Group zones by'), 'none');
    expect(currentLocation()).toContain('grp=none');
    expect(screen.getByRole('option', { name: 'Automatic (name pattern · 1 group)' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Expand all' })).not.toBeInTheDocument();
  }, 20_000);

  it('still opens a group from an older, doubly encoded link', async () => {
    const user = userEvent.setup();
    renderApp(<MapPage />, { route: '/map?site=site-big&gx=prefix%253A1%253Aoffice-b' });
    await user.click(await screen.findByRole('button', { name: 'Zone groups, all open' }, { timeout: 8000 }));
    expect(screen.getByRole('button', { name: /office-b001–049.*49 zones/ })).toHaveAttribute(
      'aria-expanded',
      'true',
    );
  }, 20_000);

  it('offers the lenses as a menu on narrow screens', async () => {
    const user = userEvent.setup();
    renderApp(<MapPage />, { route: '/map?site=site-lyon' });
    await user.click(await screen.findByRole('button', { name: 'Lens: Overview' }));
    await user.click(await screen.findByRole('menuitemcheckbox', { name: /Cabling/ }));
    expect(currentLocation()).toContain('lens=cabling');
  });

  it('does not group a small site, and opens the devices without a zone', async () => {
    const user = userEvent.setup();
    renderApp(<MapPage />, { route: '/map?site=site-lyon' });
    await user.click(await screen.findByRole('button', { name: 'Zone groups' }, { timeout: 8000 }));
    expect(screen.getByText(/not grouped/)).toBeInTheDocument();
    const nozone = screen.getByRole('button', { name: 'Show devices' });
    await user.click(nozone);
    expect(currentLocation()).toContain('z=__nozone');
    expect(screen.getByText('Devices without a zone expanded.')).toBeInTheDocument();
  }, 20_000);

  it('turns device clustering off from the same control', async () => {
    const user = userEvent.setup();
    renderApp(<MapPage />, { route: '/map?site=site-lyon' });
    await user.click(await screen.findByRole('button', { name: 'Zone groups' }, { timeout: 8000 }));
    await user.click(screen.getByRole('switch', { name: 'Group devices by kind in large zones' }));
    expect(currentLocation()).toContain('c=*');
  }, 20_000);
});
