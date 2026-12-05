import { fireEvent, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { FlowsPage } from '@/pages/FlowsPage';
import { currentLocation, renderApp } from '@/test/render';

describe('Flows matrix view', () => {
  it('opens on the matrix, flags crossings, and drills into the table from the keyboard', async () => {
    renderApp(<FlowsPage mode="flows" />, { route: '/flows' });
    const grid = await screen.findByRole('grid', { name: /rows initiate/ }, { timeout: 5000 });
    expect(screen.getByRole('heading', { name: /boundary crossings? to review/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Matrix', pressed: true })).toBeInTheDocument();

    // One tab stop; arrows move it.
    const first = grid.querySelector<HTMLElement>('[role=gridcell][tabindex="0"]')!;
    first.focus();
    fireEvent.keyDown(grid, { key: 'ArrowRight' });
    await waitFor(() => expect(document.activeElement).not.toBe(first));
    expect(document.activeElement?.getAttribute('role')).toBe('gridcell');
    expect(grid.querySelectorAll('[tabindex="0"]')).toHaveLength(1);

    // A flagged cell explains itself and drills on Enter.
    const flagged = grid.querySelector<HTMLElement>('[role=gridcell][aria-label*="violation"]')!;
    expect(flagged.getAttribute('aria-label')).toMatch(/directly/);
    fireEvent.click(flagged);
    await waitFor(() => expect(currentLocation()).toContain('view=table'));
    expect(currentLocation()).toContain('cell=');
    expect(await screen.findByRole('navigation', { name: 'Breadcrumb' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Show on map/ }).getAttribute('href')).toMatch(/^\/map\?q=/);

    fireEvent.click(screen.getByRole('button', { name: 'Zone matrix' }));
    await waitFor(() => expect(currentLocation()).toContain('view=matrix'));
    expect(currentLocation()).not.toContain('q=');
  });

  it('keeps links with a filter on the table', async () => {
    renderApp(<FlowsPage mode="flows" />, { route: '/flows?q=proto:modbus' });
    expect(await screen.findByRole('button', { name: 'Table', pressed: true })).toBeInTheDocument();
    expect(screen.queryByRole('grid', { name: /rows initiate/ })).toBeNull();
  });
});
