import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { AdminPage } from '@/pages/AdminPage';
import { renderApp } from '@/test/render';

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
    const row = await screen.findByRole('row', { name: /office/ });
    expect(row).toHaveTextContent('L4');

    // An unrelated change must not wipe it.
    await user.click(screen.getByRole('button', { name: 'Edit zone office' }));
    dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('combobox', { name: 'Purdue level' })).toHaveValue('4');
    await user.clear(within(dialog).getByRole('textbox', { name: 'CIDRs' }));
    await user.type(within(dialog).getByRole('textbox', { name: 'CIDRs' }), '10.10.0.0/23');
    await user.click(within(dialog).getByRole('button', { name: 'Save zone' }));
    await waitFor(() =>
      expect(screen.getByRole('row', { name: /office/ })).toHaveTextContent('10.10.0.0/23'),
    );
    expect(screen.getByRole('row', { name: /office/ })).toHaveTextContent('L4');
  });
});
