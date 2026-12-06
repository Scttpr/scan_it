import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { AdminPage } from '@/pages/AdminPage';
import { renderApp } from '@/test/render';

const admin = { subject: 'admin', email: '', role: 'admin' as const };
const operator = { subject: 'operator', email: '', role: 'operator' as const };

describe('maintenance windows in Admin', () => {
  it('lists windows and zone states, and creates a one-off window', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=zones' });
    const section = await screen.findByRole('region', { name: 'Maintenance windows' });
    const states = await within(section).findByRole('table', { name: 'Window requirement per zone' });
    const sup = within(states).getByRole('row', { name: /ot-supervision/ });
    expect(sup).toHaveTextContent('Closed');
    expect(sup).toHaveTextContent('Next window: Tue 02:00–04:00 (Europe/Paris)');
    expect(
      within(sup).getByRole('combobox', { name: 'Window requirement for zone ot-supervision' }),
    ).toHaveDisplayValue('Default (required: OT zone)');
    expect(within(section).getByRole('table', { name: 'Maintenance windows' })).toHaveTextContent(
      'Every Tue, Thu, 02:00 for 2 h (Europe/Paris)',
    );

    await user.click(within(section).getByRole('button', { name: 'New window' }));
    const dialog = await screen.findByRole('dialog', { name: 'New maintenance window' });
    // Errors are announced, nothing is sent.
    await user.click(within(dialog).getByRole('button', { name: 'Create window' }));
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Give the reason for the window.');
    await user.type(within(dialog).getByLabelText('Reason'), 'Switch firmware update');
    await user.selectOptions(within(dialog).getByLabelText('Repeats'), 'oneOff');
    const now = new Date(Date.UTC(2026, 11, 4, 11, 0));
    const local = (d: Date) =>
      `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}T${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    await user.type(within(dialog).getByLabelText('Starts'), local(now));
    await user.type(within(dialog).getByLabelText('Ends'), local(new Date(now.getTime() + 3 * 3_600_000)));
    await user.click(within(dialog).getByRole('button', { name: 'Create window' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(screen.getByRole('status')).toHaveTextContent('Window created: Switch firmware update.');
    await waitFor(() =>
      expect(within(states).getByRole('row', { name: /ot-supervision/ })).toHaveTextContent('Open now'),
    );
  });

  it('blocks an active job outside the window of the collector zone and explains why', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={operator} />, { route: '/admin?tab=jobs' });
    await user.click(await screen.findByRole('button', { name: 'New job' }));
    const dialog = await screen.findByRole('dialog', { name: 'New job' });
    await within(dialog).findByRole('option', { name: 'sensor-ot-sup' });
    await user.selectOptions(within(dialog).getByLabelText('Collector'), 'sensor-ot-sup');
    expect(await within(dialog).findByText('Outside the maintenance window')).toBeInTheDocument();
    expect(dialog).toHaveTextContent('Next window: Tue 02:00–04:00 (Europe/Paris)');
    await user.type(within(dialog).getByLabelText('Targets'), '10.100.0.1');
    expect(within(dialog).getByRole('button', { name: 'Create job' })).toBeDisabled();
    // A collector in an IT zone is not affected.
    await user.selectOptions(within(dialog).getByLabelText('Collector'), 'col-servers');
    await waitFor(() =>
      expect(within(dialog).queryByText('Outside the maintenance window')).not.toBeInTheDocument(),
    );
    expect(within(dialog).getByRole('button', { name: 'Create job' })).toBeEnabled();
  });
});
