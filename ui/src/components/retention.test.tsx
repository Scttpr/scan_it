import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { AdminPage } from '@/pages/AdminPage';
import { renderApp } from '@/test/render';

const admin = { subject: 'admin', email: '', role: 'admin' as const };
const operator = { subject: 'operator', email: '', role: 'operator' as const };

describe('retention in Admin', () => {
  it('lists every class with its period, bounds and last run', async () => {
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=retention' });
    const table = await screen.findByRole('table', { name: 'Retention periods' });
    const audit = within(table).getByRole('row', { name: 'Retention of audit_log' });
    expect(audit).toHaveTextContent('365 days');
    expect(audit).toHaveTextContent('180–3,650 days');
    expect(audit).toHaveTextContent('each pruning writes an audit row');
    const obs = within(table).getByRole('row', { name: 'Retention of observations' });
    expect(obs).toHaveTextContent('18,204 rows');
    expect(obs).toHaveTextContent('1 monthly partition');
    expect(within(table).getAllByRole('row')).toHaveLength(28); // header and 27 classes
    expect(screen.getByText('scanit-server admin retention set CLASS PERIOD')).toBeInTheDocument();
  });

  it('is an admin tab only', async () => {
    renderApp(<AdminPage user={operator} />, { route: '/admin?tab=retention' });
    await screen.findByRole('tab', { name: 'Collectors' });
    expect(screen.queryByRole('tab', { name: 'Retention' })).not.toBeInTheDocument();
  });
});
