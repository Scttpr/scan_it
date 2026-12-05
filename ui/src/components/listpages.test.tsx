import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { DevicesPage } from '@/pages/DevicesPage';
import { externalReasons, FlowsPage, reasonScore } from '@/pages/FlowsPage';
import { currentLocation, renderApp } from '@/test/render';

import type { FacetDef } from './QueryBar';
import { QueryBar } from './QueryBar';

function Harness({
  initial,
  facets,
  onSubmit,
}: {
  initial: string;
  facets: FacetDef[];
  onSubmit: (q: string) => void;
}) {
  const [q, setQ] = useState(initial);
  return (
    <QueryBar
      value={q}
      facets={facets}
      onSubmit={(v) => {
        onSubmit(v);
        setQ(v);
      }}
    />
  );
}

describe('QueryBar facets and chips', () => {
  const facets: FacetDef[] = [
    {
      key: 'kind',
      label: 'Kind',
      options: [
        { value: 'plc', label: 'PLC', count: 8 },
        { value: 'hmi', label: 'HMI', count: 3 },
      ],
    },
    {
      key: 'provisional',
      label: 'Weakly identified',
      toggle: 'true',
      options: [{ value: 'true', count: 5 }],
    },
  ];

  it('adds and removes terms from facets and chips', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn();
    renderApp(<Harness initial="zone:ot" onSubmit={onSubmit} facets={facets} />);
    await user.click(screen.getByRole('button', { name: /^Kind/ }));
    await user.click(await screen.findByRole('menuitemcheckbox', { name: /PLC/ }));
    expect(onSubmit).toHaveBeenLastCalledWith('zone:ot kind:plc');
    await user.keyboard('{Escape}');

    await user.click(screen.getByRole('button', { name: /Weakly identified/ }));
    expect(onSubmit).toHaveBeenLastCalledWith('zone:ot kind:plc provisional:true');
    await user.click(screen.getByRole('button', { name: /^Kind/ }));
    await user.click(await screen.findByRole('menuitemcheckbox', { name: /HMI/ }));
    expect(onSubmit).toHaveBeenLastCalledWith('zone:ot kind:plc,hmi provisional:true');
    await user.keyboard('{Escape}');

    const active = screen.getByRole('list', { name: 'Active filters' });
    expect(within(active).getAllByRole('listitem')).toHaveLength(3);
    await user.click(screen.getByRole('button', { name: 'Remove filter zone:ot' }));
    expect(onSubmit).toHaveBeenLastCalledWith('kind:plc,hmi provisional:true');
    await user.click(screen.getByRole('button', { name: 'Clear all' }));
    expect(onSubmit).toHaveBeenLastCalledWith('');
  });

  it('saves the current filter as a view', async () => {
    const user = userEvent.setup();
    renderApp(<QueryBar value="kind:plc" onSubmit={() => undefined} />);
    await user.click(screen.getByRole('button', { name: /Save view/ }));
    expect(screen.getByRole('button', { name: /Saved/, pressed: true })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Views: saved and recent filters' }));
    expect(await screen.findByRole('button', { name: 'kind:plc' })).toBeInTheDocument();
  });

  it('shows keys with examples when the empty input is focused', async () => {
    const user = userEvent.setup();
    renderApp(<QueryBar value="" onSubmit={() => undefined} preferKeys={['vendor']} />);
    await user.click(screen.getByRole('combobox', { name: 'Filter' }));
    const first = screen.getAllByRole('option')[0]!;
    expect(first).toHaveTextContent('vendor:');
    expect(first).toHaveTextContent('e.g.');
  });
});

describe('list pages', () => {
  it('devices: status column, facets, recently active first', async () => {
    const user = userEvent.setup();
    renderApp(<DevicesPage />, { route: '/devices' });
    const table = await screen.findByRole('table', { name: 'Devices' }, { timeout: 5000 });
    expect(within(table).getByRole('columnheader', { name: /Status/ })).toBeInTheDocument();
    expect(within(table).getByRole('columnheader', { name: /Last seen/ })).toHaveAttribute(
      'aria-sort',
      'descending',
    );
    const quick = screen.getByRole('group', { name: 'Quick filters' });
    await user.click(within(quick).getByRole('button', { name: /^Kind/ }));
    await user.click(await screen.findByRole('menuitemcheckbox', { name: /^PLC/ }));
    await waitFor(() => expect(currentLocation()).toContain('q=kind%3Aplc'));
  });

  it('devices: a side panel narrows the table to key columns', async () => {
    renderApp(<DevicesPage />, { route: '/devices?sel=d:dev-zone-servers-7' });
    const table = await screen.findByRole('table', { name: 'Devices' }, { timeout: 5000 });
    const headers = within(table)
      .getAllByRole('columnheader')
      .map((h) => h.textContent);
    expect(headers).toEqual(['Name', 'Status', 'Zone', 'IP address']);
    await userEvent.setup().click(screen.getByRole('button', { name: /Key columns/ }));
    expect(within(table).getAllByRole('columnheader').length).toBeGreaterThan(4);
  });

  it('external: ranks by why it deserves a look, with the zones reaching it', async () => {
    renderApp(<FlowsPage mode="external" />, { route: '/external' });
    const table = await screen.findByRole('table', { name: 'External destinations' }, { timeout: 8000 });
    expect(within(table).getByRole('columnheader', { name: /Why look/ })).toHaveAttribute(
      'aria-sort',
      'descending',
    );
    expect(within(table).getByRole('columnheader', { name: /Reached from/ })).toBeInTheDocument();
  });
});

describe('external risk', () => {
  const e = (o: Partial<{ domain: string; domainRedacted: boolean; asOrg: string }>) => ({
    domain: 'x.example',
    domainRedacted: false,
    asOrg: 'Org',
    ...o,
  });
  it('lists reasons most serious first and scores third party above everything else', () => {
    const base = { thirdParty: false, inbound: false, fromOt: false };
    expect(externalReasons({ ...base, e: e({}) })).toEqual([]);
    expect(externalReasons({ ...base, e: e({ domain: '', asOrg: '' }) })).toEqual(['no_name', 'unknown_org']);
    // A role that cannot see domains is not "no name".
    expect(externalReasons({ ...base, e: e({ domain: '', domainRedacted: true }) })).toEqual([]);
    const tp = reasonScore(externalReasons({ ...base, thirdParty: true, e: e({}) }));
    const rest = reasonScore(
      externalReasons({ thirdParty: false, inbound: true, fromOt: true, e: e({ domain: '', asOrg: '' }) }),
    );
    expect(tp).toBeGreaterThan(rest);
  });
});
