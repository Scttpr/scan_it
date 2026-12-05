import { create } from '@bufbuild/protobuf';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { FlowBucketSchema } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import { AdminPage } from '@/pages/AdminPage';
import { LoginPage } from '@/pages/LoginPage';
import { currentLocation, mockBackend, renderApp, TEST_NOW } from '@/test/render';

import { DetailHost } from './DetailHost';
import { FlowChart } from './FlowChart';
import { QueryBar } from './QueryBar';
import { Badge } from './ui';

describe('QueryBar', () => {
  it('suggests keys and values, and submits on Enter', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn();
    renderApp(<QueryBar value="" onSubmit={onSubmit} vocabulary={{ zone: ['ot', 'office'] }} />);
    const input = screen.getByRole('combobox', { name: 'Filter' });
    await user.click(input);
    expect(screen.getByRole('option', { name: /zone:/ })).toBeInTheDocument();
    await user.type(input, 'zo');
    expect(screen.getAllByRole('option')).toHaveLength(1);
    await user.keyboard('{Tab}');
    expect(input).toHaveValue('zone:');
    await user.type(input, 'o');
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['ot', 'office']);
    await user.keyboard('{ArrowDown}{Enter}');
    expect(input).toHaveValue('zone:ot ');
    await user.type(input, '!kind:plc{Enter}');
    expect(onSubmit).toHaveBeenLastCalledWith('zone:ot !kind:plc');
  });

  it('shows the server error and marks the input invalid', () => {
    renderApp(
      <QueryBar
        value="colour:red"
        onSubmit={() => undefined}
        error='filter: unknown key "colour" at position 0'
      />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent('unknown key "colour"');
    expect(screen.getByRole('combobox', { name: 'Filter' })).toHaveAttribute('aria-invalid', 'true');
  });

  it('remembers history and tolerates broken storage', async () => {
    const user = userEvent.setup();
    window.localStorage.setItem('scanit.queryHistory.admin', '{not json');
    const onSubmit = vi.fn();
    renderApp(<QueryBar value="" onSubmit={onSubmit} />);
    await user.type(screen.getByRole('combobox', { name: 'Filter' }), 'kind:plc{Enter}');
    await waitFor(() =>
      expect(JSON.parse(window.localStorage.getItem('scanit.queryHistory.admin') ?? 'null')).toEqual([
        'kind:plc',
      ]),
    );
    // Another user of the same browser does not get this history.
    expect(window.localStorage.getItem('scanit.queryHistory.viewer')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Views: saved and recent filters' }));
    await user.click(await screen.findByRole('button', { name: 'kind:plc' }));
    expect(onSubmit).toHaveBeenLastCalledWith('kind:plc');
  });

  it('offers example queries on an empty focused input', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn();
    renderApp(<QueryBar value="" onSubmit={onSubmit} />);
    await user.click(screen.getByRole('combobox', { name: 'Filter' }));
    expect(screen.getByText('Third-party maintenance paths')).toBeInTheDocument();
  });
});

describe('device panel', () => {
  it('shows characteristics with source, confidence and conflicting values on demand', async () => {
    const user = userEvent.setup();
    renderApp(<DetailHost />, { route: '/devices?sel=d:dev-zone-servers-7' });
    expect(await screen.findByRole('heading', { name: 'erp-app-01' })).toBeInTheDocument();
    const panel = screen.getByRole('complementary', { name: 'Device details' });
    expect(within(panel).getByText('Server')).toBeInTheDocument();
    expect(within(panel).getAllByText('Ubuntu 24.04 LTS').length).toBeGreaterThan(0);
    expect(within(panel).queryByText(/Linux 5\.x/)).not.toBeInTheDocument();
    // Characteristics are a collapsed section below dependencies and impact.
    await user.click(within(panel).getByRole('button', { name: /^Characteristics/ }));
    expect(currentLocation()).toContain('tab=characteristics');
    await user.click(within(panel).getAllByRole('button', { name: /other value/ })[0]!);
    await waitFor(() => expect(within(panel).getAllByText(/conflicting/).length).toBeGreaterThan(0));
    // Open sections are reflected in the URL.
    await user.click(within(panel).getByRole('button', { name: /^Services/ }));
    expect(currentLocation()).toContain('tab=characteristics%2Cservices');
    expect(await within(panel).findByText('OpenSSH 9.6p1')).toBeInTheDocument();
  });

  it('puts dependencies, third-party access and impact first', async () => {
    renderApp(<DetailHost />, { route: '/devices?sel=d:dev-zone-ot-cell1-2' });
    const panel = await screen.findByRole('complementary', { name: 'Device details' });
    await within(panel).findByRole('heading', { name: 'plc-c1-01' });
    const up = await within(panel).findByRole(
      'region',
      { name: 'Talks to it (upstream)' },
      { timeout: 4000 },
    );
    expect(within(up).getByRole('button', { name: /^scada-01, Server: s7comm/ })).toBeInTheDocument();
    // OT supervision writing into the cell is flagged with the flow-matrix rule.
    expect(up).toHaveTextContent('Writes to OT cross a zone boundary');
    const down = within(panel).getByRole('region', { name: 'It talks to (downstream)' });
    expect(within(down).getByRole('button', { name: /^io-c1-1/ })).toBeInTheDocument();
    const access = await within(panel).findByRole(
      'region',
      { name: 'Third-party access to this device' },
      { timeout: 4000 },
    );
    expect(access).toHaveTextContent(/Reached by Siemens AG via vpn-gw-01.*jump-vendor-01.*eng-station-01/);
    expect(within(panel).getByText(/Single cabled path through/)).toBeInTheDocument();
    // Isolation links follow the map URL contract.
    expect(within(panel).getByRole('link', { name: /Who reaches it/ })).toHaveAttribute(
      'href',
      expect.stringContaining('focus=dev-zone-ot-cell1-2&dir=in'),
    );
  });

  it('shows what a switch failure cuts off', async () => {
    renderApp(<DetailHost />, { route: '/devices?sel=d:dev-zone-ot-cell1-1' });
    const panel = await screen.findByRole('complementary', { name: 'Device details' });
    expect(
      await within(panel).findByText(/lose their only cabled path/, undefined, { timeout: 4000 }),
    ).toBeInTheDocument();
    expect(within(panel).getByRole('list', { name: 'Cut-off devices' })).toHaveTextContent('plc-c1-01');
    expect(within(panel).getByRole('link', { name: /Show impact on map/ })).toHaveAttribute(
      'href',
      expect.stringContaining('lens=cabling'),
    );
  });

  it('lists connections split by class', async () => {
    renderApp(<DetailHost />, { route: '/devices?sel=d:dev-zone-ot-cell1-2&tab=connections' });
    const table = await screen.findByRole('table', { name: 'Physical links' }, { timeout: 4000 });
    expect(within(table).getByText('sw-cell1')).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'third_party flows' })).toBeInTheDocument();
    expect(
      within(screen.getByRole('table', { name: 'internal flows' })).getByText('scada-01'),
    ).toBeInTheDocument();
  });

  it('closes with Escape and clears the selection from the URL', async () => {
    const user = userEvent.setup();
    renderApp(<DetailHost />, { route: '/devices?sel=d:dev-zone-servers-7&q=kind:server' });
    await screen.findByRole('heading', { name: 'erp-app-01' });
    await user.keyboard('{Escape}');
    await waitFor(() => expect(currentLocation()).toBe('/devices?q=kind%3Aserver'));
  });
});

describe('untrusted strings', () => {
  it('are rendered as text, never as markup', () => {
    const hostile = '<img src=x onerror="window.__pwned = 1"><script>window.__pwned = 1</script>';
    const { container } = renderApp(<Badge>{hostile}</Badge>);
    expect(container.querySelector('img, script')).toBeNull();
    expect(screen.getByText(hostile)).toBeInTheDocument();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });
});

describe('FlowChart', () => {
  const buckets = [0, 1, 2, 3].map((i) =>
    create(FlowBucketSchema, {
      start: msToTs(TEST_NOW + i * 60_000),
      bytesOut: BigInt(1000 * (i + 1)),
      bytesIn: BigInt(500 * i),
      flows: BigInt(i),
    }),
  );
  it('draws both series and offers a table view', async () => {
    const user = userEvent.setup();
    const { container } = renderApp(<FlowChart buckets={buckets} />);
    expect(screen.getByRole('img', { name: /Traffic over time in 4 buckets/ })).toBeInTheDocument();
    expect(container.querySelectorAll('path[fill="var(--chart-out)"]')).toHaveLength(4);
    expect(container.querySelectorAll('path[fill="var(--chart-in)"]')).toHaveLength(3);
    await user.click(screen.getByRole('button', { name: 'Show as table' }));
    expect(screen.getAllByRole('row')).toHaveLength(5);
  });
  it('has an empty state', () => {
    renderApp(<FlowChart buckets={[]} />);
    expect(screen.getByText(/No traffic recorded/)).toBeInTheDocument();
  });
});

describe('LoginPage', () => {
  it('shows an error for bad credentials and clears the password', async () => {
    const user = userEvent.setup();
    renderApp(<LoginPage />, { backend: mockBackend(null) });
    await user.type(screen.getByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'wrong');
    await user.click(screen.getByRole('button', { name: /Sign in/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password');
    expect(screen.getByLabelText('Password')).toHaveValue('');
  });
});

describe('AdminPage', () => {
  it('hides admin-only sections from operators', async () => {
    renderApp(<AdminPage user={{ subject: 'op', email: '', role: 'operator' }} />, {
      backend: mockBackend('operator'),
      route: '/admin',
    });
    expect(screen.getByRole('tab', { name: 'Jobs' })).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'Sites and zones' })).not.toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'Enrolment' })).not.toBeInTheDocument();
  });

  it('lets viewers read collectors and jobs but not create jobs', async () => {
    renderApp(<AdminPage user={{ subject: 'v', email: '', role: 'viewer' }} />, {
      backend: mockBackend('viewer'),
      route: '/admin?tab=jobs',
    });
    await screen.findByRole('table', { name: 'Jobs' });
    expect(screen.queryByRole('button', { name: /New job/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'Enrolment' })).not.toBeInTheDocument();
  });

  it('shows the safety refusal when a job targets a passive-only zone', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={{ subject: 'admin', email: '', role: 'admin' }} />, {
      route: '/admin?tab=jobs',
    });
    await screen.findByRole('table', { name: 'Jobs' });
    await user.click(screen.getByRole('button', { name: /New job/ }));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByLabelText('Collector')).toHaveValue('col-1'));
    await user.type(within(dialog).getByLabelText('Targets'), '192.168.10.0/24');
    await user.click(within(dialog).getByRole('button', { name: /Create job/ }));
    const alert = await within(dialog).findByRole('alert');
    expect(alert).toHaveTextContent('Refused by the safety policy');
    expect(alert).toHaveTextContent('passive-only');
  });

  it('asks for confirmation before revoking a collector', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={{ subject: 'admin', email: '', role: 'admin' }} />, {
      route: '/admin?tab=collectors',
    });
    await user.click(await screen.findByRole('button', { name: 'Revoke collector col-servers' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('cannot be undone');
    await user.click(within(dialog).getByRole('button', { name: 'Revoke collector' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(await screen.findAllByText('Revoked')).toHaveLength(2);
  });
});
