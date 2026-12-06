import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';

import { DetailHost } from '@/components/DetailHost';
import type { PolicyDraft } from '@/components/ZonePolicyFields';
import { draftToPolicy, policyProblem, policyToDraft, ZonePolicyFields } from '@/components/ZonePolicyFields';
import { AdminPage } from '@/pages/AdminPage';
import { ReviewPage } from '@/pages/ReviewPage';
import { currentLocation, mockBackend, renderApp } from '@/test/render';

const admin = { subject: 'admin', email: '', role: 'admin' as const };

describe('review queue', () => {
  it('lists candidates side by side with the reason and shared identifiers', async () => {
    renderApp(<ReviewPage user={admin} />, { route: '/review' });
    const list = await screen.findByRole('list', { name: 'Merge candidates' });
    const items = within(list)
      .getAllByRole('listitem')
      .filter((li) => li.getAttribute('aria-label')?.startsWith('Candidate'));
    expect(items).toHaveLength(3);
    const first = items[0]!;
    expect(first).toHaveTextContent('ip conflict');
    expect(within(first).getByText('erp-vip')).toBeInTheDocument();
    expect(within(first).getByText('erp-app-01')).toBeInTheDocument();
    expect(first).toHaveTextContent('10.20.0.100');
  });

  it('merges into the chosen record after confirmation', async () => {
    const user = userEvent.setup();
    renderApp(<ReviewPage user={admin} />, { route: '/review' });
    const list = await screen.findByRole('list', { name: 'Merge candidates' });
    await user.click(within(list).getAllByRole('button', { name: 'Merge…' })[0]!);
    const dialog = await screen.findByRole('dialog');
    const radios = within(dialog).getAllByRole('radio');
    // erp-vip is provisional, so the stronger record (erp-app-01) is preselected.
    expect(radios[1]).toBeChecked();
    await user.click(radios[0]!);
    await user.click(radios[1]!);
    await user.click(within(dialog).getByRole('button', { name: /Merge into the kept record/ }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await waitFor(() =>
      expect(
        within(screen.getByRole('list', { name: 'Merge candidates' })).queryByText('erp-vip'),
      ).toBeNull(),
    );
    // The decision can be reversed right away.
    expect(screen.getByText(/^Merged/).closest('[role=status]')).toHaveTextContent(
      'Merged erp-vip into erp-app-01',
    );
    const undo = screen.getByRole('button', { name: /Undo/ });
    // The button that opened the dialog left with the pair: focus goes to Undo, not to body.
    await waitFor(() => expect(undo).toHaveFocus());
    // Undoing keeps focus on the same button, which now opens the restored record.
    await user.keyboard('{Enter}');
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/Merge undone: erp-vip/));
    expect(undo).toHaveFocus();
    expect(undo).toHaveAccessibleName('Open erp-vip');
    expect(currentLocation()).not.toContain('sel=');
    await user.keyboard('{Enter}');
    expect(currentLocation()).toContain('sel=d%3A');
  });

  it('dismisses a pair as different devices', async () => {
    const user = userEvent.setup();
    renderApp(<ReviewPage user={admin} />, { route: '/review' });
    const list = await screen.findByRole('list', { name: 'Merge candidates' });
    await user.click(within(list).getAllByRole('button', { name: /Different devices/ })[2]!);
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('will not be proposed again');
    await user.click(within(dialog).getByRole('button', { name: 'They are different devices' }));
    await waitFor(() =>
      expect(
        within(screen.getByRole('list', { name: 'Merge candidates' })).getAllByRole('button', {
          name: 'Merge…',
        }),
      ).toHaveLength(2),
    );
  });

  it('opens a device in the panel and is closed to viewers', async () => {
    const user = userEvent.setup();
    renderApp(<ReviewPage user={admin} />, { route: '/review' });
    await user.click((await screen.findAllByRole('button', { name: /Open erp-vip in the panel/ }))[0]!);
    expect(currentLocation()).toContain('sel=d%3A');
    renderApp(<ReviewPage user={{ subject: 'v', email: '', role: 'viewer' }} />, {
      backend: mockBackend('viewer'),
      route: '/review',
    });
    expect(screen.getByText('Not available for your role')).toBeInTheDocument();
  });
});

describe('split', () => {
  it('moves selected identifiers to a new device after confirmation', async () => {
    const user = userEvent.setup();
    renderApp(<DetailHost />, { route: '/devices?sel=d:dev-zone-servers-7&tab=identifiers' });
    const table = await screen.findByRole('table', { name: 'Identifiers' });
    const boxes = await within(table).findAllByRole('checkbox');
    const button = screen.getByRole('button', { name: /selected into a new device/ });
    expect(button).toBeDisabled();
    for (const b of boxes) await user.click(b);
    // Everything selected: at least one identifier must stay.
    expect(button).toBeDisabled();
    expect(screen.getByText('Leave at least one identifier on this device.')).toBeInTheDocument();
    await user.click(boxes[0]!);
    expect(button).toBeEnabled();
    await user.click(button);
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('can be undone by merging');
    await user.click(within(dialog).getByRole('button', { name: 'Split into a new device' }));
    await waitFor(() => expect(currentLocation()).toContain('dev-split-'));
  });

  it('is not offered to viewers', async () => {
    renderApp(<DetailHost />, {
      backend: mockBackend('viewer'),
      route: '/devices?sel=d:dev-zone-servers-7&tab=identifiers',
    });
    await screen.findByRole('table', { name: 'Identifiers' });
    await waitFor(() => expect(screen.queryByRole('checkbox')).not.toBeInTheDocument());
    expect(screen.queryByText('Split')).not.toBeInTheDocument();
  });
});

function Harness({ passive }: { passive: boolean }) {
  const [v, setV] = useState<PolicyDraft>(policyToDraft(undefined));
  return (
    <>
      <ZonePolicyFields value={v} onChange={setV} passiveOnly={passive} />
      <output data-testid="policy">{JSON.stringify(draftToPolicy(v, passive))}</output>
    </>
  );
}

describe('zone policy form', () => {
  it('edits opted-in subnets, limits and privacy switches', async () => {
    const user = userEvent.setup();
    renderApp(<Harness passive={false} />);
    expect(screen.getByText(/No subnet is opted in/)).toBeInTheDocument();
    await user.type(
      screen.getByLabelText('Subnets opted in to active scanning'),
      '10.20.0.0/24 10.20.1.0/24',
    );
    await user.type(screen.getByLabelText('Subnets never scanned'), '10.20.0.128/28');
    await user.type(screen.getByLabelText('Maximum rate (packets per second)'), '150');
    await user.selectOptions(screen.getByLabelText('Maximum nmap timing'), '2');
    await user.click(screen.getByRole('switch', { name: 'Collect account names' }));
    expect(screen.getByRole('switch', { name: 'Allow OS fingerprinting (-O)' })).not.toBeChecked();
    await user.click(screen.getByRole('switch', { name: 'Allow service version probing (-sV)' }));
    expect(screen.getAllByText(/fragile industrial devices may not tolerate/)).toHaveLength(2);
    const p = JSON.parse(screen.getByTestId('policy').textContent!);
    expect(p).toMatchObject({
      allowedCidrs: ['10.20.0.0/24', '10.20.1.0/24'],
      deniedCidrs: ['10.20.0.128/28'],
      maxPacketsPerSecond: 150,
      maxNmapTiming: 2,
      collectUsernames: true,
      allowServiceDetection: true,
    });
    expect(p.allowOsDetection ?? false).toBe(false);
    expect(p.collectProcessArgs ?? false).toBe(false);
    // Each privacy switch says what turning it on collects.
    expect(screen.getByText(/full command line of each process/)).toBeInTheDocument();
    expect(screen.getByText(/identifies people/)).toBeInTheDocument();
    expect(screen.getByText(/sysContact and sysLocation/)).toBeInTheDocument();
  });

  it('disables the scan settings of a passive-only zone and says why', () => {
    renderApp(<Harness passive />);
    expect(screen.getByText(/Disabled: this zone is passive-only/)).toBeInTheDocument();
    expect(screen.getByLabelText('Subnets opted in to active scanning')).toBeDisabled();
    expect(screen.getByLabelText('Maximum nmap timing')).toBeDisabled();
    expect(screen.getByRole('switch', { name: 'Collect process command lines' })).toBeEnabled();
    expect(screen.getByRole('switch', { name: 'Allow service version probing (-sV)' })).toBeDisabled();
    expect(screen.getByRole('switch', { name: 'Allow OS fingerprinting (-O)' })).toBeDisabled();
  });

  it('never keeps opted-in subnets on a passive-only zone and validates input', () => {
    const d: PolicyDraft = { ...policyToDraft(undefined), allowed: '10.0.0.0/8', rate: '50' };
    expect(draftToPolicy(d, true).allowedCidrs).toEqual([]);
    expect(draftToPolicy(d, false).allowedCidrs).toEqual(['10.0.0.0/8']);
    expect(policyProblem(d)).toBeUndefined();
    expect(policyProblem({ ...d, allowed: 'not-a-cidr' })).toMatch(/not an address or CIDR/);
    expect(policyProblem({ ...d, rate: 'fast' })).toMatch(/whole number/);
  });

  it('saves the policy with the zone from the admin page', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin' });
    await user.click(await screen.findByRole('button', { name: 'Edit zone servers' }));
    const dialog = await screen.findByRole('dialog');
    const allowed = within(dialog).getByLabelText('Subnets opted in to active scanning');
    expect(allowed).toHaveValue('10.20.0.0/24');
    await user.clear(allowed);
    await user.click(within(dialog).getByRole('button', { name: 'Save zone' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    const row = (await screen.findByRole('button', { name: 'Edit zone servers' })).closest('tr')!;
    await waitFor(() => expect(row).toHaveTextContent('not opted in'));
  });

  it('builds the real collector commands and warns about the local policy file', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=enrolment' });
    await waitFor(() => expect(screen.getByLabelText('Zone')).toHaveValue('zone-office'));
    await user.click(await screen.findByRole('button', { name: /Create enrolment token/ }));
    const box = await screen.findByRole('region', { name: 'New enrolment token' });
    const token = within(box).getByText(/^scn_[0-9a-f]+$/).textContent!;
    const commands = within(box)
      .getAllByText(/scanit-collector|install -m 0600/)
      .map((el) => el.textContent ?? '');
    // F-08: the token is never part of a command line; the CA is pinned.
    expect(commands.join('\n')).not.toContain(token);
    expect(box).toHaveTextContent('install -m 0600 /dev/null /etc/scanit/enrol.token');
    expect(box).toHaveTextContent(
      /scanit-collector enroll --server https:\/\/localhost:8443 --ca-fingerprint sha256:[0-9a-f]{64} --token-file \/etc\/scanit\/enrol.token --name col-office --modes scan,netgear,import --state-dir/,
    );
    expect(box).toHaveTextContent('lets the collector trust this server');
    expect(box).toHaveTextContent('scanit-collector run --state-dir /var/lib/scanit-collector --policy');
    expect(currentLocation()).not.toContain(token);
    expect(JSON.stringify({ ...window.localStorage, ...window.sessionStorage })).not.toContain(token);
    expect(box).toHaveTextContent('Without a local policy file');
    expect(box).toHaveTextContent('runs no active scan');
  });
});

describe('intrusive probes and viewer privacy', () => {
  it('disables service and OS detection on the job form when the zone policy forbids them', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=jobs' });
    await screen.findByRole('table', { name: 'Jobs' });
    await user.click(screen.getByRole('button', { name: /New job/ }));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByLabelText('Collector')).toHaveValue('col-1'));
    // col-servers: the servers zone allows -sV but not -O.
    await waitFor(() =>
      expect(within(dialog).getByRole('switch', { name: /Service and version detection/ })).toBeEnabled(),
    );
    expect(within(dialog).getByRole('switch', { name: /OS detection/ })).toBeDisabled();
    expect(within(dialog).getByText(/Not allowed by the policy of zone servers/)).toBeInTheDocument();
    await user.selectOptions(within(dialog).getByLabelText('Collector'), 'col-2');
    expect(within(dialog).getByRole('switch', { name: /Service and version detection/ })).toBeDisabled();
  });

  it('tells viewers that process details of workstations are hidden, not empty', async () => {
    renderApp(<DetailHost />, {
      backend: mockBackend('viewer'),
      route: '/devices?sel=d:dev-zone-office-20&tab=processes',
    });
    expect(await screen.findByText('Hidden for your role')).toBeInTheDocument();
    expect(screen.queryByText('No process data')).not.toBeInTheDocument();
  });
});
