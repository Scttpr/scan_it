import { createClient } from '@connectrpc/connect';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { DetailHost } from '@/components/DetailHost';
import { factPlacement } from '@/components/DevicePanel';
import { Legend } from '@/components/Legend';
import { Transport } from '@/gen/scanit/v1/model_pb';
import { AdminService, QueryService } from '@/gen/scanit/v1/query_pb';
import { domainRedacted, isRedacted } from '@/lib/privacy';
import { protoPortText, protoText, volumeText } from '@/lib/proto';
import { ReviewPage } from '@/pages/ReviewPage';
import { currentLocation, mockBackend, renderApp } from '@/test/render';

import { ProtoLabel, Volume } from './bits';

const admin = { subject: 'admin', email: '', role: 'admin' as const };

describe('quarantined sightings', () => {
  it('lists what a collector reported outside its zone, with the facts it wanted to write', async () => {
    const user = userEvent.setup();
    renderApp(<ReviewPage user={admin} />, { route: '/review' });
    await user.click(await screen.findByRole('tab', { name: /Quarantined sightings/ }));
    expect(currentLocation()).toContain('queue=quarantine');
    const list = await screen.findByRole('list', { name: 'Quarantined sightings' });
    const items = within(list)
      .getAllByRole('listitem')
      .filter((li) => li.getAttribute('aria-label')?.startsWith('Sighting'));
    expect(items).toHaveLength(3);
    const first = items[0]!;
    expect(first).toHaveTextContent('sensor-ot-sup');
    expect(first).toHaveTextContent('ot-supervision');
    expect(first).toHaveTextContent('ot-cell-1');
    expect(first).toHaveTextContent('has no authority');
    expect(first).toHaveTextContent('14 occurrences');
    expect(
      within(first).getByRole('table', { name: 'Facts the collector wanted to write' }),
    ).toHaveTextContent('S7 module');
    // The second one would create a device: there is no target yet.
    expect(items[1]).toHaveTextContent('New device (none known yet)');
    expect(items[1]).toHaveTextContent('backup-nas');
  });

  it('applies once after a confirmation that explains the zone boundary is overridden', async () => {
    const user = userEvent.setup();
    renderApp(<ReviewPage user={admin} />, { route: '/review?queue=quarantine' });
    const list = await screen.findByRole('list', { name: 'Quarantined sightings' });
    await user.click(within(list).getAllByRole('button', { name: /^Apply…$/ })[1]!);
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('overrides the zone boundary once');
    expect(dialog).toHaveTextContent('col-office');
    await user.click(within(dialog).getByRole('button', { name: 'Apply once' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await waitFor(() =>
      expect(
        within(screen.getByRole('list', { name: 'Quarantined sightings' })).getAllByRole('button', {
          name: /^Apply…$/,
        }),
      ).toHaveLength(2),
    );
  });

  it('discards a sighting', async () => {
    const user = userEvent.setup();
    renderApp(<ReviewPage user={admin} />, { route: '/review?queue=quarantine' });
    const list = await screen.findByRole('list', { name: 'Quarantined sightings' });
    await user.click(within(list).getAllByRole('button', { name: /^Discard$/ })[0]!);
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('Nothing is written');
    await user.click(within(dialog).getByRole('button', { name: 'Discard' }));
    await waitFor(() =>
      expect(
        within(screen.getByRole('list', { name: 'Quarantined sightings' })).getAllByRole('button', {
          name: /^Discard$/,
        }),
      ).toHaveLength(2),
    );
  });

  it('counts both queues on the tabs', async () => {
    renderApp(<ReviewPage user={admin} />, { route: '/review' });
    expect(await screen.findByRole('tab', { name: /Merge candidates\s*3/ })).toBeInTheDocument();
    expect(await screen.findByRole('tab', { name: /Quarantined sightings\s*5/ })).toBeInTheDocument();
  });
});

describe('merge history and undo merge', () => {
  it('lists the merge from Device.merge_history, undoes it and opens the restored device', async () => {
    const user = userEvent.setup();
    const backend = mockBackend('operator');
    const adminClient = createClient(AdminService, backend.transport);
    const { candidates } = await adminClient.listMergeCandidates({ siteId: 'site-lyon' });
    const c = candidates[0]!;
    await adminClient.mergeDevices({ keepId: c.deviceB!.id, mergeId: c.deviceA!.id, reason: 'same box' });
    // A fresh render (as after a reload): the history comes from the server, not from memory.
    renderApp(<DetailHost />, {
      backend,
      route: `/devices?sel=d:${encodeURIComponent(c.deviceB!.id)}&tab=characteristics`,
    });
    const history = await screen.findByRole('region', { name: 'Merge history' });
    expect(history).toHaveTextContent(c.deviceA!.displayName);
    expect(history).toHaveTextContent('same box');
    await user.click(await within(history).findByRole('button', { name: /Undo merge/ }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('becomes a separate device again');
    // Each record by the name the merge recorded (the kept one may have taken the other's hostname).
    expect(dialog).toHaveTextContent(`"${c.deviceA!.displayName}" becomes a separate device again`);
    expect(dialog).toHaveTextContent(`"${c.deviceB!.displayName}" gets back the characteristics`);
    await user.click(within(dialog).getByRole('button', { name: 'Undo merge' }));
    await waitFor(() => expect(decodeURIComponent(currentLocation())).toContain(`sel=d:${c.deviceA!.id}`));
    const q = createClient(QueryService, backend.transport);
    expect((await q.getDevice({ id: c.deviceA!.id })).device?.summary?.id).toBe(c.deviceA!.id);
    expect(
      (await q.getDevice({ id: c.deviceB!.id })).device?.mergeHistory.filter((m) => m.undoable),
    ).toHaveLength(0);
  });

  it('shows a merge that can no longer be undone without an Undo action', async () => {
    renderApp(<DetailHost />, {
      backend: mockBackend('operator'),
      route: '/devices?sel=d:dev-zone-servers-7&tab=characteristics',
    });
    const history = await screen.findByRole('region', { name: 'Merge history' });
    expect(history).toHaveTextContent('automatic identity matching');
    expect(history).toHaveTextContent('no longer undoable');
    expect(within(history).queryByRole('button', { name: /Undo merge/ })).toBeNull();
  });

  it('hides the section where nothing was merged, and the action from viewers', async () => {
    renderApp(<DetailHost />, {
      backend: mockBackend('viewer'),
      route: '/devices?sel=d:dev-zone-servers-7&tab=characteristics',
    });
    const history = await screen.findByRole('region', { name: 'Merge history' });
    expect(within(history).queryByRole('button', { name: /Undo merge/ })).toBeNull();
  });

  it('has no merge history section on a device that absorbed nothing', async () => {
    renderApp(<DetailHost />, {
      backend: mockBackend('operator'),
      route: '/devices?sel=d:dev-zone-servers-8&tab=characteristics',
    });
    await screen.findByText('Summary');
    expect(screen.queryByRole('region', { name: 'Merge history' })).toBeNull();
  });
});

describe('decoded versus guessed protocols, sampled volumes', () => {
  const base = { transport: Transport.TCP, dstPort: 502, appProto: 'modbus' };
  it('marks a port guess with "?" in text, everywhere text goes', () => {
    expect(protoText({ ...base, appProtoDecoded: true })).toBe('modbus');
    expect(protoText({ ...base, appProtoDecoded: false })).toBe('modbus?');
    expect(protoPortText({ ...base, appProtoDecoded: false })).toBe('modbus? · TCP/502');
    expect(protoText({ ...base, appProto: '', appProtoDecoded: false })).toBe('');
    expect(volumeText(2048, true)).toBe('≈ 2.00 KB');
    expect(volumeText(2048, false)).toBe('2.00 KB');
  });

  it('explains a guess and an estimate to pointer and screen-reader users', () => {
    render(
      <div>
        <ProtoLabel c={{ ...base, appProtoDecoded: false }} />
        <ProtoLabel c={{ ...base, appProto: 's7comm', appProtoDecoded: true }} />
        <Volume bytes={5000} sampled />
      </div>,
    );
    const guessed = screen.getByText('modbus?').closest('[title]')!;
    expect(guessed).toHaveAttribute('title', expect.stringMatching(/Guessed from the port number/));
    expect(guessed).toHaveTextContent('(guessed from the port number)');
    expect(screen.getByText('s7comm').closest('[title]')).toBeNull();
    expect(screen.getByText(/≈/).closest('[title]')).toHaveAttribute(
      'title',
      expect.stringMatching(/Estimate/),
    );
  });

  it('states the convention in the legend', () => {
    render(<Legend />);
    expect(screen.getByRole('region', { name: 'Protocols and volumes' })).toHaveTextContent('modbus?');
    expect(screen.getByRole('region', { name: 'Protocols and volumes' })).toHaveTextContent('≈');
  });
});

describe('redaction from the server', () => {
  it('reads the redacted field names', () => {
    expect(isRedacted(['processes'], 'processes')).toBe(true);
    expect(isRedacted(['dst_external.domain'], 'dst_external')).toBe(true);
    expect(isRedacted([], 'processes')).toBe(false);
    expect(domainRedacted(['dst_external.domain'])).toBe(true);
    expect(domainRedacted(['dst_domains'])).toBe(false);
  });

  it('shows viewers where the domain and processes of a workstation conversation were withheld', async () => {
    const backend = mockBackend('viewer');
    const q = createClient(QueryService, backend.transport);
    const page = await q.listConversations({
      siteId: 'site-lyon',
      filter: 'kind:workstation external:true',
      pageSize: 1,
    });
    const c = page.conversations[0]!;
    renderApp(<DetailHost />, { backend, route: `/flows?sel=c:${c.id}` });
    expect(await screen.findByText(/domain is withheld for your role/)).toBeInTheDocument();
    expect(screen.getAllByText(/Hidden for your role/).length).toBeGreaterThanOrEqual(2);
  });

  it('ties a viewer to the third party of an internal hop without the account', async () => {
    const user = userEvent.setup();
    const backend = mockBackend('viewer');
    const q = createClient(QueryService, backend.transport);
    const all = await q.listConversations({
      siteId: 'site-lyon',
      filter: 'class:third_party',
      pageSize: 500,
    });
    const hop = all.conversations.find((x) => x.remoteAccessViaExternalId)!;
    expect(hop.remoteAccessAccount).toBe('');
    renderApp(<DetailHost />, { backend, route: `/flows?sel=c:${hop.id}` });
    await user.click(await screen.findByRole('button', { name: /open the third party's endpoint/ }));
    expect(decodeURIComponent(currentLocation())).toContain(`sel=x:${hop.remoteAccessViaExternalId}`);
  });

  it('shows operators the same conversation in full', async () => {
    const backend = mockBackend('operator');
    const q = createClient(QueryService, backend.transport);
    const page = await q.listConversations({
      siteId: 'site-lyon',
      filter: 'kind:workstation external:true',
      pageSize: 1,
    });
    renderApp(<DetailHost />, { backend, route: `/flows?sel=c:${page.conversations[0]!.id}` });
    await screen.findByText('Destination domains');
    expect(screen.queryByText(/withheld for your role/)).toBeNull();
    expect(screen.queryByText(/Hidden for your role/)).toBeNull();
  });

  it('tells viewers on the endpoint panel that the domain was withheld', async () => {
    const backend = mockBackend('viewer');
    const q = createClient(QueryService, backend.transport);
    const page = await q.listConversations({
      siteId: 'site-lyon',
      filter: 'kind:workstation external:true',
      pageSize: 1,
    });
    const ext = page.conversations[0]!.dstExternalId;
    renderApp(<DetailHost />, { backend, route: `/external?site=site-lyon&sel=x:${ext}` });
    expect(await screen.findByText(/Hidden for your role/)).toBeInTheDocument();
    expect(screen.getByText(/domain is withheld for your role/)).toBeInTheDocument();
  });
});

describe('external endpoint panel', () => {
  it('lists every conversation with the endpoint through endpoint:<id>, paged', async () => {
    const backend = mockBackend('admin');
    const q = createClient(QueryService, backend.transport);
    const page = await q.listConversations({ siteId: 'site-lyon', filter: 'external:true', pageSize: 1 });
    const ext = page.conversations[0]!.dstExternalId;
    const all = await q.listConversations({ siteId: 'site-lyon', filter: `endpoint:${ext}`, pageSize: 1000 });
    renderApp(<DetailHost />, { backend, route: `/map?site=site-lyon&sel=x:${ext}` });
    const table = await screen.findByRole('table', { name: 'Conversations with this endpoint' });
    expect(within(table).getAllByRole('row').length - 1).toBe(Math.min(all.total, 200));
    expect(screen.getByRole('link', { name: /In the Flows table/ })).toHaveAttribute(
      'href',
      expect.stringContaining(encodeURIComponent(`endpoint:${ext}`)),
    );
  });
});

describe('OT lens and provenance', () => {
  it('places proto.field keys under Industrial and other namespaces by prefix', () => {
    expect(factPlacement('s7.module')).toEqual({ section: 'Industrial', label: 'S7 module' });
    expect(factPlacement('enip.product_code')).toEqual({
      section: 'Industrial',
      label: 'EtherNet/IP product code',
    });
    expect(factPlacement('modbus.unit_ids')).toEqual({ section: 'Industrial', label: 'Modbus unit ids' });
    expect(factPlacement('ot.protocols')).toEqual({ section: 'Industrial', label: 'Protocols' });
    expect(factPlacement('snmp.sys_object_id')).toEqual({ section: 'SNMP', label: 'Sys object id' });
    expect(factPlacement('vendor')).toEqual({ section: '', label: 'Vendor' });
  });

  it('groups a PLC’s industrial identity and names the collector behind each value', async () => {
    const backend = mockBackend('admin');
    const q = createClient(QueryService, backend.transport);
    const plc = (await q.listDevices({ siteId: 'site-lyon', filter: 'kind:plc vendor:siemens', pageSize: 1 }))
      .devices[0]!;
    renderApp(<DetailHost />, { backend, route: `/devices?sel=d:${plc.id}&tab=characteristics` });
    const industrial = await screen.findByRole('region', { name: 'Industrial' });
    expect(industrial).toHaveTextContent('S7 module');
    expect(industrial).toHaveTextContent('Protocols');
    expect(industrial).toHaveTextContent('s7comm');
    // Provenance: the reporting collector of the PLC's zone.
    expect(screen.getByRole('region', { name: 'Characteristics' })).toHaveTextContent(/sensor-cell\d-pi/);
  });

  it('lists conflicting values with source, collector, confidence and age', async () => {
    const user = userEvent.setup();
    const backend = mockBackend('admin');
    const q = createClient(QueryService, backend.transport);
    const plc = (await q.listDevices({ siteId: 'site-lyon', filter: 'kind:plc vendor:siemens', pageSize: 1 }))
      .devices[0]!;
    renderApp(<DetailHost />, { backend, route: `/devices?sel=d:${plc.id}&tab=characteristics` });
    const industrial = await screen.findByRole('region', { name: 'Industrial' });
    await user.click(within(industrial).getByRole('button', { name: /1 other value/ }));
    const others = within(industrial).getByRole('list', { name: 'Other values for S7 firmware' });
    expect(others).toHaveTextContent('V2.8.3');
    expect(others).toHaveTextContent('Zeek');
    expect(others).toHaveTextContent(/sensor-cell\d-pi/);
    expect(others).toHaveTextContent('60%');
    expect(others).toHaveTextContent(/ago/);
  });

  it('flags a device only seen from outside and explains it', async () => {
    const backend = mockBackend('admin');
    const q = createClient(QueryService, backend.transport);
    const guest = (await q.listDevices({ siteId: 'site-lyon', filter: 'zone:guest-wifi', pageSize: 1 }))
      .devices[0]!;
    expect(guest.seenFromOutside).toBe(true);
    renderApp(<DetailHost />, { backend, route: `/devices?sel=d:${guest.id}` });
    expect(await screen.findByText('Seen from outside')).toBeInTheDocument();
    expect(screen.getByText(/no collector in its zone has described it yet/)).toBeInTheDocument();
  });
});
