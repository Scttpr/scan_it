import { create } from '@bufbuild/protobuf';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import {
  coverageVerdict,
  diffAgreement,
  identityDiff,
  reusedRanges,
  stepIndex,
  triageAction,
  zoneConversations,
  zoneStatus,
} from '@/components/assess/logic';
import { scanPosture } from '@/components/ZonePolicyFields';
import { DeviceKind, ZoneKind } from '@/gen/scanit/v1/model_pb';
import {
  ConversationSchema,
  DeviceSummarySchema,
  ExternalEndpointSchema,
  FlowSummarySchema,
  GetGraphSummaryResponseSchema,
  ZonePolicySchema,
  ZoneSchema,
} from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import {
  accessByDevice,
  buildAccessPaths,
  filterPaths,
  otDevicesTouched,
  pathMapParams,
  pathTarget,
} from '@/lib/remoteAccess';
import { AdminPage } from '@/pages/AdminPage';
import { ReviewPage } from '@/pages/ReviewPage';
import { currentLocation, renderApp, TEST_NOW } from '@/test/render';

const admin = { subject: 'admin', email: '', role: 'admin' as const };

// ------------------------------------------------------------------------------ remote access

function samplePaths() {
  const zOt = create(ZoneSchema, { id: 'z-ot', name: 'ot-cell-1', kind: ZoneKind.OT });
  const zDmz = create(ZoneSchema, { id: 'z-dmz', name: 'dmz', kind: ZoneKind.DMZ });
  const dev = (id: string, zoneId: string, kind: DeviceKind) =>
    create(DeviceSummarySchema, { id, displayName: id, zoneId, kind });
  const devices = new Map([
    ['vpn', dev('vpn', 'z-dmz', DeviceKind.FIREWALL)],
    ['jump', dev('jump', 'z-dmz', DeviceKind.SERVER)],
    ['plc', dev('plc', 'z-ot', DeviceKind.PLC)],
    ['hmi', dev('hmi', 'z-ot', DeviceKind.HMI)],
  ]);
  const externals = new Map([
    ['e1', create(ExternalEndpointSchema, { id: 'e1', asOrg: 'Siemens AG', domain: 'rs.siemens.example' })],
    ['e2', create(ExternalEndpointSchema, { id: 'e2', asOrg: 'TeamViewer', domain: 'tv.example' })],
  ]);
  const c = (id: string, src: string, dst: { d?: string; x?: string }, extra: object = {}) =>
    create(ConversationSchema, {
      id,
      srcDeviceId: src,
      dstDeviceId: dst.d ?? '',
      dstExternalId: dst.x ?? '',
      flowClass: 3,
      ...extra,
    });
  return buildAccessPaths(
    [
      c('1', 'vpn', { x: 'e1' }, { remoteAccessTool: 'ipsec', remoteAccessAccount: 'siemens-rs' }),
      c('2', 'vpn', { d: 'jump' }),
      c('3', 'jump', { d: 'plc' }, { writesObserved: true }),
      c('4', 'hmi', { x: 'e2' }, { remoteAccessTool: 'teamviewer' }),
    ],
    devices,
    externals,
    new Map([
      ['z-ot', zOt],
      ['z-dmz', zDmz],
    ]),
  );
}

describe('remote access logic', () => {
  it('filters paths with the shared filter language', () => {
    const paths = samplePaths();
    const orgs = (q: string) => filterPaths(paths, q).map((p) => p.organisation);
    expect(orgs('')).toEqual(['Siemens AG', 'TeamViewer']);
    expect(orgs('vendor:siemens')).toEqual(['Siemens AG']);
    expect(orgs('tool:teamviewer')).toEqual(['TeamViewer']);
    expect(orgs('!tool:teamviewer')).toEqual(['Siemens AG']);
    expect(orgs('tool:ipsec,teamviewer')).toEqual(['Siemens AG', 'TeamViewer']);
    // zone: matches the zone name or its kind, on entry points and devices reached.
    expect(orgs('zone:dmz')).toEqual(['Siemens AG']);
    expect(orgs('zone:ot')).toEqual(['Siemens AG', 'TeamViewer']);
    expect(orgs('kind:plc')).toEqual(['Siemens AG']);
    expect(orgs('name:pl*')).toEqual(['Siemens AG']);
    expect(orgs('account:siemens-rs')).toEqual(['Siemens AG']);
    // Free text matches anywhere; keys this page does not know do not narrow.
    expect(orgs('tv.example')).toEqual(['TeamViewer']);
    expect(orgs('class:third_party')).toEqual(['Siemens AG', 'TeamViewer']);
    expect(orgs('vendor:nobody')).toEqual([]);
  });

  it('answers "who can reach this device?" with written and OT devices first', () => {
    const rows = accessByDevice(samplePaths());
    expect(rows.map((r) => [r.id, r.nearest, r.written, r.via.map((v) => v.path.organisation)])).toEqual([
      ['plc', 2, true, ['Siemens AG']],
      ['hmi', 0, false, ['TeamViewer']],
      ['jump', 1, false, ['Siemens AG']],
      ['vpn', 0, false, ['Siemens AG']],
    ]);
  });

  it('draws a path on the map from the vendor endpoint to its written device, third-party lens', () => {
    const [siemens, tv] = samplePaths();
    expect(pathTarget(siemens!)).toBe('plc');
    expect(pathMapParams(siemens!)).toEqual({ lens: 'vendors', path: 'e1~plc', sel: 'd:plc' });
    // Nothing reached beyond the entry point: the entry point is the target.
    expect(pathMapParams(tv!)).toEqual({ lens: 'vendors', path: 'e2~hmi', sel: 'd:hmi' });
  });

  it('starts the map trace at a VPN client address joined by account (no edge from the vendor)', () => {
    // Real server shape: the tunnel (vpn -> vendor) and the client flows (10.99.0.10 -> plc)
    // are separate conversations, tied only by the account.
    const zOt = create(ZoneSchema, { id: 'z-ot', name: 'cell-a', kind: ZoneKind.OT });
    const zRa = create(ZoneSchema, { id: 'z-ra', name: 'remote-access', kind: ZoneKind.DMZ });
    const dev = (id: string, zoneId: string) => create(DeviceSummarySchema, { id, displayName: id, zoneId });
    const c = (id: string, src: string, dst: { d?: string; x?: string }, extra: object = {}) =>
      create(ConversationSchema, {
        id,
        srcDeviceId: src,
        dstDeviceId: dst.d ?? '',
        dstExternalId: dst.x ?? '',
        flowClass: 3,
        // the server's tie for internal hops (the account itself may be withheld)
        remoteAccessViaExternalId: dst.x ? '' : 'e1',
        ...extra,
      });
    const [p, ...rest] = buildAccessPaths(
      [
        c('1', 'vpn', { x: 'e1' }, { remoteAccessTool: 'ipsec' }),
        c('2', 'client', { d: 'plc' }, { remoteAccessTool: 'openvpn', writesObserved: true }),
        c('3', 'client', { d: 'eng' }, { remoteAccessTool: 'openvpn' }),
      ],
      new Map([
        ['vpn', dev('vpn', 'z-ra')],
        ['client', dev('client', 'z-ra')],
        ['plc', dev('plc', 'z-ot')],
        ['eng', dev('eng', 'z-ot')],
      ]),
      new Map([['e1', create(ExternalEndpointSchema, { id: 'e1', asOrg: 'Integrator' })]]),
      new Map([
        ['z-ot', zOt],
        ['z-ra', zRa],
      ]),
    );
    expect(rest).toEqual([]);
    expect(p!.linkedByAccount).toBe(true);
    expect(p!.entries.map((e) => e.id)).toEqual(['vpn', 'client']);
    // e1~plc has no edge chain on the map ("No path over the visible edges").
    expect(pathMapParams(p!)).toEqual({ lens: 'vendors', path: 'client~plc', sel: 'd:plc' });
  });

  it('counts OT entry points among the OT devices a third party reaches', () => {
    const paths = samplePaths();
    // TeamViewer lands directly on the OT HMI: it reaches nothing beyond, but it is in OT.
    expect(paths[1]!.reached).toEqual([]);
    expect(otDevicesTouched(paths)).toBe(2); // plc (hop 2) and hmi (entry point)
    expect(otDevicesTouched([paths[1]!])).toBe(1);
  });
});

// ------------------------------------------------------------------------------ coverage

describe('coverage conversations per zone', () => {
  it('counts third-party conversations, which the summary rows leave out', () => {
    const summary = create(GetGraphSummaryResponseSchema, {
      flows: [
        create(FlowSummarySchema, { srcZoneId: 'office', dstZoneId: 'servers', conversations: 10 }),
        create(FlowSummarySchema, { srcZoneId: 'cell', dstZoneId: 'cell', conversations: 4 }),
        create(FlowSummarySchema, { srcZoneId: 'dmz', dstAsOrg: 'Microsoft', conversations: 3 }),
      ],
      thirdParty: [
        create(ConversationSchema, { id: 't1', srcDeviceId: 'client', dstDeviceId: 'plc', flowClass: 3 }),
        create(ConversationSchema, { id: 't2', srcDeviceId: 'vpn', dstExternalId: 'e1', flowClass: 3 }),
      ],
      thirdPartyDevices: [
        create(DeviceSummarySchema, { id: 'client', zoneId: 'remote-access' }),
        create(DeviceSummarySchema, { id: 'plc', zoneId: 'cell' }),
        create(DeviceSummarySchema, { id: 'vpn', zoneId: 'dmz' }),
      ],
    });
    const { byZone, total } = zoneConversations(summary);
    expect(total).toBe(19);
    expect(Object.fromEntries(byZone)).toEqual({
      office: 10,
      servers: 10,
      cell: 5,
      dmz: 4,
      'remote-access': 1,
    });
    expect(zoneConversations(undefined).total).toBe(0);
  });
});

describe('coverage verdict', () => {
  const now = TEST_NOW;
  const row = (name: string, o: object = {}) => ({
    zone: { id: name, name },
    collectors: [{}],
    healthy: 1,
    devices: 10,
    provisional: 0,
    seenFromOutside: 0,
    newest: now - 60_000,
    ...o,
  });

  it('calls a zone without a healthy collector a risk, stale or weak zones a warning', () => {
    expect(zoneStatus(row('a'), now)).toMatchObject({ tone: 'ok', label: 'Watched' });
    expect(zoneStatus(row('b', { collectors: [], healthy: 0 }), now)).toMatchObject({
      tone: 'danger',
      label: 'Unmonitored',
    });
    expect(zoneStatus(row('c', { healthy: 0 }), now).label).toBe('No healthy collector');
    expect(zoneStatus(row('d', { newest: now - 2 * 86_400_000 }), now)).toMatchObject({
      tone: 'warn',
      label: 'Stale',
    });
    expect(zoneStatus(row('e', { provisional: 6 }), now)).toMatchObject({
      tone: 'warn',
      label: 'Weak identities',
    });
    expect(zoneStatus(row('f', { devices: 0, newest: undefined }), now).tone).toBe('neutral');
  });

  it('leads with one sentence for the site', () => {
    const v = coverageVerdict(
      [row('a'), row('guest', { collectors: [], healthy: 0, provisional: 4 }), row('dmz', { healthy: 0 })],
      now,
    );
    expect(v.tone).toBe('danger');
    expect(v.unmonitored.map((z) => z.name)).toEqual(['guest', 'dmz']);
    expect(v.headline).toBe('2 zones unmonitored, 4 weakly identified devices');
    expect(coverageVerdict([row('a')], now)).toMatchObject({ tone: 'ok', weak: 0 });
    // Large sites: counts that were not computed stay unknown, not zero.
    expect(coverageVerdict([row('a', { seenFromOutside: undefined })], now).outside).toBeUndefined();
  });
});

// ------------------------------------------------------------------------------ admin

describe('scan posture and reused ranges', () => {
  it('colours active scanning by risk: passive-only green, OT opt-in amber, IT opt-in grey', () => {
    const policy = (allowedCidrs: string[]) => create(ZonePolicySchema, { allowedCidrs });
    expect(scanPosture({ kind: ZoneKind.OT, passiveOnly: true, policy: undefined }).tone).toBe('ok');
    expect(scanPosture({ kind: ZoneKind.OT, passiveOnly: false, policy: policy([]) })).toMatchObject({
      tone: 'neutral',
      label: 'not opted in',
    });
    expect(
      scanPosture({ kind: ZoneKind.OT, passiveOnly: false, policy: policy(['10.0.0.0/24']) }),
    ).toMatchObject({ tone: 'warn', label: 'opted in: 10.0.0.0/24' });
    expect(scanPosture({ kind: ZoneKind.IT, passiveOnly: false, policy: policy(['10.0.0.0/24']) }).tone).toBe(
      'neutral',
    );
  });

  it('notices a range declared by several zones', () => {
    const r = reusedRanges([
      { name: 'ot-cell-1', cidrs: ['192.168.10.0/24'] },
      { name: 'ot-cell-2', cidrs: ['192.168.10.0/24', '10.0.0.0/8'] },
    ]);
    expect(r.get('192.168.10.0/24')).toEqual(['ot-cell-1', 'ot-cell-2']);
    expect(r.get('10.0.0.0/8')).toEqual(['ot-cell-2']);
  });

  it('marks reused ranges and the scan posture in the zones table', async () => {
    renderApp(<AdminPage user={admin} />, { route: '/admin' });
    const row = (await screen.findByRole('button', { name: 'Edit zone ot-cell-1' })).closest('tr')!;
    expect(row).toHaveTextContent('reused range');
    expect(row).toHaveTextContent('passive-only');
    const it = (await screen.findByRole('button', { name: 'Edit zone office' })).closest('tr')!;
    expect(it).toHaveTextContent('n/a');
  });

  it('preselects the zone of an enrolment link from Coverage', async () => {
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=enrolment&zone=zone-guest' });
    await waitFor(() => expect(screen.getByLabelText('Zone')).toHaveValue('zone-guest'));
  });
});

// ------------------------------------------------------------------------------ review

describe('review triage', () => {
  it('diffs the identifying fields of two records', () => {
    const a = create(DeviceSummarySchema, {
      primaryIp: '10.0.0.1',
      kind: DeviceKind.SERVER,
      zoneId: 'z',
      vendor: 'Dell',
      firstSeen: msToTs(TEST_NOW),
    });
    const b = create(DeviceSummarySchema, {
      primaryIp: '10.0.0.1',
      primaryMac: 'aa:bb',
      kind: DeviceKind.SERVER,
      zoneId: 'z',
      vendor: 'HP',
      provisional: true,
    });
    const rows = identityDiff(a, b, () => 'servers');
    const by = Object.fromEntries(rows.map((r) => [r.label, r]));
    expect(by.Address).toMatchObject({ same: true, a: '10.0.0.1' });
    expect(by.MAC).toMatchObject({ same: false, a: '', b: 'aa:bb' });
    expect(by.Zone).toMatchObject({ same: true, a: 'servers' });
    expect(by['Vendor / model']).toMatchObject({ same: false });
    expect(by['OS / firmware']).toMatchObject({ empty: true });
    expect(diffAgreement(rows).known).toBe(rows.filter((r) => !r.empty).length);
  });

  it('maps keys to triage actions and clamps the cursor', () => {
    expect(triageAction({ key: 'j' })).toBe('next');
    expect(triageAction({ key: 'k' })).toBe('prev');
    expect(triageAction({ key: 'm' })).toBe('merge');
    expect(triageAction({ key: 's' })).toBe('separate');
    expect(triageAction({ key: 'q' })).toBe('quarantine');
    expect(triageAction({ key: 'm', ctrlKey: true })).toBeUndefined();
    expect(triageAction({ key: 'x' })).toBeUndefined();
    expect(stepIndex(0, 3, -1)).toBe(0);
    expect(stepIndex(2, 3, 1)).toBe(2);
    expect(stepIndex(1, 3, 1)).toBe(2);
  });

  it('walks the merge queue with J/K and opens the merge for the focused pair with M', async () => {
    const user = userEvent.setup();
    renderApp(<ReviewPage user={admin} />, { route: '/review' });
    const list = await screen.findByRole('list', { name: 'Merge candidates' });
    expect(screen.getByText(/Pair 1 of 3/)).toBeInTheDocument();
    await user.keyboard('j');
    expect(screen.getByText(/Pair 2 of 3/)).toBeInTheDocument();
    const second = within(list)
      .getAllByRole('listitem')
      .filter((li) => li.getAttribute('aria-label')?.startsWith('Candidate'))[1]!;
    expect(second).toHaveAttribute('aria-current', 'true');
    await user.keyboard('m');
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('Merge these two devices?');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await user.keyboard('q');
    expect(currentLocation()).toContain('queue=quarantine');
  });
});
