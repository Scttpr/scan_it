import { create } from '@bufbuild/protobuf';
import type { Transport } from '@connectrpc/connect';
import { createClient } from '@connectrpc/connect';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { DetailHost } from '@/components/DetailHost';
import type { ProcessRow } from '@/components/ProcessView';
import { sortRows } from '@/components/ProcessView';
import { ComponentStatusSchema } from '@/gen/scanit/v1/collector_pb';
import {
  CollectorSchema,
  ConversationSchema,
  DeviceSummarySchema,
  QueryService,
} from '@/gen/scanit/v1/query_pb';
import { aggregateGraph } from '@/graph/aggregate';
import { buildMapSvg } from '@/graph/exportImage';
import { computeLayout } from '@/graph/layout';
import { msToTs } from '@/lib/format';
import { blindZones, collectorHealth } from '@/lib/health';
import { buildAccessPaths } from '@/lib/remoteAccess';
import { AdminPage } from '@/pages/AdminPage';
import { ReviewPage as ReviewPageR5 } from '@/pages/ReviewPage';
import { processRows, UNKNOWN_PROGRAM } from '@/components/ProcessView';
import { strongestEvidence, toolText } from '@/lib/proto';
import { AdminService } from '@/gen/scanit/v1/query_pb';
import { CoveragePage } from '@/pages/CoveragePage';
import { MapPage } from '@/pages/MapPage';
import { RemoteAccessPage } from '@/pages/RemoteAccessPage';
import { currentLocation, mockBackend, renderApp, TEST_NOW } from '@/test/render';

// jsdom has no WebGL: Sigma reads WebGL2 constants when its module loads (the map page
// lazy-loads it). A stand-in lets the page mount; the canvas then reports WebGL as missing.
const g = globalThis as { WebGL2RenderingContext?: unknown };
g.WebGL2RenderingContext ??= new Proxy({}, { get: () => 0 });
const operator = { subject: 'operator', email: '', role: 'operator' as const };
const viewer = { subject: 'viewer', email: '', role: 'viewer' as const };
const admin = { subject: 'admin', email: '', role: 'admin' as const };

async function agentWorkstation(backend = mockBackend('operator')) {
  const q = createClient(QueryService, backend.transport);
  const d = (
    await q.listDevices({ siteId: 'site-lyon', filter: 'kind:workstation source:agent', pageSize: 1 })
  ).devices[0]!;
  return { backend, d };
}

describe('process-level view', () => {
  it('shows which program talks to what, with sightings instead of 0 B', async () => {
    const { backend, d } = await agentWorkstation();
    renderApp(<DetailHost />, { backend, route: `/devices?sel=d:${d.id}&tab=processes` });
    expect(
      await screen.findByRole('button', { name: /Processes and connections/, expanded: true }),
    ).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Connections per program' });
    const erp = within(table).getAllByText('erp-client.exe')[0]!.closest('tr')!;
    expect(erp).toHaveTextContent('erp-app-01');
    expect(erp).toHaveTextContent(/seen ×\d+/);
    expect(erp).not.toHaveTextContent('0 B');
    // Rows link to the peer device and to the conversation.
    expect(within(erp).getByRole('button', { name: 'erp-app-01' })).toBeInTheDocument();
    expect(within(erp).getByRole('button', { name: /Open conversation/ })).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'Processes' })).toHaveTextContent('erp-client.exe');
  });

  it('filters by program or peer', async () => {
    const user = userEvent.setup();
    const { backend, d } = await agentWorkstation();
    renderApp(<DetailHost />, { backend, route: `/devices?sel=d:${d.id}&tab=processes` });
    const table = await screen.findByRole('table', { name: 'Connections per program' });
    await user.type(screen.getByLabelText(/Filter programs, peers, protocols/), 'erp-client');
    await waitFor(() =>
      within(table)
        .getAllByRole('row')
        .slice(1)
        .forEach((r) => expect(r).toHaveTextContent('erp-client.exe')),
    );
  });

  it('never sorts agent sightings as the smallest volume', () => {
    const conv = (id: string, bytes: number, flows: number) =>
      create(ConversationSchema, {
        id,
        bytesOut: BigInt(bytes),
        flows: BigInt(flows),
        presenceOnly: bytes === 0,
        lastSeen: msToTs(TEST_NOW),
      });
    const row = (c: ReturnType<typeof conv>): ProcessRow => ({ process: 'p', c, out: true, peerName: c.id });
    const sorted = sortRows(
      [row(conv('seen', 0, 50)), row(conv('big', 9000, 1)), row(conv('small', 10, 1))],
      'volume',
    );
    expect(sorted.map((r) => r.c.id)).toEqual(['big', 'small', 'seen']);
  });

  it('tells viewers the processes are withheld', async () => {
    const { d } = await agentWorkstation(mockBackend('viewer'));
    renderApp(<DetailHost />, {
      backend: mockBackend('viewer'),
      route: `/devices?sel=d:${d.id}&tab=processes`,
    });
    expect(await screen.findByText('Hidden for your role')).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'Connections per program' })).toBeNull();
  });

  it('searches and exports the software inventory', async () => {
    const user = userEvent.setup();
    const { backend, d } = await agentWorkstation();
    renderApp(<DetailHost />, { backend, route: `/devices?sel=d:${d.id}&tab=software` });
    const table = await screen.findByRole('table', { name: 'Software' });
    const before = within(table).getAllByRole('row').length;
    await user.type(screen.getByLabelText(/Search vendor, product, version/), 'zoom');
    await waitFor(() => expect(within(table).getAllByRole('row').length).toBeLessThan(before));
    expect(table).toHaveTextContent('Zoom Workplace');
    expect(screen.getByRole('button', { name: /Export CSV/ })).toBeEnabled();
  });
});

describe('remote access', () => {
  it('lists every third-party path with entry point, reach, writes and account', async () => {
    const user = userEvent.setup();
    renderApp(<RemoteAccessPage user={operator} />, { backend: mockBackend('operator'), route: '/remote' });
    const list = await screen.findByRole('list', { name: 'Third-party access paths' });
    const siemens = within(list).getByRole('article', { name: /Siemens AG via ipsec/ });
    // Collapsed to one line: vendor → entry → hops → devices reached.
    expect(siemens).toHaveTextContent(/vpn-gw-01.*3 hops.*7 devices · 6 OT/);
    expect(within(siemens).queryByRole('region', { name: /entry points$/ })).toBeNull();
    await user.click(within(siemens).getByRole('button', { expanded: false }));
    expect(within(siemens).getByRole('region', { name: /entry points$/ })).toHaveTextContent('vpn-gw-01');
    const reach = within(siemens).getByRole('region', { name: /reaches$/ });
    expect(reach).toHaveTextContent('jump-vendor-01');
    expect(reach).toHaveTextContent('plc-c1-01');
    expect(reach).toHaveTextContent('ot-cell-1');
    expect(siemens).toHaveTextContent('Writes to OT devices observed');
    expect(siemens).toHaveTextContent('siemens-rs-042');
    // Writes first: the first line is a path with writes.
    expect(within(list).getAllByRole('article')[0]).toHaveTextContent('writes observed');
    const map = within(siemens).getByRole('link', { name: /Show path on map/ });
    expect(map.getAttribute('href')).toContain('lens=vendors');
    expect(map.getAttribute('href')).toContain('path=');
    expect(screen.getByText('Paths with OT writes').nextElementSibling?.textContent).not.toBe('0');
    // A vendor landing directly on an OT device (TeamViewer on an HMI) reaches OT too.
    const tv = within(list).getByRole('article', { name: /TeamViewer/ });
    expect(tv).toHaveTextContent(/hmi-c1-1\s*OT.*0 devices/);
    // The tiles count entry points, as the "By device reached" view lists them.
    const tile = (label: string) => Number(screen.getByText(label).nextElementSibling?.textContent);
    const all = tile('Internal devices reached');
    expect(tile('OT devices reached')).toBeLessThanOrEqual(all);
    await user.click(screen.getByRole('radio', { name: /By device reached/ }));
    const table = screen.getByRole('table', { name: 'Devices reachable by third parties' });
    expect(within(table).getAllByRole('row')).toHaveLength(all + 1); // and the header
  });

  it('refuses an unknown zone like the server filters do, and still takes zone kinds', async () => {
    const { unmount } = renderApp(<RemoteAccessPage user={operator} />, {
      backend: mockBackend('operator'),
      route: '/remote?q=zone:nope',
    });
    expect(await screen.findByText('The filter is not valid', {}, { timeout: 8000 })).toBeVisible();
    expect(screen.getByRole('alert')).toHaveTextContent(/unknown zone "nope" \(zones: .*or a kind: it, ot/);
    expect(screen.queryByRole('list', { name: 'Third-party access paths' })).toBeNull();
    unmount();
    renderApp(<RemoteAccessPage user={operator} />, {
      backend: mockBackend('operator'),
      route: '/remote?q=zone:ot',
    });
    expect(await screen.findByRole('list', { name: 'Third-party access paths' })).toBeVisible();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('filters paths with the shared filter bar and answers "who can reach this device?"', async () => {
    const user = userEvent.setup();
    renderApp(<RemoteAccessPage user={operator} />, {
      backend: mockBackend('operator'),
      route: '/remote?q=vendor:acme',
    });
    const list = await screen.findByRole('list', { name: 'Third-party access paths' });
    expect(within(list).getAllByRole('article')).toHaveLength(1);
    // A single match opens on its own.
    expect(within(list).getByRole('region', { name: /entry points$/ })).toHaveTextContent('lte-router-acme');
    await user.click(screen.getByRole('radio', { name: /By device reached/ }));
    expect(currentLocation()).toContain('view=device');
    const table = screen.getByRole('table', { name: 'Devices reachable by third parties' });
    const plc = within(table).getByRole('row', { name: 'Device plc-c2-01' });
    expect(plc).toHaveTextContent('Acme Automation Services');
    expect(plc).toHaveTextContent('writes observed');
    const map = within(plc).getByRole('link', { name: /Who reaches it on the map/ });
    expect(map.getAttribute('href')).toMatch(/lens=vendors.*focus=.*dir=in/);
  });

  it('withholds the account from viewers and says who can see it', async () => {
    const user = userEvent.setup();
    renderApp(<RemoteAccessPage user={viewer} />, { backend: mockBackend('viewer'), route: '/remote' });
    const list = await screen.findByRole('list', { name: 'Third-party access paths' });
    const siemens = within(list).getByRole('article', { name: /Siemens AG via ipsec/ });
    await user.click(within(siemens).getByRole('button', { expanded: false }));
    expect(siemens).not.toHaveTextContent('siemens-rs-042');
    expect(siemens).toHaveTextContent('shown to operators and admins');
  });

  it('draws a session timeline', async () => {
    const user = userEvent.setup();
    renderApp(<RemoteAccessPage user={operator} />, { backend: mockBackend('operator'), route: '/remote' });
    const list = await screen.findByRole('list', { name: 'Third-party access paths' });
    const siemens = within(list).getByRole('article', { name: /Siemens AG via ipsec/ });
    await user.click(within(siemens).getByRole('button', { expanded: false }));
    await user.click(within(siemens).getByRole('button', { name: /Sessions/ }));
    const tl = await within(siemens).findByRole('region', { name: /session timeline$/ });
    await waitFor(() => expect(within(tl).getAllByRole('img').length).toBeGreaterThan(2));
    await waitFor(() =>
      expect(
        within(tl)
          .getAllByRole('img')
          .some((i) => /active in [1-9]/.test(i.getAttribute('aria-label') ?? '')),
      ).toBe(true),
    );
  });

  it('builds paths from conversations, following internal hops', () => {
    const c = (id: string, src: string, dst: { d?: string; x?: string }, extra: object = {}) =>
      create(ConversationSchema, {
        id,
        srcDeviceId: src,
        dstDeviceId: dst.d ?? '',
        dstExternalId: dst.x ?? '',
        flowClass: 3,
        ...extra,
      });
    const paths = buildAccessPaths(
      [
        c('1', 'vpn', { x: 'e1' }, { remoteAccessTool: 'ipsec', inbound: true }),
        c('2', 'vpn', { d: 'jump' }),
        c('3', 'jump', { d: 'plc' }, { writesObserved: true }),
        c('4', 'hmi', { d: 'plc2' }, { remoteAccessTool: 'teamviewer' }),
      ],
      new Map(),
      new Map([['e1', create(ConversationSchema, {}) as never]]),
      new Map(),
    );
    const main = paths.find((p) => !p.unattributed)!;
    expect(main.entries.map((e) => e.id)).toEqual(['vpn']);
    expect(main.reached.map((r) => [r.id, r.hops, r.written])).toEqual([
      ['jump', 1, false],
      ['plc', 2, true],
    ]);
    expect(main.writes && main.inbound).toBe(true);
    expect(paths.find((p) => p.unattributed)?.reached.map((r) => r.id)).toEqual(['plc2']);
  });

  it('joins hops from a VPN-assigned address to the vendor path with the same account', () => {
    const c = (id: string, src: string, dst: { d?: string; x?: string }, extra: object = {}) =>
      create(ConversationSchema, {
        id,
        srcDeviceId: src,
        dstDeviceId: dst.d ?? '',
        dstExternalId: dst.x ?? '',
        flowClass: 3,
        ...extra,
      });
    const ra = { remoteAccessTool: 'ipsec', remoteAccessAccount: 'vendor-ops' };
    const paths = buildAccessPaths(
      [
        c('1', 'vpn', { x: 'e1' }, ra),
        // as a viewer gets it: no account, the server's tie to the vendor endpoint
        c('2', '10.99.0.10', { d: 'eng' }, { remoteAccessTool: 'ipsec', remoteAccessViaExternalId: 'e1' }),
        c('3', 'hmi', { d: 'plc' }, { remoteAccessTool: 'teamviewer' }),
      ],
      new Map(),
      new Map(),
      new Map(),
    );
    const vendor = paths.find((p) => !p.unattributed)!;
    expect(vendor.linkedByAccount).toBe(true);
    expect(vendor.entries.map((e) => e.id)).toEqual(['vpn', '10.99.0.10']);
    expect(vendor.reached.map((r) => r.id)).toEqual(['eng']);
    // Without a shared account nothing is joined.
    expect(paths.filter((p) => p.unattributed)).toHaveLength(1);
  });

  it('offers tool: and account: in the filter vocabulary', async () => {
    const { FILTER_KEYS } = await import('@/lib/filter/keys');
    expect(FILTER_KEYS.map((k) => k.key)).toEqual(
      expect.arrayContaining(['tool', 'account', 'process', 'software']),
    );
  });
});

describe('collector health', () => {
  const now = TEST_NOW;
  const col = (o: Record<string, unknown> = {}) =>
    create(CollectorSchema, {
      id: 'c',
      zoneId: 'z',
      lastSeen: msToTs(now - 60_000),
      certificateExpires: msToTs(now + 100 * 86_400_000),
      ...(o as object),
    });

  it('judges staleness, unhealthy components and certificate expiry', () => {
    expect(collectorHealth(col(), now).state).toBe('healthy');
    expect(collectorHealth(col({ lastSeen: msToTs(now - 3_600_000) }), now).state).toBe('stale');
    const sick = collectorHealth(
      col({
        components: [create(ComponentStatusSchema, { name: 'sensor', healthy: false, detail: 'eth1 down' })],
      }),
      now,
    );
    expect(sick.state).toBe('degraded');
    expect(sick.reasons).toContain('sensor: eth1 down');
    const cert = collectorHealth(col({ certificateExpires: msToTs(now + 5 * 86_400_000) }), now);
    expect(cert.certWarning).toBe(true);
    expect(blindZones([{ id: 'z' }, { id: 'y' }] as never, [col()], now).map((z) => z.id)).toEqual(['y']);
  });

  it('shows the fleet, components, certificates and blind spots in Admin', async () => {
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=collectors' });
    const fleet = await screen.findByRole('region', { name: 'Fleet health' });
    expect(fleet).toHaveTextContent(/Healthy collectors\s*5\s*of 6 active/);
    expect(fleet).toHaveTextContent(/blind spots?:.*dmz.*guest-wifi|guest-wifi.*dmz/);
    expect(fleet).toHaveTextContent('ot-cell-2');
    expect(fleet).toHaveTextContent('sensor-cell1-pi');
    const cell2 = screen.getByRole('row', { name: 'Collector sensor-cell2-pi' });
    expect(cell2).toHaveTextContent('Not reporting');
    expect(cell2).toHaveTextContent('eth1: link down');
    expect(cell2).toHaveTextContent('51,002 observations');
    // A component without a start time (optional on the wire) does not read "since —".
    const agents = screen.getByRole('row', { name: 'Collector agents-office' });
    expect(agents).toHaveTextContent('41 hosts reporting · 88,210 observations');
    expect(agents).not.toHaveTextContent('since');
  });

  it('explains the visited-domains privacy switch in the zone policy', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin' });
    await user.click(await screen.findByRole('button', { name: 'Edit zone office' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('switch', { name: 'Collect visited domains' })).not.toBeChecked();
    expect(dialog).toHaveTextContent('which sites and services people use');
  });
});

describe('coverage and blind spots', () => {
  it('reports per zone what feeds it and how weak it is, and what it cannot know', async () => {
    renderApp(<CoveragePage />, { route: '/coverage' });
    const table = await screen.findByRole('table', { name: 'Coverage per zone' }, { timeout: 8000 });
    const guest = within(table).getByRole('row', { name: 'Zone guest-wifi' });
    expect(guest).toHaveTextContent('nothing — blind spot');
    expect(guest).toHaveTextContent('22'); // seen from outside
    const office = within(table).getByRole('row', { name: 'Zone office' });
    expect(office).toHaveTextContent('Agent');
    expect(office).toHaveTextContent('col-office');
    expect(screen.getByRole('status')).toHaveTextContent(/blind spots?/);
    // Blind spots are not dead ends: each zone links to the map, its devices, its flows and,
    // for admins, to enrolling a collector there.
    const map = within(guest).getByRole('link', { name: 'Show guest-wifi on the map' });
    expect(map.getAttribute('href')).toMatch(/^\/map\?.*sel=z%3Azone-guest/);
    expect(within(guest).getByRole('link', { name: 'Devices in guest-wifi' }).getAttribute('href')).toContain(
      'q=zone%3Aguest-wifi',
    );
    expect(within(guest).getByRole('link', { name: /^Flows of guest-wifi/ })).toBeInTheDocument();
    expect(
      (await within(guest).findByRole('link', { name: 'Enrol a collector in guest-wifi' })).getAttribute(
        'href',
      ),
    ).toContain('tab=enrolment&zone=zone-guest');
    expect(within(office).queryByRole('link', { name: /Enrol a collector/ })).toBeNull();
    expect(screen.getByRole('status')).toHaveTextContent(/zones unmonitored/);
    expect(screen.getByRole('region', { name: 'What this page cannot tell' })).toHaveTextContent(
      'not aggregated per zone by the API',
    );
  });
});

describe('zone expansion feedback', () => {
  it('announces the zones loading while a throttled GetGraph answers, and stops after', async () => {
    const user = userEvent.setup();
    const backend = mockBackend('admin');
    // Throttle GetGraph to make the loading state observable.
    const slow: Transport = {
      unary: async (method, ...rest) => {
        if (method.name === 'GetGraph') await new Promise((r) => setTimeout(r, 900));
        return backend.transport.unary(method, ...rest);
      },
      stream: (...a) => backend.transport.stream(...a),
    };
    renderApp(<MapPage />, { backend: { ...backend, transport: slow }, route: '/map?site=site-lyon' });
    const ot = await screen.findByRole('radio', { name: 'OT (Purdue)' });
    await waitFor(() => expect(ot).not.toHaveAttribute('aria-disabled'));
    await user.click(ot);
    const status = await screen.findByText(/Loading 3 zones…/);
    expect(status.closest('[role=status]')).not.toBeNull();
    expect(currentLocation()).toContain('lens=ot');
    await waitFor(() => expect(screen.queryByText(/Loading .*zones?…/)).toBeNull(), { timeout: 5000 });
  });
});

describe('map export', () => {
  it('escapes labels from the API in the SVG', () => {
    const res = {
      zones: [],
      devices: [
        create(DeviceSummarySchema, { id: 'd1', displayName: '<script>alert(1)</script>&"', kind: 1 }),
      ],
      externals: [],
      links: [],
      conversations: [],
      truncated: false,
    };
    const model = aggregateGraph(res as never);
    const layout = computeLayout(model);
    const svg = buildMapSvg({ model, layout, positions: layout.positions, showRegions: true });
    const text = new XMLSerializer().serializeToString(svg);
    expect(text).not.toContain('<script>');
    expect(text).toContain('&lt;script&gt;');
  });
});

describe('round 5 contract', () => {
  it('shows a conflicting-authority pair together, marks the suggestion, and resolves both in one step', async () => {
    const user = userEvent.setup();
    const backend = mockBackend('operator');
    renderApp(<ReviewPageR5 user={operator} />, { backend, route: '/review?queue=quarantine' });
    const pair = await screen.findByRole('article', { name: /Conflicting authority over 10.100.0.77/ });
    const sup = within(pair).getByRole('region', { name: 'Claim by sensor-ot-sup' });
    const srv = within(pair).getByRole('region', { name: 'Claim by col-servers' });
    expect(sup).toHaveTextContent('Suggested');
    expect(sup).toHaveTextContent('not applied');
    expect(srv).not.toHaveTextContent('Suggested');
    await user.click(within(sup).getByRole('button', { name: /Apply this claim/ }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('competing claim is discarded');
    await user.click(within(dialog).getByRole('button', { name: 'Apply and discard the other' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await waitFor(() => expect(screen.queryByRole('article', { name: /Conflicting authority/ })).toBeNull());
    const admin = createClient(AdminService, backend.transport);
    const left = await admin.listQuarantinedSightings({ siteId: 'site-lyon' });
    expect(left.sightings.some((s) => s.conflictGroup === 'cg-1')).toBe(false);
  });

  it('builds the process view from Conversation.src_processes / dst_processes', () => {
    const conv = (id: string, src: string, dst: string, sp: string[], dp: string[]) =>
      create(ConversationSchema, {
        id,
        srcDeviceId: src,
        dstDeviceId: dst,
        srcProcesses: sp,
        dstProcesses: dp,
      });
    const rows = processRows(
      'me',
      [
        conv('1', 'me', 'db', ['java'], ['postgres']),
        conv('2', 'ws', 'me', [], ['nginx']),
        conv('3', 'me', 'x', [], []),
      ],
      new Map(),
      new Map(),
    );
    expect(rows.map((r) => [r.process, r.out, r.peerName])).toEqual([
      ['java', true, 'db'],
      ['nginx', false, 'ws'],
      [UNKNOWN_PROGRAM, true, 'x'],
    ]);
  });

  it('marks a remote-access tool that is only hinted with "?" and explains it', () => {
    expect(toolText('teamviewer', 1)).toBe('teamviewer');
    expect(toolText('teamviewer', 2)).toBe('teamviewer');
    expect(toolText('teamviewer', 3)).toBe('teamviewer?');
    expect(toolText('teamviewer', 4)).toBe('teamviewer?');
    expect(strongestEvidence([4, 3, 0])).toBe(3);
  });

  it('shows "seen ×N" only for presence-only conversations', async () => {
    const { render: r } = await import('@testing-library/react');
    const { ConversationVolume } = await import('@/components/bits');
    r(
      <div>
        <ConversationVolume
          c={{ bytesIn: 0n, bytesOut: 0n, sampled: false, flows: 7n, presenceOnly: true }}
        />
        <ConversationVolume
          c={{ bytesIn: 0n, bytesOut: 0n, sampled: false, flows: 7n, presenceOnly: false }}
        />
      </div>,
    );
    expect(screen.getByText(/seen ×7/)).toBeInTheDocument();
    expect(screen.getByText('0 B')).toBeInTheDocument();
  });

  it('offers the access-accounts privacy switch in the zone policy', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin' });
    await user.click(await screen.findByRole('button', { name: 'Edit zone office' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('switch', { name: 'Collect remote-access accounts' })).not.toBeChecked();
  });

  it('hides the programs of a workstation conversation from viewers in the list', async () => {
    const q = createClient(QueryService, mockBackend('viewer').transport);
    const page = await q.listConversations({
      siteId: 'site-lyon',
      filter: 'kind:workstation process:msedge.exe',
      pageSize: 50,
    });
    expect(page.conversations.every((c) => c.srcProcesses.length === 0 && c.dstProcesses.length === 0)).toBe(
      true,
    );
  });
});

describe('hostile strings from scanned devices', () => {
  it('renders markup, javascript: and very long names as text only', async () => {
    const { HOSTILE_NAMES } = await import('@/mock/dataset');
    const backend = mockBackend('admin');
    const q = createClient(QueryService, backend.transport);
    const hits = (await q.search({ siteId: 'site-stress', query: 'onerror', limit: 5 })).hits;
    const dev = hits.find((h) => h.target.case === 'device')!.target.value as { id: string };
    const { container } = renderApp(<DetailHost />, {
      backend,
      route: `/devices?site=site-stress&sel=d:${dev.id}`,
    });
    expect(await screen.findByRole('heading', { name: HOSTILE_NAMES.markup })).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
    expect(document.querySelector('img[src="x"]')).toBeNull();
    // No API string ever becomes a link target.
    for (const a of document.querySelectorAll('a'))
      expect(a.getAttribute('href') ?? '').not.toMatch(/^javascript:/i);

    const js = hits.length; // the palette searches the same RPC
    expect(js).toBeGreaterThan(0);
    const all = await q.listDevices({ siteId: 'site-stress', filter: 'zone:it-01', pageSize: 200 });
    expect(all.devices.some((d) => d.displayName === HOSTILE_NAMES.script)).toBe(true);
    expect(all.devices.some((d) => d.displayName.length === 4000)).toBe(true);
  });

  it('keeps hostile names inert in CSV and in the SVG export', async () => {
    const { HOSTILE_NAMES } = await import('@/mock/dataset');
    const { escapeCsvCell } = await import('@/lib/csv');
    expect(escapeCsvCell('=HYPERLINK("http://x")')).toBe(`"'=HYPERLINK(""http://x"")"`);
    expect(escapeCsvCell(HOSTILE_NAMES.markup)).toBe(HOSTILE_NAMES.markup);
    const res = {
      zones: [],
      devices: [HOSTILE_NAMES.markup, HOSTILE_NAMES.script, HOSTILE_NAMES.long].map((n, i) =>
        create(DeviceSummarySchema, { id: `h${i}`, displayName: n, kind: 8 }),
      ),
      externals: [],
      links: [],
      conversations: [],
      truncated: false,
    };
    const model = aggregateGraph(res as never);
    const layout = computeLayout(model);
    const text = new XMLSerializer().serializeToString(
      buildMapSvg({ model, layout, positions: layout.positions, showRegions: true }),
    );
    expect(text).not.toMatch(/<img/);
    expect(text).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(text).not.toMatch(/href="javascript/);
  });
});

describe('role change in the same tab', () => {
  it('drops admin data and history when an admin signs out and a viewer signs in', async () => {
    const user = userEvent.setup();
    const { App } = await import('@/App');
    const { render } = await import('@testing-library/react');
    const backend = mockBackend('admin');
    const { d } = await agentWorkstation(backend);
    window.history.pushState({}, '', `/devices?sel=d:${d.id}&tab=processes`);
    render(<App backend={backend} />);
    // As admin: the processes of the workstation are visible.
    await waitFor(() => expect(document.body.textContent).toContain('Processes and connections'), {
      timeout: 8000,
    }).catch(() => {
      throw new Error(document.body.textContent?.slice(0, 600));
    });
    expect(await screen.findByRole('table', { name: 'Processes' }, { timeout: 8000 })).toBeInTheDocument();
    window.localStorage.setItem('scanit.queryHistory.admin', JSON.stringify(['account:vendor-ops']));
    await user.click(screen.getByRole('button', { name: 'Account: admin' }));
    await user.click(await screen.findByRole('menuitem', { name: /Sign out/ }));
    await screen.findByLabelText('Username');
    // A deliberate sign-out keeps no return path: the next user starts from home.
    expect(window.location.pathname + window.location.search).toBe('/');
    expect(screen.getByRole('status')).toHaveTextContent(/^You are signed out\.$/);
    // The viewer then follows a link to the same device.
    window.history.pushState({}, '', `/devices?sel=d:${d.id}&tab=processes`);
    await user.type(await screen.findByLabelText('Username'), 'viewer');
    await user.type(screen.getByLabelText('Password'), 'demo');
    await user.click(screen.getByRole('button', { name: /Sign in/ }));
    // Same URL, now as viewer: nothing cached from the admin session is shown.
    expect(await screen.findByText('Hidden for your role', {}, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'Processes' })).toBeNull();
    expect(window.localStorage.getItem('scanit.queryHistory.admin')).toBeNull();
  }, 30000);
});

describe('help and coverage on large sites', () => {
  it('documents every filter key the server supports, with role limits', async () => {
    const { HelpPage } = await import('@/pages/HelpPage');
    renderApp(<HelpPage />, { backend: mockBackend('viewer') });
    const table = await screen.findByRole('table', { name: 'Filter keys' });
    // The server's key list (internal/filter): device and flow keys.
    const server = [
      'zone',
      'kind',
      'vendor',
      'model',
      'os',
      'ip',
      'mac',
      'name',
      'source',
      'provisional',
      'seen',
      'software',
      'speaks',
      'proto',
      'port',
      'class',
      'external',
      'country',
      'asn',
      'domain',
      'device',
      'endpoint',
      'process',
      'tool',
      'account',
    ];
    for (const k of server) expect(within(table).getAllByText(`${k}:`)[0]).toBeInTheDocument();
    for (const k of ['domain', 'tool', 'account'])
      await waitFor(() =>
        expect(within(table).getAllByText(`${k}:`)[0]!.closest('tr')).toHaveTextContent(
          'not available to viewers',
        ),
      );
    expect(screen.getByText('seen ×12')).toBeInTheDocument();
  });

  it('hides operator-only keys from viewers in autocomplete', async () => {
    const { complete } = await import('@/lib/filter/autocomplete');
    const labels = (role: string) => complete('', 0, {}, role)!.items.map((i) => i.label);
    expect(complete('acc', 3, {}, 'viewer')).toBeNull();
    expect(complete('acc', 3, {}, 'operator')!.items.map((i) => i.label)).toEqual(['account:']);
    expect(labels('viewer')).not.toContain('domain:');
  });

  it('counts on the server instead of reading every device on a large site', async () => {
    renderApp(<CoveragePage />, { route: '/coverage?site=site-20k' });
    const table = await screen.findByRole('table', { name: 'Coverage per zone' }, { timeout: 15000 });
    expect(within(table).getAllByText('not computed').length).toBeGreaterThan(10);
    expect(screen.getByRole('region', { name: 'What this page cannot tell' })).toHaveTextContent(
      'at or above the 20,000 this page reads in the browser',
    );
  }, 30000);
});

describe('F-45: nothing from one user survives into the next', () => {
  it('after an expired operator session, a viewer sees no account in the DOM or the cache', async () => {
    const user = userEvent.setup();
    const { App } = await import('@/App');
    const { createQueryClient } = await import('@/api/queries');
    const { render } = await import('@testing-library/react');
    const backend = mockBackend('operator');
    const client = createQueryClient();
    const cacheText = () =>
      JSON.stringify(
        client
          .getQueryCache()
          .getAll()
          .map((q) => q.state.data),
        (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v),
      );
    // One path matches the filter, so it opens with its detail (account included).
    window.history.pushState({}, '', '/remote?site=site-lyon&q=vendor:siemens');
    window.localStorage.setItem('scanit.queryHistory.operator', JSON.stringify(['account:siemens-rs-042']));
    render(<App backend={backend} client={client} />);
    const list = await screen.findByRole('list', { name: 'Third-party access paths' }, { timeout: 10000 });
    expect(list).toHaveTextContent('siemens-rs-042');
    expect(cacheText()).toContain('siemens-rs-042');

    // The session expires on the server; the next call answers 401.
    await backend.auth.logout();
    await user.click(within(list).getAllByRole('button', { name: /Sessions/ })[0]!);
    await screen.findByLabelText('Username', {}, { timeout: 8000 });
    expect(cacheText()).not.toContain('siemens-rs-042');

    // A viewer signs in on the same tab and lands on the same page.
    await user.type(screen.getByLabelText('Username'), 'viewer');
    await user.type(screen.getByLabelText('Password'), 'demo');
    await user.click(screen.getByRole('button', { name: /Sign in/ }));
    await screen.findByRole('list', { name: 'Third-party access paths' }, { timeout: 10000 });
    await screen.findAllByText('shown to operators and admins');
    expect(document.body.textContent).not.toContain('siemens-rs-042');
    expect(cacheText()).not.toContain('siemens-rs-042');
    // The operator's history is not offered to the viewer.
    await user.click(screen.getAllByRole('link', { name: 'Map' })[0]!);
    await user.click(
      await screen.findByRole('button', { name: 'Views: saved and recent filters' }, { timeout: 8000 }),
    );
    expect(document.body.textContent).not.toContain('account:siemens-rs-042');
  }, 45000);
});

describe('unplaced devices and enrolment modes', () => {
  it('badges a device with disputed zone as unplaced and links operators to the review entry', async () => {
    renderApp(<DetailHost />, { backend: mockBackend('operator'), route: '/devices?sel=d:dev-unplaced-1' });
    const link = await screen.findByRole('link', { name: /Unplaced: zone pending review/ });
    expect(link.getAttribute('href')).toContain('queue=quarantine');
  });

  it('shows the badge without a link to viewers', async () => {
    renderApp(<DetailHost />, { backend: mockBackend('viewer'), route: '/devices?sel=d:dev-unplaced-1' });
    expect(await screen.findByText('Unplaced: zone pending review')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Unplaced/ })).toBeNull();
  });

  it('requires at least one mode for an enrolment token and shows the server error', async () => {
    const user = userEvent.setup();
    renderApp(<AdminPage user={admin} />, { route: '/admin?tab=enrolment' });
    const create = await screen.findByRole('button', { name: /Create enrolment token/ });
    for (const box of screen
      .getByRole('group', { name: 'Allowed modes' })
      .querySelectorAll('input[type=checkbox]'))
      if ((box as HTMLInputElement).checked) await user.click(box);
    expect(create).toBeDisabled();
    expect(screen.getByRole('alert')).toHaveTextContent('Choose at least one mode');
    const admin2 = createClient(
      (await import('@/gen/scanit/v1/query_pb')).AdminService,
      mockBackend('admin').transport,
    );
    await expect(
      admin2.createEnrolmentToken({ siteId: 'site-lyon', zoneId: 'zone-office', modes: [] }),
    ).rejects.toThrow(/valid: netgear, flow, scan, sensor, agent, import/);
  });
});
