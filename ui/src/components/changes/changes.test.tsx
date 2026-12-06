import type { MessageInitShape } from '@bufbuild/protobuf';
import { create } from '@bufbuild/protobuf';
import { createClient } from '@connectrpc/connect';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import type { Backend } from '@/api/backend';
import type { Change } from '@/gen/scanit/v1/changes_pb';
import { ChangeSchema, ChangeService, ChangeSeverity } from '@/gen/scanit/v1/changes_pb';
import { DeviceKind, FlowClass } from '@/gen/scanit/v1/model_pb';
import {
  ConversationSchema,
  DeviceSummarySchema,
  ExternalEndpointSchema,
  ZoneSchema,
} from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import { ChangesPage } from '@/pages/ChangesPage';
import { currentLocation, mockBackend, renderApp } from '@/test/render';

import {
  autoMarkThrough,
  badgeCounts,
  changeLinks,
  changeServerFilter,
  changeSentence,
  compareIds,
  dayLabel,
  groupByDay,
  readChangeFilter,
  toggleKind,
  writeChangeFilter,
} from './feed';
import { SEEN_DWELL_MS } from './useAutoMarkSeen';

const NOW = new Date(2026, 11, 5, 15, 0, 0).getTime();
const H = 3600_000;

const zone = create(ZoneSchema, { id: 'z-sup', name: 'ot-supervision' });
const ctx = { zoneById: new Map([[zone.id, zone]]) };
const laptop = create(DeviceSummarySchema, {
  id: 'd-1',
  displayName: 'eng-laptop-07',
  kind: DeviceKind.ENGINEERING_STATION,
  zoneId: zone.id,
});
const plc = create(DeviceSummarySchema, {
  id: 'd-2',
  displayName: 'plc-c1-02',
  kind: DeviceKind.PLC,
  zoneId: zone.id,
});

const ch = (p: MessageInitShape<typeof ChangeSchema> & { id: string }, recorded = NOW): Change =>
  create(ChangeSchema, {
    kind: 'device.appeared',
    severity: ChangeSeverity.INFO,
    recordedAt: msToTs(recorded),
    occurredAt: msToTs(recorded),
    ...p,
  });

describe('change sentences', () => {
  it('says what appeared, with the device kind and zone', () => {
    const s = changeSentence(ch({ id: '1', device: laptop, zoneId: zone.id }), ctx);
    expect(s.text).toBe('New device eng-laptop-07 (engineering station) in ot-supervision');
    expect(s.parts.find((p) => p.t === 'device')).toMatchObject({ id: 'd-1', text: 'eng-laptop-07' });
  });

  it('names both ends of a conversation, its protocol and writes', () => {
    const conv = create(ConversationSchema, {
      srcDeviceId: laptop.id,
      dstDeviceId: plc.id,
      appProto: 's7comm',
      appProtoDecoded: true,
      writesObserved: true,
    });
    const s = changeSentence(
      ch({ id: '2', kind: 'conversation.appeared', device: laptop, peerDevice: plc, conversation: conv }),
      ctx,
    );
    expect(s.text).toBe('New conversation eng-laptop-07 → plc-c1-02 over s7comm, with writes');
    // A protocol guessed from the port keeps the "?" convention.
    const guessed = changeSentence(
      ch({
        id: '3',
        kind: 'conversation.appeared',
        device: laptop,
        peerDevice: plc,
        conversation: create(ConversationSchema, { appProto: 'modbus', appProtoDecoded: false }),
      }),
      ctx,
    );
    expect(guessed.text).toContain('over modbus?');
  });

  it('third-party paths, external peers (domain withheld), identity, digests, unknown kinds', () => {
    const relay = create(ExternalEndpointSchema, {
      id: 'x-1',
      domain: 'relay.example',
      asOrg: 'Vendor',
      country: 'DE',
    });
    expect(
      changeSentence(
        ch({
          id: '4',
          kind: 'conversation.appeared',
          device: laptop,
          external: relay,
          flowClass: FlowClass.THIRD_PARTY,
        }),
        ctx,
      ).text,
    ).toBe('New third-party path eng-laptop-07 → relay.example');
    const hidden = create(ExternalEndpointSchema, { id: 'x-2', ip: '203.0.113.9', domainRedacted: true });
    expect(
      changeSentence(ch({ id: '5', kind: 'external.appeared', external: hidden, device: laptop }), ctx).text,
    ).toBe('New external peer 203.0.113.9, first reached from eng-laptop-07');
    expect(
      changeSentence(ch({ id: '6', kind: 'identity.merged', device: plc, oldValue: 'plc-old (nmap)' }), ctx)
        .text,
    ).toBe('Record “plc-old (nmap)” was merged into plc-c1-02');
    expect(
      changeSentence(ch({ id: '6b', kind: 'identity.merged', device: plc, oldValue: 'plc-c1-02' }), ctx).text,
    ).toBe('A duplicate record of plc-c1-02 was merged into it');
    expect(
      changeSentence(
        ch({
          id: '7',
          kind: 'identity.moved',
          device: plc,
          peerDevice: laptop,
          field: 'ip',
          newValue: '10.0.0.5',
        }),
        ctx,
      ).text,
    ).toBe('IP address 10.0.0.5 moved to plc-c1-02 from eng-laptop-07');
    expect(
      changeSentence(
        ch({ id: '8', kind: 'digest', digestCount: 37, zoneId: zone.id, flowClass: FlowClass.INTERNET }),
        ctx,
      ).text,
    ).toBe('37 routine new internet conversations from ot-supervision');
    expect(changeSentence(ch({ id: '9', kind: 'device.gone', device: plc }), ctx).text).toBe(
      'device.gone · plc-c1-02',
    );
    expect(changeSentence(ch({ id: '10', kind: 'device.appeared' }), ctx).text).toBe(
      'New device a deleted device',
    );
  });

  it('links to the map with the device selected and the New lens', () => {
    const l = changeLinks(ch({ id: '1', device: laptop }), ctx);
    expect(l.map).toBe('/map?lens=new&sel=d%3Ad-1');
    expect(l.sel).toBe('d:d-1');
    expect(l.flows).toBe('/flows?q=device%3Ad-1');
  });
});

describe('grouping and ids', () => {
  it('groups consecutive changes by local day of recording, newest first', () => {
    const rows = [
      ch({ id: '5' }, NOW - H),
      ch({ id: '4' }, NOW - 2 * H),
      ch({ id: '3' }, NOW - 24 * H),
      ch({ id: '2' }, NOW - 3 * 24 * H),
      ch({ id: '1' }, NOW - 40 * 24 * H),
    ];
    const g = groupByDay(rows, NOW);
    expect(g.map((x) => [x.label, x.changes.map((c) => c.id)])).toEqual([
      ['Today', ['5', '4']],
      ['Yesterday', ['3']],
      [`Wednesday 2 December`, ['2']],
      ['26 October', ['1']],
    ]);
    expect(dayLabel(new Date(2025, 0, 3).getTime(), NOW)).toBe('3 January 2025');
  });

  it('compares decimal ids numerically', () => {
    expect(compareIds('10', '9')).toBe(1);
    expect(compareIds('1000000000000000001', '1000000000000000000')).toBe(1);
    expect(compareIds('42', '42')).toBe(0);
    expect(compareIds('7', '0')).toBe(1);
  });

  it('badges count critical, warning and notice; info stays out', () => {
    const counts = { unseen: 20, unseenCritical: 2, unseenWarning: 3, unseenNotice: 1 } as Parameters<
      typeof badgeCounts
    >[0];
    expect(badgeCounts(counts)).toEqual({ critical: 2, warning: 3, notice: 1, total: 6 });
  });
});

describe('when the feed counts as seen', () => {
  const base = { topId: '120', seenThrough: '100', atTop: true, visible: true, filtered: false };
  it('marks through the newest row when the whole feed is in view', () => {
    expect(autoMarkThrough(base)).toBe('120');
  });
  it('never with a filter, scrolled away, hidden tab, or nothing newer than the cursor', () => {
    expect(autoMarkThrough({ ...base, filtered: true })).toBeNull();
    expect(autoMarkThrough({ ...base, atTop: false })).toBeNull();
    expect(autoMarkThrough({ ...base, visible: false })).toBeNull();
    expect(autoMarkThrough({ ...base, seenThrough: '120' })).toBeNull();
    expect(autoMarkThrough({ ...base, topId: undefined })).toBeNull();
  });
});

describe('the Changes page filter', () => {
  it('round-trips severity, kinds (repeated = either), zone and device', () => {
    const f = readChangeFilter(
      'severity:warning kind:device.appeared kind:identity zone:"ot cell" device:d-1',
    );
    expect(f).toEqual({
      severity: 'warning',
      kinds: ['device.appeared', 'identity'],
      zone: 'ot cell',
      device: 'd-1',
    });
    expect(writeChangeFilter(f)).toBe(
      'severity:warning kind:device.appeared kind:identity zone:"ot cell" device:d-1',
    );
    expect(toggleKind(f, 'identity').kinds).toEqual(['device.appeared']);
    expect(toggleKind(f, 'digest').kinds).toEqual(['device.appeared', 'identity', 'digest']);
  });

  it('sends what the chips cannot say as typed, for the server to apply or refuse', () => {
    expect(changeServerFilter('kind:device zone:ot severity:warning')).toBe(
      'severity:warning kind:device zone:ot',
    );
    for (const q of [
      'NOT kind:plc',
      'zone:cell-a OR zone:cell-b',
      '(((',
      '-kind:device',
      'zone:a,b',
      'zone:a zone:b',
      'field:zone',
      'severity:loud',
    ])
      expect(changeServerFilter(q)).toBe(q);
  });
});

function counting(backend: Backend) {
  return createClient(ChangeService, backend.transport);
}

describe('ChangesPage', () => {
  it('lists the feed by day, marks what is new, and moves the cursor after looking at the top', async () => {
    const backend = mockBackend('admin');
    const api = counting(backend);
    const before = await api.countChanges({ siteId: 'site-lyon' });
    expect(before.unseen).toBeGreaterThan(0);
    renderApp(<ChangesPage />, { route: '/changes?site=site-lyon', backend });
    const rows = await screen.findAllByTestId('change-row', {}, { timeout: 8000 });
    expect(rows.length).toBeGreaterThan(5);
    expect(screen.getAllByRole('heading', { level: 2 })[0]).toHaveTextContent(/^Today/);
    expect(rows.filter((r) => r.dataset.fresh).length).toBe(before.unseen);
    expect(rows.some((r) => r.dataset.severity === 'critical')).toBe(true);
    // A list item (a separator role is not allowed inside a list).
    expect(screen.getByText(/Seen before/).tagName).toBe('LI');

    await waitFor(async () => expect((await api.countChanges({ siteId: 'site-lyon' })).unseen).toBe(0), {
      timeout: SEEN_DWELL_MS + 4000,
    });
    // Rows stay highlighted for this visit; the summary says they were marked.
    await waitFor(() => expect(screen.getByTestId('changes-unseen')).toHaveTextContent(/Marked as seen/));
    // Totals from CountChanges as they were on opening, critical ones always named.
    const banner = screen.getByTestId('changes-unseen');
    expect(banner).toHaveTextContent(`Marked as seen: ${before.unseen} new`);
    expect(before.unseenCritical).toBeGreaterThan(0);
    expect(banner).toHaveTextContent(`${before.unseenCritical} critical`);
    expect(screen.getAllByTestId('change-row').filter((r) => r.dataset.fresh).length).toBe(before.unseen);
  });

  it('does not mark anything seen while a filter narrows the feed', async () => {
    const backend = mockBackend('viewer');
    const api = counting(backend);
    const before = (await api.countChanges({ siteId: 'site-lyon' })).unseen;
    renderApp(<ChangesPage />, { route: '/changes?site=site-lyon&q=severity%3Acritical', backend });
    const rows = await screen.findAllByTestId('change-row', {}, { timeout: 8000 });
    expect(rows.every((r) => r.dataset.severity === 'critical')).toBe(true);
    await new Promise((r) => setTimeout(r, SEEN_DWELL_MS + 500));
    expect((await api.countChanges({ siteId: 'site-lyon' })).unseen).toBe(before);
    // The explicit action still works for a viewer (own cursor).
    await userEvent.setup().click(screen.getByRole('button', { name: /Mark all as seen/ }));
    await waitFor(async () => expect((await api.countChanges({ siteId: 'site-lyon' })).unseen).toBe(0));
  });

  it('moves with J/K, opens the device with O, and filters by kind', async () => {
    const user = userEvent.setup();
    renderApp(<ChangesPage />, { route: '/changes?site=site-lyon&unseen=1' });
    await screen.findAllByTestId('change-row', {}, { timeout: 8000 });
    const focused = () =>
      screen.getAllByTestId('change-row').findIndex((r) => r.getAttribute('aria-current'));
    expect(focused()).toBe(0);
    await user.keyboard('jj');
    expect(focused()).toBe(2);
    await user.keyboard('k');
    expect(focused()).toBe(1);
    await user.keyboard('o');
    await waitFor(() => expect(currentLocation()).toMatch(/sel=d%3A/));

    await user.click(screen.getByRole('button', { name: /^What/ }));
    await user.click(await screen.findByRole('menuitemcheckbox', { name: /New devices/ }));
    await waitFor(() => expect(currentLocation()).toContain('q=kind%3Adevice.appeared'));
    await user.keyboard('{Escape}');
    await waitFor(() =>
      expect(
        screen.getAllByTestId('change-row').every((r) => within(r).queryAllByText(/^New device$/).length > 0),
      ).toBe(true),
    );
  });

  it('refuses boolean syntax and unknown zones as a filter error, not a read error', async () => {
    for (const q of ['NOT kind:device', 'zone:nope']) {
      const { unmount } = renderApp(<ChangesPage />, {
        route: `/changes?site=site-lyon&q=${encodeURIComponent(q)}`,
      });
      expect(await screen.findByText('The filter is not valid', {}, { timeout: 8000 })).toBeVisible();
      expect(screen.getByRole('alert')).toHaveTextContent(
        q.startsWith('NOT') ? /NOT is not supported: exclude with a minus/ : /unknown zone "nope"/,
      );
      expect(screen.queryByText(/Could not read the change feed/)).toBeNull();
      expect(screen.queryAllByTestId('change-row')).toHaveLength(0);
      unmount();
    }
  });

  it('says so when everything is seen', async () => {
    const backend = mockBackend('admin');
    await counting(backend).markChangesSeen({ siteId: 'site-lyon' });
    renderApp(<ChangesPage />, { route: '/changes?site=site-lyon&unseen=1', backend });
    expect(await screen.findByTestId('changes-empty', {}, { timeout: 8000 })).toHaveTextContent(
      /You are up to date/,
    );
  });
});

describe('shell entries', () => {
  it('the palette answers "what changed" and lists the Changes page for viewers', async () => {
    const { questionItems, pageItems } = await import('@/components/shell/paletteModel');
    const { visiblePages } = await import('@/components/shell/nav');
    const pages = visiblePages(false);
    expect(questionItems('what changed', pages)[0]).toMatchObject({
      id: 'ask:changes',
      title: 'What changed since I last looked?',
      to: '/changes?unseen=1',
    });
    expect(pageItems(pages).map((p) => p.to)).toContain('/changes');
  });

  it('the rail badge emphasises critical changes', async () => {
    const { Rail } = await import('@/components/shell/Rail');
    renderApp(
      <Rail
        collapsed={false}
        onToggle={() => {}}
        canReview={false}
        toReview={0}
        changes={{ critical: 2, warning: 3, total: 7 }}
      />,
    );
    const link = screen.getByRole('link', { name: /Changes/ });
    expect(link).toHaveTextContent('2');
    expect(link).toHaveTextContent('+5');
    expect(link).toHaveAccessibleName('Changes, 2 critical, 7 unseen changes');
  });
});

describe('triage on the Changes page', () => {
  it('lets an operator triage a change, and shows no control to a viewer', async () => {
    const user = userEvent.setup();
    renderApp(<ChangesPage />, { route: '/changes?site=site-lyon', backend: mockBackend('operator') });
    const row = (await screen.findAllByTestId('change-row', {}, { timeout: 8000 }))[0]!;
    await user.click(await within(row).findByRole('button', { name: /^Triage/ }));
    await user.click(await screen.findByRole('menuitem', { name: /Investigating/ }));
    await waitFor(() => expect(screen.getAllByTestId('change-row')[0]).toHaveTextContent(/investigating by/));
    expect(
      within(screen.getAllByTestId('change-row')[0]!).getByRole('button', { name: /^Triage/ }),
    ).toHaveAccessibleName('Triage (now investigating)');
    // Focus comes back to the row's Triage button (the toast region announces the result).
    await waitFor(() =>
      expect(document.activeElement).toBe(
        within(screen.getAllByTestId('change-row')[0]!).getByRole('button', { name: /^Triage/ }),
      ),
    );
  });

  it('moves focus to the next row when a change marked expected leaves the feed', async () => {
    const user = userEvent.setup();
    renderApp(<ChangesPage />, { route: '/changes?site=site-lyon', backend: mockBackend('operator') });
    const rows = await screen.findAllByTestId('change-row', {}, { timeout: 8000 });
    const nextId = rows[1]!.id;
    await user.click(within(rows[0]!).getByRole('button', { name: /^Triage/ }));
    await user.click(await screen.findByRole('menuitem', { name: /Expected/ }));
    await waitFor(() => expect(screen.getAllByTestId('change-row')[0]!.id).toBe(nextId));
    await waitFor(() =>
      expect(document.activeElement).toBe(
        within(document.getElementById(nextId)!).getByRole('button', { name: /^Triage/ }),
      ),
    );
  }, 15_000);

  it('hides the explanation sentence of info rows', async () => {
    renderApp(<ChangesPage />, { route: '/changes?site=site-lyon', backend: mockBackend('viewer') });
    const rows = await screen.findAllByTestId('change-row', {}, { timeout: 8000 });
    expect(rows.some((r) => within(r).queryByRole('button', { name: /^Triage/ }))).toBe(false);
    for (const r of rows.filter((x) => x.dataset.severity === 'info'))
      expect(r).not.toHaveTextContent(/No rule ranks/);
  });
});
