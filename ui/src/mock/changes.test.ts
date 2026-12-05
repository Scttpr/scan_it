import { Code, ConnectError, createClient } from '@connectrpc/connect';
import { describe, expect, it } from 'vitest';

import { ChangeService, ChangeSeverity } from '@/gen/scanit/v1/changes_pb';
import { AdminService } from '@/gen/scanit/v1/query_pb';

import { createMockServer } from './server';

const NOW = Date.UTC(2026, 11, 4, 12, 0, 0);
const SITE = 'site-lyon';

function clients(role: string | null = 'admin') {
  let current = role;
  const server = createMockServer(() => current, NOW);
  return {
    changes: createClient(ChangeService, server.transport),
    admin: createClient(AdminService, server.transport),
    as: (r: string | null) => {
      current = r;
    },
  };
}

describe('mock ChangeService', () => {
  it('serves a feed newest first with every severity and the demo stories', async () => {
    const { changes } = clients();
    const res = await changes.listChanges({ siteId: SITE, pageSize: 500 });
    const ids = res.changes.map((c) => Number(c.id));
    expect(ids).toEqual([...ids].sort((a, b) => b - a));
    const sev = new Set(res.changes.map((c) => c.severity));
    for (const s of [
      ChangeSeverity.CRITICAL,
      ChangeSeverity.WARNING,
      ChangeSeverity.NOTICE,
      ChangeSeverity.INFO,
    ])
      expect(sev).toContain(s);
    const laptop = res.changes.find(
      (c) => c.kind === 'device.appeared' && c.device?.displayName === 'eng-laptop-07',
    );
    expect(laptop?.severity).toBe(ChangeSeverity.WARNING);
    const writes = res.changes.find(
      (c) => c.kind === 'conversation.appeared' && c.conversation?.writesObserved,
    );
    expect(writes?.severity).toBe(ChangeSeverity.CRITICAL);
    expect(writes?.explain).toMatch(/controller/);
    // No volumes or accounts on a conversation in the feed.
    expect(writes?.conversation?.bytesOut).toBe(0n);
    expect(
      res.changes.some((c) => c.kind === 'external.appeared' && c.severity === ChangeSeverity.CRITICAL),
    ).toBe(true);
    expect(res.changes.some((c) => c.kind === 'digest' && c.digestCount > 0 && c.digestWindow)).toBe(true);
    expect(res.changes.some((c) => c.kind.startsWith('identity.'))).toBe(true);
    expect(res.changes.some((c) => c.backfilled)).toBe(true);
  });

  it('filters by kind prefix (repeated = either), minimum severity and zone', async () => {
    const { changes } = clients();
    const crit = await changes.listChanges({ siteId: SITE, filter: 'severity:critical' });
    expect(crit.changes.length).toBeGreaterThan(0);
    expect(crit.changes.every((c) => c.severity === ChangeSeverity.CRITICAL)).toBe(true);
    const two = await changes.listChanges({
      siteId: SITE,
      filter: 'kind:device kind:identity',
      pageSize: 500,
    });
    expect(new Set(two.changes.map((c) => c.kind.split('.')[0]))).toEqual(new Set(['device', 'identity']));
    const zone = await changes.listChanges({ siteId: SITE, filter: 'zone:ot-supervision', pageSize: 500 });
    expect(zone.changes.every((c) => c.zoneId === 'zone-ot-sup')).toBe(true);
    await expect(changes.listChanges({ siteId: SITE, filter: 'vendor:siemens' })).rejects.toSatisfy(
      (e) => e instanceof ConnectError && e.code === Code.InvalidArgument,
    );
  });

  it('keeps a cursor per user: counts, unseen flags, never backwards', async () => {
    const { changes, as } = clients();
    const before = await changes.countChanges({ siteId: SITE });
    expect(before.unseen).toBeGreaterThan(0);
    expect(before.unseenCritical).toBeGreaterThan(0);
    expect(Number(before.latestId)).toBeGreaterThan(Number(before.seenThrough));
    const unseen = await changes.listChanges({ siteId: SITE, unseenOnly: true, pageSize: 500 });
    expect(unseen.changes.length).toBe(before.unseen);
    expect(unseen.changes.every((c) => c.unseen)).toBe(true);

    const mid = unseen.changes.at(-1)!.id;
    expect((await changes.markChangesSeen({ siteId: SITE, throughId: mid })).seenThrough).toBe(mid);
    expect((await changes.countChanges({ siteId: SITE })).unseen).toBe(before.unseen - 1);
    // Backwards is ignored.
    expect((await changes.markChangesSeen({ siteId: SITE, throughId: '1' })).seenThrough).toBe(mid);
    await changes.markChangesSeen({ siteId: SITE });
    expect((await changes.countChanges({ siteId: SITE })).unseen).toBe(0);

    // Another person still has their own unseen changes.
    as('viewer');
    expect((await changes.countChanges({ siteId: SITE })).unseen).toBe(before.unseen);
  });

  it('records manual merges in the feed', async () => {
    const { changes, admin } = clients('operator');
    const top = (await changes.countChanges({ siteId: SITE })).latestId;
    await admin.mergeDevices({ keepId: 'dev-zone-servers-3', mergeId: 'dev-zone-servers-4', reason: 'test' });
    const res = await changes.listChanges({ siteId: SITE, pageSize: 1 });
    expect(Number(res.changes[0]!.id)).toBeGreaterThan(Number(top));
    expect(res.changes[0]).toMatchObject({ kind: 'identity.merged', actor: 'operator', unseen: true });
  });

  it('withholds the domain of an endpoint first reached from a person’s machine from viewers', async () => {
    const { changes, as } = clients('admin');
    const all = await changes.listChanges({ siteId: SITE, filter: 'kind:external', pageSize: 500 });
    const personal = all.changes.find(
      (c) => c.device && [2, 16].includes(c.device.kind) && c.external?.domain,
    );
    if (!personal) return; // nothing personal in the window of this dataset
    as('viewer');
    const v = await changes.listChanges({ siteId: SITE, filter: 'kind:external', pageSize: 500 });
    const same = v.changes.find((c) => c.id === personal.id)!;
    expect(same.external?.domain).toBe('');
    expect(same.redacted).toContain('external.domain');
  });
});
