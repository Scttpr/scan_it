import { createClient, ConnectError, Code } from '@connectrpc/connect';
import { create } from '@bufbuild/protobuf';
import { describe, expect, it } from 'vitest';

import { JobKind, JobSchema } from '@/gen/scanit/v1/collector_pb';
import { DeviceKind } from '@/gen/scanit/v1/model_pb';
import { AdminService, QueryService } from '@/gen/scanit/v1/query_pb';

import { buildDataset } from './dataset';
import { compileFilter, FilterError, ipInCidr } from './filter-eval';
import { createMockServer } from './server';

const NOW = Date.UTC(2026, 11, 4, 12, 0, 0);

describe('dataset', () => {
  it('is deterministic', () => {
    const a = buildDataset(NOW);
    const b = buildDataset(NOW);
    expect(a.devices.map((d) => [d.id, d.displayName, d.primaryMac])).toEqual(
      b.devices.map((d) => [d.id, d.displayName, d.primaryMac]),
    );
    expect(a.conversations.map((c) => [c.id, c.bytesOut])).toEqual(
      b.conversations.map((c) => [c.id, c.bytesOut]),
    );
  });

  it('has two OT cells reusing the same address range', () => {
    const ds = buildDataset(NOW);
    const at = (zone: string) =>
      ds.devices.find((d) => d.zoneId === zone && d.primaryIp === '192.168.10.10')!;
    expect(at('zone-ot-cell1').id).not.toBe(at('zone-ot-cell2').id);
    expect(ds.devices.filter((d) => d.siteId === 'site-lyon').length).toBeGreaterThan(200);
  });
});

describe('mock filter', () => {
  const ds = buildDataset(NOW);
  const zones = ds.zones.filter((z) => z.siteId === 'site-lyon');
  const lyon = ds.devices.filter((d) => d.siteId === 'site-lyon');
  const count = (f: string) => lyon.filter(compileFilter(f, zones, NOW).device).length;

  it('filters devices', () => {
    expect(count('kind:plc')).toBe(16);
    expect(count('zone:ot kind:plc vendor:siemens')).toBe(8);
    expect(count('zone:ot-cell-1,ot-cell-2 !kind:plc')).toBe(count('zone:ot-cell-1,ot-cell-2') - 16);
    expect(count('ip:192.168.10.0/24')).toBe(count('zone:ot-cell-1,ot-cell-2') - 1);
    expect(count('name:plc-c1-*')).toBe(8);
    expect(count('provisional:true')).toBeGreaterThan(5);
    expect(count('seen:<1h') + count('seen:>1h')).toBe(lyon.length);
    expect(count('"S7-1500"')).toBe(5);
    // Text keys match the whole value; `*` asks for a prefix.
    expect(count('model:S7-1500')).toBe(0);
    expect(count('model:S7-1500*')).toBe(5);
    expect(count('vendor:SIEMENS kind:plc')).toBe(8);
    // zone:none: the devices without a zone, as the server compiles it.
    const unzoned = lyon.filter((d) => !zones.some((z) => z.id === d.zoneId)).length;
    expect(unzoned).toBeGreaterThan(0);
    expect(count('zone:none')).toBe(unzoned);
    expect(count('!zone:none')).toBe(lyon.length - unzoned);
    expect(count('zone:none*')).toBe(0);
  });

  it('reports errors with a position', () => {
    expect(() => compileFilter('zone:ot colour:red', zones, NOW)).toThrow(
      /unknown key "colour" at position 8/,
    );
    expect(() => compileFilter('seen:yesterday', zones, NOW)).toThrow(FilterError);
    expect(() => compileFilter('port:http', zones, NOW)).toThrow(/invalid port/);
    // Boolean syntax and unknown zones are refused, as the server does, not matched as nothing.
    expect(() => compileFilter('NOT kind:plc', zones, NOW)).toThrow(
      'NOT is not supported: exclude with a minus (-kind:plc), list alternatives with a comma (kind:plc,hmi) at position 0',
    );
    expect(() => compileFilter('kind:plc OR kind:hmi', zones, NOW)).toThrow(/OR is not supported/);
    expect(() => compileFilter('(((', zones, NOW)).toThrow(/parentheses are not supported/);
    expect(() => compileFilter('zone:nope', zones, NOW)).toThrow(/unknown zone "nope" \(zones: .*office/);
    expect(() => compileFilter('zone:off* zone:OT -kind:plc kind:plc,hmi', zones, NOW)).not.toThrow();
  });

  it('negates with a minus too', () => {
    expect(count('zone:ot-cell-1,ot-cell-2 -kind:plc')).toBe(count('zone:ot-cell-1,ot-cell-2 !kind:plc'));
  });

  it('matches CIDRs', () => {
    expect(ipInCidr('10.20.0.17', '10.20.0.0/24')).toBe(true);
    expect(ipInCidr('10.21.0.17', '10.20.0.0/24')).toBe(false);
    expect(ipInCidr('10.21.0.17', '10.0.0.0/8')).toBe(true);
  });
});

describe('mock services', () => {
  const server = (role: string | null = 'admin') => createMockServer(() => role, NOW);

  it('requires a session', async () => {
    const q = createClient(QueryService, server(null).transport);
    await expect(q.listSites({})).rejects.toMatchObject({ code: Code.Unauthenticated });
  });

  it('answers what reaches the outside from OT', async () => {
    const q = createClient(QueryService, server().transport);
    const g = await q.getGraph({ siteId: 'site-lyon', filter: 'zone:ot external:true', layers: [1, 2, 3] });
    expect(g.conversations.length).toBeGreaterThan(3);
    expect(g.conversations.every((c) => c.dstExternalId !== '')).toBe(true);
    expect(g.externals.some((e) => e.asOrg.includes('TeamViewer'))).toBe(true);
    expect(g.truncated).toBe(false);
  });

  it('truncates and says so', async () => {
    const q = createClient(QueryService, server().transport);
    const g = await q.getGraph({ siteId: 'site-stress', filter: '', layers: [1, 2], maxNodes: 300 });
    expect(g.truncated).toBe(true);
    expect(g.devices).toHaveLength(300);
    const ids = new Set(g.devices.map((d) => d.id));
    expect(g.conversations.every((c) => ids.has(c.srcDeviceId) && ids.has(c.dstDeviceId))).toBe(true);
  });

  it('returns an InvalidArgument error for a bad filter', async () => {
    const q = createClient(QueryService, server().transport);
    const err = await q.listDevices({ siteId: 'site-lyon', filter: 'nope:1' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ConnectError);
    expect((err as ConnectError).code).toBe(Code.InvalidArgument);
    expect((err as ConnectError).rawMessage).toMatch(/filter: unknown key "nope" at position 0/);
  });

  it('pages and sorts devices', async () => {
    const q = createClient(QueryService, server().transport);
    const p1 = await q.listDevices({
      siteId: 'site-lyon',
      filter: 'kind:plc',
      pageSize: 10,
      orderBy: 'display_name desc',
    });
    expect(p1.total).toBe(16);
    expect(p1.devices[0]!.displayName).toBe('plc-c2-08');
    const p2 = await q.listDevices({
      siteId: 'site-lyon',
      filter: 'kind:plc',
      pageSize: 10,
      orderBy: 'display_name desc',
      pageToken: p1.nextPageToken,
    });
    expect(p2.devices).toHaveLength(6);
    expect(p2.nextPageToken).toBe('');
  });

  it('returns device details with conflicting facts and conversation buckets', async () => {
    const q = createClient(QueryService, server().transport);
    const list = await q.listDevices({ siteId: 'site-lyon', filter: 'name:erp-app-01' });
    const { device } = await q.getDevice({ id: list.devices[0]!.id });
    expect(device!.summary!.kind).toBe(DeviceKind.SERVER);
    const os = device!.facts.filter((f) => f.key === 'os_version');
    expect(new Set(os.map((f) => f.value)).size).toBeGreaterThan(1);
    const g = await q.getGraph({ siteId: 'site-lyon', filter: 'proto:postgresql', layers: [2] });
    const conv = await q.getConversation({ id: g.conversations[0]!.id });
    expect(conv.buckets.length).toBeGreaterThan(10);
    expect(conv.srcProcesses).toEqual(['java']);
  });

  it('lists conversations with paging, sorting and the device key', async () => {
    const q = createClient(QueryService, server().transport);
    const p1 = await q.listConversations({ siteId: 'site-lyon', filter: 'class:third_party', pageSize: 5 });
    expect(p1.total).toBeGreaterThan(10);
    expect(p1.conversations).toHaveLength(5);
    const bytes = p1.conversations.map((c) => Number(c.bytesIn) + Number(c.bytesOut));
    expect([...bytes].sort((a, b) => b - a)).toEqual(bytes);
    // Endpoints referenced by the page come with it, each once.
    const ids = new Set(p1.conversations.flatMap((c) => [c.srcDeviceId, c.dstDeviceId].filter(Boolean)));
    expect(new Set(p1.devices.map((d) => d.id))).toEqual(ids);
    const p2 = await q.listConversations({
      siteId: 'site-lyon',
      filter: 'class:third_party',
      pageSize: 5,
      pageToken: p1.nextPageToken,
    });
    expect(p2.conversations[0]!.id).not.toBe(p1.conversations[0]!.id);
    const plc = (await q.listDevices({ siteId: 'site-lyon', filter: 'name:plc-c1-01' })).devices[0]!;
    const mine = await q.listConversations({
      siteId: 'site-lyon',
      filter: `device:${plc.id}`,
      pageSize: 1000,
      orderBy: 'last_seen desc',
    });
    expect(mine.conversations.length).toBeGreaterThan(3);
    expect(mine.conversations.every((c) => c.srcDeviceId === plc.id || c.dstDeviceId === plc.id)).toBe(true);
    await expect(q.listConversations({ siteId: 'site-lyon', orderBy: 'colour' })).rejects.toMatchObject({
      code: Code.InvalidArgument,
    });
    expect(
      (
        await q.listConversations({ siteId: 'site-lyon', filter: 'class:third_party', pageSize: 1000 })
      ).conversations.some((c) => c.inbound),
    ).toBe(true);
  });

  it('returns endpoint summaries with a conversation and hides personal details from viewers', async () => {
    const q = createClient(QueryService, server().transport);
    const list = await q.listConversations({
      siteId: 'site-lyon',
      filter: 'zone:office external:true',
      pageSize: 1,
    });
    const full = await q.getConversation({ id: list.conversations[0]!.id });
    expect(full.srcDevice?.id).toBe(list.conversations[0]!.srcDeviceId);
    expect(full.dstExternal?.id).toBe(list.conversations[0]!.dstExternalId);
    expect(full.dstDomains.length).toBeGreaterThan(0);
    const viewer = createClient(QueryService, server('viewer').transport);
    expect((await viewer.getConversation({ id: list.conversations[0]!.id })).dstDomains).toEqual([]);
  });

  it('merges, answers the merged id with the survivor, and splits', async () => {
    const s = server();
    const q = createClient(QueryService, s.transport);
    const admin = createClient(AdminService, s.transport);
    const { candidates } = await admin.listMergeCandidates({ siteId: 'site-lyon' });
    expect(candidates).toHaveLength(3);
    const c = candidates[0]!;
    await admin.mergeDevices({ keepId: c.deviceB!.id, mergeId: c.deviceA!.id, reason: 'test' });
    expect((await q.getDevice({ id: c.deviceA!.id })).device!.summary!.id).toBe(c.deviceB!.id);
    expect((await admin.listMergeCandidates({ siteId: 'site-lyon' })).candidates).toHaveLength(2);
    const dev = (await q.getDevice({ id: c.deviceB!.id })).device!;
    const split = await admin.splitDevice({
      deviceId: dev.summary!.id,
      identifiers: [
        {
          $typeName: 'scanit.v1.Identifier',
          kind: dev.identifiers[0]!.kind,
          value: dev.identifiers[0]!.value,
        },
      ],
      reason: '',
    });
    expect(split.created!.summary!.id).not.toBe(dev.summary!.id);
    await expect(
      createClient(AdminService, server('viewer').transport).listMergeCandidates({ siteId: 'site-lyon' }),
    ).rejects.toMatchObject({ code: Code.PermissionDenied });
  });

  it('refuses an active job against a passive-only zone', async () => {
    const admin = createClient(AdminService, server().transport);
    const job = (targets: string[]) =>
      create(JobSchema, {
        kind: JobKind.NMAP_SCAN,
        spec: {
          case: 'nmapScan',
          value: {
            $typeName: 'scanit.v1.NmapScanSpec',
            targets,
            ports: '',
            serviceDetection: true,
            osDetection: false,
            timing: 2,
          },
        },
      });
    await expect(
      admin.createJob({ collectorId: 'col-4', job: job(['192.168.10.0/24']) }),
    ).rejects.toMatchObject({ code: Code.FailedPrecondition });
    await expect(
      admin.createJob({ collectorId: 'col-1', job: job(['192.168.10.12']) }),
    ).rejects.toMatchObject({ code: Code.FailedPrecondition });
    const ok = await admin.createJob({ collectorId: 'col-1', job: job(['10.20.0.0/24']) });
    expect(ok.jobId).toMatch(/^job-/);
  });

  it('enforces roles on admin calls', async () => {
    const admin = createClient(AdminService, server('viewer').transport);
    expect((await admin.listCollectors({ siteId: 'site-lyon' })).collectors.length).toBeGreaterThan(0);
    await expect(admin.createJob({ collectorId: 'col-1' })).rejects.toMatchObject({
      code: Code.PermissionDenied,
    });
    const op = createClient(AdminService, server('operator').transport);
    await expect(op.revokeCollector({ id: 'col-1' })).rejects.toMatchObject({ code: Code.PermissionDenied });
  });
});
