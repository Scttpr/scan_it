import { create, toBinary } from '@bufbuild/protobuf';
import { createClient } from '@connectrpc/connect';
import { describe, expect, it } from 'vitest';

import { DeviceKind, FlowClass } from '@/gen/scanit/v1/model_pb';
import {
  GetGraphResponseSchema,
  GetGraphSummaryResponseSchema,
  GraphLayer,
  KindCountSchema,
  QueryService,
  ZoneKindsSchema,
} from '@/gen/scanit/v1/query_pb';
import { createMockServer } from '@/mock/server';
import { TEST_NOW } from '@/test/render';

import { INTERNET_KEY } from './aggregate';
import { clusterNodeId, groupId, nodeCount, zoneNodeId } from './model';
import { nodeLabel } from './nodeStyle';
import { mergeDetail, summaryFilter, summaryModel, UNZONED_KEY } from './summary';

const ALL = { physical: true, internal: true, external: true };
const LAYERS = [GraphLayer.PHYSICAL, GraphLayer.INTERNAL_FLOWS, GraphLayer.EXTERNAL_FLOWS];

function client() {
  const server = createMockServer(() => 'admin', TEST_NOW);
  return { q: createClient(QueryService, server.transport), ds: server.dataset };
}

describe('summary-driven overview', () => {
  it('draws one node per zone sized by its device count, from the summary alone', async () => {
    const { q, ds } = client();
    const summary = await q.getGraphSummary({ siteId: 'site-lyon', filter: '' });
    const m = summaryModel(
      { summary, parts: [], loadedZones: new Set(), layers: ALL },
      { internetCollapsed: true },
    );
    const zones = ds.zones.filter((z) => z.siteId === 'site-lyon');
    for (const z of zones) {
      const n = m.nodeById.get(zoneNodeId(z.id));
      expect(n?.type).toBe('zone');
      expect(nodeCount(n!)).toBe(z.deviceCount);
    }
    // Only devices on a third-party path are drawn individually at overview level.
    const tpDevices = new Set(summary.thirdPartyDevices.map((d) => d.id));
    for (const n of m.nodes.filter((x) => x.type === 'device')) expect(tpDevices.has(n.id)).toBe(true);
    expect(m.edges.some((e) => e.cls === 'third_party')).toBe(true);
    // Zone-to-zone flows, the internet node and cabling between zones come from the summary.
    const internal = m.edges.filter((e) => e.cls === 'internal' && e.summaries);
    expect(internal.length).toBeGreaterThan(3);
    expect(internal.every((e) => e.source.startsWith('zone:') && e.target.startsWith('zone:'))).toBe(true);
    expect(m.nodeById.has(groupId(INTERNET_KEY))).toBe(true);
    expect(m.edges.some((e) => e.cls === 'physical' && (e.linkCount ?? 0) > 0)).toBe(true);
    // Every device of the site, the one without a zone included (QA: 294 of 295).
    const unzoned = ds.devices.filter((d) => d.siteId === 'site-lyon' && !d.zoneId).length;
    expect(unzoned).toBeGreaterThan(0);
    expect(m.counts.devices).toBe(zones.reduce((a, z) => a + z.deviceCount, 0) + unzoned);
    expect(nodeCount(m.nodeById.get(clusterNodeId(UNZONED_KEY))!)).toBe(unzoned);
  });

  it('keeps the devices without a zone in the overview and its count', async () => {
    const { q } = client();
    const summary = await q.getGraphSummary({ siteId: 'site-lyon', filter: '' });
    const zoned = summary.zones.reduce((a, z) => a + z.deviceCount, 0);
    summary.zoneKinds = [
      ...summary.zoneKinds.filter((z) => z.zoneId !== ''),
      create(ZoneKindsSchema, {
        zoneId: '',
        kinds: [create(KindCountSchema, { kind: DeviceKind.PLC, count: 1 })],
      }),
    ];
    const m = summaryModel({ summary, parts: [], loadedZones: new Set(), layers: ALL }, {});
    expect(m.counts.devices).toBe(zoned + 1);
    const n = m.nodeById.get(clusterNodeId(UNZONED_KEY));
    expect(n?.zoneId).toBeUndefined();
    expect(nodeCount(n!)).toBe(1);
    expect(nodeLabel(n!)).toBe('1 plc');
  });

  it('expands a zone from its own GetGraph and folds far ends into collapsed zones', async () => {
    const { q } = client();
    const summary = await q.getGraphSummary({ siteId: 'site-lyon', filter: '' });
    const office = await q.getGraph({
      siteId: 'site-lyon',
      filter: 'zone:office',
      layers: LAYERS,
      maxNodes: 5000,
    });
    const m = summaryModel(
      {
        summary,
        parts: [{ res: office, zoneId: 'zone-office' }],
        loadedZones: new Set(['zone-office']),
        layers: ALL,
      },
      { expandedZones: new Set(['zone-office']), internetCollapsed: false },
    );
    expect(m.nodeById.has(zoneNodeId('zone-office'))).toBe(false);
    const officeNodes = m.nodes.filter((n) => n.zoneId === 'zone-office' && n.type !== 'zone');
    expect(officeNodes.length).toBeGreaterThan(5);
    // Device (or cluster) of the expanded zone -> collapsed servers zone, derived from GetGraph.
    const toServers = m.edges.filter(
      (e) =>
        (e.target === zoneNodeId('zone-servers') || e.source === zoneNodeId('zone-servers')) &&
        [e.source, e.target].some(
          (id) => m.nodeById.get(id)?.zoneId === 'zone-office' && !id.startsWith('zone:'),
        ),
    );
    expect(toServers.length).toBeGreaterThan(0);
    expect(toServers.every((e) => !e.summaries)).toBe(true);
    // No summary row touching the expanded zone is drawn.
    expect(
      m.edges.some((e) =>
        e.summaries?.some((r) => r.srcZoneId === 'zone-office' || r.dstZoneId === 'zone-office'),
      ),
    ).toBe(false);
    // The servers zone still stands for all its devices although some came with the detail.
    const servers = m.nodeById.get(zoneNodeId('zone-servers'))!;
    expect(nodeCount(servers)).toBeGreaterThanOrEqual(servers.members!.length);
  });

  it('keeps a requested zone collapsed until its detail has loaded', async () => {
    const { q } = client();
    const summary = await q.getGraphSummary({ siteId: 'site-lyon', filter: '' });
    const m = summaryModel(
      { summary, parts: [], loadedZones: new Set(), layers: ALL },
      { expandedZones: new Set(['zone-office']) },
    );
    expect(m.nodeById.get(zoneNodeId('zone-office'))?.type).toBe('zone');
  });

  it('honours the layers', async () => {
    const { q } = client();
    const summary = await q.getGraphSummary({ siteId: 'site-lyon', filter: '' });
    const m = summaryModel({
      summary,
      parts: [],
      loadedZones: new Set(),
      layers: { physical: true, internal: false, external: false },
    });
    expect(m.edges.every((e) => e.cls === 'physical')).toBe(true);
  });

  it('costs the same whatever the number of devices', async () => {
    const { q } = client();
    const size = async (siteId: string) =>
      toBinary(GetGraphSummaryResponseSchema, await q.getGraphSummary({ siteId, filter: '' })).byteLength;
    const small = await size('site-stress'); // 2,000 devices
    const large = await size('site-20k'); // 20,000 devices
    const full = toBinary(
      GetGraphResponseSchema,
      await q.getGraph({ siteId: 'site-20k', filter: '', layers: LAYERS, maxNodes: 25_000 }),
    ).byteLength;
    expect(large).toBeLessThan(small * 3);
    expect(large * 50).toBeLessThan(full);
  });

  it('merges detail once per record and restricts zone parts to their zone', async () => {
    const { q } = client();
    const a = await q.getGraph({
      siteId: 'site-lyon',
      filter: 'zone:office',
      layers: LAYERS,
      maxNodes: 5000,
    });
    const merged = mergeDetail(a.zones, [
      { res: a, zoneId: 'zone-office' },
      { res: a, zoneId: 'zone-office' },
    ]);
    expect(new Set(merged.conversations.map((c) => c.id)).size).toBe(merged.conversations.length);
    const byId = new Map(merged.devices.map((d) => [d.id, d]));
    for (const c of merged.conversations)
      expect(
        byId.get(c.srcDeviceId)?.zoneId === 'zone-office' ||
          byId.get(c.dstDeviceId)?.zoneId === 'zone-office',
      ).toBe(true);
  });

  it('returns third-party conversations unfolded', async () => {
    const { q } = client();
    const summary = await q.getGraphSummary({ siteId: 'site-lyon', filter: '' });
    expect(summary.thirdParty.length).toBeGreaterThan(0);
    expect(summary.thirdParty.every((c) => c.flowClass === FlowClass.THIRD_PARTY)).toBe(true);
    expect(summary.flows.every((r) => r.flowClass !== FlowClass.THIRD_PARTY)).toBe(true);
  });
});

describe('summaryFilter', () => {
  it('accepts zone and flow keys only', () => {
    expect(summaryFilter('')).toBe(true);
    expect(summaryFilter('zone:ot proto:modbus !country:fr')).toBe(true);
    expect(summaryFilter('kind:plc')).toBe(false);
    expect(summaryFilter('plc-01')).toBe(false);
    expect(summaryFilter('speaks:s7comm')).toBe(false);
  });
});
