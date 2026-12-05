import { create } from '@bufbuild/protobuf';
import { describe, expect, it } from 'vitest';

import { GetGraphResponseSchema, GraphLayer } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import { buildDataset } from '@/mock/dataset';
import { computeGraph } from '@/mock/server';

import { aggregateGraph, INTERNET_KEY } from './aggregate';
import { computeLayout } from './layout';
import { clusterNodeId, groupId, topProtocols, zoneNodeId } from './model';

const NOW = Date.UTC(2026, 11, 4, 12, 0, 0);
const ds = buildDataset(NOW);
const ALL = [GraphLayer.PHYSICAL, GraphLayer.INTERNAL_FLOWS, GraphLayer.EXTERNAL_FLOWS];
const graph = (site = 'site-lyon', filter = '') =>
  computeGraph(ds, {
    siteId: site,
    filter,
    layers: ALL,
    maxNodes: 1_000_000,
    window: { $typeName: 'scanit.v1.TimeRange', from: msToTs(NOW - 86_400_000), to: msToTs(NOW) },
  });
const res = graph();
const id = (name: string) => res.devices.find((d) => d.displayName === name)!.id;

describe('overview (every zone collapsed)', () => {
  const m = aggregateGraph(res, { internetCollapsed: true });

  it('draws one node per zone, one for the internet, and little else', () => {
    const zones = m.nodes.filter((n) => n.type === 'zone');
    expect(zones.map((n) => n.zoneId).sort()).toEqual(res.zones.map((z) => z.id).sort());
    expect(m.nodeById.get(groupId(INTERNET_KEY))!.group!.members.length).toBeGreaterThan(40);
    expect(m.nodes.filter((n) => n.type === 'group' && !n.thirdParty)).toHaveLength(1);
    expect(m.nodes.filter((n) => n.type === 'cluster')).toHaveLength(0);
    expect(m.nodes.length).toBeLessThan(40);
    expect(zones.find((n) => n.zoneId === 'zone-office')!.members!.length).toBeGreaterThan(140);
  });

  it('folds all flows between two regions into one edge with totals', () => {
    const office = zoneNodeId('zone-office');
    const servers = zoneNodeId('zone-servers');
    const between = m.edges.filter(
      (e) => e.cls === 'internal' && [e.source, e.target].sort().join() === [office, servers].sort().join(),
    );
    expect(between).toHaveLength(1);
    const e = between[0]!;
    expect(e.aggregated).toBe(true);
    expect(e.conversations.length).toBeGreaterThan(300);
    expect(e.bytes).toBe(e.conversations.reduce((a, c) => a + Number(c.bytesIn) + Number(c.bytesOut), 0));
    // Workstations call the servers, not the other way round: the arrow leaves the office.
    expect(e.source).toBe(office);
    expect(topProtocols(e.conversations).length).toBeGreaterThan(0);
    const toNet = m.edges.filter((x) => x.cls === 'internet' && x.source === office);
    expect(toNet).toHaveLength(1);
    expect(toNet[0]!.target).toBe(groupId(INTERNET_KEY));
  });

  it('shows only uplinks on the physical layer', () => {
    const physical = m.edges.filter((e) => e.cls === 'physical');
    expect(physical.length).toBeGreaterThan(3);
    expect(physical.length).toBeLessThan(20);
    const uplink = physical.find((e) => e.links && [e.source, e.target].includes(zoneNodeId('zone-office')))!;
    expect(uplink.links!.length).toBeGreaterThanOrEqual(4);
  });

  it('keeps third-party paths individually visible', () => {
    const tp = m.edges.filter((e) => e.cls === 'third_party');
    expect(tp.length).toBeGreaterThanOrEqual(10);
    // Their endpoints are real devices or vendor nodes, never a folded zone.
    for (const e of tp)
      for (const end of [e.source, e.target])
        expect(['device', 'group', 'external']).toContain(m.nodeById.get(end)!.type);
    const eng = m.nodeById.get(id('eng-station-01'))!;
    expect(eng).toMatchObject({ type: 'device', pinned: true });
    expect(tp.some((e) => e.source === eng.id && e.target === id('plc-c1-01'))).toBe(true);
    // Vendors are never folded into the "Internet" node.
    expect(m.nodes.filter((n) => n.thirdParty && n.type !== 'device').length).toBeGreaterThanOrEqual(2);
  });

  it('accounts for every device and every conversation exactly once', () => {
    expect(new Set(res.devices.map((d) => m.deviceNode.get(d.id))).has(undefined)).toBe(false);
    const drawn = m.edges.reduce((a, e) => a + e.conversations.length, 0);
    const inner = m.nodes.reduce((a, n) => a + (n.innerConversations ?? 0), 0);
    expect(drawn + inner).toBe(res.conversations.length);
  });

  it('is deterministic and independent of the order of the response', () => {
    const rev = create(GetGraphResponseSchema, {
      ...res,
      devices: [...res.devices].reverse(),
      externals: [...res.externals].reverse(),
      links: [...res.links].reverse(),
      conversations: [...res.conversations].reverse(),
    });
    const again = aggregateGraph(rev, { internetCollapsed: true });
    expect(again.nodes.map((n) => n.id)).toEqual(m.nodes.map((n) => n.id));
    expect(again.edges.map((e) => [e.id, e.source, e.target, e.bytes, e.bidirectional])).toEqual(
      m.edges.map((e) => [e.id, e.source, e.target, e.bytes, e.bidirectional]),
    );
    const a = computeLayout(m);
    const b = computeLayout(again);
    expect([...b.positions.entries()].sort()).toEqual([...a.positions.entries()].sort());
  });
});

describe('expanding', () => {
  it('shows the devices of an expanded zone and keeps the others folded', () => {
    const m = aggregateGraph(res, { expandedZones: new Set(['zone-ot-cell1']), internetCollapsed: true });
    expect(m.nodeById.has(zoneNodeId('zone-ot-cell1'))).toBe(false);
    expect(m.nodes.filter((n) => n.type === 'device' && n.zoneId === 'zone-ot-cell1')).toHaveLength(20);
    expect(m.nodeById.has(zoneNodeId('zone-office'))).toBe(true);
    // A PLC talks to SCADA in the (collapsed) supervision zone: device -> zone, one edge.
    const plc = id('plc-c1-08');
    const up = m.edges.filter(
      (e) =>
        e.cls === 'internal' &&
        [e.source, e.target].includes(plc) &&
        [e.source, e.target].includes(zoneNodeId('zone-ot-sup')),
    );
    expect(up).toHaveLength(1);
    expect(up[0]!.aggregated).toBe(true);
    // Inside the zone, edges are per device.
    expect(
      m.edges.some(
        (e) => e.link && e.source !== e.target && m.nodeById.get(e.source)!.zoneId === 'zone-ot-cell1',
      ),
    ).toBe(true);
  });

  it('clusters large groups of same-kind end devices until asked', () => {
    const open = new Set(['zone-office']);
    const m = aggregateGraph(res, { expandedZones: open });
    const cluster = m.nodes.find((n) => n.type === 'cluster')!;
    expect(cluster.members).toHaveLength(132);
    expect(cluster.zoneId).toBe('zone-office');
    expect(m.nodes.filter((n) => n.type === 'device' && n.zoneId === 'zone-office').length).toBeLessThan(25);
    // Switches and access points are never clustered.
    expect(m.nodeById.get(id('sw-acc-01'))!.type).toBe('device');
    const unfolded = aggregateGraph(res, {
      expandedZones: open,
      expandedClusters: new Set([cluster.clusterKey!]),
    });
    expect(unfolded.nodeById.has(clusterNodeId(cluster.clusterKey!))).toBe(false);
    expect(unfolded.nodes.filter((n) => n.type === 'device' && n.zoneId === 'zone-office')).toHaveLength(
      res.devices.filter((d) => d.zoneId === 'zone-office').length,
    );
    expect(
      aggregateGraph(res, { expandedZones: open, clusterMin: 0 }).nodes.some((n) => n.type === 'cluster'),
    ).toBe(false);
  });

  it('always shows the selected device with its own edges', () => {
    const ws = res.devices.find((d) => d.zoneId === 'zone-office' && d.displayName.startsWith('ws-'))!;
    const m = aggregateGraph(res, { pinned: new Set([ws.id]), internetCollapsed: true });
    expect(m.nodeById.get(ws.id)).toMatchObject({ type: 'device', pinned: true });
    const mine = m.edges.filter((e) => e.source === ws.id || e.target === ws.id);
    const expected = res.conversations.filter(
      (c) => c.srcDeviceId === ws.id || c.dstDeviceId === ws.id,
    ).length;
    expect(mine.reduce((a, e) => a + e.conversations.length, 0)).toBe(expected);
    expect(mine.some((e) => e.cls === 'physical')).toBe(true);
  });

  it('expands everything with "all" and matches the detailed model', () => {
    const m = aggregateGraph(res, { expandedZones: 'all', clusterMin: 0 });
    expect(m.nodes.filter((n) => n.type === 'device')).toHaveLength(res.devices.length);
    expect(m.nodes.some((n) => n.type === 'zone')).toBe(false);
  });
});

describe('direction', () => {
  it('draws inbound conversations from the external end', () => {
    const m = aggregateGraph(res, { expandedZones: 'all', clusterMin: 0 });
    const inbound = res.conversations.find((c) => c.inbound)!;
    expect(inbound).toBeDefined();
    const e = m.edges.find((x) => x.conversations.includes(inbound))!;
    expect(e.target).toBe(inbound.srcDeviceId);
    expect(m.nodeById.get(e.source)!.type).not.toBe('device');
  });

  it('marks edges with traffic initiated from both ends', () => {
    const m = aggregateGraph(res, { internetCollapsed: true });
    const both = m.edges.filter((e) => e.bidirectional);
    expect(both.length).toBeGreaterThan(0);
    expect(both.every((e) => e.cls === 'internal' || e.cls === 'internet')).toBe(true);
    expect(
      m.edges
        .filter((e) => e.cls === 'internet' && e.target === groupId(INTERNET_KEY))
        .every((e) => !e.bidirectional),
    ).toBe(true);
  });
});

describe('scale', () => {
  it('keeps the overview small and fast for 2,000 and 20,000 devices', () => {
    for (const [site, devices] of [
      ['site-stress', 2000],
      ['site-20k', 20000],
    ] as const) {
      const big = graph(site);
      expect(big.devices).toHaveLength(devices);
      const t0 = performance.now();
      const m = aggregateGraph(big, { internetCollapsed: true });
      const l = computeLayout(m);
      const ms = performance.now() - t0;
      expect(m.nodes.length).toBeLessThan(60);
      expect(m.edges.length).toBeLessThan(700);
      expect(l.positions.size).toBe(m.nodes.length);
      expect(ms).toBeLessThan(devices === 2000 ? 400 : 2500);
    }
  });
});
