import { create } from '@bufbuild/protobuf';
import { describe, expect, it } from 'vitest';

import { ConversationSchema, GraphLayer } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import { buildDataset } from '@/mock/dataset';
import { computeGraph } from '@/mock/server';

import { aggregateGraph } from './aggregate';
import { tally } from './aggregate';
import { framingBox } from './frame';
import { LENSES, parseLens } from './lens';
import type { GEdge, GNode, GraphModel } from './model';
import { newHighlight } from './newness';
import { writesOnly, writeTargets, writeTargetText } from './writes';

const NOW = Date.UTC(2026, 11, 4, 12, 0, 0);
const ds = buildDataset(NOW);
const res = computeGraph(ds, {
  siteId: 'site-lyon',
  filter: '',
  layers: [GraphLayer.PHYSICAL, GraphLayer.INTERNAL_FLOWS, GraphLayer.EXTERNAL_FLOWS],
  maxNodes: 1_000_000,
  window: { $typeName: 'scanit.v1.TimeRange', from: msToTs(NOW - 86_400_000), to: msToTs(NOW) },
});

/** A real-data-like OT cell: every HMI / SCADA station writes to every PLC. */
function denseCell(writers = 4, plcs = 8): GraphModel {
  const node = (id: string): GNode => ({
    id,
    type: 'device',
    label: id,
    zoneId: 'cell',
    provisional: false,
    inferred: false,
    thirdParty: false,
    degree: 0,
    bytes: 0,
  });
  const nodes = [
    ...Array.from({ length: writers }, (_, i) => node(`hmi-${i}`)),
    ...Array.from({ length: plcs }, (_, i) => node(`plc-${i}`)),
    node('hist'),
  ];
  const edges: GEdge[] = [];
  const edge = (s: string, t: string, writes: boolean): GEdge => ({
    id: `${s}>${t}`,
    source: s,
    target: t,
    cls: 'internal',
    bytes: 1000,
    flows: 1,
    lastSeen: 0,
    conversations: [create(ConversationSchema, { id: `c:${s}>${t}`, writesObserved: writes })],
    bidirectional: false,
    aggregated: false,
  });
  for (let w = 0; w < writers; w++)
    for (let p = 0; p < plcs; p++) edges.push(edge(`hmi-${w}`, `plc-${p}`, true));
  for (let p = 0; p < plcs; p++) edges.push(edge('hist', `plc-${p}`, false));
  return {
    zones: [],
    nodes,
    edges,
    nodeById: tally(nodes, edges),
    edgeById: new Map(edges.map((e) => [e.id, e])),
    externalNode: new Map(),
    deviceNode: new Map(nodes.map((n) => [n.id, n.id])),
    truncated: false,
    counts: { devices: nodes.length, externals: 0, links: 0, conversations: edges.length },
  };
}

describe('OT writes per device', () => {
  it('marks each written-to device once, however many edges write to it', () => {
    const m = denseCell(4, 8);
    const t = writeTargets(m);
    // 32 writing edges, 8 markers.
    expect(m.edges.filter((e) => e.conversations[0]!.writesObserved)).toHaveLength(32);
    expect(t.size).toBe(8);
    expect(t.get('plc-0')).toEqual({
      writers: ['hmi-0', 'hmi-1', 'hmi-2', 'hmi-3'],
      edges: ['hmi-0>plc-0', 'hmi-1>plc-0', 'hmi-2>plc-0', 'hmi-3>plc-0'],
    });
    expect(t.has('hmi-0')).toBe(false);
  });

  it('names the writers in the tooltip, first few then a count', () => {
    const t = writeTargets(denseCell(6, 1)).get('plc-0')!;
    expect(writeTargetText(t, (id) => id.toUpperCase())).toBe(
      'W! Written to by 6 writers: HMI-0, HMI-1, HMI-2, HMI-3 and 2 more',
    );
  });

  it('"Writes only" keeps the write flows and the devices on them', () => {
    const out = writesOnly(denseCell(2, 3));
    expect(out.edges).toHaveLength(6);
    expect(out.nodes.map((n) => n.id).sort()).toEqual(['hmi-0', 'hmi-1', 'plc-0', 'plc-1', 'plc-2']);
    expect(out.nodeById.get('plc-0')!.degree).toBe(2);
  });

  it('leaves a model without writes as it is', () => {
    const m = denseCell(0, 3);
    expect(writesOnly(m)).toBe(m);
  });

  it('finds the mock plant writes on the zone node when the cell is collapsed', () => {
    const collapsed = aggregateGraph(res, { internetCollapsed: true });
    const t = writeTargets(collapsed);
    expect(t.size).toBeGreaterThan(0);
    for (const id of t.keys()) expect(collapsed.nodeById.has(id)).toBe(true);
  });
});

describe('path framing box', () => {
  it('pads the nodes and grows a short path to a minimum size', () => {
    const b = framingBox([
      { x: 100, y: 100 },
      { x: 140, y: 100 },
    ]);
    expect(b.x1 - b.x0).toBe(420);
    expect(b.y1 - b.y0).toBe(260);
    expect((b.x0 + b.x1) / 2).toBe(120);
  });

  it('keeps a long path whole', () => {
    const b = framingBox([
      { x: 0, y: 0 },
      { x: 2000, y: 900 },
    ]);
    expect(b.x0).toBeLessThan(0);
    expect(b.x1).toBeGreaterThan(2000);
    expect(b.y1).toBeGreaterThan(900);
  });
});

describe('"New" lens', () => {
  it('is a lens like the others', () => {
    const l = parseLens('new');
    expect(l.key).toBe('new');
    expect(l.highlightNew).toBe(true);
    expect(LENSES.at(-1)!.key).toBe('new');
  });

  it('lights new devices in place, or the zone folding them, and counts per zone', () => {
    const office = res.devices.find((d) => d.zoneId === 'zone-office')!;
    const ot = res.devices.find((d) => d.displayName === 'plc-c1-01')!;
    const zones = new Set([ot.zoneId]);
    const m = aggregateGraph(res, { internetCollapsed: true, expandedZones: zones });
    const h = newHighlight(m, { devices: [office, ot], conversations: [] });
    expect(h.marked.has(ot.id)).toBe(true);
    expect(h.nodes.has(ot.id)).toBe(true);
    // The office is collapsed: its zone node lights up, no device tag.
    const officeNode = m.deviceNode.get(office.id)!;
    expect(officeNode).not.toBe(office.id);
    expect(h.nodes.has(officeNode)).toBe(true);
    expect(h.marked.has(officeNode)).toBe(false);
    expect(h.zoneCounts.get('zone-office')).toBe(1);
    expect(h.zoneCounts.get(ot.zoneId)).toBe(1);
    expect(h.edges.size).toBe(0);
  });

  it('lights the edge standing for a new conversation, aggregated or not', () => {
    const c = res.conversations.find(
      (x) => x.srcDeviceId && x.dstDeviceId && x.srcDeviceId !== x.dstDeviceId,
    )!;
    const detail = aggregateGraph(res, { internetCollapsed: true, expandedZones: 'all', clusterMin: 0 });
    const collapsed = aggregateGraph(res, { internetCollapsed: true });
    expect(newHighlight(detail, { devices: [], conversations: [c] }).edges.size).toBe(1);
    for (const m of [detail, collapsed]) {
      const h = newHighlight(m, { devices: [], conversations: [c] });
      const a = m.deviceNode.get(c.srcDeviceId)!;
      const b = m.deviceNode.get(c.dstDeviceId)!;
      expect(h.nodes.has(a) && h.nodes.has(b)).toBe(true);
      for (const id of h.edges) {
        const e = m.edgeById.get(id)!;
        expect([a, b]).toContain(e.source);
        expect([a, b]).toContain(e.target);
        expect(e.cls).not.toBe('physical');
      }
      expect(h.nodes.has(a) && h.nodes.has(b)).toBe(true);
    }
  });

  it('places a device the model has not loaded through its zone', () => {
    const m = aggregateGraph(res, { internetCollapsed: true });
    const zone = res.zones.find((z) => z.id === 'zone-office')!;
    const h = newHighlight(m, {
      devices: [],
      conversations: [{ id: 'x', srcDeviceId: 'unknown-dev', dstDeviceId: '', dstExternalId: '' }],
      zoneOf: () => zone.id,
    });
    expect([...h.nodes]).toEqual([`zone:${zone.id}`]);
    const h2 = newHighlight(m, {
      devices: [{ id: 'unknown-dev', zoneId: zone.id }],
      conversations: [],
    });
    expect(h2.nodes.has(`zone:${zone.id}`)).toBe(true);
  });
});
