import { create } from '@bufbuild/protobuf';
import { describe, expect, it } from 'vitest';

import { GetGraphResponseSchema, GraphLayer } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import { buildDataset } from '@/mock/dataset';
import { computeGraph } from '@/mock/server';

import { forceLayout } from './force';
import { computeLayout, zoneRowOrder } from './layout';
import type { AggregateOptions } from './aggregate';
import { aggregateGraph } from './aggregate';
import { edgeWidth, groupId } from './model';

/** Full detail: every zone expanded, no clustering (what the map showed before aggregation existed). */
const buildModel = (
  res: Parameters<typeof aggregateGraph>[0],
  o: { expanded?: Set<string>; focus?: AggregateOptions['focus'] } = {},
) => aggregateGraph(res, { expandedZones: 'all', clusterMin: 0, expandedGroups: o.expanded, focus: o.focus });
import { shortestPath } from './path';

const NOW = Date.UTC(2026, 11, 4, 12, 0, 0);
const ds = buildDataset(NOW);
const ALL = [GraphLayer.PHYSICAL, GraphLayer.INTERNAL_FLOWS, GraphLayer.EXTERNAL_FLOWS];
const graph = (filter = '', site = 'site-lyon', layers = ALL) =>
  computeGraph(ds, {
    siteId: site,
    filter,
    layers,
    maxNodes: 5000,
    window: { $typeName: 'scanit.v1.TimeRange', from: msToTs(NOW - 86_400_000), to: msToTs(NOW) },
  });

function shuffled<T>(arr: readonly T[]): T[] {
  const out = [...arr];
  let seed = 7;
  for (let i = out.length - 1; i > 0; i--) {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    const j = seed % (i + 1);
    [out[i], out[j]] = [out[j]!, out[i]!];
  }
  return out;
}

describe('buildModel', () => {
  const res = graph();
  const model = buildModel(res);

  it('keeps every device and aggregates externals per organisation', () => {
    expect(model.nodes.filter((n) => n.type === 'device')).toHaveLength(res.devices.length);
    const ms = model.nodeById.get(groupId('net:microsoft corporation'))!;
    expect(ms.type).toBe('group');
    expect(ms.group!.members.length).toBeGreaterThan(1);
    expect(model.nodes.filter((n) => n.type !== 'device').length).toBeLessThan(res.externals.length);
  });

  it('marks third-party destinations and classifies edges', () => {
    const tp = model.nodes.filter((n) => n.type !== 'device' && n.thirdParty);
    expect(tp.length).toBeGreaterThanOrEqual(2);
    const classes = new Set(model.edges.map((e) => e.cls));
    expect(classes).toEqual(new Set(['physical', 'internal', 'internet', 'third_party']));
    // A third-party flow between two internal devices stays third-party.
    expect(
      model.edges.some((e) => e.cls === 'third_party' && model.nodeById.get(e.target)!.type === 'device'),
    ).toBe(true);
  });

  it('merges conversations between the same pair and sums their volume', () => {
    const multi = model.edges.find((e) => e.conversations.length > 1)!;
    expect(multi).toBeDefined();
    expect(multi.bytes).toBe(
      multi.conversations.reduce((a, c) => a + Number(c.bytesIn) + Number(c.bytesOut), 0),
    );
  });

  it('expands a group into its members on demand', () => {
    const expanded = buildModel(res, { expanded: new Set(['net:microsoft corporation']) });
    expect(expanded.nodeById.has(groupId('net:microsoft corporation'))).toBe(false);
    expect(expanded.nodes.filter((n) => n.groupKey === 'net:microsoft corporation').length).toBeGreaterThan(
      1,
    );
  });

  it('flags provisional and inferred devices', () => {
    expect(model.nodes.some((n) => n.inferred)).toBe(true);
    expect(model.nodes.some((n) => n.provisional && !n.inferred)).toBe(true);
  });

  it('limits the model to a neighbourhood', () => {
    const plc = res.devices.find((d) => d.displayName === 'plc-c1-01')!;
    const one = buildModel(res, { focus: { id: plc.id, hops: 1 } });
    const two = buildModel(res, { focus: { id: plc.id, hops: 2 } });
    expect(one.nodes.length).toBeGreaterThan(3);
    expect(one.nodes.length).toBeLessThan(two.nodes.length);
    expect(two.nodes.length).toBeLessThan(model.nodes.length);
    expect(one.edges.every((e) => one.nodeById.has(e.source) && one.nodeById.has(e.target))).toBe(true);
  });

  it('does not depend on the order of the response', () => {
    const again = buildModel(
      create(GetGraphResponseSchema, {
        ...res,
        devices: shuffled(res.devices),
        externals: shuffled(res.externals),
        links: shuffled(res.links),
        conversations: shuffled(res.conversations),
      }),
    );
    expect(again.nodes.map((n) => n.id)).toEqual(model.nodes.map((n) => n.id));
    expect(again.edges.map((e) => [e.id, e.bytes])).toEqual(model.edges.map((e) => [e.id, e.bytes]));
  });

  it('drops edges whose endpoints are missing instead of failing', () => {
    const broken = create(GetGraphResponseSchema, { ...res, devices: res.devices.slice(0, 10) });
    const m = buildModel(broken);
    expect(m.edges.every((e) => m.nodeById.has(e.source) && m.nodeById.has(e.target))).toBe(true);
  });

  it('scales edge width with the logarithm of the volume', () => {
    const w = (bytes: number) => edgeWidth({ cls: 'internal', bytes });
    expect(w(1e9)).toBeGreaterThan(w(1e6));
    expect(w(1e6)).toBeGreaterThan(w(1e3));
    expect(w(1e15)).toBeLessThanOrEqual(6);
    expect(edgeWidth({ cls: 'third_party', bytes: 1e6 })).toBeGreaterThan(w(1e6));
  });
});

describe('computeLayout', () => {
  const res = graph();
  const model = buildModel(res);
  const layout = computeLayout(model);

  it('positions every node', () => {
    expect(layout.positions.size).toBe(model.nodes.length);
  });

  it('is deterministic and independent of input order', () => {
    const again = computeLayout(
      buildModel(
        create(GetGraphResponseSchema, {
          ...res,
          zones: shuffled(res.zones),
          devices: shuffled(res.devices),
          externals: shuffled(res.externals),
          conversations: shuffled(res.conversations),
        }),
      ),
    );
    expect([...again.positions.entries()].sort()).toEqual([...layout.positions.entries()].sort());
    expect(again.regions.map((r) => [r.id, r.x, r.y, r.w, r.h])).toEqual(
      layout.regions.map((r) => [r.id, r.x, r.y, r.w, r.h]),
    );
  });

  it('never puts two nodes on the same spot', () => {
    const seen = new Set([...layout.positions.values()].map((p) => `${Math.round(p.x)}:${Math.round(p.y)}`));
    expect(seen.size).toBe(layout.positions.size);
  });

  it('keeps devices inside their zone box and zone boxes apart', () => {
    for (const n of model.nodes) {
      if (n.type !== 'device') continue;
      // Devices without a zone (unplaced, pending review) sit in the "No zone" box.
      const r = layout.regions.find((x) => x.id === (n.zoneId || '__nozone'))!;
      const p = layout.positions.get(n.id)!;
      expect(p.x).toBeGreaterThan(r.x);
      expect(p.x).toBeLessThan(r.x + r.w);
      expect(p.y).toBeGreaterThan(r.y);
      expect(p.y).toBeLessThan(r.y + r.h);
    }
    const rs = layout.regions;
    for (let i = 0; i < rs.length; i++) {
      for (let j = i + 1; j < rs.length; j++) {
        const a = rs[i]!;
        const b = rs[j]!;
        const overlap = a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
        expect(overlap, `${a.id} overlaps ${b.id}`).toBe(false);
      }
    }
  });

  it('orders rows: the perimeter (internet, DMZ, third parties), IT, then OT by Purdue level', () => {
    // Boxes of one row share a centre line (shorter ones are centred on the row).
    const y = (id: string) => {
      const r = layout.regions.find((x) => x.id === id)!;
      return Math.round(r.y + r.h / 2);
    };
    // The DMZ sits between the internet (left) and third parties (right), in one row.
    const box = (id: string) => layout.regions.find((x) => x.id === id)!;
    expect(y('internet')).toBe(y('zone-dmz'));
    expect(box('internet').x + box('internet').w).toBeLessThan(box('zone-dmz').x);
    expect(box('zone-dmz').x + box('zone-dmz').w).toBeLessThan(box('third_party').x);
    expect(y('zone-dmz')).toBeLessThan(y('zone-office'));
    expect(y('zone-office')).toBe(y('zone-servers'));
    expect(y('zone-office')).toBeLessThan(y('zone-ot-sup'));
    expect(y('zone-ot-sup')).toBeLessThan(y('zone-ot-cell1'));
    expect(y('zone-ot-cell1')).toBe(y('zone-ot-cell2'));
    expect(zoneRowOrder({ kind: 2, purdueLevel: 0 })).toBeGreaterThan(
      zoneRowOrder({ kind: 2, purdueLevel: 3 }),
    );
  });

  it('separates third parties from the rest of the internet', () => {
    const tp = layout.regions.find((r) => r.type === 'third_party')!;
    const net = layout.regions.find((r) => r.type === 'internet')!;
    expect(tp).toBeDefined();
    expect(tp.x).toBeGreaterThan(net.x + net.w);
  });

  it('lays out 2,000 nodes and 10,000 edges quickly', () => {
    const big = graph('', 'site-stress');
    expect(big.devices.length).toBe(2000);
    expect(big.links.length + big.conversations.length).toBeGreaterThan(9000);
    const t0 = performance.now();
    const m = buildModel(big);
    const l = computeLayout(m);
    const elapsed = performance.now() - t0;
    expect(l.positions.size).toBe(m.nodes.length);
    expect(elapsed).toBeLessThan(1500);
  });

  it('force layout is deterministic too', () => {
    const small = buildModel(graph('zone:ot'));
    const start = computeLayout(small).positions;
    expect([...forceLayout(small, start).entries()]).toEqual([...forceLayout(small, start).entries()]);
  });
});

describe('shortestPath', () => {
  const model = buildModel(graph());
  const id = (name: string) => model.nodes.find((n) => n.label === name)!.id;

  it('finds the vendor path into cell 2', () => {
    const acme = model.nodes.find((n) => n.type !== 'device' && n.label.includes('acme'))!;
    const p = shortestPath(model, acme.id, id('plc-c2-01'))!;
    expect(p.nodes.map((n) => model.nodeById.get(n)!.label)).toEqual([
      acme.label,
      'lte-router-acme',
      'plc-c2-01',
    ]);
    expect(p.edges).toHaveLength(2);
    expect(p.edges.every((e) => model.edgeById.has(e))).toBe(true);
  });

  it('returns null when nodes are not connected over the visible edges', () => {
    const physicalOnly = buildModel(graph('', 'site-lyon', [GraphLayer.PHYSICAL]));
    const a = physicalOnly.nodes.find((n) => n.label === 'plc-c1-01')!.id;
    expect(shortestPath(physicalOnly, a, 'does-not-exist')).toBeNull();
    const isolated = physicalOnly.nodes.find((n) => n.degree === 0);
    if (isolated) expect(shortestPath(physicalOnly, a, isolated.id)).toBeNull();
  });

  it('handles a path to itself', () => {
    expect(shortestPath(model, id('dc-01'), id('dc-01'))).toEqual({ nodes: [id('dc-01')], edges: [] });
  });
});
