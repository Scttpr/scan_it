import { describe, expect, it } from 'vitest';

import { GraphLayer } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import { buildDataset } from '@/mock/dataset';
import { computeGraph } from '@/mock/server';

import { aggregateGraph } from './aggregate';
import { applyLens, LENSES, parseLens } from './lens';

const NOW = Date.UTC(2026, 11, 4, 12, 0, 0);
const ds = buildDataset(NOW);
const res = computeGraph(ds, {
  siteId: 'site-lyon',
  filter: '',
  layers: [GraphLayer.PHYSICAL, GraphLayer.INTERNAL_FLOWS, GraphLayer.EXTERNAL_FLOWS],
  maxNodes: 1_000_000,
  window: { $typeName: 'scanit.v1.TimeRange', from: msToTs(NOW - 86_400_000), to: msToTs(NOW) },
});
const plc = res.devices.find((d) => d.displayName === 'plc-c1-01')!.id;
const lens = (k: string) => parseLens(k);

describe('lenses', () => {
  it('reads the URL key, overview by default', () => {
    expect(parseLens(null).key).toBe('overview');
    expect(parseLens('nope').key).toBe('overview');
    expect(parseLens('vendors').label).toBe('Third-party access');
    expect(new Set(LENSES.map((l) => l.key)).size).toBe(LENSES.length);
  });

  it('leaves the overview untouched', () => {
    const m = aggregateGraph(res, { internetCollapsed: true });
    expect(applyLens(m, lens('overview'))).toBe(m);
  });

  it('keeps only third-party edges and the nodes on them', () => {
    const m = applyLens(aggregateGraph(res, { internetCollapsed: true }), lens('vendors'));
    expect(m.edges.length).toBeGreaterThan(0);
    expect(m.edges.every((e) => e.cls === 'third_party')).toBe(true);
    for (const n of m.nodes) expect(n.degree).toBeGreaterThan(0);
    // The folded internet does not answer "which vendors reach in".
    expect(m.nodes.some((n) => n.group?.key === '*internet')).toBe(false);
    expect(m.nodeById.size).toBe(m.nodes.length);
  });

  it('keeps the focused node even when it has no edge of the lens', () => {
    const m = aggregateGraph(res, { internetCollapsed: true, focus: { id: plc, hops: 1 } });
    const out = applyLens(m, lens('internet'));
    expect(out.nodes.some((n) => n.id === m.focus!.start)).toBe(true);
  });

  it('restricts the OT lens to OT zones and what they talk to directly', () => {
    const ot = new Set(res.zones.filter((z) => z.kind === 2).map((z) => z.id));
    const m = applyLens(aggregateGraph(res, { internetCollapsed: true, expandedZones: ot }), lens('ot'));
    const inOt = (id: string) => ot.has(m.nodeById.get(id)?.zoneId ?? '');
    expect(m.edges.length).toBeGreaterThan(0);
    for (const e of m.edges) expect(inOt(e.source) || inOt(e.target)).toBe(true);
    // Other zones appear only as direct context (e.g. an office workstation reaching SCADA).
    for (const n of m.nodes.filter((x) => !inOt(x.id)))
      expect(
        m.edges.some((e) => (e.source === n.id && inOt(e.target)) || (e.target === n.id && inOt(e.source))),
      ).toBe(true);
    expect(m.nodes.some((n) => n.zoneId === 'zone-guest')).toBe(false);
  });
});

describe('directional focus on the model', () => {
  it('reports upstream and downstream counts and keeps only the asked side', () => {
    const both = aggregateGraph(res, { internetCollapsed: true, focus: { id: plc, hops: 2 } });
    const up = aggregateGraph(res, { internetCollapsed: true, focus: { id: plc, hops: 2, dir: 'in' } });
    expect(up.focus).toMatchObject({ start: plc, dir: 'in', hops: 2 });
    expect(up.focus!.upstream).toBe(both.focus!.upstream);
    expect(up.focus!.upstream).toBeGreaterThan(0);
    expect(up.nodes.length).toBe(up.focus!.upstream + 1);
    expect(up.nodes.length).toBeLessThanOrEqual(both.nodes.length);
  });
});
