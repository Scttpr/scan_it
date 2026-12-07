import { create } from '@bufbuild/protobuf';
import { createClient } from '@connectrpc/connect';
import { describe, expect, it } from 'vitest';

import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Zone } from '@/gen/scanit/v1/query_pb';
import { QueryService, ZoneSchema } from '@/gen/scanit/v1/query_pb';
import { createMockServer } from '@/mock/server';
import { TEST_NOW } from '@/test/render';

import { computeLayout } from './layout';
import { edgeConversationCount, edgeLinkCount, nodeCount, zoneNodeId } from './model';
import { summaryModel } from './summary';
import {
  AUTO_GROUP_MIN_ZONES,
  FOCUS_MIN_ZONES,
  foldGroups,
  groupKeyOf,
  groupOfZone,
  groupZoneId,
  groupZones,
  onlyGroupZones,
  openGroupKeys,
  parseGroupBy,
  resolveGrouping,
  unitCount,
} from './zoneGroups';

const ALL = { physical: true, internal: true, external: true };

const z = (name: string, kind = ZoneKind.IT, purdueLevel = 4, deviceCount = 10): Zone =>
  create(ZoneSchema, { id: `z-${name}`, siteId: 's', name, kind, purdueLevel, deviceCount });

const offices = Array.from({ length: 49 }, (_, i) => z(`office-b${String(i + 1).padStart(3, '0')}`));
const plant = [
  z('office'),
  z('servers'),
  z('dmz', ZoneKind.DMZ, 3),
  z('remote-access', ZoneKind.DMZ, 3),
  z('cell-a', ZoneKind.OT, 1),
  z('cell-b', ZoneKind.OT, 1),
  z('scada', ZoneKind.OT, 2),
];

describe('zone groups', () => {
  it('detects a numbered name pattern and labels it with its range', () => {
    const g = groupZones([...plant, ...offices], 'prefix');
    expect(g).toHaveLength(1);
    expect(g[0]).toMatchObject({ label: 'office-b001–049', kind: ZoneKind.IT, filter: 'zone:office-b*' });
    expect(g[0]!.zoneIds).toHaveLength(49);
    expect(g[0]!.deviceCount).toBe(490);
    // A gap in the numbers reads "…", not a range.
    const gap = groupZones([z('line-1'), z('line-2'), z('line-7')], 'prefix');
    expect(gap[0]!.label).toBe('line-1…7');
  });

  it('groups names sharing a first word, but never two zones alone nor across kinds', () => {
    const g = groupZones(
      [
        z('plant-north'),
        z('plant-south'),
        z('plant-east'),
        z('cell-a', ZoneKind.OT),
        z('cell-b', ZoneKind.OT),
      ],
      'prefix',
    );
    expect(g.map((x) => x.label)).toEqual(['plant-*']);
    const mixed = groupZones([z('line-1'), z('line-2', ZoneKind.OT), z('line-3')], 'prefix');
    expect(mixed).toEqual([]);
  });

  it('groups by Purdue level within a kind, and by kind', () => {
    const p = groupZones(plant, 'purdue');
    expect(p.map((g) => g.label)).toEqual(['L1 · OT', 'L3 · DMZ', 'L4 · IT']);
    expect(p[0]!.title).toContain('basic control');
    expect(p[0]!.filter).toBe('zone:cell-a,cell-b');
    const k = groupZones(plant, 'kind');
    expect(k.map((g) => [g.label, g.filter])).toEqual([
      ['DMZ zones', 'zone:dmz'],
      ['IT zones', 'zone:it'],
      ['OT zones', 'zone:ot'],
    ]);
  });

  it('chooses no grouping for a small site and the best dimension for a large one', () => {
    expect(resolveGrouping('auto', plant)).toMatchObject({ dim: 'none', auto: true, groups: [] });
    const big = resolveGrouping('auto', [...plant, ...offices]);
    expect(big).toMatchObject({ dim: 'prefix', auto: true });
    expect(unitCount(56, big.groups)).toBeLessThanOrEqual(AUTO_GROUP_MIN_ZONES);
    // No name pattern: Purdue level.
    const odd = Array.from({ length: 20 }, (_, i) =>
      z(`${'abcdefghijklmnopqrst'[i]}zone`, ZoneKind.OT, i % 3),
    );
    expect(resolveGrouping('auto', odd).dim).toBe('purdue');
    // An explicit choice applies whatever the size; empty zones are left out.
    expect(resolveGrouping('kind', plant).groups).toHaveLength(3);
    expect(resolveGrouping('none', [...plant, ...offices]).groups).toEqual([]);
    expect(
      resolveGrouping(
        'prefix',
        offices.map((o) => ({ ...o, deviceCount: 0 })),
      ).groups,
    ).toEqual([]);
  });

  it('keeps open the groups opened by hand or holding an expanded zone', () => {
    const groups = groupZones(plant, 'purdue');
    const ot = groups.find((g) => g.label === 'L1 · OT')!;
    expect([...openGroupKeys(groups, new Set(), new Set(['z-cell-a']))]).toEqual([ot.key]);
    expect(openGroupKeys(groups, 'all', new Set()).size).toBe(3);
    expect(openGroupKeys(groups, new Set(), 'all').size).toBe(3);
    expect(groupOfZone(groups, 'z-scada')).toBeUndefined();
    expect(groupKeyOf(groupZoneId(ot.key))).toBe(ot.key);
    expect(groupKeyOf('z-cell-a')).toBeUndefined();
    expect(parseGroupBy('kind')).toBe('kind');
    expect(parseGroupBy('bogus')).toBe('auto');
    expect(parseGroupBy(null)).toBe('auto');
  });
});

describe('folding groups on the Big Plant overview (mock)', () => {
  const setup = async () => {
    const server = createMockServer(() => 'admin', TEST_NOW);
    const q = createClient(QueryService, server.transport);
    const summary = await q.getGraphSummary({ siteId: 'site-big', filter: '' });
    const base = summaryModel(
      { summary, parts: [], loadedZones: new Set(), layers: ALL },
      { internetCollapsed: true },
    );
    const grouping = resolveGrouping('auto', summary.zones);
    return { summary, base, grouping };
  };

  it('draws one node for 49 office zones with summed counts and edges', async () => {
    const { base, grouping } = await setup();
    expect(grouping.dim).toBe('prefix');
    const office = grouping.groups[0]!;
    const m = foldGroups(base, grouping.groups, new Set());
    const node = m.nodeById.get(zoneNodeId(groupZoneId(office.key)))!;
    expect(node.type).toBe('zone');
    expect(node.zoneGroup?.zones).toHaveLength(49);
    // The group stands for every device of its zones.
    const devices = office.zoneIds.reduce((a, id) => a + nodeCount(base.nodeById.get(zoneNodeId(id))!), 0);
    expect(nodeCount(node)).toBe(devices);
    expect(m.zones.some((x) => office.zoneIds.includes(x.id))).toBe(false);
    expect(m.zones.find((x) => x.id === groupZoneId(office.key))?.kind).toBe(ZoneKind.IT);
    // No edge still points at a folded zone; totals are conserved.
    const folded = new Set(office.zoneIds.map(zoneNodeId));
    expect(m.edges.some((e) => folded.has(e.source) || folded.has(e.target))).toBe(false);
    const total = (mm: typeof base, cls: string) =>
      mm.edges.filter((e) => e.cls === cls).reduce((a, e) => a + edgeConversationCount(e), 0) +
      mm.nodes.reduce((a, n) => a + (cls === 'internal' ? (n.innerConversations ?? 0) : 0), 0);
    expect(total(m, 'internal')).toBe(total(base, 'internal'));
    const links = (mm: typeof base) =>
      mm.edges.filter((e) => e.cls === 'physical').reduce((a, e) => a + edgeLinkCount(e), 0);
    expect(links(m)).toBeLessThanOrEqual(links(base));
    // At most one edge per pair of nodes and class.
    const pairs = m.edges.map((e) => `${e.cls}:${[e.source, e.target].sort().join('|')}`);
    expect(new Set(pairs).size).toBe(pairs.length);
    expect(m.zoneGroups).toEqual([expect.objectContaining({ key: office.key, open: false })]);
    // The layout draws a handful of boxes instead of 56.
    const layout = computeLayout(m);
    expect(layout.regions.filter((r) => r.type === 'zone').length).toBeLessThanOrEqual(10);
    expect(layout.regions.find((r) => r.zone?.id === groupZoneId(office.key))?.groupZones).toBe(49);
  });

  it('leaves an open group as zones and frames them together', async () => {
    const { base, grouping } = await setup();
    const office = grouping.groups[0]!;
    const m = foldGroups(base, grouping.groups, new Set([office.key]));
    expect(m.nodes.length).toBe(base.nodes.length);
    const layout = computeLayout(m);
    const frames = layout.groupFrames.filter((f) => f.key === office.key);
    expect(frames.length).toBeGreaterThan(0);
    expect(frames.filter((f) => f.first)).toHaveLength(1);
    // Every member box lies inside one of the group's frames.
    for (const id of office.zoneIds) {
      const r = layout.regions.find((x) => x.zone?.id === id)!;
      expect(
        frames.some((f) => r.x >= f.x && r.y >= f.y && r.x + r.w <= f.x + f.w && r.y + r.h <= f.y + f.h),
      ).toBe(true);
    }
  });

  it('shows an open group on its own: its zones and the edges between them only', async () => {
    const { base, grouping } = await setup();
    const office = grouping.groups[0]!;
    expect(office.zoneIds.length).toBeGreaterThanOrEqual(FOCUS_MIN_ZONES);
    const open = foldGroups(base, grouping.groups, new Set([office.key]));
    const m = onlyGroupZones(open, office.zoneIds);
    const members = new Set(office.zoneIds);
    expect(m.zones.map((x) => x.id).sort()).toEqual([...members].sort());
    expect(m.nodes.every((n) => members.has(n.zoneId!))).toBe(true);
    expect(m.edges.every((e) => m.nodeById.has(e.source) && m.nodeById.has(e.target))).toBe(true);
    expect(m.zoneGroups).toEqual([expect.objectContaining({ key: office.key, open: true })]);
    const layout = computeLayout(m);
    expect(layout.regions.filter((r) => r.type === 'zone')).toHaveLength(49);
  });

  it('keeps a pinned device drawn inside its collapsed group', async () => {
    const server = createMockServer(() => 'admin', TEST_NOW);
    const q = createClient(QueryService, server.transport);
    const summary = await q.getGraphSummary({ siteId: 'site-big', filter: '' });
    const grouping = resolveGrouping('auto', summary.zones);
    const office = grouping.groups[0]!;
    const dev = server.dataset.devices.find((d) => d.zoneId === office.zoneIds[3])!;
    const part = await q.getGraph({ siteId: 'site-big', filter: `device:${dev.id}`, layers: [1, 2, 3] });
    const base = summaryModel(
      { summary, parts: [{ res: part }], loadedZones: new Set(), layers: ALL },
      { internetCollapsed: true, pinned: new Set([dev.id]) },
    );
    const m = foldGroups(base, grouping.groups, new Set());
    expect(m.nodeById.get(dev.id)?.zoneId).toBe(groupZoneId(office.key));
    expect(m.edges.every((e) => m.nodeById.has(e.source) && m.nodeById.has(e.target))).toBe(true);
  });
});
