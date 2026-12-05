import { describe, expect, it } from 'vitest';

import { DeviceKind, ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Zone } from '@/gen/scanit/v1/query_pb';

import { computeLayout, TIER_CELL_W, tierOf } from './layout';
import { getLinkHover, setLinkHover, subscribeLinkHover } from './linkHover';
import type { GNode } from './model';
import { activeProtocols, clearProtocols, toggleProtocol } from './protoFilter';

const zone = {
  id: 'z1',
  name: 'cell',
  kind: ZoneKind.OT,
  purdueLevel: 1,
  cidrs: [],
  passiveOnly: false,
} as unknown as Zone;
const dev = (id: string, kind: DeviceKind): GNode => ({
  id,
  type: 'device',
  label: id,
  zoneId: 'z1',
  kind,
  provisional: false,
  inferred: false,
  thirdParty: false,
  degree: 0,
  bytes: 0,
});

describe('tiers inside an expanded zone', () => {
  it('maps roles to Purdue-like tiers', () => {
    expect(tierOf({ kind: DeviceKind.SWITCH })).toBe(0);
    expect(tierOf({ kind: DeviceKind.FIREWALL })).toBe(0);
    expect(tierOf({ kind: DeviceKind.SERVER })).toBe(1);
    expect(tierOf({ kind: DeviceKind.HMI })).toBe(1);
    expect(tierOf({ kind: DeviceKind.ENGINEERING_STATION })).toBe(1);
    expect(tierOf({ kind: DeviceKind.PLC })).toBe(2);
    expect(tierOf({ kind: DeviceKind.RTU })).toBe(2);
    expect(tierOf({ kind: DeviceKind.IOT })).toBe(3);
    expect(tierOf({ kind: DeviceKind.UNSPECIFIED })).toBe(3);
  });

  const nodes = [
    dev('io-1', DeviceKind.IOT),
    dev('plc-1', DeviceKind.PLC),
    dev('sw-1', DeviceKind.SWITCH),
    dev('hmi-1', DeviceKind.HMI),
    ...Array.from({ length: 9 }, (_, i) => dev(`plc-${i + 2}`, DeviceKind.PLC)),
    dev('rtu-1', DeviceKind.RTU),
    dev('unknown', DeviceKind.UNSPECIFIED),
  ];
  const layout = computeLayout({ nodes, zones: [zone] });
  const y = (id: string) => layout.positions.get(id)!.y;
  const x = (id: string) => layout.positions.get(id)!.x;

  it('stacks network gear, stations, controllers, then field devices', () => {
    expect(y('sw-1')).toBeLessThan(y('hmi-1'));
    expect(y('hmi-1')).toBeLessThan(y('plc-1'));
    expect(Math.max(...nodes.filter((n) => tierOf(n) === 2).map((n) => y(n.id)))).toBeLessThan(y('io-1'));
    expect(y('io-1')).toBe(y('unknown'));
  });

  it('aligns nodes on a grid with room for labels', () => {
    const plcs = nodes.filter((n) => tierOf(n) === 2);
    const rows = new Set(plcs.map((n) => y(n.id)));
    // 11 controllers wrap into balanced rows, not a full row and a straggler.
    expect(rows.size).toBe(2);
    const counts = [...rows].map((r) => plcs.filter((n) => y(n.id) === r).length);
    expect(Math.abs(counts[0]! - counts[1]!)).toBeLessThanOrEqual(1);
    for (const n of plcs) expect(((x(n.id) - x('plc-1')) / (TIER_CELL_W / 2)) % 1).toBeCloseTo(0);
    const row = plcs.filter((n) => y(n.id) === y('plc-1')).map((n) => x(n.id));
    row.sort((a, b) => a - b);
    for (let i = 1; i < row.length; i++) expect(row[i]! - row[i - 1]!).toBeGreaterThanOrEqual(TIER_CELL_W);
  });

  it('captions each tier, top to bottom', () => {
    const r = layout.regions[0]!;
    expect(r.tiers?.map((t) => t.label)).toEqual([
      'Network',
      'Servers & stations',
      'Controllers',
      'Field & endpoints',
    ]);
    const ys = r.tiers!.map((t) => t.y);
    expect([...ys].sort((a, b) => a - b)).toEqual(ys);
    expect(ys[2]!).toBeLessThan(y('plc-1'));
    expect(ys[2]!).toBeGreaterThan(y('hmi-1'));
  });

  it('skips captions when a zone has a single tier', () => {
    const l = computeLayout({ nodes: [dev('a', DeviceKind.PLC), dev('b', DeviceKind.PLC)], zones: [zone] });
    expect(l.regions[0]!.tiers).toBeUndefined();
  });
});

describe('protocol quick filter', () => {
  it('adds to, removes from and drops the proto: term, keeping the rest', () => {
    expect(toggleProtocol('', 'modbus')).toBe('proto:modbus');
    expect(toggleProtocol('zone:ot', 'modbus')).toBe('zone:ot proto:modbus');
    expect(toggleProtocol('zone:ot proto:modbus', 's7comm')).toBe('zone:ot proto:modbus,s7comm');
    expect(toggleProtocol('zone:ot proto:modbus,s7comm kind:plc', 'modbus')).toBe(
      'zone:ot proto:s7comm kind:plc',
    );
    expect(toggleProtocol('zone:ot proto:modbus', 'modbus')).toBe('zone:ot');
    // A negated term is another question: left alone.
    expect(toggleProtocol('!proto:dns', 'https')).toBe('!proto:dns proto:https');
  });

  it('reads and clears the active protocols', () => {
    expect(activeProtocols('zone:ot proto:Modbus,s7comm')).toEqual(['modbus', 's7comm']);
    expect(activeProtocols('!proto:dns')).toEqual([]);
    expect(clearProtocols('zone:ot proto:modbus kind:plc')).toBe('zone:ot kind:plc');
  });
});

describe('link hover store', () => {
  it('notifies subscribers once per change and stops after unsubscribe', () => {
    const seen: unknown[] = [];
    const off = subscribeLinkHover((v) => seen.push(v));
    setLinkHover({ from: 'a', to: 'b' });
    setLinkHover({ from: 'a', to: 'b' });
    setLinkHover(null);
    off();
    setLinkHover({ from: 'c', to: 'd' });
    expect(seen).toEqual([{ from: 'a', to: 'b' }, null]);
    expect(getLinkHover()).toEqual({ from: 'c', to: 'd' });
    setLinkHover(null);
  });
});
