import type { MessageInitShape } from '@bufbuild/protobuf';
import { create } from '@bufbuild/protobuf';
import { createClient } from '@connectrpc/connect';
import { describe, expect, it } from 'vitest';

import { DeviceKind, FlowClass, ZoneKind } from '@/gen/scanit/v1/model_pb';
import {
  ConversationSchema,
  DeviceSummarySchema,
  ExternalEndpointSchema,
  QueryService,
  ZoneSchema,
} from '@/gen/scanit/v1/query_pb';
import { buildAccessPaths } from '@/lib/remoteAccess';
import { createMockServer } from '@/mock/server';
import { msToTs } from '@/lib/format';
import { TEST_NOW } from '@/test/render';

import { accessChainsTo } from './access';
import { barFraction, buildDependencies, classify, worstRisk } from './dependencies';
import { cablingImpact, countBy, dependents, isInfrastructure } from './impact';

const zone = (id: string, name: string, kind: ZoneKind, purdueLevel = -1) =>
  create(ZoneSchema, { id, name, kind, purdueLevel });
const ZONES = [
  zone('office', 'office', ZoneKind.IT),
  zone('sup', 'ot-supervision', ZoneKind.OT, 3),
  zone('dmz', 'dmz', ZoneKind.DMZ),
  zone('cell', 'ot-cell-1', ZoneKind.OT, 1),
];
const dev = (id: string, zoneId: string, kind = DeviceKind.SERVER) =>
  create(DeviceSummarySchema, { id, zoneId, displayName: id, kind });
const conv = (p: MessageInitShape<typeof ConversationSchema>) =>
  create(ConversationSchema, {
    flowClass: FlowClass.INTERNAL,
    transport: 1,
    bytesOut: 1000n,
    lastSeen: msToTs(TEST_NOW),
    ...p,
  });

const DEVICES = new Map(
  [
    dev('plc', 'cell', DeviceKind.PLC),
    dev('hmi', 'cell', DeviceKind.HMI),
    dev('scada', 'sup'),
    dev('ws', 'office', DeviceKind.WORKSTATION),
    dev('io', 'cell', DeviceKind.IOT),
  ].map((d) => [d.id, d]),
);
const EXT = create(ExternalEndpointSchema, { id: 'x1', ip: '146.254.1.1', asOrg: 'Siemens AG' });

describe('device dependencies', () => {
  const convs = [
    conv({
      id: 'c1',
      srcDeviceId: 'hmi',
      dstDeviceId: 'plc',
      appProto: 's7comm',
      appProtoDecoded: true,
      dstPort: 102,
      bytesOut: 5000n,
      writesObserved: true,
    }),
    conv({
      id: 'c2',
      srcDeviceId: 'scada',
      dstDeviceId: 'plc',
      appProto: 's7comm',
      appProtoDecoded: true,
      dstPort: 102,
      bytesOut: 90000n,
    }),
    conv({
      id: 'c3',
      srcDeviceId: 'scada',
      dstDeviceId: 'plc',
      appProto: 'modbus',
      appProtoDecoded: false,
      dstPort: 502,
      sampled: true,
    }),
    conv({ id: 'c4', srcDeviceId: 'ws', dstDeviceId: 'plc', dstPort: 8080 }),
    conv({
      id: 'c5',
      srcDeviceId: 'plc',
      dstDeviceId: 'io',
      appProto: 'profinet',
      appProtoDecoded: true,
      transport: 2,
      dstPort: 34964,
    }),
    conv({
      id: 'c6',
      srcDeviceId: 'plc',
      dstExternalId: 'x1',
      inbound: true,
      flowClass: FlowClass.THIRD_PARTY,
    }),
    conv({ id: 'c7', srcDeviceId: 'hmi', dstDeviceId: 'scada' }),
  ];
  const deps = buildDependencies({
    self: DEVICES.get('plc')!,
    conversations: convs,
    devices: DEVICES,
    externals: new Map([[EXT.id, EXT]]),
    zones: ZONES,
  });

  it('reads direction from the initiator, inbound externals as upstream', () => {
    expect(classify(convs[0]!, 'plc')?.side).toBe('upstream');
    expect(classify(convs[4]!, 'plc')?.side).toBe('downstream');
    expect(classify(convs[5]!, 'plc')).toEqual({ side: 'upstream', peerExternal: 'x1' });
    expect(classify(convs[6]!, 'plc')).toBeUndefined();
  });

  it('groups peers by zone, own zone first, then the Purdue order', () => {
    expect(deps.upstream.map((g) => g.axis.label)).toEqual([
      'ot-cell-1',
      'ot-supervision',
      'office',
      'Third parties',
    ]);
    expect(deps.downstream.map((g) => g.axis.label)).toEqual(['ot-cell-1']);
    expect(deps.upstream[0]!.own).toBe(true);
    expect(deps.peerCount).toEqual({ upstream: 4, downstream: 1 });
  });

  it('merges a peer’s conversations and keeps the decoded / guessed / sampled conventions', () => {
    const scada = deps.upstream[1]!.peers[0]!;
    expect(scada.name).toBe('scada');
    expect(scada.conversations).toHaveLength(2);
    expect(scada.protos.map((p) => p.text)).toEqual(['s7comm', 'modbus?']);
    expect(scada.protos[1]!.decoded).toBe(false);
    expect(scada.protos[1]!.ports).toEqual(['TCP/502']);
    expect(scada.sampled).toBe(true);
    // Unknown protocol: the port stands in.
    expect(deps.upstream[2]!.peers[0]!.protos[0]!.text).toBe('TCP/8080');
    expect(deps.upstream[0]!.peers[0]!.writes).toBe(true);
  });

  it('flags zone crossings with the flow matrix rules', () => {
    const office = deps.upstream.find((g) => g.axis.label === 'office')!;
    expect(worstRisk(office.risks)).toBe('violation');
    expect(office.risks[0]!.why).toMatch(/reaches OT directly/);
    const tp = deps.upstream.find((g) => g.axis.label === 'Third parties')!;
    expect(worstRisk(tp.risks)).toBe('violation');
    expect(tp.peers[0]!.name).toBe('Siemens AG');
    expect(tp.peers[0]!.id).toBe('x1');
    expect(worstRisk(deps.upstream[0]!.risks)).toBeUndefined();
  });

  it('lists what depends on an endpoint', () => {
    expect(dependents(deps).map((p) => p.name)).toEqual(['hmi', 'scada', 'ws', 'Siemens AG']);
  });

  it('scales volume bars without hiding small peers', () => {
    expect(barFraction(0, 100)).toBe(0);
    expect(barFraction(100, 100)).toBe(1);
    expect(barFraction(1, 1_000_000)).toBeGreaterThan(0);
  });
});

describe('cabling impact', () => {
  //   fw — core — acc — ws1, ws2
  //          \— cell — plc1, plc2
  //   ap hangs off acc and off cell (redundant)
  const links = [
    ['fw', 'core'],
    ['core', 'acc'],
    ['acc', 'ws1'],
    ['acc', 'ws2'],
    ['core', 'cell'],
    ['cell', 'plc1'],
    ['cell', 'plc2'],
    ['acc', 'ap'],
    ['cell', 'ap'],
  ].map(([a, b]) => ({ a: a!, b: b! }));
  const gw = (id: string) => id === 'fw';

  it('cuts off what hangs only on the failed device', () => {
    expect(cablingImpact(links, 'acc', gw)).toMatchObject({ cutOff: ['ws1', 'ws2'], parts: 3 });
    expect(cablingImpact(links, 'cell', gw).cutOff).toEqual(['plc1', 'plc2']);
  });

  it('keeps the side with the gateway, whatever its size', () => {
    const r = cablingImpact(links, 'core', gw);
    expect(r.cutOff).toEqual(['acc', 'ap', 'cell', 'plc1', 'plc2', 'ws1', 'ws2']);
    expect(r.kept).toBe(1);
  });

  it('does not count devices with a redundant path, nor unconnected devices', () => {
    expect(cablingImpact(links, 'acc', gw).cutOff).not.toContain('ap');
    expect(cablingImpact(links, 'ws1', gw)).toEqual({ cutOff: [], neighbours: ['acc'], parts: 1, kept: 8 });
    expect(cablingImpact(links, 'nowhere', gw).neighbours).toEqual([]);
  });

  it('knows which kinds are infrastructure', () => {
    expect(isInfrastructure(DeviceKind.SWITCH)).toBe(true);
    expect(isInfrastructure(DeviceKind.PLC)).toBe(false);
    expect(countBy(['a', 'b', 'a'], (x) => x)).toEqual([
      ['a', 2],
      ['b', 1],
    ]);
  });

  it('finds that cell 1 hangs on its switch in the demo site', async () => {
    const q = createClient(QueryService, createMockServer(() => 'admin', TEST_NOW).transport);
    const g = await q.getGraph({ siteId: 'site-lyon', layers: [1], maxNodes: 5000 });
    const kind = new Map(g.devices.map((d) => [d.id, d.kind]));
    const sw = g.devices.find((d) => d.displayName === 'sw-cell1')!;
    const r = cablingImpact(
      g.links.map((l) => ({ a: l.aDeviceId, b: l.bDeviceId })),
      sw.id,
      (id) => kind.get(id) === DeviceKind.ROUTER || kind.get(id) === DeviceKind.FIREWALL,
    );
    const names = new Set(r.cutOff.map((id) => g.devices.find((d) => d.id === id)?.displayName));
    expect(names.has('plc-c1-01')).toBe(true);
    expect(names.has('hmi-c1-1')).toBe(true);
    expect(names.has('sw-ot-core')).toBe(false);
  });
});

describe('third-party access chains', () => {
  it('rebuilds the hops from the entry point to the device', async () => {
    const q = createClient(QueryService, createMockServer(() => 'admin', TEST_NOW).transport);
    const res = await q.listConversations({
      siteId: 'site-lyon',
      filter: 'class:third_party',
      pageSize: 5000,
      window: { from: msToTs(TEST_NOW - 7 * 86_400_000), to: msToTs(TEST_NOW) },
    });
    const zones = (await q.listZones({ siteId: 'site-lyon' })).zones;
    const paths = buildAccessPaths(
      res.conversations,
      new Map(res.devices.map((d) => [d.id, d])),
      new Map(res.externals.map((e) => [e.id, e])),
      new Map(zones.map((z) => [z.id, z])),
    );
    const name = (id: string) => res.devices.find((d) => d.id === id)?.displayName;
    const plc = res.devices.find((d) => d.displayName === 'plc-c1-01')!;
    const chains = accessChainsTo(paths, plc.id);
    const siemens = chains.find((c) => c.organisation === 'Siemens AG')!;
    expect(siemens.via.map(name)).toEqual(['vpn-gw-01', 'jump-vendor-01', 'eng-station-01']);
    expect(siemens.writesHere).toBe(true);
    const vpn = res.devices.find((d) => d.displayName === 'vpn-gw-01')!;
    expect(accessChainsTo(paths, vpn.id).find((c) => c.organisation === 'Siemens AG')).toMatchObject({
      entry: true,
      via: [],
    });
  });
});
