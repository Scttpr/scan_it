import type { MessageInitShape } from '@bufbuild/protobuf';
import { create } from '@bufbuild/protobuf';
import { describe, expect, it } from 'vitest';

import { buildMatrix } from '@/components/flows/matrix';
import { DeviceKind, FlowClass, ZoneKind } from '@/gen/scanit/v1/model_pb';
import {
  CollectorSchema,
  ConversationSchema,
  DeviceSummarySchema,
  ExternalEndpointSchema,
  FlowSummarySchema,
  ZoneKindsSchema,
  ZoneSchema,
} from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import { buildAccessPaths } from '@/lib/remoteAccess';
import { TEST_NOW } from '@/test/render';

import {
  inventory,
  lowerFirst,
  monitoring,
  otInternet,
  remoteReach,
  reviewQueue,
  singlePoints,
  zoneModel,
} from './answers';
import { HOME_QUESTIONS } from './questions';

const zone = (id: string, kind: ZoneKind, purdueLevel = -1, deviceCount = 0) =>
  create(ZoneSchema, { id, name: id, kind, purdueLevel, deviceCount });
const ZONES = [
  zone('office', ZoneKind.IT, -1, 100),
  zone('dmz', ZoneKind.DMZ, -1, 5),
  zone('sup', ZoneKind.OT, 3, 10),
  zone('cell', ZoneKind.OT, 1, 20),
];
const flow = (p: MessageInitShape<typeof FlowSummarySchema>) =>
  create(FlowSummarySchema, { conversations: 1, flowClass: FlowClass.INTERNAL, bytesOut: 100n, ...p });
const dev = (id: string, zoneId: string, kind = DeviceKind.SERVER) =>
  create(DeviceSummarySchema, { id, zoneId, displayName: id, kind });

describe('OT <-> internet', () => {
  it('is green when OT only talks inside', () => {
    const m = buildMatrix({
      zones: ZONES,
      flows: [
        flow({ srcZoneId: 'sup', dstZoneId: 'cell' }),
        flow({ srcZoneId: 'office', flowClass: FlowClass.INTERNET }),
      ],
    });
    const a = otInternet(m);
    expect(a.tone).toBe('ok');
    expect(a.verdict).toBe('No');
    expect(a.value).toBe('0');
    expect(a.action.to).toBe('/flows?view=matrix');
  });

  it('counts OT zones crossing to the internet either way, inbound first', () => {
    const m = buildMatrix({
      zones: ZONES,
      flows: [
        flow({ srcZoneId: 'cell', flowClass: FlowClass.INTERNET, conversations: 3 }),
        flow({ srcZoneId: 'sup', flowClass: FlowClass.INTERNET, inbound: true }),
        flow({ srcZoneId: 'cell', flowClass: FlowClass.THIRD_PARTY }),
      ],
    });
    const a = otInternet(m);
    expect(a.tone).toBe('danger');
    expect(a.verdict).toBe('Yes');
    expect(a.zones).toBe(2);
    expect(a.conversations).toBe(5);
    expect(a.crossings.map((x) => [x.zone.id, x.outside.label, x.inbound])).toEqual([
      ['sup', 'Internet', true],
      ['cell', 'Internet', false],
      ['cell', 'Third parties', false],
    ]);
    expect(a.unit).toBe('OT zones reach the internet and third parties');
    expect(a.explain).toMatch(/some started from outside/);
    // Several crossings: the matrix with the worst one highlighted.
    expect(a.action.to).toBe('/flows?view=matrix&cell=%40internet~sup');
  });

  it('never answers "fine" while OT reaches a third party directly', () => {
    const m = buildMatrix({
      zones: ZONES,
      flows: [flow({ srcZoneId: 'cell', flowClass: FlowClass.THIRD_PARTY, conversations: 2 })],
    });
    const a = otInternet(m);
    expect(a.tone).toBe('danger');
    expect(a.verdict).toBe('Yes');
    expect(a.unit).toBe('OT zone reaches third parties');
    expect(a.explain).toMatch(/^2 conversations cross the OT boundary straight to third parties/);
  });

  it('links a single crossing straight to its conversations', () => {
    const m = buildMatrix({
      zones: ZONES,
      flows: [flow({ srcZoneId: 'cell', flowClass: FlowClass.INTERNET })],
    });
    const to = otInternet(m).action.to;
    expect(to).toContain('/flows?view=table&q=');
    expect(decodeURIComponent(to)).toContain('zone:cell class:internet');
    expect(to).toContain('cell=cell~%40internet');
  });

  it('is grey without OT zones', () => {
    const m = buildMatrix({ zones: [zone('office', ZoneKind.IT)], flows: [] });
    expect(otInternet(m).tone).toBe('neutral');
  });
});

describe('zone model', () => {
  it('reports violations first, in red', () => {
    const m = buildMatrix({
      zones: ZONES,
      flows: [
        flow({ srcZoneId: 'office', dstZoneId: 'cell' }),
        flow({ srcZoneId: 'sup', dstZoneId: 'office' }),
        flow({ srcZoneId: 'dmz', dstZoneId: 'sup' }),
      ],
    });
    const a = zoneModel(m);
    expect(a.tone).toBe('danger');
    expect(a.violations).toHaveLength(1);
    expect(a.reviews).toHaveLength(1);
    expect(a.value).toBe('2');
    expect(a.explain).toContain('IT reaches OT directly');
    expect(a.action.to).toBe('/flows?view=matrix&cell=office~cell');
  });

  it('is amber with reviews only, green when clean', () => {
    const review = buildMatrix({ zones: ZONES, flows: [flow({ srcZoneId: 'sup', dstZoneId: 'office' })] });
    expect(zoneModel(review).tone).toBe('warn');
    const clean = buildMatrix({ zones: ZONES, flows: [flow({ srcZoneId: 'dmz', dstZoneId: 'sup' })] });
    expect(zoneModel(clean)).toMatchObject({ tone: 'ok', value: '0', pairs: 1 });
  });

  it('keeps acronyms when lower-casing a reason', () => {
    expect(lowerFirst('OT reaches the internet')).toBe('OT reaches the internet');
    expect(lowerFirst('Guest network reaches')).toBe('guest network reaches');
  });
});

describe('third-party reach', () => {
  const devices = new Map(
    [dev('gw', 'dmz'), dev('plc1', 'cell', DeviceKind.PLC), dev('hmi', 'cell', DeviceKind.HMI)].map((d) => [
      d.id,
      d,
    ]),
  );
  const ext = create(ExternalEndpointSchema, { id: 'x1', asOrg: 'Siemens AG' });
  const conv = (p: MessageInitShape<typeof ConversationSchema>) =>
    create(ConversationSchema, { flowClass: FlowClass.THIRD_PARTY, lastSeen: msToTs(TEST_NOW), ...p });
  const zones = new Map(ZONES.map((z) => [z.id, z]));

  it('counts controllers reached and turns red on OT writes', () => {
    const paths = buildAccessPaths(
      [
        conv({ id: 'a', srcDeviceId: 'gw', dstExternalId: 'x1', inbound: true }),
        conv({ id: 'b', srcDeviceId: 'gw', dstDeviceId: 'plc1', writesObserved: true }),
        conv({ id: 'c', srcDeviceId: 'gw', dstDeviceId: 'hmi' }),
      ],
      devices,
      new Map([['x1', ext]]),
      zones,
    );
    const a = remoteReach(paths);
    expect(a).toMatchObject({
      tone: 'danger',
      value: '1',
      controllers: 1,
      otReached: 2,
      writes: 1,
      vendors: 1,
    });
    expect(a.chips[0]).toMatchObject({ vendor: 'Siemens AG', entry: 'gw', controllers: 1, writes: true });
    expect(a.chips[0]!.to).toContain('lens=vendors');
    expect(a.action.to).toBe('/remote?view=device&q=kind%3Aplc');
  });

  it('is green when nobody came in', () => {
    expect(remoteReach([])).toMatchObject({ tone: 'ok', value: '0', verdict: 'Nobody' });
  });
});

describe('monitoring', () => {
  const healthy = (zoneId: string) =>
    create(CollectorSchema, { id: `c-${zoneId}`, zoneId, lastSeen: msToTs(TEST_NOW - 60_000) });

  it('lists zones without a healthy collector, OT first', () => {
    const stale = create(CollectorSchema, {
      id: 'old',
      zoneId: 'sup',
      lastSeen: msToTs(TEST_NOW - 86_400_000),
    });
    const a = monitoring(ZONES, [healthy('office'), stale], TEST_NOW);
    expect(a.tone).toBe('danger');
    expect(a.unmonitored.map((z) => z.zone.id)).toEqual(['cell', 'sup', 'dmz']);
    expect(a.blindDevices).toBe(35);
    expect(a.unit).toBe('of 4 zones unmonitored');
    expect(a.secondary?.to).toBe('/map?sel=z%3Acell&x=cell');
  });

  it('is green when every zone is watched', () => {
    const a = monitoring(
      ZONES,
      ZONES.map((z) => healthy(z.id)),
      TEST_NOW,
    );
    expect(a).toMatchObject({ tone: 'ok', value: '0' });
  });

  it('ignores revoked collectors', () => {
    const revoked = create(CollectorSchema, {
      id: 'r',
      zoneId: 'office',
      revoked: true,
      lastSeen: msToTs(TEST_NOW),
    });
    expect(monitoring([ZONES[0]!], [revoked], TEST_NOW).tone).toBe('danger');
  });
});

describe('review queue', () => {
  it('sums both queues and goes to quarantine when only it has work', () => {
    expect(reviewQueue(3, 5)).toMatchObject({ tone: 'warn', value: '8', merges: 3, quarantined: 5 });
    expect(reviewQueue(0, 2).action.to).toBe('/review?queue=quarantine');
    expect(reviewQueue(0, 0)).toMatchObject({ tone: 'ok', value: '0' });
  });
});

describe('single points of failure', () => {
  // gw - core - access1 - plc, hmi ; core - access2 - ws ; access2 also cabled to gw (redundant)
  const devices = [
    dev('gw', 'dmz', DeviceKind.FIREWALL),
    dev('core', 'office', DeviceKind.SWITCH),
    dev('access1', 'cell', DeviceKind.SWITCH),
    dev('access2', 'office', DeviceKind.SWITCH),
    dev('plc', 'cell', DeviceKind.PLC),
    dev('hmi', 'cell', DeviceKind.HMI),
    dev('ws', 'office', DeviceKind.WORKSTATION),
  ];
  const l = (a: string, b: string) => ({ aDeviceId: a, bDeviceId: b });
  const links = [
    l('gw', 'core'),
    l('core', 'access1'),
    l('access1', 'plc'),
    l('access1', 'hmi'),
    l('core', 'access2'),
    l('access2', 'ws'),
    l('gw', 'access2'),
  ];

  it('ranks switches by critical devices cut off, then by count', () => {
    const a = singlePoints(devices, links);
    expect(a.top.map((s) => [s.device.id, s.cutOff, s.critical])).toEqual([
      ['core', 3, 2],
      ['access1', 2, 2],
      ['access2', 1, 0],
    ]);
    expect(a.tone).toBe('warn');
    expect(a.value).toBe('3');
    expect(a.action.to).toBe('/map?lens=cabling&focus=core&hops=2&sel=d%3Acore');
  });

  it('is green when everything is redundant, grey without cabling', () => {
    const ring = [l('gw', 'core'), l('core', 'access2'), l('access2', 'gw')];
    expect(singlePoints(devices.slice(0, 4), ring).tone).toBe('ok');
    expect(singlePoints(devices, []).tone).toBe('neutral');
  });
});

describe('inventory', () => {
  it('splits devices by zone kind and flags weak identities', () => {
    const kinds = [create(ZoneKindsSchema, { zoneId: 'cell', kinds: [{ kind: DeviceKind.PLC, count: 7 }] })];
    const a = inventory(ZONES, 27, kinds);
    expect(a).toMatchObject({ tone: 'warn', value: '135', controllers: 7 });
    expect(a.byZoneKind.map((k) => [k.kind, k.devices])).toEqual([
      ['ot', 30],
      ['dmz', 5],
      ['it', 100],
    ]);
    expect(a.explain).toMatch(/27 devices \(20%\)/);
    expect(a.action.to).toBe('/devices?q=provisional%3Atrue');
    expect(inventory(ZONES, 0).tone).toBe('ok');
    expect(inventory(ZONES, undefined).tone).toBe('neutral');
    expect(inventory([], 0).tone).toBe('neutral');
  });
});

describe('questions', () => {
  it('have unique ids and in-app targets', () => {
    expect(new Set(HOME_QUESTIONS.map((q) => q.id)).size).toBe(HOME_QUESTIONS.length);
    for (const q of HOME_QUESTIONS) expect(q.to.startsWith('/')).toBe(true);
  });
});
