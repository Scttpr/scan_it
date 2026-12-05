import type { MessageInitShape } from '@bufbuild/protobuf';
import { create } from '@bufbuild/protobuf';
import { createClient } from '@connectrpc/connect';
import { describe, expect, it } from 'vitest';

import { FlowClass, ZoneKind } from '@/gen/scanit/v1/model_pb';
import {
  ConversationSchema,
  DeviceSummarySchema,
  FlowSummarySchema,
  QueryService,
  ZoneSchema,
} from '@/gen/scanit/v1/query_pb';
import { createMockServer } from '@/mock/server';
import { TEST_NOW } from '@/test/render';

import type { Axis } from './matrix';
import {
  assessCell,
  buildMatrix,
  cellKey,
  cellMatches,
  cellTerms,
  decodeCell,
  drillQuery,
  encodeCell,
  INTERNET,
  mapQuery,
  THIRD_PARTY,
  undrillQuery,
  volumeLevel,
  zoneAxes,
} from './matrix';

const zone = (id: string, name: string, kind: ZoneKind, purdueLevel = -1) =>
  create(ZoneSchema, { id, name, kind, purdueLevel });

const ZONES = [
  zone('office', 'office', ZoneKind.IT),
  zone('guest', 'guest-wifi', ZoneKind.GUEST),
  zone('sup', 'ot-supervision', ZoneKind.OT, 3),
  zone('dmz', 'dmz', ZoneKind.DMZ),
  zone('cell', 'ot-cell-1', ZoneKind.OT, 1),
  zone('servers', 'servers', ZoneKind.IT),
];

const flow = (p: MessageInitShape<typeof FlowSummarySchema>) =>
  create(FlowSummarySchema, { conversations: 1, flowClass: FlowClass.INTERNAL, ...p });

const axis = (kind: Axis['kind'], level = -1, id: string = kind): Axis => ({ id, label: id, kind, level });

describe('zone axes', () => {
  it('orders zones by Purdue level and kind, then the outside', () => {
    expect(zoneAxes(ZONES).map((a) => a.id)).toEqual([
      'cell',
      'sup',
      'dmz',
      'office',
      'servers',
      'guest',
      INTERNET,
      THIRD_PARTY,
    ]);
  });
});

describe('buildMatrix', () => {
  it('folds summary rows into initiator x responder cells, inbound rows on the outside row', () => {
    const m = buildMatrix({
      zones: ZONES,
      flows: [
        flow({ srcZoneId: 'office', dstZoneId: 'servers', conversations: 10, bytesOut: 900n, bytesIn: 100n }),
        flow({
          srcZoneId: 'office',
          flowClass: FlowClass.INTERNET,
          dstAsOrg: 'A',
          conversations: 3,
          bytesOut: 10n,
          topAppProtos: ['https', 'dns'],
          topAppProtosDecoded: [false, true],
        }),
        flow({
          srcZoneId: 'office',
          flowClass: FlowClass.INTERNET,
          dstAsOrg: 'B',
          conversations: 2,
          bytesOut: 1000n,
          topAppProtos: ['quic'],
          topAppProtosDecoded: [true],
        }),
        flow({ srcZoneId: 'dmz', flowClass: FlowClass.INTERNET, inbound: true, conversations: 4 }),
      ],
    });
    const lan = m.cells.get(cellKey('office', 'servers'))!;
    expect(lan).toMatchObject({ conversations: 10, bytes: 1000 });
    const web = m.cells.get(cellKey('office', INTERNET))!;
    expect(web.conversations).toBe(5);
    expect(web.bytes).toBe(1010);
    // Protocols of the larger group come first; guessed ones keep their flag.
    expect(web.protos.map((p) => p.name)).toEqual(['quic', 'https', 'dns']);
    expect(web.protos.find((p) => p.name === 'https')!.decoded).toBe(false);
    expect(m.cells.get(cellKey(INTERNET, 'dmz'))!.conversations).toBe(4);
    expect(m.cells.has(cellKey('dmz', INTERNET))).toBe(false);
    expect(m.maxBytes).toBe(1010);
  });

  it('places unfolded third-party conversations by device zone and direction', () => {
    const devs = [
      create(DeviceSummarySchema, { id: 'vpn', zoneId: 'dmz' }),
      create(DeviceSummarySchema, { id: 'eng', zoneId: 'sup' }),
      create(DeviceSummarySchema, { id: 'plc', zoneId: 'cell' }),
    ];
    const tp = (p: MessageInitShape<typeof ConversationSchema>) =>
      create(ConversationSchema, { flowClass: FlowClass.THIRD_PARTY, bytesOut: 5n, ...p });
    const m = buildMatrix({
      zones: ZONES,
      flows: [],
      thirdParty: [
        tp({ srcDeviceId: 'vpn', dstExternalId: 'x', inbound: true }),
        tp({ srcDeviceId: 'vpn', dstExternalId: 'x' }),
        tp({ srcDeviceId: 'eng', dstDeviceId: 'plc', writesObserved: true, appProto: 's7comm' }),
      ],
      thirdPartyDevices: devs,
    });
    expect(m.cells.get(cellKey(THIRD_PARTY, 'dmz'))!.conversations).toBe(1);
    expect(m.cells.get(cellKey('dmz', THIRD_PARTY))!.conversations).toBe(1);
    const toCell = m.cells.get(cellKey('sup', 'cell'))!;
    expect(toCell).toMatchObject({ thirdParty: 1, writes: true });
    expect(toCell.risks.map((r) => r.why)).toEqual(['Writes to OT cross a zone boundary']);
  });

  it('lists flagged cells, violations first', () => {
    const m = buildMatrix({
      zones: ZONES,
      flows: [
        flow({ srcZoneId: 'sup', dstZoneId: 'servers', bytesOut: 999_999n }),
        flow({ srcZoneId: 'office', dstZoneId: 'cell', bytesOut: 10n }),
        flow({ srcZoneId: 'sup', dstZoneId: 'cell', bytesOut: 10n }),
      ],
    });
    expect(m.flagged.map((c) => `${c.src}>${c.dst}`)).toEqual(['office>cell', 'sup>servers']);
  });
});

describe('assessCell', () => {
  const some = { conversations: 1, writes: false, thirdParty: 0 };
  const sev = (src: Axis, dst: Axis, c = some) => assessCell(src, dst, c).map((r) => r.severity);

  it('flags IT, guest and the outside reaching OT without the DMZ', () => {
    expect(sev(axis('it'), axis('ot', 1))).toEqual(['violation']);
    expect(sev(axis('guest'), axis('ot', 3))).toEqual(['violation']);
    expect(sev(axis('internet'), axis('ot', 1))).toEqual(['violation']);
    expect(sev(axis('third_party'), axis('ot', 1))).toEqual(['violation']);
    expect(sev(axis('dmz'), axis('ot', 3))).toEqual([]);
  });

  it('flags OT reaching the outside, guest reaching internal zones', () => {
    expect(sev(axis('ot', 1), axis('internet'))).toEqual(['violation']);
    expect(sev(axis('ot', 3), axis('third_party'))).toEqual(['violation']);
    expect(sev(axis('guest'), axis('it'))).toEqual(['violation']);
    expect(sev(axis('guest'), axis('internet'))).toEqual([]);
    expect(sev(axis('it'), axis('internet'))).toEqual([]);
  });

  it('marks softer crossings for review', () => {
    expect(sev(axis('ot', 3), axis('it'))).toEqual(['review']);
    expect(sev(axis('internet'), axis('it'))).toEqual(['review']);
    expect(sev(axis('dmz'), axis('ot', 1))).toEqual(['review']);
    expect(sev(axis('ot', 3, 'a'), axis('ot', 1, 'b'), { ...some, writes: true })).toEqual(['review']);
  });

  it('leaves writes inside one OT zone alone unless they ride a third-party path', () => {
    const cell = axis('ot', 1, 'cell');
    expect(sev(cell, cell, { ...some, writes: true })).toEqual([]);
    expect(sev(cell, cell, { ...some, writes: true, thirdParty: 2 })).toEqual(['review']);
  });

  it('never flags an empty cell', () => {
    expect(sev(axis('it'), axis('ot', 1), { ...some, conversations: 0 })).toEqual([]);
  });
});

describe('volumeLevel', () => {
  it('spreads non-empty cells over five log buckets', () => {
    expect(volumeLevel(10, 10, 1e9)).toBe(1);
    expect(volumeLevel(1e9, 10, 1e9)).toBe(5);
    expect(volumeLevel(1e5, 10, 1e9)).toBe(3);
    expect(volumeLevel(0, 10, 1e9)).toBe(1); // presence-only still shows
    expect(volumeLevel(7, 7, 7)).toBe(5);
  });
});

describe('drill-down', () => {
  const office = { ...axis('it', -1, 'office'), label: 'office' };
  const cell = { ...axis('ot', 1, 'cell'), label: 'ot cell 1' };
  const inet = { ...axis('internet', -1, INTERNET), label: 'Internet' };
  const tp = { ...axis('third_party', -1, THIRD_PARTY), label: 'Third parties' };

  it('narrows to one side zone and the flow class, quoting names', () => {
    expect(cellTerms(office, cell)).toEqual(['zone:office', 'external:false']);
    expect(cellTerms(cell, inet)).toEqual(['zone:"ot cell 1"', 'class:internet']);
    expect(cellTerms(tp, office)).toEqual(['zone:office', 'class:third_party', 'external:true']);
  });

  it('round-trips the base filter', () => {
    const q = drillQuery('proto:modbus', office, cell);
    expect(q).toBe('proto:modbus zone:office external:false');
    expect(undrillQuery(q, office, cell)).toBe('proto:modbus');
    expect(undrillQuery(drillQuery('', office, cell), office, cell)).toBe('');
    expect(undrillQuery('edited:by hand', office, cell)).toBe('edited:by hand');
  });

  it('builds a map filter showing both zones', () => {
    expect(mapQuery(office, cell)).toBe('zone:office,"ot cell 1"');
    expect(mapQuery(office, office)).toBe('zone:office');
    expect(mapQuery(cell, inet)).toBe('zone:"ot cell 1" class:internet');
  });

  it('encodes the cell for the URL', () => {
    expect(decodeCell(encodeCell('zone-a', INTERNET))).toEqual({ src: 'zone-a', dst: INTERNET });
    expect(decodeCell('nope')).toBeNull();
    expect(decodeCell(null)).toBeNull();
  });

  it('matches exactly the conversations the summary put in a cell (mock dataset)', async () => {
    const server = createMockServer(() => 'admin', TEST_NOW);
    const q = createClient(QueryService, server.transport);
    const summary = await q.getGraphSummary({ siteId: 'site-lyon', filter: '' });
    const m = buildMatrix({
      zones: summary.zones,
      flows: summary.flows,
      thirdParty: summary.thirdParty,
      thirdPartyDevices: summary.thirdPartyDevices,
    });
    const axById = new Map(m.axes.map((a) => [a.id, a]));
    // Every flagged cell drills to the same number of conversations the matrix shows.
    expect(m.flagged.length).toBeGreaterThan(0);
    for (const c of m.flagged) {
      const res = await q.listConversations({
        siteId: 'site-lyon',
        filter: drillQuery('', axById.get(c.src)!, axById.get(c.dst)!),
        pageSize: 1000,
      });
      const zoneOf = new Map(res.devices.map((d) => [d.id, d.zoneId]));
      const n = res.conversations.filter((x) => cellMatches(x, (id) => zoneOf.get(id), c.src, c.dst)).length;
      expect(n, `${c.src}>${c.dst}`).toBe(c.conversations);
    }
  });
});
