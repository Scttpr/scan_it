/**
 * Zone x zone flow matrix: pure logic, no React.
 *
 * Rows are the initiating side, columns the responding side. Axes are ordered by Purdue
 * level and zone kind (OT L0 ... L3, DMZ, IT, unclassified, guest, then the outside), so
 * traffic that respects the reference architecture sits in a band around the diagonal and
 * anything far from it stands out.
 *
 * Input is what GetGraphSummary returns: grouped zone rows plus the unfolded third-party
 * conversations. Risk rules use only zone kind and Purdue level (no per-site policy model
 * exists in the API yet).
 */
import { FlowClass, ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Conversation, DeviceSummary, FlowSummary, Zone } from '@/gen/scanit/v1/query_pb';
import { formatTerm } from '@/lib/filter/tokenize';

export const INTERNET = '@internet';
export const THIRD_PARTY = '@third_party';

export type AxisKind = 'ot' | 'dmz' | 'it' | 'unknown' | 'guest' | 'internet' | 'third_party';

export interface Axis {
  /** Zone id, or INTERNET / THIRD_PARTY. */
  id: string;
  label: string;
  kind: AxisKind;
  /** Purdue level, -1 when not applicable. */
  level: number;
  zone?: Zone;
}

export interface ProtoShare {
  name: string;
  decoded: boolean;
}

export type Severity = 'violation' | 'review';

export interface Risk {
  severity: Severity;
  /** Short reason shown on hover and read by screen readers. */
  why: string;
}

export interface Cell {
  src: string;
  dst: string;
  conversations: number;
  bytes: number;
  flows: number;
  protos: ProtoShare[];
  writes: boolean;
  sampled: boolean;
  /** Conversations on a third-party (vendor) access path. */
  thirdParty: number;
  risks: Risk[];
  /** 0 = empty, 1..5 = volume bucket (log scale over the matrix). */
  level: number;
}

export interface Matrix {
  axes: Axis[];
  cells: Map<string, Cell>;
  /** Flagged cells, worst first, then by volume. */
  flagged: Cell[];
  maxBytes: number;
}

export const VOLUME_LEVELS = 5;

export const cellKey = (src: string, dst: string) => `${src}>${dst}`;

const KIND_RANK: Record<AxisKind, number> = {
  ot: 0,
  dmz: 1,
  it: 2,
  unknown: 3,
  guest: 4,
  internet: 5,
  third_party: 6,
};

export function axisKind(k: ZoneKind): AxisKind {
  switch (k) {
    case ZoneKind.OT:
      return 'ot';
    case ZoneKind.DMZ:
      return 'dmz';
    case ZoneKind.IT:
      return 'it';
    case ZoneKind.GUEST:
      return 'guest';
    default:
      return 'unknown';
  }
}

/** Purdue order: OT by ascending level (unknown level last among OT), then DMZ, IT, guest, outside. */
export function compareAxes(a: Axis, b: Axis): number {
  const r = KIND_RANK[a.kind] - KIND_RANK[b.kind];
  if (r) return r;
  if (a.kind === 'ot') {
    const la = a.level < 0 ? 99 : a.level;
    const lb = b.level < 0 ? 99 : b.level;
    if (la !== lb) return la - lb;
  }
  return a.label.localeCompare(b.label, 'en', { numeric: true });
}

export function zoneAxes(zones: readonly Zone[]): Axis[] {
  const axes: Axis[] = zones.map((z) => ({
    id: z.id,
    label: z.name,
    kind: axisKind(z.kind),
    level: z.purdueLevel,
    zone: z,
  }));
  axes.push({ id: INTERNET, label: 'Internet', kind: 'internet', level: -1 });
  axes.push({ id: THIRD_PARTY, label: 'Third parties', kind: 'third_party', level: -1 });
  return axes.sort(compareAxes);
}

const isOutside = (k: AxisKind) => k === 'internet' || k === 'third_party';
const OUTSIDE_NAME: Record<string, string> = { internet: 'The internet', third_party: 'A third party' };
const KIND_NAME: Record<AxisKind, string> = {
  ot: 'OT',
  dmz: 'DMZ',
  it: 'IT',
  unknown: 'An unclassified zone',
  guest: 'Guest',
  internet: 'the internet',
  third_party: 'a third party',
};

/**
 * Policy checks for one cell, after the Purdue model / IEC 62443 zones-and-conduits idea:
 * IT and the outside reach OT only through the DMZ, OT never talks to the outside, guest
 * networks reach nothing internal, writes to OT do not cross zone boundaries.
 */
export function assessCell(
  src: Axis,
  dst: Axis,
  cell: Pick<Cell, 'writes' | 'thirdParty' | 'conversations'>,
): Risk[] {
  const out: Risk[] = [];
  if (!cell.conversations) return out;
  const s = src.kind;
  const d = dst.kind;
  const sameZone = src.id === dst.id;
  if (d === 'ot' && isOutside(s))
    out.push({ severity: 'violation', why: `${OUTSIDE_NAME[s]} initiates into OT` });
  else if (d === 'ot' && (s === 'it' || s === 'guest' || s === 'unknown'))
    out.push({
      severity: 'violation',
      why: `${KIND_NAME[s]} reaches OT directly, not through the DMZ`,
    });
  else if (s === 'guest' && (d === 'it' || d === 'dmz' || d === 'unknown'))
    out.push({ severity: 'violation', why: 'Guest network reaches an internal zone' });
  if (s === 'ot' && isOutside(d))
    out.push({ severity: 'violation', why: `OT reaches ${KIND_NAME[d]} directly` });
  if (s === 'ot' && (d === 'it' || d === 'unknown'))
    out.push({ severity: 'review', why: 'OT initiates towards IT, bypassing the DMZ' });
  if (isOutside(s) && (d === 'it' || d === 'unknown'))
    out.push({ severity: 'review', why: `${OUTSIDE_NAME[s]} initiates into IT, not via the DMZ` });
  if (s === 'dmz' && d === 'ot' && dst.level >= 0 && dst.level < 3)
    out.push({ severity: 'review', why: `DMZ reaches Purdue level ${dst.level}, below supervision (L3)` });
  if (cell.writes && (d === 'ot' || s === 'ot') && !sameZone)
    out.push({ severity: 'review', why: 'Writes to OT cross a zone boundary' });
  else if (cell.writes && cell.thirdParty > 0)
    out.push({ severity: 'review', why: 'Writes to OT over a third-party access path' });
  return out;
}

export interface MatrixInput {
  zones: readonly Zone[];
  flows: readonly FlowSummary[];
  thirdParty?: readonly Conversation[];
  thirdPartyDevices?: readonly DeviceSummary[];
}

interface Acc extends Cell {
  protoScore: Map<string, { decoded: boolean; score: number }>;
}

function emptyAcc(src: string, dst: string): Acc {
  return {
    src,
    dst,
    conversations: 0,
    bytes: 0,
    flows: 0,
    protos: [],
    writes: false,
    sampled: false,
    thirdParty: 0,
    risks: [],
    level: 0,
    protoScore: new Map(),
  };
}

function addProto(a: Acc, name: string, decoded: boolean, score: number) {
  if (!name) return;
  const p = a.protoScore.get(name);
  if (p) {
    p.score += score;
    p.decoded ||= decoded;
  } else a.protoScore.set(name, { decoded, score });
}

/** Volume bucket on a log scale between the smallest and largest non-empty cell. */
export function volumeLevel(bytes: number, minBytes: number, maxBytes: number): number {
  if (bytes <= 0 || maxBytes <= 0) return 1;
  const lo = Math.log10(Math.max(1, minBytes));
  const hi = Math.log10(Math.max(1, maxBytes));
  if (hi - lo < 1e-9) return VOLUME_LEVELS;
  const t = (Math.log10(Math.max(1, bytes)) - lo) / (hi - lo);
  return Math.min(VOLUME_LEVELS, Math.max(1, 1 + Math.floor(t * VOLUME_LEVELS)));
}

export function buildMatrix(input: MatrixInput): Matrix {
  const axes = zoneAxes(input.zones);
  const axisById = new Map(axes.map((a) => [a.id, a]));
  const accs = new Map<string, Acc>();
  const acc = (src: string, dst: string) => {
    const k = cellKey(src, dst);
    let a = accs.get(k);
    if (!a) {
      a = emptyAcc(src, dst);
      accs.set(k, a);
    }
    return a;
  };

  for (const f of input.flows) {
    if (!axisById.has(f.srcZoneId)) continue;
    let src = f.srcZoneId;
    let dst: string;
    if (f.dstZoneId) {
      if (!axisById.has(f.dstZoneId)) continue;
      dst = f.dstZoneId;
    } else {
      const outside = f.flowClass === FlowClass.THIRD_PARTY ? THIRD_PARTY : INTERNET;
      // Inbound: the external end started it, so it is the initiating row.
      if (f.inbound) {
        dst = src;
        src = outside;
      } else dst = outside;
    }
    const a = acc(src, dst);
    const bytes = Number(f.bytesOut) + Number(f.bytesIn);
    a.conversations += f.conversations;
    a.bytes += bytes;
    a.flows += Number(f.flows);
    a.writes ||= f.writesObserved;
    a.sampled ||= f.sampled;
    if (f.flowClass === FlowClass.THIRD_PARTY) a.thirdParty += f.conversations;
    f.topAppProtos.forEach((p, i) =>
      addProto(a, p, f.topAppProtosDecoded[i] ?? false, (bytes + 1) / (i + 1)),
    );
  }

  const devZone = new Map((input.thirdPartyDevices ?? []).map((d) => [d.id, d.zoneId]));
  for (const c of input.thirdParty ?? []) {
    const sz = devZone.get(c.srcDeviceId);
    if (!sz || !axisById.has(sz)) continue;
    let src = sz;
    let dst: string;
    if (c.dstDeviceId) {
      const dz = devZone.get(c.dstDeviceId);
      if (!dz || !axisById.has(dz)) continue;
      dst = dz;
    } else if (c.inbound) {
      src = THIRD_PARTY;
      dst = sz;
    } else dst = THIRD_PARTY;
    const a = acc(src, dst);
    const bytes = Number(c.bytesOut) + Number(c.bytesIn);
    a.conversations += 1;
    a.thirdParty += 1;
    a.bytes += bytes;
    a.flows += Number(c.flows);
    a.writes ||= c.writesObserved;
    a.sampled ||= c.sampled;
    addProto(a, c.appProto, c.appProtoDecoded, bytes + 1);
  }

  let maxBytes = 0;
  let minBytes = Infinity;
  for (const a of accs.values()) {
    if (a.bytes > 0) {
      maxBytes = Math.max(maxBytes, a.bytes);
      minBytes = Math.min(minBytes, a.bytes);
    }
  }
  const cells = new Map<string, Cell>();
  const flagged: Cell[] = [];
  for (const [k, a] of accs) {
    const { protoScore, ...cell } = a;
    cell.protos = [...protoScore.entries()]
      .sort((x, y) => y[1].score - x[1].score)
      .slice(0, 5)
      .map(([name, v]) => ({ name, decoded: v.decoded }));
    cell.level = cell.conversations ? volumeLevel(cell.bytes, minBytes, maxBytes) : 0;
    cell.risks = assessCell(axisById.get(cell.src)!, axisById.get(cell.dst)!, cell);
    cells.set(k, cell);
    if (cell.risks.length) flagged.push(cell);
  }
  const worst = (c: Cell) => (c.risks.some((r) => r.severity === 'violation') ? 0 : 1);
  flagged.sort((a, b) => worst(a) - worst(b) || b.bytes - a.bytes);
  return { axes, cells, flagged, maxBytes };
}

// ---------------------------------------------------------------------------- drill-down

/**
 * Filter terms that narrow ListConversations to (a superset of) one cell. There is no
 * peer-zone key in the filter language, and device terms all apply to the same end, so
 * `zone:a zone:b` cannot express "from a to b": the server is asked for one side's zone
 * plus the flow class, and `cellMatches` keeps the exact cell client-side.
 */
export function cellTerms(src: Axis, dst: Axis): string[] {
  const zoneSide = isOutside(src.kind) ? dst : src;
  const other = isOutside(src.kind) ? src : dst;
  const terms = [formatTerm('zone', [zoneSide.label])];
  if (other.kind === 'internet') terms.push('class:internet');
  else if (other.kind === 'third_party') terms.push('class:third_party', 'external:true');
  else terms.push('external:false');
  return terms;
}

/** Adds the cell's terms to a base filter. */
export function drillQuery(base: string, src: Axis, dst: Axis): string {
  return [base.trim(), ...cellTerms(src, dst)].filter(Boolean).join(' ');
}

/** The base filter of a drilled query, when it still ends with the cell's terms. */
export function undrillQuery(q: string, src: Axis, dst: Axis): string {
  const suffix = cellTerms(src, dst).join(' ');
  const t = q.trim();
  if (t === suffix) return '';
  if (t.endsWith(` ${suffix}`)) return t.slice(0, -suffix.length - 1).trim();
  return t;
}

/** Map filter showing both ends of a cell. */
export function mapQuery(src: Axis, dst: Axis): string {
  if (isOutside(src.kind) || isOutside(dst.kind)) return cellTerms(src, dst).join(' ');
  const names = src.id === dst.id ? [src.label] : [src.label, dst.label];
  return formatTerm('zone', names);
}

/** Whether a conversation falls in the cell `src` -> `dst`. */
export function cellMatches(
  c: Conversation,
  devZone: (deviceId: string) => string | undefined,
  src: string,
  dst: string,
): boolean {
  const sz = devZone(c.srcDeviceId);
  if (!sz) return false;
  if (c.dstDeviceId) return sz === src && devZone(c.dstDeviceId) === dst;
  const outside = c.flowClass === FlowClass.THIRD_PARTY ? THIRD_PARTY : INTERNET;
  return c.inbound ? src === outside && dst === sz : src === sz && dst === outside;
}

export function encodeCell(src: string, dst: string): string {
  return `${src}~${dst}`;
}

export function decodeCell(raw: string | null): { src: string; dst: string } | null {
  if (!raw) return null;
  const i = raw.indexOf('~');
  if (i <= 0 || i === raw.length - 1) return null;
  return { src: raw.slice(0, i), dst: raw.slice(i + 1) };
}
