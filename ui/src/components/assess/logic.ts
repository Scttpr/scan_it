/**
 * Pure logic behind the assess and act pages (Coverage, Review, Admin): zone verdicts in the
 * shared colour semantics, reused address ranges, the identity diff of a merge candidate and
 * the keyboard triage of a review queue. No React here, so it is unit-tested directly.
 *
 * Colour semantics, everywhere: danger (red) = risk or violation, warn (amber) = needs
 * attention or uncertain, ok (green) = good or safe, neutral (grey) = unknown or no opinion.
 */
import { deviceKindLabel, sourceLabel } from '@/api/labels';
import type { DeviceSummary, GetGraphSummaryResponse, Zone } from '@/gen/scanit/v1/query_pb';
import { formatDateTime, tsToMs } from '@/lib/format';

export type VerdictTone = 'danger' | 'warn' | 'ok' | 'neutral';

// ------------------------------------------------------------------------------ admin

/** Each declared range with the names of the zones declaring it (two OT cells may reuse one). */
export function reusedRanges(zones: readonly Pick<Zone, 'name' | 'cidrs'>[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const z of zones)
    for (const c of z.cidrs) {
      const list = out.get(c) ?? out.set(c, []).get(c)!;
      if (!list.includes(z.name)) list.push(z.name);
    }
  return out;
}

// ------------------------------------------------------------------------------ coverage

/** Older than this, the newest observation of a zone is stale. */
export const STALE_MS = 86_400_000;
/** Above this share of weakly identified devices, a zone's identities need attention. */
export const WEAK_SHARE = 0.3;

/** What the coverage verdict needs from one zone row. */
export interface ZoneCoverageLike {
  zone: Pick<Zone, 'id' | 'name'>;
  collectors: readonly unknown[];
  healthy: number;
  devices: number;
  provisional?: number;
  seenFromOutside?: number;
  newest?: number;
}

export interface ZoneStatus {
  tone: VerdictTone;
  /** Short label for the row ("Unmonitored", "Watched"…). */
  label: string;
  /** Every reason, most serious first. */
  reasons: string[];
}

/** The verdict for one zone: unmonitored is a risk; stale or weakly identified needs attention. */
export function zoneStatus(r: ZoneCoverageLike, now: number = Date.now()): ZoneStatus {
  const reasons: string[] = [];
  let tone: VerdictTone = 'ok';
  let label = 'Watched';
  if (r.healthy === 0) {
    tone = 'danger';
    label = r.collectors.length ? 'No healthy collector' : 'Unmonitored';
    reasons.push(
      r.collectors.length
        ? 'Its collectors are not reporting: changes there go unnoticed.'
        : 'No collector watches it: the map only shows what other zones saw.',
    );
  }
  const stale = r.devices > 0 && (!r.newest || now - r.newest > STALE_MS);
  const weak = r.devices > 0 && (r.provisional ?? 0) / r.devices > WEAK_SHARE;
  if (stale) reasons.push('Nothing new observed for more than a day.');
  if (weak) reasons.push(`${Math.round(((r.provisional ?? 0) / r.devices) * 100)}% weakly identified.`);
  if (tone === 'ok' && (stale || weak)) {
    tone = 'warn';
    label = stale ? 'Stale' : 'Weak identities';
  }
  if (tone === 'ok' && r.devices === 0) {
    tone = 'neutral';
    label = 'Empty';
  }
  return { tone, label, reasons };
}

export interface CoverageVerdict {
  tone: VerdictTone;
  unmonitored: Array<Pick<Zone, 'id' | 'name'>>;
  stale: Array<Pick<Zone, 'id' | 'name'>>;
  /** Weakly identified devices across the site (undefined when not counted). */
  weak: number | undefined;
  /** Devices only seen from outside their zone (undefined when not counted). */
  outside: number | undefined;
  devices: number;
  zones: number;
  /** The verdict in one sentence. */
  headline: string;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** The site-wide verdict leading the Coverage page. */
export function coverageVerdict(
  rows: readonly ZoneCoverageLike[],
  now: number = Date.now(),
): CoverageVerdict {
  const statuses = rows.map((r) => ({ r, s: zoneStatus(r, now) }));
  const unmonitored = statuses.filter((x) => x.s.tone === 'danger').map((x) => x.r.zone);
  const stale = statuses
    .filter((x) => x.r.devices > 0 && (!x.r.newest || now - x.r.newest > STALE_MS))
    .map((x) => x.r.zone);
  const sum = (get: (r: ZoneCoverageLike) => number | undefined) =>
    rows.some((r) => get(r) === undefined) ? undefined : rows.reduce((a, r) => a + (get(r) ?? 0), 0);
  const weak = sum((r) => r.provisional);
  const outside = sum((r) => r.seenFromOutside);
  const devices = rows.reduce((a, r) => a + r.devices, 0);
  const parts: string[] = [];
  if (unmonitored.length) parts.push(`${plural(unmonitored.length, 'zone')} unmonitored`);
  if (stale.length) parts.push(`${plural(stale.length, 'zone')} stale`);
  if (weak) parts.push(`${plural(weak, 'weakly identified device')}`);
  const tone: VerdictTone = unmonitored.length ? 'danger' : stale.length || weak ? 'warn' : 'ok';
  return {
    tone,
    unmonitored,
    stale,
    weak,
    outside,
    devices,
    zones: rows.length,
    headline: parts.length
      ? parts.join(', ')
      : `Every zone is watched by a healthy collector (${plural(rows.length, 'zone')}).`,
  };
}

// ------------------------------------------------------------------------------ review

export interface DiffRow {
  label: string;
  a: string;
  b: string;
  /** Both records say the same (and say something). */
  same: boolean;
  /** Neither record knows it. */
  empty: boolean;
  /** Monospaced value (addresses). */
  mono?: boolean;
}

const norm = (v: string) => v.trim().toLowerCase();

/**
 * The identifying fields of two device records side by side, in the order an analyst
 * compares them: addresses first, then what the device is, then where and when it was seen.
 */
export function identityDiff(
  a: DeviceSummary,
  b: DeviceSummary,
  zoneName: (zoneId: string) => string | undefined = () => undefined,
): DiffRow[] {
  const row = (label: string, get: (d: DeviceSummary) => string, mono = false): DiffRow => {
    const va = get(a);
    const vb = get(b);
    return { label, a: va, b: vb, same: !!va && norm(va) === norm(vb), empty: !va && !vb, mono };
  };
  const day = (ms: number | undefined) => (ms ? formatDateTime(ms).slice(0, 10) : '');
  return [
    row('Address', (d) => d.primaryIp, true),
    row('MAC', (d) => d.primaryMac, true),
    row('Kind', (d) => deviceKindLabel(d.kind)),
    row('Zone', (d) => zoneName(d.zoneId) ?? d.zoneId),
    row('Vendor / model', (d) => [d.vendor, d.model].filter(Boolean).join(' ')),
    row('OS / firmware', (d) => d.os),
    row('Identity', (d) => (d.provisional ? 'weakly identified' : 'strong')),
    row('Seen by', (d) => d.sources.map(sourceLabel).join(', ')),
    row('First seen', (d) => day(tsToMs(d.firstSeen))),
    row('Last seen', (d) => day(tsToMs(d.lastSeen))),
  ];
}

/** Agreement of a diff: how many known fields match, out of the fields either record knows. */
export function diffAgreement(rows: readonly DiffRow[]): { same: number; known: number } {
  const known = rows.filter((r) => !r.empty);
  return { same: known.filter((r) => r.same).length, known: known.length };
}

export type TriageAction =
  'next' | 'prev' | 'merge' | 'separate' | 'apply' | 'discard' | 'quarantine' | 'open';

/**
 * Keyboard triage of a review queue: J/K move, M merge, S separate ("different devices"),
 * Q jumps to the quarantine queue, A apply, D discard, O / Enter open the device.
 * Undefined for keys with modifiers or that mean nothing here.
 */
export function triageAction(e: {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
}): TriageAction | undefined {
  if (e.ctrlKey || e.metaKey || e.altKey) return undefined;
  switch (e.key) {
    case 'j':
    case 'ArrowDown':
      return 'next';
    case 'k':
    case 'ArrowUp':
      return 'prev';
    case 'm':
      return 'merge';
    case 's':
      return 'separate';
    case 'q':
      return 'quarantine';
    case 'a':
      return 'apply';
    case 'd':
      return 'discard';
    case 'o':
    case 'Enter':
      return 'open';
    default:
      return undefined;
  }
}

/** The next focused index, clamped to the queue. */
export const stepIndex = (i: number, n: number, dir: 1 | -1): number =>
  n <= 0 ? 0 : Math.min(n - 1, Math.max(0, i + dir));

/**
 * Conversations per zone (as source or destination, once per zone) and in total, from the
 * overview summary. The summary's zone rows leave third-party conversations out (they come
 * one by one, with their ends), so those are counted from `thirdParty`: without them a
 * zone reached only by vendors, such as a VPN client range, reads as having no traffic.
 */
export function zoneConversations(
  summary: Pick<GetGraphSummaryResponse, 'flows' | 'thirdParty' | 'thirdPartyDevices'> | undefined,
): { byZone: Map<string, number>; total: number } {
  const byZone = new Map<string, number>();
  let total = 0;
  const add = (src: string, dst: string, n: number) => {
    total += n;
    if (src) byZone.set(src, (byZone.get(src) ?? 0) + n);
    if (dst && dst !== src) byZone.set(dst, (byZone.get(dst) ?? 0) + n);
  };
  if (!summary) return { byZone, total };
  for (const r of summary.flows) add(r.srcZoneId, r.dstZoneId, r.conversations);
  const zoneOf = new Map(summary.thirdPartyDevices.map((d) => [d.id, d.zoneId]));
  for (const c of summary.thirdParty)
    add(zoneOf.get(c.srcDeviceId) ?? '', c.dstDeviceId ? (zoneOf.get(c.dstDeviceId) ?? '') : '', 1);
  return { byZone, total };
}
