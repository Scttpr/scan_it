/**
 * The change feed as plain logic (no React): severity vocabulary, one plain-language sentence
 * per change, grouping by day, the filter of the Changes page and when to move the "seen"
 * cursor. Shared by the Changes page, the home strip and the rail badge.
 */
import type { Timestamp } from '@bufbuild/protobuf/wkt';

import { deviceKindLabel, flowClassSlug } from '@/api/labels';
import type { Change, CountChangesResponse } from '@/gen/scanit/v1/changes_pb';
import { ChangeSeverity } from '@/gen/scanit/v1/changes_pb';
import { DeviceKind, FlowClass } from '@/gen/scanit/v1/model_pb';
import type { DeviceSummary, ExternalEndpoint, Zone } from '@/gen/scanit/v1/query_pb';
import { formatTerm, tokenize } from '@/lib/filter/tokenize';
import { tsToMs } from '@/lib/format';
import { protoText } from '@/lib/proto';

// ------------------------------------------------------------------------------ severity

export type SeverityKey = 'critical' | 'warning' | 'notice' | 'info';

export interface SeverityMeta {
  key: SeverityKey;
  label: string;
  /** Badge / text tone (colour is never the only cue: shape and label say it too). */
  tone: 'danger' | 'warn' | 'accent' | 'neutral';
  /** Higher is worse. */
  rank: number;
  /** Plural noun for counts: "3 critical", "2 warnings". */
  many: string;
  one: string;
  enumValue: ChangeSeverity;
}

export const SEVERITIES: readonly SeverityMeta[] = [
  {
    key: 'critical',
    label: 'Critical',
    tone: 'danger',
    rank: 4,
    one: 'critical',
    many: 'critical',
    enumValue: ChangeSeverity.CRITICAL,
  },
  {
    key: 'warning',
    label: 'Warning',
    tone: 'warn',
    rank: 3,
    one: 'warning',
    many: 'warnings',
    enumValue: ChangeSeverity.WARNING,
  },
  {
    key: 'notice',
    label: 'Notice',
    tone: 'accent',
    rank: 2,
    one: 'notice',
    many: 'notices',
    enumValue: ChangeSeverity.NOTICE,
  },
  {
    key: 'info',
    label: 'Info',
    tone: 'neutral',
    rank: 1,
    one: 'info',
    many: 'info',
    enumValue: ChangeSeverity.INFO,
  },
];

export function severityMeta(s: ChangeSeverity | SeverityKey): SeverityMeta {
  const found =
    typeof s === 'string' ? SEVERITIES.find((m) => m.key === s) : SEVERITIES.find((m) => m.enumValue === s);
  // 0 is never sent; anything unknown reads as info.
  return found ?? SEVERITIES[3]!;
}

/** Unseen counts of CountChanges that deserve a badge: info (digests, DHCP moves) is left out. */
export function badgeCounts(c: CountChangesResponse | undefined): {
  critical: number;
  warning: number;
  notice: number;
  total: number;
} {
  const critical = c?.unseenCritical ?? 0;
  const warning = c?.unseenWarning ?? 0;
  const notice = c?.unseenNotice ?? 0;
  return { critical, warning, notice, total: critical + warning + notice };
}

/** Counts per severity of a list of changes. */
export function severityCounts(changes: readonly Change[]): Record<SeverityKey, number> {
  const out: Record<SeverityKey, number> = { critical: 0, warning: 0, notice: 0, info: 0 };
  for (const c of changes) out[severityMeta(c.severity).key]++;
  return out;
}

// ------------------------------------------------------------------------------ ids / cursor

/** Change ids are decimal strings (bigint on the server): compare them numerically. */
export function compareIds(a: string, b: string): number {
  const x = a.replace(/^0+(?=\d)/, '');
  const y = b.replace(/^0+(?=\d)/, '');
  if (!/^\d+$/.test(x) || !/^\d+$/.test(y)) return x.localeCompare(y);
  return x.length - y.length || (x < y ? -1 : x > y ? 1 : 0);
}

/**
 * When the Changes page may move the cursor by itself: the person is looking at the top of
 * the whole feed (no narrowing filter, so nothing unseen is hidden from them), the tab is
 * visible, and the newest row is newer than the cursor. Returns the id to mark, or null.
 */
export function autoMarkThrough(p: {
  topId: string | undefined;
  seenThrough: string | undefined;
  atTop: boolean;
  visible: boolean;
  filtered: boolean;
}): string | null {
  if (!p.topId || !p.atTop || !p.visible || p.filtered) return null;
  if (p.seenThrough && compareIds(p.topId, p.seenThrough) <= 0) return null;
  return p.topId;
}

// ------------------------------------------------------------------------------ sentence

/** A piece of a sentence: plain text, or a named thing the page can turn into a link. */
export type Part =
  | { t: 'text'; text: string }
  | { t: 'device'; id: string; text: string }
  | { t: 'external'; id: string; text: string }
  | { t: 'zone'; id: string; text: string }
  /** Emphasised text (protocol, value). */
  | { t: 'em'; text: string };

export interface Sentence {
  parts: Part[];
  /** The same sentence as plain text (accessible names, tests, exports). */
  text: string;
}

export interface SentenceContext {
  zoneById: ReadonlyMap<string, Pick<Zone, 'id' | 'name'>>;
}

const txt = (text: string): Part => ({ t: 'text', text });

export function deviceName(d: Pick<DeviceSummary, 'displayName' | 'primaryIp' | 'id'> | undefined): string {
  if (!d) return 'a deleted device';
  return d.displayName || d.primaryIp || 'an unnamed device';
}

function devicePart(d: DeviceSummary | undefined, fallback?: string): Part {
  if (!d) return txt(fallback || 'a deleted device');
  return { t: 'device', id: d.id, text: deviceName(d) };
}

function kindNote(d: DeviceSummary | undefined): string {
  if (!d || d.kind === DeviceKind.UNSPECIFIED) return '';
  return ` (${deviceKindLabel(d.kind).toLowerCase()})`;
}

export function externalName(e: ExternalEndpoint | undefined): string {
  if (!e) return 'an external endpoint';
  return e.domain || e.ip || e.asOrg || 'an external endpoint';
}

function externalPart(e: ExternalEndpoint | undefined): Part {
  if (!e) return txt('an external endpoint');
  return { t: 'external', id: e.id, text: externalName(e) };
}

function zonePart(ctx: SentenceContext, id: string): Part | null {
  const z = id ? ctx.zoneById.get(id) : undefined;
  return z ? { t: 'zone', id: z.id, text: z.name } : null;
}

function plural(n: number, one: string, many: string): string {
  return `${n.toLocaleString('en')} ${n === 1 ? one : many}`;
}

const FIELD_LABEL: Record<string, string> = {
  firmware: 'firmware',
  os: 'OS',
  model: 'model',
  vendor: 'vendor',
  kind: 'kind',
  display_name: 'name',
  primary_ip: 'IP address',
  primary_mac: 'MAC address',
  zone_id: 'zone',
  provisional: 'identity',
  ip: 'IP address',
  mac: 'MAC address',
  hostname: 'host name',
  passive_only: 'passive-only',
};

export const fieldLabel = (f: string): string => FIELD_LABEL[f] ?? f.replace(/_/g, ' ');

function conversationParts(c: Change): Part[] {
  const conv = c.conversation;
  const thirdParty = c.flowClass === FlowClass.THIRD_PARTY || conv?.flowClass === FlowClass.THIRD_PARTY;
  const external = !!(c.external || conv?.dstExternalId);
  const what = thirdParty
    ? 'New third-party path '
    : external
      ? 'New internet conversation '
      : 'New conversation ';
  const dst = c.peerDevice
    ? devicePart(c.peerDevice)
    : c.external
      ? externalPart(c.external)
      : txt('a deleted endpoint');
  const parts: Part[] = [txt(what), devicePart(c.device), txt(' → '), dst];
  const proto = conv
    ? conv.remoteAccessTool || protoText(conv) || (conv.dstPort ? `port ${conv.dstPort}` : '')
    : '';
  if (proto) parts.push(txt(' over '), { t: 'em', text: proto });
  if (conv?.writesObserved) parts.push(txt(', with writes'));
  return parts;
}

/** One sentence that says what changed, with the things involved as linkable parts. */
export function changeSentence(c: Change, ctx: SentenceContext): Sentence {
  const parts: Part[] = [];
  const zone = zonePart(ctx, c.zoneId || c.device?.zoneId || '');
  switch (c.kind) {
    case 'device.appeared':
      parts.push(txt('New device '), devicePart(c.device), txt(kindNote(c.device)));
      if (zone) parts.push(txt(' in '), zone);
      break;
    case 'conversation.appeared':
      parts.push(...conversationParts(c));
      break;
    case 'external.appeared':
      parts.push(txt('New external peer '), externalPart(c.external));
      if (c.external && (c.external.asOrg || c.external.country))
        parts.push(txt(` (${[c.external.asOrg, c.external.country].filter(Boolean).join(', ')})`));
      if (c.device) parts.push(txt(', first reached from '), devicePart(c.device));
      break;
    case 'link.appeared':
      parts.push(txt('New cable between '), devicePart(c.device), txt(' and '), devicePart(c.peerDevice));
      break;
    case 'identity.merged':
      // The absorbed record usually no longer exists: its name at merge time is in old_value.
      // Under the same name it was a duplicate: "Record “x” was merged into x" reads as a loop.
      if (c.oldValue && c.device && c.oldValue === c.device.displayName) {
        parts.push(txt('A duplicate record of '), devicePart(c.device), txt(' was merged into it'));
        break;
      }
      if (c.oldValue) parts.push(txt(`Record “${c.oldValue}” was merged into `));
      else if (c.peerDevice) parts.push(devicePart(c.peerDevice), txt(' was merged into '));
      else parts.push(txt('Another record was merged into '));
      parts.push(devicePart(c.device));
      break;
    case 'identity.split':
      parts.push(devicePart(c.peerDevice, 'A new record'), txt(' was split off from '), devicePart(c.device));
      break;
    case 'identity.moved': {
      const what = fieldLabel(c.field || 'identifier');
      parts.push(txt(`${what.charAt(0).toUpperCase()}${what.slice(1)} `));
      if (c.newValue) parts.push({ t: 'em', text: c.newValue }, txt(' '));
      parts.push(txt('moved to '), devicePart(c.device));
      if (c.peerDevice) parts.push(txt(' from '), devicePart(c.peerDevice));
      break;
    }
    case 'digest': {
      const n = c.digestCount || 0;
      const cls =
        c.flowClass === FlowClass.INTERNET
          ? 'internet '
          : c.flowClass === FlowClass.THIRD_PARTY
            ? 'third-party '
            : c.flowClass === FlowClass.INTERNAL
              ? 'internal '
              : '';
      parts.push(txt(plural(n, `routine new ${cls}conversation`, `routine new ${cls}conversations`)));
      if (zone) parts.push(txt(' from '), zone);

      break;
    }
    case 'device.changed':
      parts.push(devicePart(c.device), txt(`: ${fieldLabel(c.field)} changed`));
      if (c.oldValue) parts.push(txt(' from '), { t: 'em', text: c.oldValue });
      if (c.newValue) parts.push(txt(' to '), { t: 'em', text: c.newValue });
      break;
    default: {
      // A kind from a later phase: say what we know, generically.
      parts.push({ t: 'em', text: c.kind || 'change' });
      if (c.device) parts.push(txt(' · '), devicePart(c.device));
      if (c.field) parts.push(txt(` · ${fieldLabel(c.field)}`));
      if (c.oldValue || c.newValue)
        parts.push(txt(' '), { t: 'em', text: `${c.oldValue || '—'} → ${c.newValue || '—'}` });
    }
  }
  const clean = parts.filter((p) => p.text !== '');
  // Capitalise the first letter (an absorbed record name may start the sentence).
  const first = clean[0];
  if (first && first.t === 'text')
    clean[0] = { ...first, text: first.text.charAt(0).toUpperCase() + first.text.slice(1) };
  return { parts: clean, text: clean.map((p) => p.text).join('') };
}

/** Short type label for the kind filter and row tooltips. */
export const KIND_CHOICES: ReadonlyArray<{ value: string; label: string; hint: string }> = [
  { value: 'device.appeared', label: 'New devices', hint: 'A device was seen for the first time' },
  {
    value: 'conversation.appeared',
    label: 'New conversations',
    hint: 'Conversations worth reading one by one',
  },
  {
    value: 'external.appeared',
    label: 'New external peers',
    hint: 'Internet or third-party endpoints never reached before',
  },
  {
    value: 'identity',
    label: 'Identity changes',
    hint: 'Merges, splits and addresses moving between devices',
  },
  { value: 'link.appeared', label: 'New cables', hint: 'Physical links reported by switches' },
  { value: 'digest', label: 'Digests', hint: 'Routine new conversations, counted per zone and hour' },
];

export function kindLabel(kind: string): string {
  return KIND_CHOICES.find((k) => kind === k.value || kind.startsWith(`${k.value}.`))?.label ?? kind;
}

// ------------------------------------------------------------------------------ links

const enc = encodeURIComponent;

export interface ChangeLinks {
  /** On the map: the device selected (or the conversation's path), with the New lens. */
  map?: string;
  /** Slide-over on the current page (`sel`). */
  sel?: string;
  /** The flows table on the subject. */
  flows?: string;
}

/** Where a change can be looked at. Paths without the global parameters. */
export function changeLinks(c: Change, ctx: SentenceContext): ChangeLinks {
  const d = c.device;
  const out: ChangeLinks = {};
  if (c.kind === 'digest') {
    const z = ctx.zoneById.get(c.zoneId);
    const terms = [
      z ? formatTerm('zone', [z.name]) : '',
      c.flowClass ? `class:${flowClassSlug(c.flowClass)}` : '',
    ]
      .filter(Boolean)
      .join(' ');
    const from = tsToMs(c.digestWindow?.from);
    const to = tsToMs(c.digestWindow?.to);
    const win = from && to && from < to ? `&win=${from}-${to}` : '';
    out.flows = `/flows?view=table&q=${enc(terms)}${win}`;
    if (z) out.map = `/map?lens=new&sel=${enc(`z:${z.id}`)}&x=${enc(z.id)}`;
    return out;
  }
  if (c.kind === 'conversation.appeared' && d) {
    out.map = `/map?lens=new&sel=${enc(`d:${d.id}`)}`;
    out.flows = `/flows?q=${enc(formatTerm('device', [d.id]))}${c.conversationId ? `&sel=${enc(`c:${c.conversationId}`)}` : ''}`;
    out.sel = `d:${d.id}`;
    return out;
  }
  if (c.kind === 'external.appeared' && c.external) {
    out.map = `/map?lens=new&sel=${enc(`x:${c.external.id}`)}`;
    out.flows = `/flows?q=${enc(formatTerm('endpoint', [c.external.id]))}`;
    out.sel = d ? `d:${d.id}` : undefined;
    return out;
  }
  if (d) {
    out.map = `/map?lens=new&sel=${enc(`d:${d.id}`)}`;
    out.flows = `/flows?q=${enc(formatTerm('device', [d.id]))}`;
    out.sel = `d:${d.id}`;
  }
  return out;
}

// ------------------------------------------------------------------------------ days

export interface DayGroup {
  /** Local calendar day, `YYYY-MM-DD`. */
  key: string;
  label: string;
  changes: Change[];
}

const MONTHS = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];
const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const pad = (n: number) => String(n).padStart(2, '0');
const dayKey = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;

export function dayLabel(ms: number, now: number): string {
  const d = new Date(ms);
  const today = new Date(now);
  today.setHours(0, 0, 0, 0);
  const start = new Date(ms);
  start.setHours(0, 0, 0, 0);
  const days = Math.round((today.getTime() - start.getTime()) / 86_400_000);
  if (days === 0) return 'Today';
  if (days === 1) return 'Yesterday';
  const date = `${d.getDate()} ${MONTHS[d.getMonth()]}`;
  if (days > 1 && days < 7) return `${WEEKDAYS[d.getDay()]} ${date}`;
  return d.getFullYear() === today.getFullYear() ? date : `${date} ${d.getFullYear()}`;
}

/** The time a row is placed by: when it was recorded (the feed's order). */
export const recordedMs = (c: Change): number => tsToMs(c.recordedAt) ?? tsToMs(c.occurredAt) ?? 0;
export const occurredMs = (c: Change): number => tsToMs(c.occurredAt) ?? recordedMs(c);

/**
 * Consecutive changes on the same local day of recording, in feed order (newest first). The
 * feed is ordered by recording, so a late offline bundle sits under the day it arrived; its
 * row says when it actually happened.
 */
export function groupByDay(changes: readonly Change[], now: number): DayGroup[] {
  const out: DayGroup[] = [];
  for (const c of changes) {
    const ms = recordedMs(c);
    const key = dayKey(new Date(ms));
    const last = out[out.length - 1];
    if (last && last.key === key) last.changes.push(c);
    else out.push({ key, label: dayLabel(ms, now), changes: [c] });
  }
  return out;
}

/** True when the event happened well before it was recorded (late bundle, backfill). */
export function recordedLate(c: Change): boolean {
  return recordedMs(c) - occurredMs(c) > 3600_000;
}

// ------------------------------------------------------------------------------ filter (URL `q`)

export interface ChangeFilter {
  /** Minimum severity, or null for all. */
  severity: SeverityKey | null;
  /** Kind prefixes (OR). */
  kinds: string[];
  /** Zone name or id. */
  zone: string | null;
  /** Device id (from a device's "history" link). */
  device: string | null;
}

export function readChangeFilter(q: string): ChangeFilter {
  const out: ChangeFilter = { severity: null, kinds: [], zone: null, device: null };
  for (const t of tokenize(q)) {
    if (t.negated) continue;
    const v = t.values.map((x) => x.text).filter(Boolean);
    if (t.key === 'severity' && v[0] && SEVERITIES.some((s) => s.key === v[0]))
      out.severity = v[0] as SeverityKey;
    else if (t.key === 'kind') out.kinds.push(...v);
    else if (t.key === 'zone' && v[0]) out.zone = v[0];
    else if (t.key === 'device' && v[0]) out.device = v[0];
  }
  return out;
}

/** The filter string the server reads: kinds repeated (`kind:a kind:b` = either). */
export function writeChangeFilter(f: ChangeFilter): string {
  return [
    f.severity ? `severity:${f.severity}` : '',
    ...f.kinds.map((k) => formatTerm('kind', [k])),
    f.zone ? formatTerm('zone', [f.zone]) : '',
    f.device ? formatTerm('device', [f.device]) : '',
  ]
    .filter(Boolean)
    .join(' ');
}

/**
 * What the Changes page sends for the `q` in its URL: the chips' filter when the chips say
 * everything `q` says, else `q` as typed, so the server applies it or refuses it (boolean
 * syntax, an unknown zone…) instead of the page quietly reading something else.
 */
export function changeServerFilter(q: string): string {
  const seen = new Set<string>();
  const representable = tokenize(q).every((t) => {
    const problem = t.problem && !t.problem.startsWith('Unknown key');
    if (t.negated || problem || !t.key || t.values.some((v) => v.prefix || !v.text)) return false;
    if (t.key === 'kind') return true;
    if (!['severity', 'zone', 'device'].includes(t.key) || t.values.length !== 1 || seen.has(t.key))
      return false;
    seen.add(t.key);
    return t.key !== 'severity' || SEVERITIES.some((s) => s.key === t.values[0]!.text);
  });
  return representable ? writeChangeFilter(readChangeFilter(q)) : q.trim();
}

export function toggleKind(f: ChangeFilter, kind: string): ChangeFilter {
  return {
    ...f,
    kinds: f.kinds.includes(kind) ? f.kinds.filter((k) => k !== kind) : [...f.kinds, kind],
  };
}

export const isFiltered = (f: ChangeFilter): boolean =>
  !!f.severity || f.kinds.length > 0 || !!f.zone || !!f.device;

export type { Timestamp };
