/**
 * Minimal evaluation of the filter language for the mock transport only. The real
 * server owns the semantics; the production UI never filters client-side.
 */
import { deviceKindSlug, flowClassSlug, sourceSlug, transportSlug, zoneKindSlug } from '@/api/labels';
import { FlowClass } from '@/gen/scanit/v1/model_pb';
import type { Conversation, DeviceSummary, ExternalEndpoint, Zone } from '@/gen/scanit/v1/query_pb';
import { tsToMs } from '@/lib/format';
import { KEY_BY_NAME } from '@/lib/filter/keys';
import type { FilterToken, FilterValue } from '@/lib/filter/tokenize';
import { tokenize } from '@/lib/filter/tokenize';

export class FilterError extends Error {}

export interface CompiledFilter {
  hasDeviceTerms: boolean;
  hasFlowTerms: boolean;
  device: (d: DeviceSummary) => boolean;
  flow: (c: Conversation, ext: ExternalEndpoint | undefined) => boolean;
}

function ipToInt(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some((x) => x > 255)) return null;
  return ((p[0]! << 24) | (p[1]! << 16) | (p[2]! << 8) | p[3]!) >>> 0;
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const [net, lenRaw] = cidr.split('/');
  const a = ipToInt(ip);
  const b = ipToInt(net ?? '');
  if (a === null || b === null) return false;
  const len = lenRaw === undefined ? 32 : Number(lenRaw);
  if (!Number.isInteger(len) || len < 0 || len > 32) return false;
  if (len === 0) return true;
  const mask = (0xffffffff << (32 - len)) >>> 0;
  return (a & mask) >>> 0 === (b & mask) >>> 0;
}

export function cidrsOverlap(a: string, b: string): boolean {
  const la = Number(a.split('/')[1] ?? 32);
  const lb = Number(b.split('/')[1] ?? 32);
  return la <= lb ? ipInCidr(b.split('/')[0]!, a) : ipInCidr(a.split('/')[0]!, b);
}

function textMatch(hay: string, v: FilterValue, mode: 'exact' | 'contains'): boolean {
  const h = hay.toLowerCase();
  const n = v.text.toLowerCase();
  if (v.prefix) return h.startsWith(n);
  return mode === 'exact' ? h === n : h.includes(n);
}

function parseAge(text: string, pos: number): { op: '<' | '>'; ms: number } {
  const m = /^([<>])(\d+)([mhdw])$/.exec(text);
  if (!m)
    throw new FilterError(
      `invalid value "${text}" for seen at position ${pos + 1}: expected e.g. <7d or >24h`,
    );
  const unit = { m: 60_000, h: 3600_000, d: 86_400_000, w: 7 * 86_400_000 }[m[3] as 'm' | 'h' | 'd' | 'w'];
  return { op: m[1] as '<' | '>', ms: Number(m[2]) * unit };
}

/** Data the evaluation needs beyond one record: who speaks which protocol (`speaks:`). */
export interface FilterContext {
  speakers?: (proto: string) => ReadonlySet<string>;
  /** Programs at either end of a conversation (host agent). */
  processesOf?: (conversationId: string) => readonly string[];
  /** Installed software products of a device (host agent). */
  softwareOf?: (deviceId: string) => readonly string[];
}

export function compileFilter(
  filter: string,
  zones: readonly Zone[],
  now: number,
  ctx: FilterContext = {},
): CompiledFilter {
  const tokens = tokenize(filter);
  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const devicePreds: Array<(d: DeviceSummary) => boolean> = [];
  const flowPreds: Array<(c: Conversation, e: ExternalEndpoint | undefined) => boolean> = [];

  for (const t of tokens) {
    if (t.problem === 'Unterminated quote')
      throw new FilterError(`unterminated quote at position ${t.start + 1}`);
    const neg = <A extends unknown[]>(p: (...a: A) => boolean) => (t.negated ? (...a: A) => !p(...a) : p);
    // Boolean syntax and parentheses: refused like the server does (internal/filter).
    if (t.problem && /not supported|not needed/.test(t.problem))
      throw new FilterError(`${t.problem.replace(/^Parentheses/, 'parentheses')} at position ${t.start}`);
    if (t.key === undefined) {
      const v = t.values[0]!;
      if (!v.text) continue;
      devicePreds.push(
        neg((d) =>
          [d.displayName, d.primaryIp, d.primaryMac, d.vendor, d.model, d.os].some((f) =>
            f.toLowerCase().includes(v.text.toLowerCase()),
          ),
        ),
      );
      continue;
    }
    const info = KEY_BY_NAME.get(t.key);
    if (!info) throw new FilterError(`unknown key "${t.key}" at position ${t.start + (t.negated ? 1 : 0)}`);
    if (t.values.some((v) => !v.text && !v.prefix))
      throw new FilterError(`missing value for "${t.key}" at position ${t.end + 1}`);
    const any = (f: (v: FilterValue) => boolean) => t.values.some(f);
    const dev = (p: (d: DeviceSummary, v: FilterValue) => boolean) =>
      devicePreds.push(neg((d: DeviceSummary) => any((v) => p(d, v))));
    const flw = (p: (c: Conversation, e: ExternalEndpoint | undefined, v: FilterValue) => boolean) =>
      flowPreds.push(neg((c: Conversation, e: ExternalEndpoint | undefined) => any((v) => p(c, e, v))));
    const bool = (v: FilterValue) => {
      if (v.text !== 'true' && v.text !== 'false')
        throw new FilterError(
          `invalid value "${v.text}" for ${t.key} at position ${v.start + 1}: expected true or false`,
        );
      return v.text === 'true';
    };
    switch (t.key) {
      case 'speaks':
        dev((d, v) => ctx.speakers?.(v.text.toLowerCase()).has(d.id) ?? false);
        break;
      case 'process':
        flw((c, _e, v) => (ctx.processesOf?.(c.id) ?? []).some((p) => textMatch(p, v, 'exact')));
        break;
      case 'software':
        dev((d, v) => (ctx.softwareOf?.(d.id) ?? []).some((p) => textMatch(p, v, 'exact')));
        break;
      case 'tool':
        flw((c, _e, v) => !!c.remoteAccessTool && textMatch(c.remoteAccessTool, v, 'exact'));
        break;
      case 'account':
        flw((c, _e, v) => !!c.remoteAccessAccount && textMatch(c.remoteAccessAccount, v, 'exact'));
        break;
      case 'endpoint':
        flw((c, _e, v) => c.dstExternalId === v.text);
        break;
      case 'device':
        dev((d, v) => d.id === v.text);
        break;
      case 'zone':
        for (const v of t.values) {
          const known =
            v.prefix ||
            ['it', 'ot', 'dmz', 'guest', 'none'].includes(v.text.toLowerCase()) ||
            zones.some((z) => z.name.toLowerCase() === v.text.toLowerCase());
          if (!known)
            throw new FilterError(
              `unknown zone "${v.text}" (zones: ${zones
                .slice(0, 8)
                .map((z) => z.name)
                .join(', ')}; or a kind: it, ot, dmz, guest) at position ${v.start}`,
            );
        }
        dev((d, v) => {
          const z = zoneById.get(d.zoneId);
          // zone:none: a device without a zone (unplaced, pending review), as internal/filter.
          if (!z && !v.prefix && v.text.toLowerCase() === 'none') return true;
          return !!z && (textMatch(z.name, v, 'exact') || zoneKindSlug(z.kind) === v.text.toLowerCase());
        });
        break;
      case 'kind':
        dev((d, v) => textMatch(deviceKindSlug(d.kind), v, 'exact'));
        break;
      case 'vendor':
        dev((d, v) => textMatch(d.vendor, v, 'exact'));
        break;
      case 'model':
        dev((d, v) => textMatch(d.model, v, 'exact'));
        break;
      case 'os':
        dev((d, v) => textMatch(d.os, v, 'exact'));
        break;
      case 'name':
        dev((d, v) => textMatch(d.displayName, v, 'exact'));
        break;
      case 'mac':
        dev((d, v) => textMatch(d.primaryMac, v, 'exact'));
        break;
      case 'ip':
        for (const v of t.values) {
          if (!v.prefix && !/^[\d.]+(\/\d+)?$/.test(v.text) && !v.text.includes(':'))
            throw new FilterError(`invalid address "${v.text}" at position ${v.start + 1}`);
        }
        dev((d, v) =>
          v.prefix
            ? d.primaryIp.startsWith(v.text)
            : v.text.includes('/')
              ? ipInCidr(d.primaryIp, v.text)
              : d.primaryIp === v.text,
        );
        break;
      case 'source':
        dev((d, v) => d.sources.some((s) => sourceSlug(s) === v.text.toLowerCase()));
        break;
      case 'provisional':
        t.values.forEach(bool);
        dev((d, v) => d.provisional === (v.text === 'true'));
        break;
      case 'seen': {
        const ages = t.values.map((v) => parseAge(v.text, v.start));
        devicePreds.push(
          neg((d: DeviceSummary) =>
            ages.some((a) => {
              const age = now - (tsToMs(d.lastSeen) ?? 0);
              return a.op === '<' ? age < a.ms : age > a.ms;
            }),
          ),
        );
        break;
      }
      case 'proto':
        flw(
          (c, _e, v) =>
            textMatch(c.appProto, v, 'exact') || transportSlug(c.transport) === v.text.toLowerCase(),
        );
        break;
      case 'port':
        for (const v of t.values)
          if (!/^\d+$/.test(v.text))
            throw new FilterError(`invalid port "${v.text}" at position ${v.start + 1}`);
        flw((c, _e, v) => c.dstPort === Number(v.text));
        break;
      case 'class':
        for (const v of t.values)
          if (!['internal', 'internet', 'third_party'].includes(v.text))
            throw new FilterError(
              `invalid class "${v.text}" at position ${v.start + 1}: expected internal, internet or third_party`,
            );
        flw((c, _e, v) => flowClassSlug(c.flowClass) === v.text);
        break;
      case 'external':
        t.values.forEach(bool);
        flw((c, _e, v) => (c.dstExternalId !== '') === (v.text === 'true'));
        break;
      case 'country':
        flw((_c, e, v) => !!e && e.country.toLowerCase() === v.text.toLowerCase());
        break;
      case 'asn':
        flw((_c, e, v) => !!e && String(e.asn) === v.text.replace(/^as/i, ''));
        break;
      case 'domain':
        flw((_c, e, v) => {
          if (!e || !e.domain) return false;
          const dom = e.domain.toLowerCase();
          const n = v.text.toLowerCase();
          // Like the server: whole value, `*` suffix = prefix, leading `*` = suffix.
          if (n.startsWith('*')) return dom.endsWith(n.slice(1));
          return v.prefix ? dom.startsWith(n) : dom === n;
        });
        break;
      default:
        throw new FilterError(`unsupported filter key "${t.key}"`);
    }
  }
  return {
    hasDeviceTerms: devicePreds.length > 0,
    hasFlowTerms: flowPreds.length > 0,
    device: (d) => devicePreds.every((p) => p(d)),
    flow: (c, e) => flowPreds.every((p) => p(c, e)),
  };
}

export type { FilterToken };
export { FlowClass };
