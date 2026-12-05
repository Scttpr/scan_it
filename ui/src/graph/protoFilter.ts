/**
 * Protocol quick filter: the application protocols carried by the edges on screen, and the
 * `proto:` term of the filter that isolates some of them.
 *
 * The filter language already knows `proto:` (a flow key, OR within a term), so the chips
 * write there instead of a parameter of their own: the query bar shows what is applied,
 * saved views keep it and the server does the filtering.
 */
import { GUESSED_MARK } from '@/lib/proto';
import { formatTerm, tokenize } from '@/lib/filter/tokenize';

import type { GEdge } from './model';

export interface ProtoChip {
  /** Protocol name as the filter takes it ("modbus"). */
  proto: string;
  /** Only ever guessed from the port number: shown as "modbus?". */
  guessed: boolean;
  bytes: number;
  /** Edges carrying it. */
  edges: number;
}

/** Protocols on these edges, busiest first. Cabling carries none. */
export function visibleProtocols(edges: readonly GEdge[]): ProtoChip[] {
  const by = new Map<string, ProtoChip>();
  const add = (proto: string, decoded: boolean, bytes: number, edge: Set<string>) => {
    const k = proto.toLowerCase();
    if (!k) return;
    const cur = by.get(k) ?? { proto: k, guessed: true, bytes: 0, edges: 0 };
    cur.guessed &&= !decoded;
    cur.bytes += bytes;
    if (!edge.has(k)) {
      edge.add(k);
      cur.edges++;
    }
    by.set(k, cur);
  };
  for (const e of edges) {
    if (e.cls === 'physical') continue;
    const seen = new Set<string>();
    if (e.summaries) {
      for (const r of e.summaries) {
        const bytes = Number(r.bytesIn) + Number(r.bytesOut);
        // Top protocols are listed busiest first: weigh them down the list.
        r.topAppProtos.forEach((p, i) => add(p, !!r.topAppProtosDecoded[i], bytes / (i + 1), seen));
      }
    }
    for (const c of e.conversations)
      add(c.appProto, c.appProtoDecoded, Number(c.bytesIn) + Number(c.bytesOut), seen);
  }
  return [...by.values()].sort(
    (a, b) => b.bytes - a.bytes || b.edges - a.edges || (a.proto < b.proto ? -1 : 1),
  );
}

/** Chip text with the decoded / guessed convention. */
export const protoChipText = (c: Pick<ProtoChip, 'proto' | 'guessed'>): string =>
  c.guessed ? `${c.proto}${GUESSED_MARK}` : c.proto;

/** The protocols the filter keeps: values of its first positive `proto:` term. */
export function activeProtocols(q: string): string[] {
  const t = tokenize(q).find((x) => x.key === 'proto' && !x.negated);
  return t ? t.values.map((v) => v.text.toLowerCase()).filter(Boolean) : [];
}

/**
 * Adds a protocol to the filter's `proto:` term, or removes it when present. The term is
 * created when missing and dropped when it becomes empty; the rest of the query is kept.
 */
export function toggleProtocol(q: string, proto: string): string {
  const p = proto.toLowerCase();
  const t = tokenize(q).find((x) => x.key === 'proto' && !x.negated);
  if (!t) return [q.trim(), formatTerm('proto', [p])].filter(Boolean).join(' ');
  const cur = t.values.map((v) => v.text.toLowerCase()).filter(Boolean);
  const next = cur.includes(p) ? cur.filter((x) => x !== p) : [...cur, p];
  const term = next.length ? formatTerm('proto', next) : '';
  return (q.slice(0, t.start) + term + q.slice(t.end)).replace(/\s+/g, ' ').trim();
}

/** The query without its positive `proto:` term. */
export function clearProtocols(q: string): string {
  const t = tokenize(q).find((x) => x.key === 'proto' && !x.negated);
  return t ? (q.slice(0, t.start) + q.slice(t.end)).replace(/\s+/g, ' ').trim() : q;
}
