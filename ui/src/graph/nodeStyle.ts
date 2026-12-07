/** How a node is coloured and labelled: shared by the WebGL map and the SVG / PNG export. */
import { deviceKindLabel } from '@/api/labels';
import { clip, formatCompact } from '@/lib/format';

import { mix } from './color';
import type { GNode } from './model';
import { nodeCount } from './model';
import type { Palette } from './palette';
import type { zoneTone } from './palette';
import { kindGlyph } from './palette';

export function nodeColor(n: GNode, zoneKinds: Map<string, ReturnType<typeof zoneTone>>, p: Palette): string {
  if (n.type === 'external' || n.type === 'group') return n.thirdParty ? p.edge.third_party : p.external;
  const base = p.zone[zoneKinds.get(n.zoneId ?? '') ?? 'unknown'];
  if (n.type === 'cluster') return mix(base, p.bg, 0.25);
  if (n.inferred) return mix(base, p.bg, 0.78);
  if (n.provisional || n.device?.seenFromOutside) return mix(base, p.bg, 0.5);
  return base;
}

export const plural = (n: number, word: string) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;

/** Breakdown of a folded set of devices, most frequent kinds first: "132 WS · 5 AP · 4 SW". */
export function kindSummary(n: GNode, max = 3): string {
  const counts = new Map<number, number>(n.kindCounts ?? []);
  if (!n.kindCounts) for (const d of n.members ?? []) counts.set(d.kind, (counts.get(d.kind) ?? 0) + 1);
  const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0] - b[0]);
  const parts = sorted.slice(0, max).map(([k, c]) => `${formatCompact(c)} ${kindGlyph(k)}`);
  if (sorted.length > max) parts.push('…');
  return parts.join(' · ');
}

export function nodeLabel(n: GNode): string {
  if (n.type === 'group')
    return n.group?.key === '*internet'
      ? (n.group.category ?? '')
      : `${clip(n.label, 20)} (${nodeCount(n).toLocaleString()})`;
  if (n.type === 'zone')
    return n.count !== undefined && n.count > (n.members?.length ?? 0) && !n.kindCounts
      ? plural(n.count, 'device')
      : kindSummary(n);
  if (n.type === 'cluster')
    return plural(nodeCount(n), n.kind === undefined ? 'device' : deviceKindLabel(n.kind).toLowerCase());
  return clip(n.label, 30);
}
