/**
 * Lenses: question-named presets for the map. A lens picks the layers to fetch, the edge
 * classes worth drawing and the starting level of detail, so the user picks a question
 * ("who talks to what?") rather than combining toggles.
 *
 * Pure: the URL keeps `lens=<key>` (absent = overview); `layers=` still overrides the
 * fetched layers for advanced use.
 */
import type { LayerKey } from '@/api/queries';
import { ZoneKind } from '@/gen/scanit/v1/model_pb';

import { tally } from './aggregate';
import type { GraphModel } from './model';
import type { EdgeClass } from './palette';

export type LensKey = 'overview' | 'cabling' | 'talk' | 'internet' | 'vendors' | 'ot';

export interface Lens {
  key: LensKey;
  /** Short name on the segmented control. */
  label: string;
  /** The question it answers (tooltip, context bar, command palette). */
  question: string;
  layers: readonly LayerKey[];
  /** Edge classes drawn; undefined = every class of the fetched layers. */
  classes?: readonly EdgeClass[];
  /** Expand the OT zones when the lens is picked. */
  expandOt?: boolean;
  /** Keep only these zones' nodes and what they connect to directly (as context). */
  zoneKinds?: readonly ZoneKind[];
  /**
   * The edge class this lens is about: drawn strongest, while the other classes recede.
   * Edges with observed OT writes always stand out.
   */
  hero: EdgeClass;
}

export const LENSES: readonly Lens[] = [
  {
    key: 'overview',
    label: 'Overview',
    question: 'Every zone, the internet and vendors, and how they connect',
    layers: ['p', 'i', 'e'],
    hero: 'third_party',
  },
  {
    key: 'cabling',
    label: 'Cabling',
    question: 'What is physically connected to what (LLDP / CDP, switch MAC tables)?',
    layers: ['p'],
    classes: ['physical'],
    hero: 'physical',
  },
  {
    key: 'talk',
    label: 'Who talks to what',
    question: 'Which zones and devices talk to each other inside the site?',
    layers: ['i'],
    classes: ['internal'],
    hero: 'internal',
  },
  {
    key: 'internet',
    label: 'Internet exposure',
    question: 'What talks to the internet, and what does the internet reach?',
    layers: ['e'],
    classes: ['internet'],
    hero: 'internet',
  },
  {
    key: 'vendors',
    label: 'Third-party access',
    question: 'Which vendors reach into the site, through which hosts?',
    // Vendor sessions continue inside the site (jump host -> engineering station -> PLC):
    // those hops are internal conversations marked third-party, fetched with the internal layer.
    layers: ['i', 'e'],
    classes: ['third_party'],
    hero: 'third_party',
  },
  {
    key: 'ot',
    label: 'OT (Purdue)',
    question: 'The OT zones by Purdue level, with their devices',
    layers: ['p', 'i', 'e'],
    expandOt: true,
    zoneKinds: [ZoneKind.OT],
    hero: 'internal',
  },
];

export function parseLens(raw: string | null | undefined): Lens {
  return LENSES.find((l) => l.key === raw) ?? LENSES[0]!;
}

/**
 * Keeps the edges of the lens' classes. With a class filter, nodes left without any edge
 * are dropped too (their zone box disappears with them): the lens shows only what answers
 * its question. The focus node, if any, is always kept.
 */
export function applyLens(model: GraphModel, lens: Lens): GraphModel {
  if (!lens.classes && !lens.zoneKinds) return model;
  const classes = lens.classes ? new Set(lens.classes) : undefined;
  let edges = classes ? model.edges.filter((e) => classes.has(e.cls)) : model.edges;
  let core = new Set<string>();
  if (lens.zoneKinds) {
    const kinds = new Set(lens.zoneKinds);
    const inZone = new Set(model.zones.filter((z) => kinds.has(z.kind)).map((z) => z.id));
    core = new Set(model.nodes.filter((n) => n.zoneId && inZone.has(n.zoneId)).map((n) => n.id));
    // A site without such zones keeps everything rather than an empty map.
    if (core.size) edges = edges.filter((e) => core.has(e.source) || core.has(e.target));
  }
  if (edges.length === model.edges.length) return model;
  const used = new Set<string>();
  for (const e of edges) {
    used.add(e.source);
    used.add(e.target);
  }
  if (model.focus) used.add(model.focus.start);
  for (const id of core) used.add(id);
  const nodes = model.nodes.filter((n) => used.has(n.id)).map((n) => ({ ...n }));
  const zoneIds = new Set(nodes.map((n) => n.zoneId).filter(Boolean));
  return {
    ...model,
    zones: model.zones.filter((z) => zoneIds.has(z.id)),
    nodes,
    edges,
    nodeById: tally(nodes, edges),
    edgeById: new Map(edges.map((e) => [e.id, e])),
  };
}
