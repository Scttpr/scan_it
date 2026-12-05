/**
 * Observed writes to OT devices (values or state changed, not only read), read per device
 * rather than per edge: in a real OT cell almost every HMI / SCADA -> PLC conversation
 * writes, so one "W" per edge buries the cell. The map marks each written-to node once
 * (`writeTargets`) and can isolate the write flows (`writesOnly`, URL `w=1`).
 *
 * Pure.
 */
import { WRITES_MARK } from '@/lib/proto';

import type { GEdge, GraphModel } from './model';
import { edgeFlags } from './model';
import { subModel } from './subset';

export interface WriteTarget {
  /** Nodes that wrote to it (the edges' initiators), sorted, without duplicates. */
  writers: string[];
  /** Edges carrying the writes. */
  edges: string[];
}

export const isWriteEdge = (e: Pick<GEdge, 'conversations' | 'summaries'>): boolean => edgeFlags(e).writes;

/**
 * Written-to node -> who wrote to it. Writes go from the conversation's initiator to its
 * target, so the edge's target is the written-to end (a zone or cluster when the device is
 * folded into one).
 */
export function writeTargets(model: Pick<GraphModel, 'edges'>): Map<string, WriteTarget> {
  const out = new Map<string, WriteTarget>();
  for (const e of model.edges) {
    if (e.cls === 'physical' || !isWriteEdge(e)) continue;
    let t = out.get(e.target);
    if (!t) out.set(e.target, (t = { writers: [], edges: [] }));
    t.edges.push(e.id);
    if (e.source !== e.target && !t.writers.includes(e.source)) t.writers.push(e.source);
  }
  for (const t of out.values()) t.writers.sort();
  return out;
}

/**
 * Only the write flows and the devices on them: "who changes what on the floor". A model
 * without any write is returned as is (the toggle then says so rather than empty the map).
 */
export function writesOnly(model: GraphModel): GraphModel {
  const edges = model.edges.filter((e) => e.cls !== 'physical' && isWriteEdge(e));
  if (!edges.length) return model;
  return subModel(model, edges);
}

/** Tooltip lines for a written-to node, writers named by `name` (first few, then a count). */
export function writeTargetText(t: WriteTarget, name: (id: string) => string, max = 4): string {
  const names = t.writers.slice(0, max).map(name);
  const more = t.writers.length - names.length;
  const who = `${names.join(', ')}${more > 0 ? ` and ${more} more` : ''}`;
  return `${WRITES_MARK} Written to by ${t.writers.length} ${t.writers.length === 1 ? 'writer' : 'writers'}: ${who}`;
}
