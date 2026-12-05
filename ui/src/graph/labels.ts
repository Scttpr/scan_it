/**
 * Node label placement: highest priority first, each label takes the first free spot
 * around its node (below, above, right, left). A spot is free when it overlaps neither a
 * label already placed nor an obstacle (other nodes, edge badges). Labels with no free
 * spot are dropped, except forced ones (selection, hover, spotlight), which keep their
 * preferred spot. Pure: viewport pixels in, rectangles out.
 */

export type Rect = [x1: number, y1: number, x2: number, y2: number];

export interface LabelCandidate {
  id: string;
  /** Node centre and radius, in pixels. */
  x: number;
  y: number;
  r: number;
  /** Text size in pixels. */
  w: number;
  h: number;
  prio: number;
  forced: boolean;
  /** Extra room between the node and a label below it (aggregates have a double ring). */
  gap?: number;
}

/** Something a label must not cover; `owner` is the node it belongs to (its own disc). */
export interface Obstacle {
  rect: Rect;
  owner?: string;
}

export interface PlacedLabel {
  id: string;
  /** Text centre. */
  x: number;
  y: number;
  rect: Rect;
  side: 'below' | 'above' | 'right' | 'left';
}

const overlaps = (a: Rect, b: Rect) => a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1];

const CELL = 64;

/** Rectangles bucketed on a coarse grid, so a query only looks at its neighbourhood. */
class Grid {
  private cells = new Map<number, Array<{ rect: Rect; owner?: string }>>();
  private *keys(r: Rect): Generator<number> {
    for (let i = Math.floor(r[0] / CELL); i <= Math.floor(r[2] / CELL); i++)
      for (let j = Math.floor(r[1] / CELL); j <= Math.floor(r[3] / CELL); j++) yield i * 100003 + j;
  }
  add(rect: Rect, owner?: string) {
    for (const k of this.keys(rect)) {
      const c = this.cells.get(k);
      if (c) c.push({ rect, owner });
      else this.cells.set(k, [{ rect, owner }]);
    }
  }
  hits(rect: Rect, self: string): boolean {
    for (const k of this.keys(rect))
      for (const o of this.cells.get(k) ?? []) if (o.owner !== self && overlaps(o.rect, rect)) return true;
    return false;
  }
}

export function placeLabels(
  candidates: readonly LabelCandidate[],
  obstacles: readonly Obstacle[] = [],
  max = Infinity,
): PlacedLabel[] {
  const sorted = [...candidates].sort((a, b) => b.prio - a.prio || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const grid = new Grid();
  for (const o of obstacles) grid.add(o.rect, o.owner);
  const placed: PlacedLabel[] = [];
  for (const c of sorted) {
    if (placed.length >= max) break;
    const gap = 2 + (c.gap ?? 0);
    const hw = c.w / 2 + 3;
    const hh = c.h / 2;
    const spots: Array<[PlacedLabel['side'], number, number]> = [
      ['below', c.x, c.y + c.r + gap + hh],
      ['above', c.x, c.y - c.r - gap - hh],
      ['right', c.x + c.r + 4 + hw, c.y],
      ['left', c.x - c.r - 4 - hw, c.y],
    ];
    let chosen: PlacedLabel | undefined;
    for (const [side, x, y] of spots) {
      const rect: Rect = [x - hw, y - hh, x + hw, y + hh];
      if (!grid.hits(rect, c.id)) {
        chosen = { id: c.id, x, y, rect, side };
        break;
      }
    }
    if (!chosen && c.forced) {
      const [side, x, y] = spots[0]!;
      chosen = { id: c.id, x, y, rect: [x - hw, y - hh, x + hw, y + hh], side };
    }
    if (chosen) {
      placed.push(chosen);
      // A placed label blocks everyone, its own node's later candidates included.
      grid.add(chosen.rect, '\u0000');
    }
  }
  return placed;
}
