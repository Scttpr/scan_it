import type { Point } from './layout';

/**
 * Box around these layout points, grown to a minimum size so that a short path (two nodes
 * side by side) is framed with its surroundings rather than blown up to fill the screen.
 */
export function framingBox(
  pts: readonly Point[],
  min = { w: 420, h: 260 },
): { x0: number; y0: number; x1: number; y1: number } {
  let x0 = Math.min(...pts.map((q) => q.x));
  let x1 = Math.max(...pts.map((q) => q.x));
  let y0 = Math.min(...pts.map((q) => q.y));
  let y1 = Math.max(...pts.map((q) => q.y));
  // Room for the node discs and their labels.
  x0 -= 30;
  x1 += 30;
  y0 -= 30;
  y1 += 40;
  if (x1 - x0 < min.w) {
    const g = (min.w - (x1 - x0)) / 2;
    x0 -= g;
    x1 += g;
  }
  if (y1 - y0 < min.h) {
    const g = (min.h - (y1 - y0)) / 2;
    y0 -= g;
    y1 += g;
  }
  return { x0, y0, x1, y1 };
}
