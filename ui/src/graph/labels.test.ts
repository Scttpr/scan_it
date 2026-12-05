import { describe, expect, it } from 'vitest';

import type { LabelCandidate } from './labels';
import { placeLabels } from './labels';

const cand = (id: string, x: number, y: number, extra: Partial<LabelCandidate> = {}): LabelCandidate => ({
  id,
  x,
  y,
  r: 10,
  w: 60,
  h: 14,
  prio: 100,
  forced: false,
  ...extra,
});

describe('placeLabels', () => {
  it('puts a label below its node when the spot is free', () => {
    const [l] = placeLabels([cand('a', 100, 100)]);
    expect(l!.side).toBe('below');
    expect(l!.x).toBe(100);
    expect(l!.y).toBe(100 + 10 + 2 + 7);
  });

  it('tries above, then the sides, when below is taken', () => {
    const below = { rect: [60, 110, 140, 130] as [number, number, number, number] };
    expect(placeLabels([cand('a', 100, 100)], [below])[0]!.side).toBe('above');
    const above = { rect: [60, 70, 140, 90] as [number, number, number, number] };
    expect(placeLabels([cand('a', 100, 100)], [below, above])[0]!.side).toBe('right');
  });

  it("ignores the label's own node, not the others", () => {
    const own = { rect: [90, 90, 110, 110] as [number, number, number, number], owner: 'a' };
    expect(placeLabels([cand('a', 100, 100)], [own])[0]!.side).toBe('below');
  });

  it('gives the spot to the higher priority and moves or drops the other', () => {
    // Two nodes side by side, 40 px apart: their labels below would overlap.
    const out = placeLabels([cand('low', 140, 100, { prio: 1 }), cand('high', 100, 100, { prio: 9 })]);
    const high = out.find((l) => l.id === 'high')!;
    expect(high.side).toBe('below');
    const low = out.find((l) => l.id === 'low');
    if (low) expect(low.side).not.toBe('below');
  });

  it('drops a label with no free spot, but never a forced one', () => {
    const wall = { rect: [0, 0, 400, 400] as [number, number, number, number] };
    expect(placeLabels([cand('a', 100, 100)], [wall])).toEqual([]);
    const forced = placeLabels([cand('a', 100, 100, { forced: true })], [wall]);
    expect(forced.map((l) => [l.id, l.side])).toEqual([['a', 'below']]);
  });

  it('stops at the maximum count, highest priority first', () => {
    const many = Array.from({ length: 10 }, (_, i) => cand(`n${i}`, i * 200, 0, { prio: i }));
    expect(placeLabels(many, [], 3).map((l) => l.id)).toEqual(['n9', 'n8', 'n7']);
  });
});
