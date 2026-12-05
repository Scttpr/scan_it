import { describe, expect, it } from 'vitest';

import { directedNeighbourhood, filterNeighbourhood, parseDir, parseHops } from './neighbourhood';

type E = { id: string; source: string; target: string; cls: 'physical' | 'internal'; bidirectional: boolean };
const flow = (source: string, target: string, bidirectional = false): E => ({
  id: `${source}>${target}`,
  source,
  target,
  cls: 'internal',
  bidirectional,
});
const cable = (a: string, b: string): E => ({
  id: `${a}-${b}`,
  source: a,
  target: b,
  cls: 'physical',
  bidirectional: false,
});

// eng -> scada -> plc <- hmi ; plc -> io ; historian <-> scada ; sw - plc (cable)
const edges: E[] = [
  flow('eng', 'scada'),
  flow('scada', 'plc'),
  flow('hmi', 'plc'),
  flow('plc', 'io'),
  flow('historian', 'scada', true),
  cable('sw', 'plc'),
];

const sorted = (s: Set<string>) => [...s].sort();

describe('directedNeighbourhood', () => {
  it('follows initiators upstream, one hop', () => {
    const r = directedNeighbourhood(edges, 'plc', 1, 'in');
    expect(sorted(r.nodes)).toEqual(['hmi', 'plc', 'scada']);
    expect(sorted(r.edges)).toEqual(['hmi>plc', 'scada>plc']);
  });

  it('goes further upstream with more hops, through bidirectional edges', () => {
    const r = directedNeighbourhood(edges, 'plc', 2, 'in');
    expect(sorted(r.nodes)).toEqual(['eng', 'historian', 'hmi', 'plc', 'scada']);
    expect(r.edges.has('plc>io')).toBe(false);
  });

  it('follows what the node initiates downstream', () => {
    const r = directedNeighbourhood(edges, 'scada', 3, 'out');
    expect(sorted(r.nodes)).toEqual(['historian', 'io', 'plc', 'scada']);
  });

  it('ignores cabling in a directional walk but follows it in both directions', () => {
    expect(directedNeighbourhood(edges, 'sw', 2, 'in').nodes.size).toBe(1);
    const both = directedNeighbourhood(edges, 'sw', 1, 'both');
    expect(sorted(both.nodes)).toEqual(['plc', 'sw']);
  });

  it('keeps every edge between kept nodes when undirected', () => {
    const r = directedNeighbourhood(edges, 'plc', 1, 'both');
    expect(sorted(r.nodes)).toEqual(['hmi', 'io', 'plc', 'scada', 'sw']);
    expect(r.edges.size).toBe(4);
  });

  it('counts upstream and downstream whatever is shown', () => {
    const r = directedNeighbourhood(edges, 'plc', 2, 'both');
    expect(r.upstream.size).toBe(4); // scada, hmi, eng, historian
    expect(r.downstream.size).toBe(1); // io
    expect(r.upstream.has('plc')).toBe(false);
  });

  it('caps the depth at 3 hops', () => {
    const chain = [flow('a', 'b'), flow('b', 'c'), flow('c', 'd'), flow('d', 'e')];
    expect(directedNeighbourhood(chain, 'a', 9, 'out').downstream.size).toBe(3);
  });

  it('filters node and edge lists', () => {
    const nodes = ['eng', 'scada', 'plc', 'hmi', 'io', 'historian', 'sw'].map((id) => ({ id }));
    const r = filterNeighbourhood(nodes, edges, 'plc', 1, 'out');
    expect(r.nodes.map((n) => n.id)).toEqual(['plc', 'io']);
    expect(r.edges.map((e) => e.id)).toEqual(['plc>io']);
    expect([r.upstream, r.downstream]).toEqual([2, 1]);
  });
});

describe('URL parsing', () => {
  it('reads direction and hops leniently', () => {
    expect(parseDir('in')).toBe('in');
    expect(parseDir('up')).toBe('both');
    expect(parseDir(null)).toBe('both');
    expect(parseHops('3')).toBe(3);
    expect(parseHops('4')).toBe(1);
    expect(parseHops(null)).toBe(1);
  });
});
