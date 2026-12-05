import { describe, expect, it } from 'vitest';

import { applySuggestion, complete } from './autocomplete';

const vocab = {
  zone: ['ot', 'it', 'office', 'ot-cell-1', 'ot-cell-2'],
  vendor: ['siemens', 'schneider', 'cisco'],
  proto: ['modbus', 's7comm', 'https'],
};

describe('complete', () => {
  it('offers keys on empty input', () => {
    const c = complete('', 0, vocab)!;
    expect(c.items[0]).toMatchObject({ label: 'zone:', kind: 'key' });
    expect(c.items.every((i) => i.kind === 'key')).toBe(true);
  });

  it('completes a partial key and keeps the negation', () => {
    expect(complete('ven', 3, vocab)!.items.map((i) => i.label)).toEqual(['vendor:']);
    const c = complete('zone:ot !pr', 11, vocab)!;
    expect(c.items.map((i) => i.label)).toEqual(['!provisional:', '!proto:', '!process:']);
    expect(c).toMatchObject({ from: 8, to: 11 });
  });

  it('completes values from static and loaded vocabularies', () => {
    expect(complete('kind:pl', 7, vocab)!.items.map((i) => i.label)).toEqual(['plc']);
    expect(complete('zone:ot-', 8, vocab)!.items.map((i) => i.label)).toEqual(['ot-cell-1', 'ot-cell-2']);
    expect(complete('class:', 6, vocab)!.items.map((i) => i.label)).toEqual([
      'internal',
      'internet',
      'third_party',
    ]);
  });

  it('completes the segment after a comma and skips values already used', () => {
    const c = complete('vendor:siemens,sch', 18, vocab)!;
    expect(c.items.map((i) => i.label)).toEqual(['schneider']);
    expect(c.from).toBe(15);
  });

  it('returns null when there is nothing to suggest', () => {
    expect(complete('vendor:zzz', 10, vocab)).toBeNull();
    expect(complete('ip:10.', 6, vocab)).toBeNull();
    expect(complete('nosuchkey:a', 11, vocab)).toBeNull();
  });

  it('quotes suggested values that contain spaces', () => {
    const c = complete('zone:of', 7, { zone: ['office floor 2'] })!;
    expect(c.items[0]!.insert).toBe('"office floor 2"');
  });
});

describe('applySuggestion', () => {
  it('replaces the token and moves the caret', () => {
    const c = complete('zone:ot ki', 10, vocab)!;
    expect(applySuggestion('zone:ot ki', c, c.items[0]!)).toEqual({ text: 'zone:ot kind:', caret: 13 });
  });

  it('adds a space after a completed value', () => {
    const c = complete('kind:pl', 7, vocab)!;
    expect(applySuggestion('kind:pl', c, c.items[0]!)).toEqual({ text: 'kind:plc ', caret: 9 });
  });
});
