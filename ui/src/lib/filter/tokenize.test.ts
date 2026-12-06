import { describe, expect, it } from 'vitest';

import { appendTerm, formatTerm, hasFlowTerms, removeToken, tokenize } from './tokenize';

describe('tokenize', () => {
  it('splits key:value terms on spaces', () => {
    const t = tokenize('zone:ot kind:plc');
    expect(t.map((x) => [x.key, x.values.map((v) => v.text)])).toEqual([
      ['zone', ['ot']],
      ['kind', ['plc']],
    ]);
    expect(t[1]).toMatchObject({ start: 8, end: 16, raw: 'kind:plc', negated: false });
  });

  it('handles negation, OR lists and prefix match', () => {
    const [a, b] = tokenize('!vendor:siemens,rockwell name:plc-*');
    expect(a).toMatchObject({ negated: true, key: 'vendor' });
    expect(a!.values.map((v) => v.text)).toEqual(['siemens', 'rockwell']);
    expect(b!.values[0]).toMatchObject({ text: 'plc-', prefix: true });
  });

  it('keeps quoted values with spaces and commas together', () => {
    const [t] = tokenize('model:"S7-1500 CPU, PN",other');
    expect(t!.values.map((v) => v.text)).toEqual(['S7-1500 CPU, PN', 'other']);
    expect(t!.problem).toBeUndefined();
  });

  it('treats bare words as free text, including quoted phrases', () => {
    const t = tokenize('historian "field pg"');
    expect(t.map((x) => x.key)).toEqual([undefined, undefined]);
    expect(t[1]!.values[0]!.text).toBe('field pg');
  });

  it('parses comparison values and CIDRs verbatim', () => {
    const [seen, ip] = tokenize('seen:<7d ip:10.20.0.0/24');
    expect(seen!.values[0]!.text).toBe('<7d');
    expect(ip!.values[0]!.text).toBe('10.20.0.0/24');
  });

  it('does not treat a star inside quotes as a prefix operator', () => {
    expect(tokenize('name:"a*"')[0]!.values[0]).toMatchObject({ text: 'a*', prefix: false });
  });

  it('flags problems without rejecting the input', () => {
    expect(tokenize('colour:red')[0]!.problem).toMatch(/Unknown key/);
    expect(tokenize('zone:')[0]!.problem).toBe('Missing value');
    expect(tokenize('name:"abc')[0]!.problem).toBe('Unterminated quote');
    expect(tokenize('zone:ot')[0]!.problem).toBeUndefined();
  });

  it('records value ranges for autocomplete', () => {
    const [t] = tokenize('kind:plc,hmi');
    expect(t!.valueStart).toBe(5);
    expect(t!.values.map((v) => [v.start, v.end])).toEqual([
      [5, 8],
      [9, 12],
    ]);
  });

  it('ignores extra whitespace and returns nothing for an empty query', () => {
    expect(tokenize('   ')).toEqual([]);
    expect(tokenize('  zone:ot   kind:plc ').length).toBe(2);
  });
});

describe('term helpers', () => {
  it('quotes values when needed', () => {
    expect(formatTerm('zone', ['ot cell 1'])).toBe('zone:"ot cell 1"');
    expect(formatTerm('kind', ['plc', 'hmi'], true)).toBe('!kind:plc,hmi');
    expect(tokenize(formatTerm('name', ['a "b"']))[0]!.values[0]!.text).toBe('a "b"');
  });

  it('appends without duplicating and removes by index', () => {
    expect(appendTerm('zone:ot', 'kind:plc')).toBe('zone:ot kind:plc');
    expect(appendTerm('zone:ot kind:plc', 'kind:plc')).toBe('zone:ot kind:plc');
    expect(removeToken('zone:ot kind:plc proto:modbus', 1)).toBe('zone:ot proto:modbus');
  });

  it('negates with a minus, and flags boolean syntax the language does not have', () => {
    expect(tokenize('-kind:plc')[0]).toMatchObject({ negated: true, key: 'kind', problem: undefined });
    expect(tokenize('a - b').map((t) => t.negated)).toEqual([false, false, false]);
    expect(tokenize('NOT kind:plc')[0]!.problem).toMatch(
      /^NOT is not supported: exclude with a minus \(-kind:plc\)/,
    );
    expect(tokenize('kind:plc OR kind:hmi')[1]!.problem).toMatch(/kind:plc,hmi/);
    expect(tokenize('(((')[0]!.problem).toMatch(/^Parentheses are not supported/);
    expect(tokenize('kind:(plc')[0]!.problem).toMatch(/^Parentheses/);
    expect(tokenize('"OR" or "(x)"').map((t) => t.problem)).toEqual([undefined, undefined, undefined]);
  });

  it('detects flow terms', () => {
    expect(hasFlowTerms('zone:ot')).toBe(false);
    expect(hasFlowTerms('zone:ot !proto:dns')).toBe(true);
  });
});
