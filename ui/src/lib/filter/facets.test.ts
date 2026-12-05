import { describe, expect, it } from 'vitest';

import { complete } from './autocomplete';
import { countValues, hasValue, mergeOptions, removeValue, selectedValues, toggleValue } from './facets';

describe('countValues', () => {
  const rows = [
    { kind: 'plc', vendor: 'Siemens', src: ['zeek', 'lldp'] },
    { kind: 'plc', vendor: 'siemens', src: ['zeek', 'zeek'] },
    { kind: 'hmi', vendor: '', src: [] },
    { kind: 'plc', vendor: 'Schneider', src: ['snmp'] },
  ];

  it('counts once per row, case-insensitively, most frequent first', () => {
    expect(countValues(rows, (r) => r.kind)).toEqual([
      { value: 'plc', label: undefined, count: 3 },
      { value: 'hmi', label: undefined, count: 1 },
    ]);
    // First spelling wins, empty values are not a facet value.
    expect(countValues(rows, (r) => r.vendor).map((o) => [o.value, o.count])).toEqual([
      ['Siemens', 2],
      ['Schneider', 1],
    ]);
    expect(countValues(rows, (r) => r.src).map((o) => [o.value, o.count])).toEqual([
      ['zeek', 2],
      ['lldp', 1],
      ['snmp', 1],
    ]);
  });

  it('labels values and breaks ties by label', () => {
    const out = countValues(
      rows.slice(2, 3),
      (r) => r.kind,
      (v) => v.toUpperCase(),
    );
    expect(out).toEqual([{ value: 'hmi', label: 'HMI', count: 1 }]);
    expect(countValues([{ k: 'b' }, { k: 'a' }], (r) => r.k).map((o) => o.value)).toEqual(['a', 'b']);
  });
});

describe('toggleValue', () => {
  it('adds a term, then ORs further values into it', () => {
    expect(toggleValue('', 'kind', 'plc')).toBe('kind:plc');
    expect(toggleValue('zone:ot', 'kind', 'plc')).toBe('zone:ot kind:plc');
    expect(toggleValue('kind:plc zone:ot', 'kind', 'hmi')).toBe('kind:plc,hmi zone:ot');
  });

  it('removes a selected value, and the term when it was the last one', () => {
    expect(toggleValue('kind:plc,hmi zone:ot', 'kind', 'PLC')).toBe('kind:hmi zone:ot');
    expect(toggleValue('zone:ot kind:plc', 'kind', 'plc')).toBe('zone:ot');
  });

  it('quotes values that need it and keeps other terms verbatim', () => {
    expect(toggleValue('!vendor:siemens', 'vendor', 'Rockwell Automation')).toBe(
      '!vendor:siemens vendor:"Rockwell Automation"',
    );
    expect(toggleValue('vendor:"Rockwell Automation" pump', 'vendor', 'Rockwell Automation')).toBe('pump');
  });

  it('lifts an exclusion of the same value', () => {
    expect(toggleValue('!kind:plc zone:ot', 'kind', 'plc')).toBe('zone:ot kind:plc');
    expect(toggleValue('!kind:plc,hmi', 'kind', 'plc')).toBe('!kind:hmi kind:plc');
  });

  it('keeps prefix values when rewriting a term', () => {
    expect(toggleValue('vendor:sie*', 'vendor', 'cisco')).toBe('vendor:sie*,cisco');
    // A prefix is not the exact value: toggling adds rather than removes.
    expect(hasValue('vendor:sie*', 'vendor', 'sie')).toBe(false);
  });
});

describe('selection helpers', () => {
  it('reads selected values of non-negated terms only', () => {
    expect(selectedValues('kind:plc,hmi !kind:rtu zone:ot kind:switch', 'kind')).toEqual([
      'plc',
      'hmi',
      'switch',
    ]);
    expect(hasValue('!kind:plc', 'kind', 'plc')).toBe(false);
  });

  it('removes a value from every term of the key', () => {
    expect(removeValue('kind:plc zone:ot kind:plc,hmi', 'kind', 'plc')).toBe('zone:ot kind:hmi');
    expect(removeValue('zone:ot', 'kind', 'plc')).toBe('zone:ot');
  });

  it('merges counted, selected and remembered options without duplicates', () => {
    const merged = mergeOptions(
      [{ value: 'plc', count: 8 }],
      ['plc', 'rtu'],
      [
        { value: 'PLC', count: 30 },
        { value: 'hmi', label: 'HMI', count: 4 },
      ],
    );
    expect(merged).toEqual([
      { value: 'plc', count: 8 },
      { value: 'rtu', label: undefined, count: 0 },
      { value: 'hmi', label: 'HMI' },
    ]);
  });
});

describe('autocomplete onboarding', () => {
  it('offers the page’s keys first, each with example values', () => {
    const c = complete('', 0, { vendor: ['siemens', 'cisco'] }, 'admin', ['class', 'vendor'])!;
    expect(c.items.slice(0, 2).map((i) => [i.label, i.example])).toEqual([
      ['class:', 'internal, internet, third_party'],
      ['vendor:', 'siemens, cisco'],
    ]);
    // Keys without loaded or static values fall back to a canned example.
    expect(c.items.find((i) => i.label === 'ip:')?.example).toBe('10.20.0.0/24');
  });
});
