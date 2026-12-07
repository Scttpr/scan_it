import { describe, expect, it } from 'vitest';

import { formatCompact } from './format';
import { formatKeyList, parseKeyList } from './url';

describe('key lists in the URL', () => {
  it('escapes only the comma and the percent sign, and reads them back', () => {
    const keys = ['prefix:1:office-b', 'word:2:a,b', '100%'];
    const raw = formatKeyList(keys)!;
    expect(raw).toBe('prefix:1:office-b,word:2:a%2Cb,100%25');
    expect(parseKeyList(raw)).toEqual(keys);
    // URLSearchParams adds the one encoding a link needs.
    expect(new URLSearchParams({ gx: formatKeyList(['prefix:1:office-b'])! }).toString()).toBe(
      'gx=prefix%3A1%3Aoffice-b',
    );
    expect(formatKeyList([])).toBeNull();
  });

  it('still reads the fully encoded lists of older links', () => {
    expect(parseKeyList('prefix%3A1%3Aoffice-b,kind%3A3')).toEqual(['prefix:1:office-b', 'kind:3']);
    expect(parseKeyList('bad%E0')).toEqual(['bad%E0']);
  });
});

describe('compact counts', () => {
  it('reads alike on every node', () => {
    expect([0, 950, 1000, 1234, 9800, 9996, 10_237, 26_400, 1_234_567].map(formatCompact)).toEqual([
      '0',
      '950',
      '1k',
      '1.2k',
      '9.8k',
      '10k',
      '10k',
      '26k',
      '1.2M',
    ]);
  });
});
