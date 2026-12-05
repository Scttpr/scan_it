import { describe, expect, it } from 'vitest';

import { escapeCsvCell, toCsv, toJson } from './csv';

describe('escapeCsvCell', () => {
  it('neutralises spreadsheet formulas coming from untrusted strings', () => {
    expect(escapeCsvCell('=HYPERLINK("http://evil","x")')).toBe(`"'=HYPERLINK(""http://evil"",""x"")"`);
    expect(escapeCsvCell('+1+1')).toBe("'+1+1");
    expect(escapeCsvCell('-2+3')).toBe("'-2+3");
    expect(escapeCsvCell('@SUM(A1)')).toBe("'@SUM(A1)");
    expect(escapeCsvCell('\tcmd')).toBe("'\tcmd");
  });

  it('does not alter numbers we computed ourselves', () => {
    expect(escapeCsvCell(-5)).toBe('-5');
    expect(escapeCsvCell(123n)).toBe('123');
    expect(escapeCsvCell(true)).toBe('true');
  });

  it('quotes delimiters, quotes and line breaks', () => {
    expect(escapeCsvCell('a,b')).toBe('"a,b"');
    expect(escapeCsvCell('say "hi"')).toBe('"say ""hi"""');
    expect(escapeCsvCell('two\nlines')).toBe('"two\nlines"');
    expect(escapeCsvCell(' padded ')).toBe('" padded "');
  });

  it('renders empty values as empty cells', () => {
    expect(escapeCsvCell(null)).toBe('');
    expect(escapeCsvCell(undefined)).toBe('');
    expect(escapeCsvCell('')).toBe('');
  });
});

describe('toCsv / toJson', () => {
  const cols = [
    { header: 'Name', value: (r: { n: string; b: number }) => r.n },
    { header: 'Bytes', value: (r: { n: string; b: number }) => r.b },
  ];
  it('writes a header and CRLF-terminated rows', () => {
    expect(toCsv([{ n: '=cmd', b: 2 }], cols)).toBe("Name,Bytes\r\n'=cmd,2\r\n");
  });
  it('keeps raw values in JSON', () => {
    expect(JSON.parse(toJson([{ n: '=cmd', b: 2 }], cols))).toEqual([{ Name: '=cmd', Bytes: 2 }]);
  });
});
