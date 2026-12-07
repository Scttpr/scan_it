import type { Timestamp } from '@bufbuild/protobuf/wkt';

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];

export function toNumber(v: bigint | number | undefined): number {
  return v === undefined ? 0 : Number(v);
}

export function formatBytes(v: bigint | number | undefined): string {
  let n = toNumber(v);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  let u = 0;
  while (n >= 1024 && u < UNITS.length - 1) {
    n /= 1024;
    u++;
  }
  return `${n >= 100 || u === 0 ? n.toFixed(0) : n >= 10 ? n.toFixed(1) : n.toFixed(2)} ${UNITS[u]}`;
}

export function formatCount(v: bigint | number | undefined): string {
  const n = toNumber(v);
  if (n < 1000) return String(n);
  if (n < 1e6) return `${(n / 1e3).toFixed(n < 1e4 ? 1 : 0)}k`;
  if (n < 1e9) return `${(n / 1e6).toFixed(n < 1e7 ? 1 : 0)}M`;
  return `${(n / 1e9).toFixed(1)}G`;
}

/** Counts drawn on the map, short and alike everywhere: 950, 1.2k, 9.8k, 10k, 26k, 1.2M. */
export function formatCompact(n: number): string {
  if (n >= 999_500) return `${(n / 1e6).toFixed(n >= 9_950_000 ? 0 : 1).replace(/\.0$/, '')}M`;
  if (n >= 9_950) return `${Math.round(n / 1000)}k`;
  if (n >= 1000) return `${(n / 1000).toFixed(1).replace(/\.0$/, '')}k`;
  return String(n);
}

/** An exact count, or a lower bound when the server stopped counting ("10,000+"). */
export function formatAtLeast(n: number, capped?: boolean): string {
  return `${n.toLocaleString('en')}${capped ? '+' : ''}`;
}

export function tsToMs(ts: Timestamp | undefined): number | undefined {
  if (!ts) return undefined;
  return Number(ts.seconds) * 1000 + Math.floor(ts.nanos / 1e6);
}

export function msToTs(ms: number): Timestamp {
  return {
    $typeName: 'google.protobuf.Timestamp',
    seconds: BigInt(Math.floor(ms / 1000)),
    nanos: (ms % 1000) * 1e6,
  };
}

const pad = (n: number) => String(n).padStart(2, '0');

/** Local date-time, ISO-like and unambiguous: 2026-12-04 21:45 */
export function formatDateTime(ms: number | undefined): string {
  if (ms === undefined || ms === 0) return '—';
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatRelative(ms: number | undefined, now: number = Date.now()): string {
  if (ms === undefined || ms === 0) return '—';
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 60) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  const d = Math.round(h / 24);
  if (d < 60) return `${d} d ago`;
  return formatDateTime(ms).slice(0, 10);
}

/** Truncates untrusted strings for canvas labels; they are only ever drawn as text. */
export function clip(s: string, max: number): string {
  // Strip control characters so a hostile hostname cannot mangle the display.
  // eslint-disable-next-line no-control-regex
  const clean = s.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '');
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}
