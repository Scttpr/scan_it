/** Global time window, encoded in the URL as `win=1h|24h|7d` or `win=<fromMs>-<toMs>`. */
export type WindowPreset = '1h' | '24h' | '7d';

export interface TimeWindow {
  preset: WindowPreset | 'custom';
  from: number;
  to: number;
}

export const PRESETS: Record<WindowPreset, { label: string; ms: number }> = {
  '1h': { label: 'Last hour', ms: 3600_000 },
  '24h': { label: 'Last 24 hours', ms: 86_400_000 },
  '7d': { label: 'Last 7 days', ms: 7 * 86_400_000 },
};

/** Presets are snapped to the minute so that query keys stay stable between renders. */
export function parseWindow(raw: string | null, now: number = Date.now()): TimeWindow {
  const to = Math.floor(now / 60_000) * 60_000;
  if (raw && raw in PRESETS) {
    const preset = raw as WindowPreset;
    return { preset, from: to - PRESETS[preset].ms, to };
  }
  const m = raw ? /^(\d{10,16})-(\d{10,16})$/.exec(raw) : null;
  if (m) {
    const from = Number(m[1]);
    const end = Number(m[2]);
    if (from < end) return { preset: 'custom', from, to: end };
  }
  return { preset: '24h', from: to - PRESETS['24h'].ms, to };
}

export function encodeWindow(w: { preset: WindowPreset } | { from: number; to: number }): string {
  return 'preset' in w ? w.preset : `${w.from}-${w.to}`;
}

export function windowLabel(w: TimeWindow): string {
  return w.preset === 'custom' ? 'Custom range' : PRESETS[w.preset].label;
}

/** `<input type="datetime-local">` value in local time. */
export function toLocalInput(ms: number): string {
  const d = new Date(ms - new Date(ms).getTimezoneOffset() * 60_000);
  return d.toISOString().slice(0, 16);
}
