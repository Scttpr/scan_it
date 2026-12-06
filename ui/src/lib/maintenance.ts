/**
 * Maintenance windows for active jobs (docs/ot-safety.md#maintenance-windows): display helpers
 * and the occurrence rule, shared by the UI and the mock backend. The server and the collector
 * enforce the rule; nothing here decides what may run.
 */
import type { MaintenanceWindow, ZoneWindowState } from '@/gen/scanit/v1/maintenance_pb';
import { Weekday } from '@/gen/scanit/v1/maintenance_pb';
import { tsToMs } from '@/lib/format';

export const WEEKDAYS: Array<{ day: Weekday; short: string; long: string }> = [
  { day: Weekday.MONDAY, short: 'Mon', long: 'Monday' },
  { day: Weekday.TUESDAY, short: 'Tue', long: 'Tuesday' },
  { day: Weekday.WEDNESDAY, short: 'Wed', long: 'Wednesday' },
  { day: Weekday.THURSDAY, short: 'Thu', long: 'Thursday' },
  { day: Weekday.FRIDAY, short: 'Fri', long: 'Friday' },
  { day: Weekday.SATURDAY, short: 'Sat', long: 'Saturday' },
  { day: Weekday.SUNDAY, short: 'Sun', long: 'Sunday' },
];

/** The browser's own IANA zone, the default for a new weekly window. */
export function localTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
}

export function isValidTimeZone(tz: string): boolean {
  if (!tz || tz === 'Local') return false;
  try {
    new Intl.DateTimeFormat('en', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

/** Wall-clock parts of an instant in a zone. */
function parts(ms: number, tz: string) {
  const f = new Intl.DateTimeFormat('en-US', {
    timeZone: tz,
    hourCycle: 'h23',
    weekday: 'short',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
  const p = Object.fromEntries(f.formatToParts(new Date(ms)).map((x) => [x.type, x.value]));
  return {
    weekday: p.weekday ?? '',
    y: Number(p.year),
    m: Number(p.month),
    d: Number(p.day),
    hh: Number(p.hour) % 24,
    mm: Number(p.minute),
  };
}

const pad = (n: number) => String(n).padStart(2, '0');

function clock(ms: number, tz: string): string {
  const p = parts(ms, tz);
  return `${pad(p.hh)}:${pad(p.mm)}`;
}

function dayLabel(ms: number, tz: string, withDate: boolean): string {
  const p = parts(ms, tz);
  return withDate ? `${p.weekday} ${p.y}-${pad(p.m)}-${pad(p.d)}` : p.weekday;
}

/**
 * One occurrence for people: "Tue 02:00–04:00 (Europe/Paris)", with the day of the end when it
 * differs and the date when the occurrence is more than six days away. Times are shown in tz (the
 * window's own zone) or, for a one-off window, in the browser's zone.
 */
export function formatOccurrence(startMs: number, endMs: number, tz: string, now = Date.now()): string {
  const zone = tz && isValidTimeZone(tz) ? tz : localTimeZone();
  const far = startMs - now > 6 * 86_400_000 || endMs - startMs >= 86_400_000;
  const sameDay = dayLabel(startMs, zone, true) === dayLabel(endMs, zone, true);
  const start = `${dayLabel(startMs, zone, far)} ${clock(startMs, zone)}`;
  const end = sameDay ? clock(endMs, zone) : `${dayLabel(endMs, zone, far)} ${clock(endMs, zone)}`;
  return `${start}–${end} (${zone})`;
}

/** The schedule of a window in one line. */
export function describeSchedule(w: MaintenanceWindow): string {
  if (w.schedule.case === 'weekly') {
    const s = w.schedule.value;
    const days = WEEKDAYS.filter((d) => s.days.includes(d.day))
      .map((d) => d.short)
      .join(', ');
    const h = Math.floor(s.durationMinutes / 60);
    const m = s.durationMinutes % 60;
    const len = h && m ? `${h} h ${m} min` : h ? `${h} h` : `${m} min`;
    return `Every ${days}, ${s.startTime} for ${len} (${s.timeZone})`;
  }
  if (w.schedule.case === 'oneOff') {
    const o = w.schedule.value;
    const a = tsToMs(o.startsAt) ?? 0;
    const b = tsToMs(o.endsAt) ?? 0;
    return `Once, ${formatOccurrence(a, b, '', Number.NEGATIVE_INFINITY)}`;
  }
  return '—';
}

export type WindowVerdict =
  { kind: 'not-required' } | { kind: 'open'; text: string } | { kind: 'closed'; text: string };

/** What the state of a zone means for an active job created now. */
export function windowVerdict(state: ZoneWindowState | undefined, now = Date.now()): WindowVerdict {
  if (!state?.requiresWindow) return { kind: 'not-required' };
  const until = tsToMs(state.openUntil);
  if (until !== undefined) {
    const zone =
      state.openTimeZone && isValidTimeZone(state.openTimeZone) ? state.openTimeZone : localTimeZone();
    return {
      kind: 'open',
      text: `Maintenance window open now${state.openLabel ? ` (${state.openLabel})` : ''}, until ${clock(until, zone)} (${zone}).`,
    };
  }
  const next = tsToMs(state.nextStart);
  const nextEnd = tsToMs(state.nextEnd);
  return {
    kind: 'closed',
    text:
      next !== undefined && nextEnd !== undefined
        ? `Next window: ${formatOccurrence(next, nextEnd, state.nextTimeZone, now)}${state.nextLabel ? `, ${state.nextLabel}` : ''}.`
        : 'No maintenance window is scheduled in the next 8 days.',
  };
}

// ------------------------------------------------------------------------- occurrence rule (mock)

/** UTC milliseconds of a wall-clock time in a zone (DST gaps resolve forward, like Go). */
export function zonedTimeToUtc(y: number, m: number, d: number, hh: number, mm: number, tz: string): number {
  const guess = Date.UTC(y, m - 1, d, hh, mm);
  const offset = (ms: number) => {
    const p = parts(ms, tz);
    return Date.UTC(p.y, p.m - 1, p.d, p.hh, p.mm) - Math.floor(ms / 60_000) * 60_000;
  };
  const first = guess - offset(guess);
  return guess - offset(first);
}

export interface Occurrence {
  start: number;
  end: number;
  label: string;
  tz: string;
}

/** Occurrences of the windows that overlap [from, to), sorted and merged. */
export function occurrences(ws: MaintenanceWindow[], from: number, to: number): Occurrence[] {
  const out: Occurrence[] = [];
  for (const w of ws) {
    if (w.schedule.case === 'oneOff') {
      const a = tsToMs(w.schedule.value.startsAt) ?? 0;
      const b = tsToMs(w.schedule.value.endsAt) ?? 0;
      if (a < to && b > from) out.push({ start: a, end: b, label: w.label, tz: '' });
    } else if (w.schedule.case === 'weekly') {
      const s = w.schedule.value;
      if (!isValidTimeZone(s.timeZone)) continue;
      const [hh, mm] = s.startTime.split(':').map(Number) as [number, number];
      const dur = s.durationMinutes * 60_000;
      for (let t = from - dur - 86_400_000; t <= to + 86_400_000; t += 86_400_000) {
        const p = parts(t, s.timeZone);
        const wd = WEEKDAYS.find((x) => x.short === p.weekday)?.day;
        if (wd === undefined || !s.days.includes(wd)) continue;
        const start = zonedTimeToUtc(p.y, p.m, p.d, hh, mm, s.timeZone);
        if (start < to && start + dur > from && !out.some((o) => o.start === start && o.label === w.label))
          out.push({ start, end: start + dur, label: w.label, tz: s.timeZone });
      }
    }
  }
  out.sort((a, b) => a.start - b.start);
  const merged: Occurrence[] = [];
  for (const o of out) {
    const last = merged[merged.length - 1];
    if (last && o.start <= last.end) last.end = Math.max(last.end, o.end);
    else merged.push({ ...o });
  }
  return merged;
}
