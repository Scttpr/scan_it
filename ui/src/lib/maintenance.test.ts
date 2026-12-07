import { create } from '@bufbuild/protobuf';
import { describe, expect, it } from 'vitest';

import { MaintenanceWindowSchema, Weekday, ZoneWindowStateSchema } from '@/gen/scanit/v1/maintenance_pb';
import { msToTs } from '@/lib/format';

import {
  describeSchedule,
  formatOccurrence,
  occurrences,
  windowStatus,
  windowVerdict,
  zonedTimeToUtc,
} from './maintenance';

const weekly = (days: Weekday[], startTime: string, durationMinutes: number, timeZone: string) =>
  create(MaintenanceWindowSchema, {
    label: 'weekly',
    schedule: { case: 'weekly', value: { days, startTime, durationMinutes, timeZone } },
  });

describe('maintenance windows', () => {
  const now = Date.UTC(2026, 11, 4, 12, 0); // Friday

  it('formats an occurrence in the window time zone', () => {
    const start = Date.UTC(2026, 11, 8, 1, 0); // Tue 02:00 in Paris
    expect(formatOccurrence(start, start + 2 * 3_600_000, 'Europe/Paris', now)).toBe(
      'Tue 02:00–04:00 (Europe/Paris)',
    );
    // Across midnight, and far away: the date is shown.
    const sat = Date.UTC(2026, 11, 26, 22, 0);
    expect(formatOccurrence(sat, sat + 6 * 3_600_000, 'UTC', now)).toBe(
      'Sat 2026-12-26 22:00–Sun 2026-12-27 04:00 (UTC)',
    );
  });

  it('describes a schedule', () => {
    expect(describeSchedule(weekly([Weekday.TUESDAY, Weekday.THURSDAY], '02:00', 150, 'Europe/Paris'))).toBe(
      'Every Tue, Thu, 02:00 for 2 h 30 min (Europe/Paris)',
    );
  });

  it('converts wall-clock time across daylight saving', () => {
    expect(zonedTimeToUtc(2026, 12, 8, 2, 0, 'Europe/Paris')).toBe(Date.UTC(2026, 11, 8, 1, 0));
    expect(zonedTimeToUtc(2026, 7, 7, 2, 0, 'Europe/Paris')).toBe(Date.UTC(2026, 6, 7, 0, 0));
  });

  it('expands weekly windows into occurrences', () => {
    const occ = occurrences(
      [weekly([Weekday.TUESDAY, Weekday.THURSDAY], '02:00', 120, 'Europe/Paris')],
      now,
      now + 8 * 86_400_000,
    );
    expect(occ.map((o) => new Date(o.start).toISOString())).toEqual([
      '2026-12-08T01:00:00.000Z',
      '2026-12-10T01:00:00.000Z',
    ]);
    expect(occ[0]!.tz).toBe('Europe/Paris');
  });

  it('tells whether an active job may be created now', () => {
    expect(windowVerdict(undefined).kind).toBe('not-required');
    expect(windowVerdict(create(ZoneWindowStateSchema, { requiresWindow: false })).kind).toBe('not-required');
    const open = windowVerdict(
      create(ZoneWindowStateSchema, {
        requiresWindow: true,
        openUntil: msToTs(Date.UTC(2026, 11, 8, 2, 58)),
        openTimeZone: 'Europe/Paris',
        openLabel: 'weekly',
      }),
      now,
      'Europe/Paris',
    );
    expect(open).toEqual({
      kind: 'open',
      text: 'Maintenance window open now (weekly), until 03:58 (Europe/Paris).',
    });
    const closed = windowVerdict(
      create(ZoneWindowStateSchema, {
        requiresWindow: true,
        nextStart: msToTs(Date.UTC(2026, 11, 8, 1, 0)),
        nextEnd: msToTs(Date.UTC(2026, 11, 8, 3, 0)),
        nextTimeZone: 'Europe/Paris',
      }),
      now,
      'Europe/Paris',
    );
    expect(closed).toEqual({ kind: 'closed', text: 'Next window: Tue 02:00–04:00 (Europe/Paris).' });
    expect(windowVerdict(create(ZoneWindowStateSchema, { requiresWindow: true })).kind).toBe('closed');
  });

  it("adds the viewer's own time when it differs from the window's zone", () => {
    const state = create(ZoneWindowStateSchema, {
      requiresWindow: true,
      nextStart: msToTs(Date.UTC(2026, 11, 8, 1, 0)),
      nextEnd: msToTs(Date.UTC(2026, 11, 8, 3, 0)),
      nextTimeZone: 'Europe/Paris',
    });
    expect((windowVerdict(state, now, 'America/New_York') as { text: string }).text).toBe(
      'Next window: Tue 02:00–04:00 (Europe/Paris), Mon 20:00–22:00 your time.',
    );
    const open = create(ZoneWindowStateSchema, {
      requiresWindow: true,
      openUntil: msToTs(Date.UTC(2026, 11, 8, 2, 58)),
      openTimeZone: 'Europe/Paris',
    });
    expect((windowVerdict(open, now, 'UTC') as { text: string }).text).toBe(
      'Maintenance window open now, until 03:58 (Europe/Paris), 02:58 your time.',
    );
  });

  it('tells about a window open now even where active jobs need none', () => {
    const open = create(ZoneWindowStateSchema, {
      requiresWindow: false,
      openUntil: msToTs(Date.UTC(2026, 11, 8, 2, 58)),
      openTimeZone: 'Europe/Paris',
      openLabel: 'vendor visit',
    });
    expect(windowStatus(open, { now, viewerTz: 'Europe/Paris' })).toEqual({
      required: false,
      open: true,
      text: 'Maintenance window open now (vendor visit), until 03:58 (Europe/Paris).',
    });
    expect(windowStatus(open, { passiveOnly: true, now, viewerTz: 'Europe/Paris' }).note).toBe(
      'no active jobs in passive-only zones',
    );
    expect(windowStatus(create(ZoneWindowStateSchema, {}), { now })).toEqual({
      required: false,
      open: false,
      text: '',
    });
  });
});
