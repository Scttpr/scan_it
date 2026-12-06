/** Mock of `scanit.v1.MaintenanceService`, with the same rules as the server for the demo. */
import { create } from '@bufbuild/protobuf';
import type { ServiceImpl } from '@connectrpc/connect';
import { Code, ConnectError } from '@connectrpc/connect';

import type { MaintenanceService, ZoneWindowState } from '@/gen/scanit/v1/maintenance_pb';
import {
  MaintenanceWindowSchema,
  Weekday,
  WindowRequirement,
  ZoneWindowStateSchema,
} from '@/gen/scanit/v1/maintenance_pb';
import type { MaintenanceWindow } from '@/gen/scanit/v1/maintenance_pb';
import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Zone } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';
import { isValidTimeZone, occurrences } from '@/lib/maintenance';

const MARGIN = 2 * 60_000;
const HORIZON = 8 * 86_400_000;

export interface MaintenanceMock {
  service: ServiceImpl<typeof MaintenanceService>;
  /** The refusal the server would give for an active job in this zone now, or '' when allowed. */
  refusal(zone: Zone | undefined): string;
}

export function createMaintenanceMock(
  zones: () => Zone[],
  clock: () => number,
  getRole: () => string | null,
): MaintenanceMock {
  let seq = 0;
  const overrides = new Map<string, boolean>();
  const windows: MaintenanceWindow[] = [
    create(MaintenanceWindowSchema, {
      id: 'mw-1',
      siteId: 'site-lyon',
      zoneId: 'zone-ot-sup',
      label: 'Weekly OT maintenance, agreed with the automation team',
      schedule: {
        case: 'weekly',
        value: {
          days: [Weekday.TUESDAY, Weekday.THURSDAY],
          startTime: '02:00',
          durationMinutes: 120,
          timeZone: 'Europe/Paris',
        },
      },
      createdBy: 'admin',
      createdAt: msToTs(clock() - 20 * 86_400_000),
      updatedAt: msToTs(clock() - 20 * 86_400_000),
    }),
  ];

  const authed = () => {
    if (!getRole()) throw new ConnectError('not signed in', Code.Unauthenticated);
  };
  const admin = () => {
    authed();
    if (getRole() !== 'admin') throw new ConnectError('your role does not allow this', Code.PermissionDenied);
  };
  const requires = (z: Zone) => overrides.get(z.id) ?? z.kind === ZoneKind.OT;
  const forZone = (z: Zone) =>
    windows.filter((w) => w.siteId === z.siteId && (!w.zoneId || w.zoneId === z.id));

  const state = (z: Zone): ZoneWindowState => {
    const now = clock();
    const occ = occurrences(forZone(z), now, now + HORIZON);
    const open = occ.find((o) => o.start + MARGIN <= now && now < o.end - MARGIN);
    const next = occ.find((o) => o.start > now);
    return create(ZoneWindowStateSchema, {
      zoneId: z.id,
      requiresWindow: requires(z),
      requirementIsDefault: !overrides.has(z.id),
      openUntil: open ? msToTs(open.end - MARGIN) : undefined,
      openLabel: open?.label ?? '',
      openTimeZone: open?.tz ?? '',
      nextStart: next ? msToTs(next.start) : undefined,
      nextEnd: next ? msToTs(next.end) : undefined,
      nextLabel: next?.label ?? '',
      nextTimeZone: next?.tz ?? '',
    });
  };

  const validate = (w: MaintenanceWindow) => {
    if (!w.label.trim())
      throw new ConnectError('window.label is required: say why the window exists', Code.InvalidArgument);
    if (w.schedule.case === 'weekly') {
      const s = w.schedule.value;
      if (!s.days.length) throw new ConnectError('window.weekly.days is required', Code.InvalidArgument);
      if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(s.startTime))
        throw new ConnectError(
          `window.weekly.start_time: start time "${s.startTime}" must be HH:MM`,
          Code.InvalidArgument,
        );
      if (!isValidTimeZone(s.timeZone))
        throw new ConnectError(
          'window.weekly.time_zone: an explicit IANA time zone is required',
          Code.InvalidArgument,
        );
      if (s.durationMinutes < 1 || s.durationMinutes > 10080)
        throw new ConnectError(
          'window: duration must be between 1 minute and 168h0m0s',
          Code.InvalidArgument,
        );
    } else if (w.schedule.case === 'oneOff') {
      const a = Number(w.schedule.value.startsAt?.seconds ?? 0n);
      const b = Number(w.schedule.value.endsAt?.seconds ?? 0n);
      if (!a || !b || b <= a)
        throw new ConnectError('window: a one-off window needs a start before its end', Code.InvalidArgument);
      if (b - a > 31 * 86_400)
        throw new ConnectError('window: a one-off window may last at most 744h0m0s', Code.InvalidArgument);
    } else {
      throw new ConnectError('window needs a weekly or a one_off schedule', Code.InvalidArgument);
    }
  };

  const service: ServiceImpl<typeof MaintenanceService> = {
    async listMaintenanceWindows(req) {
      authed();
      const zs = zones().filter((z) => z.siteId === req.siteId);
      return {
        windows: windows.filter((w) => w.siteId === req.siteId),
        zones: zs.map(state),
        marginSeconds: MARGIN / 1000,
        serverTime: msToTs(clock()),
      };
    },
    async upsertMaintenanceWindow(req) {
      admin();
      const w = req.window;
      if (!w) throw new ConnectError('window is required', Code.InvalidArgument);
      validate(w);
      if (w.zoneId && !zones().some((z) => z.id === w.zoneId && z.siteId === w.siteId))
        throw new ConnectError('site or zone not found', Code.NotFound);
      const at = msToTs(clock());
      if (!w.id) {
        const created = create(MaintenanceWindowSchema, {
          ...w,
          id: `mw-new-${++seq}`,
          label: w.label.trim(),
          createdBy: getRole() ?? '',
          createdAt: at,
          updatedAt: at,
        });
        windows.push(created);
        return { window: created };
      }
      const i = windows.findIndex((x) => x.id === w.id);
      if (i < 0) throw new ConnectError('maintenance window not found', Code.NotFound);
      const prev = windows[i]!;
      const updated = create(MaintenanceWindowSchema, {
        ...w,
        siteId: prev.siteId,
        label: w.label.trim(),
        createdBy: prev.createdBy,
        createdAt: prev.createdAt,
        updatedAt: at,
      });
      windows[i] = updated;
      return { window: updated };
    },
    async deleteMaintenanceWindow(req) {
      admin();
      const i = windows.findIndex((x) => x.id === req.id);
      if (i < 0) throw new ConnectError('maintenance window not found', Code.NotFound);
      windows.splice(i, 1);
      return {};
    },
    async setZoneWindowRequirement(req) {
      admin();
      const z = zones().find((x) => x.id === req.zoneId);
      if (!z) throw new ConnectError('zone not found', Code.NotFound);
      if (req.requirement === WindowRequirement.DEFAULT) overrides.delete(z.id);
      else if (req.requirement === WindowRequirement.REQUIRED) overrides.set(z.id, true);
      else if (req.requirement === WindowRequirement.NOT_REQUIRED) overrides.set(z.id, false);
      else
        throw new ConnectError('requirement must be default, required or not_required', Code.InvalidArgument);
      return { zone: state(z) };
    },
  };

  return {
    service,
    refusal(zone) {
      if (!zone || !requires(zone)) return '';
      const st = state(zone);
      if (st.openUntil) return '';
      return forZone(zone).length
        ? `refused by the safety policy: zone "${zone.name}" requires a maintenance window for active jobs and no maintenance window is open now`
        : `refused by the safety policy: zone "${zone.name}" requires a maintenance window for active jobs and no maintenance window is defined`;
    },
  };
}
