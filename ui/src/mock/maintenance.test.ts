import { create } from '@bufbuild/protobuf';
import { Code, createClient } from '@connectrpc/connect';
import { describe, expect, it } from 'vitest';

import { JobKind, JobSchema } from '@/gen/scanit/v1/collector_pb';
import {
  MaintenanceService,
  MaintenanceWindowSchema,
  WindowRequirement,
} from '@/gen/scanit/v1/maintenance_pb';
import { AdminService } from '@/gen/scanit/v1/query_pb';
import { msToTs } from '@/lib/format';

import { createMockServer } from './server';

const NOW = Date.UTC(2026, 11, 4, 12, 0, 0); // Friday: the seeded Tue/Thu window is closed
const SITE = 'site-lyon';

function clients(role: string | null = 'admin') {
  let current = role;
  const server = createMockServer(() => current, NOW);
  return {
    mw: createClient(MaintenanceService, server.transport),
    admin: createClient(AdminService, server.transport),
    as: (r: string | null) => {
      current = r;
    },
  };
}

const snmp = (target: string) =>
  create(JobSchema, {
    kind: JobKind.SNMP_WALK,
    spec: { case: 'snmpWalk', value: { targets: [target], credentialRef: 'snmp-ro' } },
  });

describe('mock MaintenanceService', () => {
  it('lists windows and the state of each zone', async () => {
    const { mw } = clients('viewer');
    const res = await mw.listMaintenanceWindows({ siteId: SITE });
    expect(res.windows).toHaveLength(1);
    const sup = res.zones.find((z) => z.zoneId === 'zone-ot-sup')!;
    expect(sup.requiresWindow).toBe(true);
    expect(sup.openUntil).toBeUndefined();
    expect(sup.nextTimeZone).toBe('Europe/Paris');
    expect(res.zones.find((z) => z.zoneId === 'zone-office')!.requiresWindow).toBe(false);
  });

  it('refuses an active job outside the window and accepts it inside one', async () => {
    const { mw, admin } = clients();
    await expect(admin.createJob({ collectorId: 'col-3', job: snmp('10.100.0.1') })).rejects.toMatchObject({
      code: Code.FailedPrecondition,
    });
    await mw.upsertMaintenanceWindow({
      window: create(MaintenanceWindowSchema, {
        siteId: SITE,
        zoneId: 'zone-ot-sup',
        label: 'switch firmware',
        schedule: {
          case: 'oneOff',
          value: { startsAt: msToTs(NOW - 3_600_000), endsAt: msToTs(NOW + 3_600_000) },
        },
      }),
    });
    await expect(admin.createJob({ collectorId: 'col-3', job: snmp('10.100.0.1') })).resolves.toBeTruthy();
    // An IT zone is not affected.
    await expect(admin.createJob({ collectorId: 'col-1', job: snmp('10.20.0.1') })).resolves.toBeTruthy();
  });

  it('keeps writes for admins and validates them', async () => {
    const { mw, as } = clients('operator');
    await expect(mw.deleteMaintenanceWindow({ id: 'mw-1' })).rejects.toMatchObject({
      code: Code.PermissionDenied,
    });
    as('admin');
    await expect(
      mw.upsertMaintenanceWindow({
        window: create(MaintenanceWindowSchema, {
          siteId: SITE,
          label: 'x',
          schedule: {
            case: 'weekly',
            value: { days: [1], startTime: '02:00', durationMinutes: 60, timeZone: 'Local' },
          },
        }),
      }),
    ).rejects.toMatchObject({ code: Code.InvalidArgument });
    const st = await mw.setZoneWindowRequirement({
      zoneId: 'zone-ot-sup',
      requirement: WindowRequirement.NOT_REQUIRED,
    });
    expect(st.zone?.requiresWindow).toBe(false);
    expect(st.zone?.requirementIsDefault).toBe(false);
  });
});
