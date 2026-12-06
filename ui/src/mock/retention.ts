/** In-browser RetentionService for the demo build and tests (the server's defaults and bounds). */
import { create } from '@bufbuild/protobuf';
import type { ServiceImpl } from '@connectrpc/connect';
import { Code, ConnectError } from '@connectrpc/connect';

import type { RetentionService } from '@/gen/scanit/v1/retention_pb';
import { RetentionClassSchema } from '@/gen/scanit/v1/retention_pb';
import { msToTs } from '@/lib/format';

// name, days, min, max, what goes (internal/server/tasks.RetentionClasses)
const CLASSES: [string, number, number, number, string][] = [
  ['observations', 30, 1, 400, 'raw evidence, by arrival time (monthly partitions are dropped)'],
  ['flow_stats_60', 7, 1, 90, 'one-minute volumes and the per-collector reports behind them'],
  ['flow_stats_3600', 90, 7, 1095, 'hourly volumes'],
  ['flow_stats_86400', 730, 30, 3650, 'daily volumes'],
  ['audit_log', 365, 180, 3650, 'audit rows; each pruning writes an audit row with the count'],
  ['stale_devices', 365, 30, 3650, 'devices not seen since, with everything attached to them'],
  ['stale_conversations', 180, 7, 3650, 'conversations not seen since, with their volumes'],
  ['stale_processes', 30, 1, 3650, 'processes not seen since'],
  ['stale_services', 180, 7, 3650, 'services not seen since'],
  ['stale_software', 180, 7, 3650, 'software not seen since'],
  [
    'stale_external_endpoints',
    180,
    7,
    3650,
    'external endpoints not seen since that no conversation refers to',
  ],
  ['quarantined_sightings', 30, 1, 365, 'sightings held for review, after their last repeat'],
  ['change_events', 180, 7, 3650, 'change feed events and their triage'],
  ['device_history', 365, 30, 3650, 'closed device state records, after they closed'],
  ['device_coverage', 30, 1, 365, 'per-collector freshness rows not refreshed since'],
  [
    'merge_decisions',
    180,
    30,
    3650,
    'merges and address moves (with their undo copies); any decision about a device that no longer exists',
  ],
  ['jobs', 180, 7, 3650, 'finished jobs, after they finished'],
  ['ingest_batches', 30, 7, 365, 'idempotency records of collector batches'],
  [
    'stale_attributes',
    180,
    7,
    3650,
    'attribute values not reported since that are not the current value of their key',
  ],
  [
    'stale_identifiers',
    180,
    30,
    3650,
    'addresses and names of a device not seen since, except its latest of each kind',
  ],
  ['stale_interfaces', 180, 7, 3650, 'interfaces not seen since'],
  ['stale_links', 180, 7, 3650, 'physical links not seen since'],
  ['sessions', 1, 1, 90, 'sessions, after expiry or revocation'],
  ['known_devices', 1, 1, 90, 'known browsers, after expiry'],
  ['enrolment_tokens', 30, 1, 365, 'enrolment tokens, after expiry'],
  ['change_expectations', 30, 1, 3650, 'change expectations, after their end'],
  ['maintenance_windows', 30, 1, 3650, 'one-off maintenance windows, after their end'],
];

// A plausible last run: some evidence aged out, one monthly partition dropped.
const REMOVED: Record<string, [bigint, bigint]> = {
  observations: [18_204n, 1n],
  flow_stats_60: [96_480n, 0n],
  stale_conversations: [37n, 0n],
  sessions: [4n, 0n],
};

export function createRetentionService(
  getRole: () => string | null,
  now: number,
): ServiceImpl<typeof RetentionService> {
  return {
    listRetention() {
      if (!getRole()) throw new ConnectError('not signed in', Code.Unauthenticated);
      if (getRole() !== 'admin')
        throw new ConnectError('your role does not allow this', Code.PermissionDenied);
      const lastRun = msToTs(now - 23 * 60_000);
      return {
        classes: CLASSES.map(([name, days, minDays, maxDays, prunes]) => {
          const [removed, partitions] = REMOVED[name] ?? [0n, 0n];
          return create(RetentionClassSchema, {
            name,
            days,
            minDays,
            maxDays,
            prunes,
            lastRun,
            lastRemoved: removed,
            lastPartitions: partitions,
          });
        }),
      };
    },
  };
}
