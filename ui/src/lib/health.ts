/** Collector health as the UI judges it from ListCollectors (pure). */
import type { Collector, Zone } from '@/gen/scanit/v1/query_pb';

import { tsToMs } from './format';

/** A collector polls every few seconds; silence beyond this is reported as stale. */
export const STALE_AFTER_MS = 15 * 60_000;
/** Certificates expiring within this many days are flagged. */
export const CERT_WARN_DAYS = 14;

export type HealthState = 'healthy' | 'degraded' | 'stale' | 'revoked';

export interface CollectorHealth {
  state: HealthState;
  /** Plain-language reasons, empty when healthy. */
  reasons: string[];
  /** Days until the certificate expires (negative = expired); undefined when unknown. */
  certDays?: number;
  certWarning: boolean;
}

const DAY = 86_400_000;

export function collectorHealth(c: Collector, now: number = Date.now()): CollectorHealth {
  const exp = tsToMs(c.certificateExpires);
  const certDays = exp === undefined ? undefined : Math.floor((exp - now) / DAY);
  const certWarning = certDays !== undefined && certDays <= CERT_WARN_DAYS;
  if (c.revoked)
    return {
      state: 'revoked',
      reasons: ['revoked: its certificate is no longer accepted'],
      certDays,
      certWarning: false,
    };
  const reasons: string[] = [];
  const last = tsToMs(c.lastSeen);
  const stale = last === undefined || now - last > STALE_AFTER_MS;
  if (stale)
    reasons.push(
      last === undefined
        ? 'has never polled the server'
        : 'has not polled the server for more than 15 minutes',
    );
  for (const comp of c.components)
    if (!comp.healthy) reasons.push(`${comp.name}: ${comp.detail || 'unhealthy'}`);
  if (certDays !== undefined && certDays < 0) reasons.push('certificate expired');
  else if (certWarning) reasons.push(`certificate expires in ${certDays} day${certDays === 1 ? '' : 's'}`);
  const unhealthy = c.components.some((x) => !x.healthy) || (certDays !== undefined && certDays < 0);
  return { state: stale ? 'stale' : unhealthy ? 'degraded' : 'healthy', reasons, certDays, certWarning };
}

/** Zones with no healthy collector: nothing watches them, so the map there only shows what other zones see. */
export function blindZones(
  zones: readonly Zone[],
  collectors: readonly Collector[],
  now: number = Date.now(),
): Zone[] {
  const healthy = new Set(
    collectors.filter((c) => collectorHealth(c, now).state === 'healthy').map((c) => c.zoneId),
  );
  return zones.filter((z) => !healthy.has(z.id));
}
