/** Column definitions shared by the Devices page and the map's "show as table". */
import { deviceKindLabel, sourceLabel } from '@/api/labels';
import { SEEN_FROM_OUTSIDE_HINT, Time, ZoneBadge } from '@/components/bits';
import type { Column, ColumnPreset } from '@/components/DataTable';
import { Badge } from '@/components/ui';
import type { DeviceSummary, Zone } from '@/gen/scanit/v1/query_pb';
import { cn } from '@/lib/cn';
import { formatDateTime, formatRelative, tsToMs } from '@/lib/format';

/** A device first seen less than this long ago is flagged "new". */
export const NEW_DEVICE_MS = 7 * 24 * 3600 * 1000;

export const WEAK_ID_HINT =
  'Weakly identified: only an address is known (no serial, hostname or certificate), so this record may later merge with another one.';

/** True when the device has no name of its own (the name is its address or empty). */
export const isUnnamed = (d: DeviceSummary) => !d.displayName || d.displayName === d.primaryIp;

export interface DeviceStatus {
  id: 'weak' | 'outside' | 'new';
  label: string;
  hint: string;
}

/** Status flags of a device, most important first. */
export function deviceStatus(d: DeviceSummary, now = Date.now()): DeviceStatus[] {
  const out: DeviceStatus[] = [];
  const first = tsToMs(d.firstSeen);
  if (first && now - first < NEW_DEVICE_MS)
    out.push({ id: 'new', label: 'new', hint: `First seen ${formatRelative(first, now)}` });
  if (d.provisional) out.push({ id: 'weak', label: 'weak ID', hint: WEAK_ID_HINT });
  if (d.seenFromOutside) out.push({ id: 'outside', label: 'outside', hint: SEEN_FROM_OUTSIDE_HINT });
  return out;
}

const STATUS_TONE = { new: 'accent', weak: 'warn', outside: 'neutral' } as const;

export function deviceColumns(zones: readonly Zone[]): Column<DeviceSummary>[] {
  const zoneById = new Map(zones.map((z) => [z.id, z]));
  return [
    {
      id: 'display_name',
      header: 'Name',
      width: 250,
      compactWidth: 170,
      value: (d) => d.displayName,
      cell: (d) => {
        const unnamed = isUnnamed(d);
        const text = d.displayName || d.primaryIp || d.id;
        return (
          <span
            className={cn('block truncate', unnamed ? 'font-mono text-xs text-muted' : 'font-medium')}
            title={unnamed ? `${text} (no name known)` : text}
          >
            {text}
          </span>
        );
      },
    },
    {
      id: 'status',
      header: 'Status',
      width: 140,
      compactWidth: 120,
      value: (d) =>
        deviceStatus(d)
          .map((s) =>
            s.id === 'weak' ? 'weakly identified' : s.id === 'outside' ? 'seen from outside' : s.label,
          )
          .join(', '),
      cell: (d, ctx) => {
        const all = deviceStatus(d);
        if (!all.length) return null;
        const st = ctx.compact ? all.slice(0, 1) : all;
        return (
          <span className="flex items-center gap-1" title={all.map((s) => s.hint).join('\n')}>
            {all.length > st.length && <span className="sr-only">{all.map((s) => s.label).join(', ')}</span>}
            {st.map((s) => (
              <Badge key={s.id} tone={STATUS_TONE[s.id]} title={s.hint}>
                {s.id === 'outside' && <span aria-hidden>◌</span>}
                {s.label}
              </Badge>
            ))}
            {all.length > st.length && (
              <span className="text-xs text-muted" aria-hidden>
                +{all.length - st.length}
              </span>
            )}
          </span>
        );
      },
    },
    { id: 'kind', header: 'Kind', width: 130, value: (d) => deviceKindLabel(d.kind) },
    {
      id: 'zone',
      header: 'Zone',
      width: 170,
      compactWidth: 145,
      value: (d) => zoneById.get(d.zoneId)?.name ?? '',
      cell: (d) => <ZoneBadge zone={zoneById.get(d.zoneId)} />,
    },
    {
      id: 'primary_ip',
      header: 'IP address',
      width: 130,
      compactWidth: 115,
      mono: true,
      value: (d) => d.primaryIp,
    },
    {
      id: 'primary_mac',
      header: 'MAC address',
      width: 150,
      mono: true,
      defaultHidden: true,
      value: (d) => d.primaryMac,
    },
    { id: 'vendor', header: 'Vendor', width: 150, value: (d) => d.vendor },
    { id: 'model', header: 'Model', width: 190, value: (d) => d.model },
    { id: 'os', header: 'OS / firmware', width: 170, defaultHidden: true, value: (d) => d.os },
    {
      id: 'sources',
      header: 'Seen by',
      width: 180,
      sortable: false,
      defaultHidden: true,
      value: (d) => d.sources.map(sourceLabel).join(', '),
    },
    {
      id: 'last_seen',
      header: 'Last seen',
      width: 110,
      value: (d) => formatDateTime(tsToMs(d.lastSeen)),
      cell: (d) => <Time ms={tsToMs(d.lastSeen)} />,
    },
    {
      id: 'first_seen',
      header: 'First seen',
      width: 110,
      defaultHidden: true,
      value: (d) => formatDateTime(tsToMs(d.firstSeen)),
      cell: (d) => <Time ms={tsToMs(d.firstSeen)} />,
    },
    {
      id: 'id',
      header: 'Device ID',
      width: 200,
      mono: true,
      defaultHidden: true,
      sortable: false,
      value: (d) => d.id,
    },
  ];
}

export const DEVICE_PRESETS: readonly ColumnPreset[] = [
  {
    label: 'Essentials',
    columns: ['display_name', 'status', 'kind', 'zone', 'primary_ip', 'vendor', 'last_seen'],
  },
  {
    label: 'Network',
    columns: ['display_name', 'status', 'zone', 'primary_ip', 'primary_mac', 'sources', 'last_seen'],
  },
  {
    label: 'Identity',
    columns: ['display_name', 'status', 'kind', 'vendor', 'model', 'os', 'primary_mac', 'first_seen'],
  },
];

/** Columns kept while a side panel is open. */
export const DEVICE_COMPACT: readonly string[] = ['display_name', 'status', 'zone', 'primary_ip'];
