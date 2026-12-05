/**
 * The reverse view of Remote access: "who can reach this device?". One row per internal
 * device on a third-party path, with every vendor path reaching it, how many hops away, and
 * whether writes to it were observed.
 */
import { LocateFixed } from 'lucide-react';
import { Link } from 'react-router';

import { deviceKindLabel } from '@/api/labels';
import { SimpleTable, ZoneBadge } from '@/components/bits';
import { Badge } from '@/components/ui';
import type { DeviceAccess } from '@/lib/remoteAccess';
import { useGlobalSearch, useUrlState } from '@/lib/url';

import { WMark } from './AccessPathRow';

const hopsText = (n: number) => (n === 0 ? 'entry point' : `${n} hop${n === 1 ? '' : 's'}`);

export function DeviceAccessTable({ rows }: { rows: readonly DeviceAccess[] }) {
  const { patch } = useUrlState();
  const global = useGlobalSearch();
  const mapLink = (id: string) => {
    const s = new URLSearchParams(global.replace(/^\?/, ''));
    s.set('lens', 'vendors');
    s.set('focus', id);
    s.set('dir', 'in');
    s.set('hops', '3');
    s.set('sel', `d:${id}`);
    return `/map?${s.toString()}`;
  };
  return (
    <SimpleTable
      label="Devices reachable by third parties"
      head={[
        'Device',
        'Zone',
        'Who can reach it',
        'Nearest',
        <span key="a" className="sr-only">
          Actions
        </span>,
      ]}
    >
      {rows.map((d) => {
        const name = d.device?.displayName || d.device?.primaryIp || d.id;
        return (
          <tr key={d.id} aria-label={`Device ${name}`}>
            <td>
              <span className="flex items-center gap-1.5">
                {d.written ? <WMark /> : <span className="size-4 shrink-0" aria-hidden />}
                <button
                  type="button"
                  onClick={() => patch({ sel: `d:${d.id}`, tab: null })}
                  className="truncate rounded text-left font-medium underline decoration-border-strong underline-offset-2"
                >
                  {name}
                </button>
                {d.device && <span className="text-muted">{deviceKindLabel(d.device.kind)}</span>}
              </span>
            </td>
            <td>
              <ZoneBadge zone={d.zone} />
            </td>
            <td>
              <span className="flex flex-wrap gap-1">
                {d.via.map((v) => (
                  <Badge
                    key={v.path.key}
                    tone={v.written ? 'danger' : 'neutral'}
                    title={`${v.path.organisation}${v.path.tools.length ? ` via ${v.path.tools.join(', ')}` : ''}: ${hopsText(v.hops)}${v.written ? ', writes observed' : ''}`}
                  >
                    {v.written && (
                      <span aria-hidden className="font-bold">
                        W
                      </span>
                    )}
                    <span className="font-semibold">{v.path.organisation}</span>
                    {v.path.tools[0] && <span>{v.path.tools[0]}</span>}
                    <span className="opacity-75">· {hopsText(v.hops)}</span>
                  </Badge>
                ))}
              </span>
            </td>
            <td className="whitespace-nowrap">{hopsText(d.nearest)}</td>
            <td className="text-right">
              <Link
                to={mapLink(d.id)}
                className="inline-flex h-6 items-center gap-1 rounded border border-border bg-surface px-1.5 text-2xs font-medium whitespace-nowrap hover:bg-surface-3"
                title="Isolate the device on the map with what reaches it, third-party lens"
              >
                <LocateFixed size={12} aria-hidden /> Who reaches it on the map
              </Link>
            </td>
          </tr>
        );
      })}
    </SimpleTable>
  );
}
