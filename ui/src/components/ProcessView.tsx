/**
 * Host-agent views of one device:
 *   - "Processes and connections": which program talks to what. Each process with its
 *     listening sockets and the conversations attributed to it (outgoing and incoming),
 *     read from Conversation.src_processes / dst_processes; sortable and filterable.
 *   - Software inventory with search and CSV export.
 * Every string here comes from the scanned host and is rendered as text only.
 */
import { ArrowDownLeft, ArrowUpRight, Download, EyeOff } from 'lucide-react';
import { useMemo, useState } from 'react';

import { sourceLabel, transportLabel } from '@/api/labels';
import { useAllConversations } from '@/api/queries';
import { ConversationVolume, ProtoLabel, SimpleTable, Time, WritesBadge } from '@/components/bits';
import { Badge, Button, EmptyState, Input, LoadingState, Mono, Select } from '@/components/ui';
import type { Conversation, Device, DeviceSummary, ExternalEndpoint } from '@/gen/scanit/v1/query_pb';
import { downloadText, toCsv } from '@/lib/csv';
import { formatTerm } from '@/lib/filter/tokenize';
import { toNumber, tsToMs } from '@/lib/format';
import { HIDDEN_NOTICE, isRedacted } from '@/lib/privacy';
import { protoText } from '@/lib/proto';
import { useTimeWindow } from '@/lib/url';

export interface ProcessRow {
  process: string;
  c: Conversation;
  out: boolean;
  peerName: string;
  peerDeviceId?: string;
  peerExternalId?: string;
}

type SortKey = 'last_seen' | 'volume' | 'peer' | 'process';

/** Sorting where agent sightings (no byte count) never rank as "0 B": they sort by sightings. */
export function sortRows(rows: ProcessRow[], key: SortKey): ProcessRow[] {
  const bytes = (r: ProcessRow) => toNumber(r.c.bytesIn) + toNumber(r.c.bytesOut);
  const cmp: Record<SortKey, (a: ProcessRow, b: ProcessRow) => number> = {
    last_seen: (a, b) => (tsToMs(b.c.lastSeen) ?? 0) - (tsToMs(a.c.lastSeen) ?? 0),
    // Rows with a measured volume first, by volume; then sightings, by how often seen.
    volume: (a, b) =>
      Number(!b.c.presenceOnly) - Number(!a.c.presenceOnly) ||
      bytes(b) - bytes(a) ||
      toNumber(b.c.flows) - toNumber(a.c.flows),
    peer: (a, b) => a.peerName.localeCompare(b.peerName, 'en', { numeric: true }),
    process: (a, b) => a.process.localeCompare(b.process),
  };
  return [...rows].sort((a, b) => cmp[key](a, b) || (a.c.id < b.c.id ? -1 : 1));
}

/** Conversations of one device read for the view (most recent first). */
export const PROCESS_CONV_LIMIT = 2000;
/** Rows for conversations whose program on this device was not reported. */
export const UNKNOWN_PROGRAM = '(program not reported)';

/** One row per program on this device's end of each conversation. */
export function processRows(
  deviceId: string,
  convs: readonly Conversation[],
  devices: ReadonlyMap<string, DeviceSummary>,
  externals: ReadonlyMap<string, ExternalEndpoint>,
): ProcessRow[] {
  const out: ProcessRow[] = [];
  for (const c of convs) {
    const mine = c.srcDeviceId === deviceId;
    if (!mine && c.dstDeviceId !== deviceId) continue;
    const peerDeviceId = mine ? c.dstDeviceId || undefined : c.srcDeviceId;
    const peerExternalId = mine && c.dstExternalId ? c.dstExternalId : undefined;
    const ext = peerExternalId ? externals.get(peerExternalId) : undefined;
    const peerName = peerDeviceId
      ? devices.get(peerDeviceId)?.displayName || peerDeviceId
      : ext?.domain || ext?.ip || peerExternalId || '?';
    const programs = mine ? c.srcProcesses : c.dstProcesses;
    for (const process of programs.length ? programs : [UNKNOWN_PROGRAM])
      out.push({
        process,
        c,
        out: mine && !(c.inbound && c.dstExternalId),
        peerDeviceId,
        peerExternalId,
        peerName,
      });
  }
  return out;
}

export function ProcessView({
  device,
  onOpenConversation,
  onOpenDevice,
  onOpenExternal,
}: {
  device: Device;
  onOpenConversation: (id: string) => void;
  onOpenDevice: (id: string) => void;
  onOpenExternal?: (id: string) => void;
}) {
  const s = device.summary!;
  const window = useTimeWindow();
  const [text, setText] = useState('');
  const [sort, setSort] = useState<SortKey>('last_seen');
  const [unknown, setUnknown] = useState(false);
  const redacted = isRedacted(device.redacted, 'processes');
  // Programs come with each conversation (Conversation.src_processes / dst_processes).
  const convs = useAllConversations({
    siteId: s.siteId,
    filter: formatTerm('device', [s.id]),
    window,
    orderBy: 'last_seen desc',
    limit: PROCESS_CONV_LIMIT,
    enabled: !redacted,
  });
  const loading = convs.isLoading;
  const rows = useMemo(
    () =>
      convs.data ? processRows(s.id, convs.data.conversations, convs.data.devices, convs.data.externals) : [],
    [convs.data, s.id],
  );
  const inventory = useMemo(() => new Set(device.processes.map((p) => p.name)), [device.processes]);
  const extraNames = [...new Set(rows.map((r) => r.process))].filter(
    (n) => n !== UNKNOWN_PROGRAM && !inventory.has(n),
  );
  const unknownCount = rows.filter((r) => r.process === UNKNOWN_PROGRAM).length;

  if (isRedacted(device.redacted, 'processes'))
    return (
      <EmptyState title="Hidden for your role" icon={<EyeOff size={28} strokeWidth={1.5} />}>
        {HIDDEN_NOTICE}
      </EmptyState>
    );
  if (device.processes.length === 0 && !loading && rows.every((r) => r.process === UNKNOWN_PROGRAM))
    return (
      <EmptyState title="No process data">
        Processes are reported by the host agent. Arguments and user names are not collected unless a policy
        enables them.
      </EmptyState>
    );

  const withUser = device.processes.some((p) => p.user);
  const needle = text.trim().toLowerCase();
  const match = (r: ProcessRow) =>
    !needle ||
    [r.process, r.peerName, protoText(r.c), String(r.c.dstPort)].some((v) =>
      v.toLowerCase().includes(needle),
    );
  const shown = sortRows(
    rows.filter((r) => (unknown || r.process !== UNKNOWN_PROGRAM) && match(r)),
    sort,
  );
  const procs = device.processes.filter(
    (p) =>
      !needle ||
      p.name.toLowerCase().includes(needle) ||
      p.path.toLowerCase().includes(needle) ||
      shown.some((r) => r.process === p.name),
  );
  const link =
    'rounded text-left font-medium underline decoration-border-strong underline-offset-2 hover:decoration-fg';

  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm text-muted">
        Which program talks to what, as reported by the host agent on this device. Agent connections are
        sampled sightings of open sockets: they show how often they were seen, not a byte volume.
      </p>
      <div className="flex flex-wrap items-end gap-2">
        <label className="flex min-w-48 flex-1 flex-col gap-1 text-xs text-muted">
          Filter programs, peers, protocols
          <Input value={text} onChange={(e) => setText(e.target.value)} placeholder="java, 443, erp…" />
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted">
          Sort connections by
          <Select value={sort} onChange={(e) => setSort(e.target.value as SortKey)}>
            <option value="last_seen">Last seen</option>
            <option value="volume">Volume (sightings after measured)</option>
            <option value="peer">Peer</option>
            <option value="process">Program</option>
          </Select>
        </label>
      </div>
      <SimpleTable
        label="Processes"
        head={['Program', ...(withUser ? ['User'] : []), 'Listening on', 'Last seen']}
      >
        {procs.map((p, k) => (
          <tr key={k}>
            <td>
              <span className="font-medium">{p.name}</span>
              {p.path && (
                <span className="block max-w-[18rem] truncate text-muted" title={p.path}>
                  <Mono>{p.path}</Mono>
                </span>
              )}
            </td>
            {withUser && <td>{p.user || <span className="text-muted">not collected</span>}</td>}
            <td>
              <Mono>
                {p.listening.map((l) => `${transportLabel(l.transport)}/${l.port}`).join(', ') || '—'}
              </Mono>
            </td>
            <td className="whitespace-nowrap">
              <Time ms={tsToMs(p.lastSeen)} />
            </td>
          </tr>
        ))}
      </SimpleTable>
      {!withUser && (
        <p className="-mt-2 text-xs text-muted">
          User names are not collected (zone policy); arguments never are unless a policy enables them.
        </p>
      )}
      {extraNames.length > 0 && (
        <p className="text-xs text-muted">
          Also seen on this device's conversations but missing from its process inventory:{' '}
          <Mono>{extraNames.join(', ')}</Mono>.
        </p>
      )}
      {loading ? (
        <LoadingState label="Loading connections per program…" />
      ) : shown.length === 0 ? (
        <p className="text-sm text-muted">
          {rows.length
            ? 'No connection matches the filter.'
            : 'No connection attributed to a program in this time window.'}
        </p>
      ) : (
        <SimpleTable
          label="Connections per program"
          head={['Program', 'Dir.', 'Peer', 'Protocol', 'Volume', 'Last seen']}
        >
          {shown.map((r) => (
            <tr key={`${r.process}|${r.c.id}`} className="hover:bg-surface-2">
              <td>
                <Mono>{r.process}</Mono>
              </td>
              <td className="whitespace-nowrap">
                {r.out ? (
                  <ArrowUpRight size={13} className="inline" aria-hidden />
                ) : (
                  <ArrowDownLeft size={13} className="inline" aria-hidden />
                )}{' '}
                {r.out ? 'out' : 'in'}
              </td>
              <td>
                {r.peerDeviceId ? (
                  <button type="button" className={link} onClick={() => onOpenDevice(r.peerDeviceId!)}>
                    {r.peerName}
                  </button>
                ) : r.peerExternalId && onOpenExternal ? (
                  <button type="button" className={link} onClick={() => onOpenExternal(r.peerExternalId!)}>
                    {r.peerName}
                  </button>
                ) : (
                  r.peerName
                )}
                {r.c.writesObserved && <WritesBadge />}
              </td>
              <td>
                <button
                  type="button"
                  className="rounded text-left underline decoration-border-strong underline-offset-2"
                  onClick={() => onOpenConversation(r.c.id)}
                  aria-label={`Open conversation ${protoText(r.c) || r.c.dstPort} with ${r.peerName}`}
                >
                  <ProtoLabel c={r.c} withPort />
                </button>
              </td>
              <td className="whitespace-nowrap tabular-nums">
                <ConversationVolume c={r.c} />
              </td>
              <td className="whitespace-nowrap">
                <Time ms={tsToMs(r.c.lastSeen)} />
              </td>
            </tr>
          ))}
        </SimpleTable>
      )}
      {unknownCount > 0 && (
        <label className="flex items-center gap-2 text-xs text-muted">
          <input type="checkbox" checked={unknown} onChange={(e) => setUnknown(e.target.checked)} />
          Also show the {unknownCount} connection{unknownCount === 1 ? '' : 's'} with no program reported
          (seen by a sensor or flow export rather than the agent)
        </label>
      )}
      {convs.data?.capped && (
        <p className="text-xs text-muted">
          Only the {PROCESS_CONV_LIMIT.toLocaleString()} most recent conversations of this device are shown.
        </p>
      )}
    </div>
  );
}

export function SoftwareView({ device }: { device: Device }) {
  const [text, setText] = useState('');
  const s = device.summary!;
  if (device.software.length === 0)
    return <EmptyState title="No software inventory">Software is reported by the host agent.</EmptyState>;
  const needle = text.trim().toLowerCase();
  const rows = [...device.software]
    .filter((v) => !needle || [v.vendor, v.product, v.version].some((x) => x.toLowerCase().includes(needle)))
    .sort((a, b) => a.product.localeCompare(b.product) || a.version.localeCompare(b.version));
  const exportCsv = () =>
    downloadText(
      `scanit-software-${(s.displayName || s.id).replace(/[^a-z0-9-]+/gi, '-')}.csv`,
      'text/csv',
      toCsv(rows, [
        { header: 'Device', value: () => s.displayName || s.id },
        { header: 'Vendor', value: (v) => v.vendor },
        { header: 'Product', value: (v) => v.product },
        { header: 'Version', value: (v) => v.version },
        { header: 'Source', value: (v) => sourceLabel(v.source) },
        { header: 'Last seen', value: (v) => new Date(tsToMs(v.lastSeen) ?? 0).toISOString() },
      ]),
    );
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end gap-2">
        <label className="flex min-w-48 flex-1 flex-col gap-1 text-xs text-muted">
          Search vendor, product, version
          <Input value={text} onChange={(e) => setText(e.target.value)} placeholder="openssl, 3.0…" />
        </label>
        <Button size="sm" onClick={exportCsv} disabled={!rows.length}>
          <Download size={14} aria-hidden /> Export CSV
        </Button>
        <Badge>
          {rows.length} of {device.software.length}
        </Badge>
      </div>
      <SimpleTable label="Software" head={['Product', 'Version', 'Vendor', 'Source', 'Last seen']}>
        {rows.map((v, k) => (
          <tr key={k}>
            <td className="font-medium">{v.product}</td>
            <td>
              <Mono>{v.version || '—'}</Mono>
            </td>
            <td>{v.vendor || '—'}</td>
            <td>{sourceLabel(v.source)}</td>
            <td>
              <Time ms={tsToMs(v.lastSeen)} />
            </td>
          </tr>
        ))}
      </SimpleTable>
    </div>
  );
}
