/**
 * Flows and External tables, both on `ListConversations`.
 *   Flows:    two views (`view=matrix|table`).
 *             Matrix: zone x zone from GetGraphSummary, with policy-crossing markers.
 *             Table: server paging and server sorting, one row per conversation. A matrix
 *             cell drills into the table with `cell=<src>~<dst>`: the server is asked for
 *             the cell's zone and class (`q`), the exact cell is kept client-side (bounded).
 *   External: every conversation towards the outside (bounded), aggregated per endpoint here.
 *
 * Default view: the matrix when there is no filter (the entry point answers "which zones
 * talk to which, and what crosses a boundary"), the table when a link arrives with `q`
 * (device, remote-access and panel links mean "show me these conversations").
 */
import { Code } from '@connectrpc/connect';
import {
  ArrowDownLeft,
  ArrowUpRight,
  ChevronRight,
  EyeOff,
  Grid3x3,
  LocateFixed,
  Table2,
  X,
} from 'lucide-react';
import type { ReactNode } from 'react';
import { useMemo } from 'react';
import { Link, useNavigate } from 'react-router';

import { flowClassLabel, flowClassSlug, sourceLabel, transportLabel, transportSlug } from '@/api/labels';
import {
  isCode,
  useAllConversations,
  useConversationsInfinite,
  useFetchAllConversations,
  useZones,
} from '@/api/queries';
import {
  ConversationVolume,
  FlowClassBadge,
  ProtoLabel,
  Time,
  Volume,
  WritesBadge,
  ZoneBadge,
} from '@/components/bits';
import type { Column, ColumnPreset, Sort } from '@/components/DataTable';
import { DataTable } from '@/components/DataTable';
import type { PanelData } from '@/components/DetailHost';
import { DetailHost } from '@/components/DetailHost';
import { FirstSeenCell } from '@/components/columns';
import { AxisLabel } from '@/components/flows/FlowMatrix';
import { FlowMatrixView, useFlowMatrix } from '@/components/flows/FlowMatrixView';
import type { Axis } from '@/components/flows/matrix';
import {
  cellMatches,
  decodeCell,
  drillQuery,
  encodeCell,
  mapQuery,
  undrillQuery,
  zoneAxes,
} from '@/components/flows/matrix';
import { useNewConversations } from '@/components/home/useWhatsNew';
import { NewSinceChip, NothingNew } from '@/components/NewSinceChip';
import type { FacetDef } from '@/components/QueryBar';
import { ExampleQueries, QueryBar } from '@/components/QueryBar';
import {
  Badge,
  Banner,
  EmptyState,
  ErrorState,
  errorMessage,
  IconButton,
  LoadingState,
} from '@/components/ui';
import { cn } from '@/lib/cn';
import type { Conversation, DeviceSummary, ExternalEndpoint, Zone } from '@/gen/scanit/v1/query_pb';
import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import { conversationClass, conversationDirection } from '@/graph/model';
import { countValues } from '@/lib/filter/facets';
import { appendTerm } from '@/lib/filter/tokenize';
import { formatDateTime, toNumber, tsToMs } from '@/lib/format';
import { DOMAIN_HIDDEN_NOTICE } from '@/lib/privacy';
import { protoText, toolText } from '@/lib/proto';
import { isNew, useNewOnly, useSince } from '@/lib/since';
import { useSite } from '@/lib/site';
import { useGlobalSearch, useTimeWindow, useUrlState } from '@/lib/url';
import { buildVocabulary } from '@/lib/vocab';

import { encodeSort, parseSort } from './DevicesPage';

interface FlowRow {
  c: Conversation;
  src?: DeviceSummary;
  dst?: DeviceSummary;
  ext?: ExternalEndpoint;
  srcZone?: Zone;
  dstZone?: Zone;
  bytes: number;
  /** First seen after the "What's new" cut-off. */
  fresh: boolean;
}

/** Column id -> `order_by` field understood by ListConversations. Other columns are not sortable. */
export const FLOW_ORDER: Record<string, string> = {
  bytes: 'bytes',
  bytes_out: 'bytes_out',
  bytes_in: 'bytes_in',
  flows: 'flows',
  packets: 'packets',
  port: 'dst_port',
  proto: 'app_proto',
  class: 'flow_class',
  last_seen: 'last_seen',
  first_seen: 'first_seen',
};

const FLOW_COLUMNS: Column<FlowRow>[] = (
  [
    {
      id: 'src',
      header: 'Internal device',
      width: 190,
      compactWidth: 150,
      value: (r) => r.src?.displayName ?? r.c.srcDeviceId,
      cell: (r) => {
        const name = r.src?.displayName ?? r.c.srcDeviceId;
        return (
          <span className="block truncate font-medium" title={name}>
            {name}
          </span>
        );
      },
    },
    {
      id: 'status',
      header: 'Status',
      width: 80,
      compactWidth: 70,
      value: (r) => (r.fresh ? 'new' : ''),
      cell: (r) =>
        r.fresh ? (
          <Badge tone="accent" title={`First seen ${formatDateTime(tsToMs(r.c.firstSeen))}`}>
            New
          </Badge>
        ) : null,
    },
    {
      id: 'src_zone',
      header: 'Zone',
      width: 160,
      value: (r) => r.srcZone?.name ?? '',
      cell: (r) => <ZoneBadge zone={r.srcZone} />,
    },
    {
      id: 'dir',
      header: 'Initiated',
      width: 110,
      defaultHidden: true,
      value: (r) => (conversationDirection(r.c) === 'inbound' ? 'inbound' : 'outbound'),
      cell: (r) =>
        conversationDirection(r.c) === 'inbound' ? (
          <span
            className="flex items-center gap-1 font-medium text-warn"
            title="The external end started this conversation"
          >
            <ArrowDownLeft size={13} aria-hidden /> inbound
          </span>
        ) : (
          <span className="flex items-center gap-1 text-muted">
            <ArrowUpRight size={13} aria-hidden /> outbound
          </span>
        ),
    },
    {
      id: 'dst',
      header: 'Peer',
      width: 220,
      compactWidth: 165,
      value: (r) => r.dst?.displayName ?? r.ext?.domain ?? r.ext?.ip ?? '',
      cell: (r) => {
        const name = r.dst?.displayName ?? (r.ext?.domain || r.ext?.ip) ?? r.c.dstExternalId;
        return (
          <span className="block truncate font-medium" title={name}>
            {name}
          </span>
        );
      },
    },
    {
      id: 'dst_zone',
      header: 'Peer zone / network',
      width: 180,
      value: (r) => r.dstZone?.name ?? r.ext?.asOrg ?? '',
      cell: (r) =>
        r.dstZone ? (
          <ZoneBadge zone={r.dstZone} />
        ) : r.ext ? (
          <span className="text-muted">{[r.ext.asOrg, r.ext.country].filter(Boolean).join(' · ')}</span>
        ) : (
          '—'
        ),
    },
    {
      id: 'class',
      header: 'Class',
      width: 110,
      value: (r) => flowClassLabel(r.c.flowClass),
      cell: (r) => <FlowClassBadge flowClass={r.c.flowClass} external={!!r.c.dstExternalId} />,
    },
    {
      id: 'proto',
      header: 'Protocol',
      width: 110,
      compactWidth: 100,
      // "name?" = guessed from the port number; the mark is kept in exports too.
      value: (r) => protoText(r.c),
      cell: (r) => <ProtoLabel c={r.c} />,
    },
    {
      id: 'proto_source',
      header: 'Protocol from',
      width: 120,
      defaultHidden: true,
      value: (r) => (!r.c.appProto ? '' : r.c.appProtoDecoded ? 'decoded' : 'port guess'),
    },
    {
      id: 'port',
      header: 'Port',
      width: 100,
      mono: true,
      value: (r) => r.c.dstPort,
      cell: (r) => `${transportLabel(r.c.transport)}/${r.c.dstPort}`,
    },
    {
      id: 'bytes',
      header: 'Volume',
      width: 105,
      compactWidth: 95,
      align: 'right',
      value: (r) => r.bytes,
      cell: (r) => <ConversationVolume c={r.c} />,
    },
    {
      id: 'bytes_out',
      header: 'Bytes out',
      width: 110,
      align: 'right',
      defaultHidden: true,
      value: (r) => toNumber(r.c.bytesOut),
      cell: (r) => <Volume bytes={r.c.bytesOut} sampled={r.c.sampled} />,
    },
    {
      id: 'bytes_in',
      header: 'Bytes in',
      width: 110,
      align: 'right',
      defaultHidden: true,
      value: (r) => toNumber(r.c.bytesIn),
      cell: (r) => <Volume bytes={r.c.bytesIn} sampled={r.c.sampled} />,
    },
    {
      id: 'flows',
      header: 'Flows',
      width: 90,
      defaultHidden: true,
      align: 'right',
      value: (r) => toNumber(r.c.flows),
    },
    {
      id: 'packets',
      header: 'Packets',
      width: 100,
      align: 'right',
      defaultHidden: true,
      value: (r) => toNumber(r.c.packets),
    },
    {
      id: 'last_seen',
      header: 'Last seen',
      width: 110,
      value: (r) => formatDateTime(tsToMs(r.c.lastSeen)),
      cell: (r) => <Time ms={tsToMs(r.c.lastSeen)} />,
    },
    {
      id: 'first_seen',
      header: 'First seen',
      width: 130,
      defaultHidden: true,
      value: (r) => formatDateTime(tsToMs(r.c.firstSeen)),
      sortValue: (r) => tsToMs(r.c.firstSeen) ?? 0,
      cell: (r) => <FirstSeenCell ms={tsToMs(r.c.firstSeen)} fresh={r.fresh} />,
    },
    {
      id: 'sources',
      header: 'Observed by',
      width: 190,
      defaultHidden: true,
      value: (r) => r.c.sources.map(sourceLabel).join(', '),
    },
    {
      id: 'writes',
      header: 'OT writes',
      width: 100,
      value: (r) => (r.c.writesObserved ? 'yes' : ''),
      cell: (r) => (r.c.writesObserved ? <WritesBadge /> : null),
    },
    {
      id: 'tool',
      header: 'Remote tool',
      width: 120,
      defaultHidden: true,
      value: (r) => toolText(r.c.remoteAccessTool, r.c.remoteAccessEvidence),
    },
    {
      id: 'account',
      header: 'Remote account',
      width: 150,
      defaultHidden: true,
      value: (r) => r.c.remoteAccessAccount,
    },
    { id: 'country', header: 'Country', width: 90, defaultHidden: true, value: (r) => r.ext?.country ?? '' },
    {
      id: 'dst_ip',
      header: 'Peer address',
      width: 150,
      mono: true,
      defaultHidden: true,
      value: (r) => r.dst?.primaryIp ?? r.ext?.ip ?? '',
    },
  ] satisfies Column<FlowRow>[]
).map((c) => ({ ...c, sortable: c.id in FLOW_ORDER }));

const FLOW_PRESETS: readonly ColumnPreset[] = [
  {
    label: 'Essentials',
    columns: ['src', 'status', 'src_zone', 'dst', 'dst_zone', 'class', 'proto', 'port', 'bytes', 'last_seen'],
  },
  {
    label: 'Traffic',
    columns: [
      'src',
      'dst',
      'proto',
      'bytes',
      'bytes_out',
      'bytes_in',
      'flows',
      'packets',
      'last_seen',
      'first_seen',
    ],
  },
  {
    label: 'OT and remote access',
    columns: ['src', 'src_zone', 'dst', 'dst_zone', 'proto', 'proto_source', 'writes', 'tool', 'account'],
  },
];
const FLOW_COMPACT = ['src', 'dst', 'proto', 'bytes'];

interface ExtRow {
  e: ExternalEndpoint;
  thirdParty: boolean;
  inbound: boolean;
  devices: number;
  conversations: number;
  bytes: number;
  lastSeen: number;
  /** Earliest first-seen of its conversations (endpoints carry no date of their own). */
  firstSeen: number;
  /** First seen after the "What's new" cut-off. */
  fresh: boolean;
  protos: string;
  /** At least one conversation's volume is an estimate from sampled traffic. */
  sampled: boolean;
  /** Zones of the internal devices talking to it, most devices first. */
  zones: Zone[];
  fromOt: boolean;
  /** Why the endpoint deserves a look, most serious first; `risk` orders by it. */
  reasons: Reason[];
  risk: number;
  /** Raw protocol names (for the facet), without the guessed mark. */
  protoNames: string[];
}

type Reason = 'third_party' | 'inbound' | 'from_ot' | 'no_name' | 'unknown_org';
const REASON: Record<
  Reason,
  { label: string; weight: number; tone: 'third_party' | 'warn' | 'ot' | 'neutral'; hint: string }
> = {
  third_party: {
    label: 'third party',
    weight: 16,
    tone: 'third_party',
    hint: 'Used as a third-party (vendor) access path',
  },
  inbound: {
    label: 'inbound',
    weight: 8,
    tone: 'warn',
    hint: 'The external end started at least one conversation',
  },
  from_ot: { label: 'from OT', weight: 4, tone: 'ot', hint: 'Reached from a device in an OT zone' },
  no_name: { label: 'no name', weight: 2, tone: 'neutral', hint: 'No domain name was seen for this address' },
  unknown_org: {
    label: 'unknown org',
    weight: 1,
    tone: 'neutral',
    hint: 'The address belongs to no known organisation',
  },
};
export function externalReasons(r: {
  thirdParty: boolean;
  inbound: boolean;
  fromOt: boolean;
  e: Pick<ExternalEndpoint, 'domain' | 'domainRedacted' | 'asOrg'>;
}): Reason[] {
  const out: Reason[] = [];
  if (r.thirdParty) out.push('third_party');
  if (r.inbound) out.push('inbound');
  if (r.fromOt) out.push('from_ot');
  if (!r.e.domain && !r.e.domainRedacted) out.push('no_name');
  if (!r.e.asOrg) out.push('unknown_org');
  return out;
}
export const reasonScore = (reasons: readonly Reason[]) => reasons.reduce((a, x) => a + REASON[x].weight, 0);
/** Added to the "why look" score of an external endpoint first seen after the cut-off. */
const NEW_WEIGHT = 32;

function ZoneList({ zones, max = 2 }: { zones: readonly Zone[]; max?: number }) {
  if (!zones.length) return <span className="text-muted">—</span>;
  return (
    <span className="flex items-center gap-1" title={zones.map((z) => z.name).join(', ')}>
      {zones.slice(0, max).map((z) => (
        <ZoneBadge key={z.id} zone={z} />
      ))}
      {zones.length > max && <span className="text-xs text-muted">+{zones.length - max}</span>}
    </span>
  );
}

const EXT_COLUMNS: Column<ExtRow>[] = [
  {
    id: 'domain',
    header: 'Domain',
    width: 250,
    compactWidth: 180,
    value: (r) => r.e.domain,
    cell: (r) => <DomainCell e={r.e} />,
  },
  {
    id: 'risk',
    header: 'Why look',
    width: 200,
    compactWidth: 150,
    value: (r) => r.reasons.map((x) => REASON[x].label).join(', '),
    sortValue: (r) => r.risk,
    cell: (r) =>
      r.reasons.length || r.fresh ? (
        <span className="flex items-center gap-1">
          {r.fresh && (
            <Badge tone="accent" title="No conversation with this endpoint started before the cut-off">
              New
            </Badge>
          )}
          {r.reasons.slice(0, r.fresh ? 2 : 3).map((x) => (
            <Badge key={x} tone={REASON[x].tone} title={REASON[x].hint}>
              {REASON[x].label}
            </Badge>
          ))}
        </span>
      ) : null,
  },
  {
    id: 'zones',
    header: 'Reached from',
    width: 220,
    compactWidth: 150,
    sortable: false,
    value: (r) => r.zones.map((z) => z.name).join(', '),
    cell: (r, ctx) => <ZoneList zones={r.zones} max={ctx.compact ? 1 : 2} />,
  },
  { id: 'ip', header: 'Address', width: 150, mono: true, value: (r) => r.e.ip },
  {
    id: 'class',
    header: 'Class',
    width: 120,
    value: (r) => (r.thirdParty ? 'Third party' : 'Internet'),
    cell: (r) => (
      <Badge tone={r.thirdParty ? 'third_party' : 'internet'}>
        {r.thirdParty ? 'Third party' : 'Internet'}
      </Badge>
    ),
  },
  {
    id: 'inbound',
    header: 'Inbound',
    width: 100,
    defaultHidden: true,
    value: (r) => r.inbound,
    cell: (r) => (r.inbound ? <Badge tone="warn">inbound</Badge> : <span className="text-muted">no</span>),
  },
  {
    id: 'org',
    header: 'Organisation',
    width: 210,
    value: (r) => r.e.asOrg,
    cell: (r) =>
      r.e.asOrg ? (
        <span className="block truncate" title={r.e.asOrg}>
          {r.e.asOrg}
        </span>
      ) : (
        <span className="text-muted">unknown</span>
      ),
  },
  {
    id: 'asn',
    header: 'ASN',
    width: 90,
    mono: true,
    defaultHidden: true,
    value: (r) => (r.e.asn ? String(r.e.asn) : ''),
  },
  { id: 'country', header: 'Country', width: 90, value: (r) => r.e.country },
  { id: 'category', header: 'Category', width: 120, defaultHidden: true, value: (r) => r.e.category },
  { id: 'devices', header: 'Devices', width: 90, compactWidth: 92, align: 'right', value: (r) => r.devices },
  {
    id: 'conversations',
    header: 'Conversations',
    width: 120,
    align: 'right',
    defaultHidden: true,
    value: (r) => r.conversations,
  },
  {
    id: 'protos',
    header: 'Protocols',
    width: 160,
    mono: true,
    sortable: false,
    value: (r) => r.protos,
    cell: (r) => (
      <span className="block truncate" title={r.protos}>
        {r.protos || '—'}
      </span>
    ),
  },
  {
    id: 'bytes',
    header: 'Volume',
    width: 110,
    align: 'right',
    value: (r) => r.bytes,
    cell: (r) => <Volume bytes={r.bytes} sampled={r.sampled} />,
  },
  {
    id: 'last_seen',
    header: 'Last seen',
    width: 110,
    value: (r) => r.lastSeen,
    cell: (r) => <Time ms={r.lastSeen} />,
  },
  {
    id: 'first_seen',
    header: 'First seen',
    width: 130,
    value: (r) => formatDateTime(r.firstSeen || undefined),
    sortValue: (r) => r.firstSeen,
    cell: (r) => <FirstSeenCell ms={r.firstSeen || undefined} fresh={r.fresh} />,
  },
];

const EXT_PRESETS: readonly ColumnPreset[] = [
  {
    label: 'Essentials',
    columns: ['domain', 'risk', 'zones', 'org', 'country', 'devices', 'bytes', 'last_seen', 'first_seen'],
  },
  { label: 'Network', columns: ['domain', 'ip', 'class', 'org', 'asn', 'country', 'protos'] },
  { label: 'Activity', columns: ['domain', 'zones', 'devices', 'conversations', 'bytes', 'last_seen'] },
];
const EXT_COMPACT = ['domain', 'risk', 'zones', 'devices'];

const FLOWS_DEFAULT_SORT: Sort = { id: 'bytes', desc: true };
/** External: what deserves a look first (third party, inbound, from OT, unnamed), then volume. */
const EXTERNAL_DEFAULT_SORT: Sort = { id: 'risk', desc: true };
/** With "New since…": the newest first. */
const NEW_SORT: Sort = { id: 'first_seen', desc: true };
const EXTERNAL_LIMIT = 20_000;
/** Conversations fetched for one matrix cell (filtered to the exact cell client-side). */
const CELL_LIMIT = 5_000;
const EXPORT_LIMIT = 100_000;

function toRows(
  convs: readonly Conversation[],
  devs: ReadonlyMap<string, DeviceSummary>,
  exts: ReadonlyMap<string, ExternalEndpoint>,
  zones: ReadonlyMap<string, Zone>,
  from: Date | null,
): FlowRow[] {
  return convs.map((c) => {
    const src = devs.get(c.srcDeviceId);
    const dst = c.dstDeviceId ? devs.get(c.dstDeviceId) : undefined;
    return {
      c,
      src,
      dst,
      ext: c.dstExternalId ? exts.get(c.dstExternalId) : undefined,
      srcZone: src && zones.get(src.zoneId),
      dstZone: dst && zones.get(dst.zoneId),
      bytes: toNumber(c.bytesIn) + toNumber(c.bytesOut),
      fresh: isNew(c.firstSeen, from),
    };
  });
}

export function FlowsPage({ mode }: { mode: 'flows' | 'external' }) {
  const { siteId } = useSite();
  const window = useTimeWindow();
  const { params, patch } = useUrlState();
  const navigate = useNavigate();
  const global = useGlobalSearch();
  const q = params.get('q') ?? '';
  const since = useSince();
  const [onlyNew, setOnlyNew] = useNewOnly();
  const DEFAULT_SORT = onlyNew ? NEW_SORT : mode === 'external' ? EXTERNAL_DEFAULT_SORT : FLOWS_DEFAULT_SORT;
  const sort = parseSort(params.get('sort'), DEFAULT_SORT);
  const sel = params.get('sel') ?? '';
  const zones = useZones(siteId);
  const zoneById = useMemo(() => new Map((zones.data ?? []).map((z) => [z.id, z])), [zones.data]);
  const fetchAll = useFetchAllConversations();
  const rawView = params.get('view');
  const view: 'matrix' | 'table' =
    mode === 'external'
      ? 'table'
      : rawView === 'matrix' || rawView === 'table'
        ? rawView
        : q
          ? 'table'
          : 'matrix';
  const axes = useMemo(() => zoneAxes(zones.data ?? []), [zones.data]);
  const axisById = useMemo(() => new Map(axes.map((a) => [a.id, a])), [axes]);
  const cellParam = mode === 'flows' ? decodeCell(params.get('cell')) : null;
  const cell =
    cellParam && axisById.has(cellParam.src) && axisById.has(cellParam.dst)
      ? { ...cellParam, srcAxis: axisById.get(cellParam.src)!, dstAxis: axisById.get(cellParam.dst)! }
      : null;
  const drilled = view === 'table' && !!cell;
  const matrix = useFlowMatrix({ siteId, filter: q, window, enabled: mode === 'flows' && view === 'matrix' });

  const orderBy =
    sort && FLOW_ORDER[sort.id] ? `${FLOW_ORDER[sort.id]}${sort.desc ? ' desc' : ''}` : 'bytes desc';
  const paged = useConversationsInfinite({
    siteId: mode === 'flows' && view === 'table' && !drilled && !onlyNew ? siteId : undefined,
    filter: q,
    window,
    orderBy,
  });
  // Complete new conversations for the table (newest first, stopped at the cut-off).
  const fresh = useNewConversations({
    siteId,
    filter: q,
    from: since.from,
    enabled: mode === 'flows' && view === 'table' && !drilled,
  });
  // "New since…" reaches back to the cut-off even when the time window is shorter.
  const sinceMs = since.from?.getTime() ?? window.from;
  const listWindow = onlyNew && sinceMs < window.from ? { ...window, from: sinceMs } : window;
  const all = useAllConversations({
    siteId,
    filter: appendTerm(q, 'external:true'),
    window: listWindow,
    orderBy: 'bytes desc',
    limit: EXTERNAL_LIMIT,
    enabled: mode === 'external',
  });
  const cellSet = useAllConversations({
    siteId,
    filter: q,
    window: listWindow,
    orderBy,
    limit: CELL_LIMIT,
    enabled: drilled,
  });
  const active = mode === 'flows' ? (drilled ? cellSet : onlyNew ? fresh : paged) : all;
  const filterError =
    view === 'matrix'
      ? matrix.filterError
      : active.isError &&
          (isCode(active.error, Code.InvalidArgument) || isCode(active.error, Code.PermissionDenied))
        ? errorMessage(active.error)
        : undefined;

  const cellSrc = cell?.src;
  const cellDst = cell?.dst;
  const flow = useMemo(() => {
    const devs = new Map<string, DeviceSummary>();
    const exts = new Map<string, ExternalEndpoint>();
    const convs: Conversation[] = [];
    if (drilled && cellSrc && cellDst) {
      const set = cellSet.data;
      if (set) {
        const zoneOf = (id: string) => set.devices.get(id)?.zoneId;
        for (const c of set.conversations)
          if (cellMatches(c, zoneOf, cellSrc, cellDst) && (!onlyNew || isNew(c.firstSeen, since.from)))
            convs.push(c);
        for (const [k, d] of set.devices) devs.set(k, d);
        for (const [k, e] of set.externals) exts.set(k, e);
      }
    } else if (onlyNew) {
      const set = fresh.data;
      if (set) {
        convs.push(...set.conversations);
        for (const [k, d] of set.devices) devs.set(k, d);
        for (const [k, e] of set.externals) exts.set(k, e);
      }
    } else {
      for (const page of paged.data?.pages ?? []) {
        for (const d of page.devices) devs.set(d.id, d);
        for (const e of page.externals) exts.set(e.id, e);
        convs.push(...page.conversations);
      }
    }
    return { devs, exts, convs, rows: toRows(convs, devs, exts, zoneById, since.from) };
  }, [paged.data, cellSet.data, fresh.data, onlyNew, since.from, drilled, cellSrc, cellDst, zoneById]);

  const extAll = useMemo(() => {
    const data = all.data;
    if (!data) return [] as ExtRow[];
    const agg = new Map<
      string,
      ExtRow & {
        peers: Set<string>;
        protoSet: Set<string>;
        zoneCount: Map<string, number>;
        names: Set<string>;
      }
    >();
    for (const c of data.conversations) {
      const e = c.dstExternalId ? data.externals.get(c.dstExternalId) : undefined;
      if (!e) continue;
      let r = agg.get(e.id);
      if (!r) {
        r = {
          e,
          thirdParty: false,
          inbound: false,
          devices: 0,
          conversations: 0,
          bytes: 0,
          lastSeen: 0,
          firstSeen: 0,
          fresh: false,
          protos: '',
          sampled: false,
          zones: [],
          fromOt: false,
          reasons: [],
          risk: 0,
          protoNames: [],
          peers: new Set(),
          protoSet: new Set(),
          zoneCount: new Map(),
          names: new Set(),
        };
        agg.set(e.id, r);
      }
      r.thirdParty ||= conversationClass(c) === 'third_party';
      r.inbound ||= conversationDirection(c) === 'inbound';
      r.conversations++;
      r.bytes += toNumber(c.bytesIn) + toNumber(c.bytesOut);
      r.lastSeen = Math.max(r.lastSeen, tsToMs(c.lastSeen) ?? 0);
      const first = tsToMs(c.firstSeen) ?? 0;
      if (first && (!r.firstSeen || first < r.firstSeen)) r.firstSeen = first;
      if (!r.peers.has(c.srcDeviceId)) {
        const zid = data.devices.get(c.srcDeviceId)?.zoneId;
        if (zid) r.zoneCount.set(zid, (r.zoneCount.get(zid) ?? 0) + 1);
      }
      r.peers.add(c.srcDeviceId);
      if (c.appProto) {
        r.protoSet.add(protoText(c));
        r.names.add(c.appProto);
      }
      r.sampled ||= c.sampled;
    }
    return [...agg.values()].map((r) => {
      const zones = [...r.zoneCount.entries()]
        .map(([id, n]) => ({ z: zoneById.get(id), n }))
        .filter((x): x is { z: Zone; n: number } => !!x.z)
        // OT zones first (the reason to look), then by number of devices.
        .sort((a, b) => Number(b.z.kind === ZoneKind.OT) - Number(a.z.kind === ZoneKind.OT) || b.n - a.n)
        .map((x) => x.z);
      const fromOt = zones.some((z) => z.kind === ZoneKind.OT);
      const reasons = externalReasons({ ...r, fromOt });
      const isFresh = isNew(r.firstSeen, since.from);
      return {
        ...r,
        fresh: isFresh,
        devices: r.peers.size,
        protos: [...r.protoSet].sort().join(', '),
        zones,
        fromOt,
        reasons,
        // A destination never seen before the cut-off deserves a look first.
        risk: reasonScore(reasons) + (isFresh ? NEW_WEIGHT : 0),
        protoNames: [...r.names],
      };
    });
  }, [all.data, zoneById, since.from]);
  const extFresh = useMemo(() => extAll.filter((r) => r.fresh), [extAll]);
  const extRows = onlyNew ? extFresh : extAll;
  const extColumns = useMemo(
    () => (extRows.some((r) => r.inbound) ? EXT_COLUMNS : EXT_COLUMNS.filter((c) => c.id !== 'inbound')),
    [extRows],
  );
  // The Status column only says "New": left out when nothing listed is new.
  const flowColumns = useMemo(
    () => (flow.rows.some((r) => r.fresh) ? FLOW_COLUMNS : FLOW_COLUMNS.filter((c) => c.id !== 'status')),
    [flow.rows],
  );
  const newCount =
    mode === 'external'
      ? all.data
        ? extFresh.length
        : undefined
      : drilled
        ? undefined
        : fresh.data?.conversations.length;
  const newChip = (
    <NewSinceChip
      since={since}
      on={onlyNew}
      onToggle={setOnlyNew}
      count={newCount}
      capped={mode === 'flows' && !!fresh.data?.capped}
    />
  );

  const panelData = useMemo<PanelData>(
    () =>
      mode === 'flows'
        ? { devices: [...flow.devs.values()], externals: [...flow.exts.values()], conversations: flow.convs }
        : {
            devices: [...(all.data?.devices.values() ?? [])],
            externals: [...(all.data?.externals.values() ?? [])],
            conversations: all.data?.conversations ?? [],
          },
    [mode, flow, all.data],
  );
  const vocabulary = useMemo(
    () =>
      buildVocabulary({
        zones: zones.data,
        devices: panelData.devices,
        conversations: panelData.conversations,
        externals: panelData.externals,
      }),
    [zones.data, panelData],
  );
  const facets = useMemo<FacetDef[]>(() => {
    if (mode === 'external')
      return [
        {
          key: 'class',
          label: 'Class',
          hint: 'Kind of destination',
          options: countValues(
            extRows,
            (r) => (r.thirdParty ? 'third_party' : 'internet'),
            (v) => (v === 'third_party' ? 'Third party' : 'Internet'),
          ),
        },
        {
          key: 'zone',
          label: 'Reached from',
          hint: 'Zone of the internal devices',
          options: countValues(extRows, (r) => r.zones.map((z) => z.name)),
        },
        {
          key: 'country',
          label: 'Country',
          hint: 'Destination country',
          options: countValues(
            extRows,
            (r) => r.e.country.toLowerCase(),
            (v) => v.toUpperCase(),
          ),
        },
        {
          key: 'proto',
          label: 'Protocol',
          hint: 'Application protocol',
          options: countValues(extRows, (r) => r.protoNames),
        },
      ];
    if (view !== 'table') return [];
    const rows = flow.rows;
    return [
      {
        key: 'class',
        label: 'Class',
        hint: 'Flow class',
        options: countValues(
          rows,
          (r) => flowClassSlug(r.c.flowClass),
          (v) => flowClassLabel(rows.find((r) => flowClassSlug(r.c.flowClass) === v)!.c.flowClass),
        ),
      },
      {
        key: 'zone',
        label: 'Zone',
        hint: 'Zone of either end',
        options: countValues(rows, (r) => [r.srcZone?.name ?? '', r.dstZone?.name ?? '']),
      },
      {
        key: 'proto',
        label: 'Protocol',
        hint: 'Application protocol or transport',
        options: countValues(rows, (r) => r.c.appProto || transportSlug(r.c.transport)),
      },
      {
        key: 'port',
        label: 'Port',
        hint: 'Destination port',
        options: countValues(rows, (r) => String(r.c.dstPort)),
      },
    ];
  }, [mode, view, extRows, flow.rows]);
  const flowTotal = paged.data?.pages[0]?.total;
  const facetNote =
    mode === 'flows' && !drilled && !onlyNew && flowTotal !== undefined && flowTotal > flow.rows.length
      ? `Counts cover the ${flow.rows.length.toLocaleString()} conversations loaded so far`
      : undefined;
  const count = mode === 'flows' ? flow.rows.length : extRows.length;
  const onSort = (s: Sort | null) =>
    patch({ sort: s && s.id === DEFAULT_SORT.id && s.desc ? null : encodeSort(s) }, { replace: true });
  const toMap = (extra: string) => navigate(`/map${global}${global ? '&' : '?'}${extra}`);
  const drill = (src: Axis, dst: Axis) =>
    patch({
      view: 'table',
      q: drillQuery(q, src, dst),
      cell: encodeCell(src.id, dst.id),
      sel: null,
      tab: null,
    });
  const backToMatrix = () =>
    // `cell` stays so the matrix highlights the cell the user came from.
    patch({
      view: 'matrix',
      q: cell ? undrillQuery(q, cell.srcAxis, cell.dstAxis) || null : q || null,
      sel: null,
      tab: null,
      sort: null,
    });
  const setView = (v: 'matrix' | 'table') =>
    patch({ view: v, cell: null, sel: v === 'matrix' ? null : sel || null }, { replace: false });
  const loading = view === 'matrix' ? false : active.isLoading;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <h1 className="sr-only">{mode === 'flows' ? 'Flows' : 'External destinations'}</h1>
      <QueryBar
        value={q}
        onSubmit={(v) => patch({ q: v || null })}
        vocabulary={vocabulary}
        error={filterError}
        busy={
          view === 'matrix'
            ? matrix.summary.isFetching
            : active.isFetching && !(mode === 'flows' && !drilled && paged.isFetchingNextPage)
        }
        placeholder={
          mode === 'flows'
            ? 'Filter flows: proto:modbus class:third_party zone:ot port:443 …'
            : 'Filter external destinations: country:cn domain:example.com zone:ot …'
        }
        facets={facets.length ? facets : undefined}
        facetNote={facetNote}
        preferKeys={
          mode === 'flows'
            ? ['zone', 'proto', 'class', 'port', 'kind', 'external', 'country', 'tool']
            : ['zone', 'country', 'domain', 'class', 'proto', 'asn', 'port', 'kind']
        }
        facetLead={newChip}
      />
      {mode === 'flows' && (
        <FlowsToolbar
          view={view}
          onView={setView}
          cell={drilled && cell ? { src: cell.srcAxis, dst: cell.dstAxis } : null}
          count={drilled && cellSet.data ? flow.rows.length : undefined}
          mapHref={
            drilled && cell
              ? `/map${global}${global ? '&' : '?'}q=${encodeURIComponent(mapQuery(cell.srcAxis, cell.dstAxis))}`
              : undefined
          }
          onBack={backToMatrix}
          onClear={() => patch({ cell: null })}
        />
      )}
      {drilled && cellSet.data?.capped && (
        <Banner tone="warn">
          This list is built from the {CELL_LIMIT.toLocaleString()} largest of{' '}
          {cellSet.data.total.toLocaleString()} conversations of the zone, so small ones may be missing.
          Narrow the filter or the time window.
        </Banner>
      )}
      {mode === 'external' && all.data?.capped && (
        <Banner tone="warn">
          This view is built from the {EXTERNAL_LIMIT.toLocaleString()} largest of{' '}
          {all.data.total.toLocaleString()} external conversations, so small destinations may be missing.
          Narrow the filter or the time window.
        </Banner>
      )}
      <div className="relative flex min-h-0 flex-1 flex-col">
        <div
          className={
            sel ? 'mr-[min(30rem,92vw)] flex min-h-0 flex-1 flex-col' : 'flex min-h-0 flex-1 flex-col'
          }
        >
          {view === 'matrix' ? (
            <FlowMatrixView data={matrix} filter={q} onDrill={drill} selected={cellParam} />
          ) : loading ? (
            <LoadingState label={mode === 'flows' ? 'Loading flows…' : 'Loading external destinations…'} />
          ) : active.isError && !filterError ? (
            <ErrorState
              error={active.error}
              title="Could not load flows"
              onRetry={() => void active.refetch()}
            />
          ) : filterError && !active.data ? (
            <EmptyState title="The filter is not valid">
              Fix the filter above, or start from an example.
              <ExampleQueries onPick={(v) => patch({ q: v })} />
            </EmptyState>
          ) : count === 0 && onlyNew ? (
            <NothingNew
              what={mode === 'flows' ? 'conversation' : 'external destination'}
              label={since.label}
              filtered={!!q || drilled}
              onShowAll={() => setOnlyNew(false)}
            />
          ) : count === 0 ? (
            <EmptyState
              title={
                q
                  ? 'Nothing matches this filter'
                  : mode === 'flows'
                    ? 'No flows in this time window'
                    : 'No external destination in this time window'
              }
            >
              {q
                ? 'Try a wider filter or time window. Examples:'
                : 'Flows come from flow export (NetFlow, sFlow, IPFIX), Zeek sensors and host agents.'}
              {q && <ExampleQueries onPick={(v) => patch({ q: v })} />}
            </EmptyState>
          ) : mode === 'flows' ? (
            <DataTable
              label="Flows"
              noun="conversation"
              rows={flow.rows}
              columns={flowColumns}
              rowKey={(r) => r.c.id}
              sort={sort}
              onSortChange={onSort}
              manualSort={!drilled && !onlyNew}
              storageKey="flows"
              presets={FLOW_PRESETS}
              compactColumns={FLOW_COMPACT}
              compact={!!sel}
              exportName="flows"
              total={drilled || onlyNew ? undefined : paged.data?.pages[0]?.total}
              selectedKey={sel.startsWith('c:') ? sel.slice(2) : undefined}
              onRowClick={(r) => patch({ sel: `c:${r.c.id}`, tab: null })}
              onEndReached={() => {
                if (!drilled && !onlyNew && paged.hasNextPage && !paged.isFetchingNextPage)
                  void paged.fetchNextPage();
              }}
              loadingMore={!onlyNew && paged.isFetchingNextPage}
              fetchAll={
                drilled || onlyNew
                  ? undefined
                  : siteId
                    ? async () => {
                        const set = await fetchAll({ siteId, filter: q, window, orderBy }, EXPORT_LIMIT);
                        return toRows(set.conversations, set.devices, set.externals, zoneById, since.from);
                      }
                    : undefined
              }
            />
          ) : (
            <DataTable
              label="External destinations"
              noun="external endpoint"
              rows={extRows}
              columns={extColumns}
              rowKey={(r) => r.e.id}
              sort={sort}
              onSortChange={onSort}
              storageKey="external"
              presets={EXT_PRESETS}
              compactColumns={EXT_COMPACT}
              compact={!!sel}
              exportName="external"
              selectedKey={sel.startsWith('x:') ? sel.slice(2) : undefined}
              onRowClick={(r) => patch({ sel: `x:${r.e.id}`, tab: null })}
            />
          )}
        </div>
        <DetailHost
          graph={panelData}
          map={{
            showOnMap: (id) =>
              toMap(
                panelData.externals.some((e) => e.id === id)
                  ? `sel=${encodeURIComponent(`x:${id}`)}&o=1`
                  : `sel=${encodeURIComponent(`d:${id}`)}`,
              ),
          }}
        />
      </div>
    </div>
  );
}

/** The domain of an external endpoint, or why there is none (withheld for the caller's role). */
function DomainCell({ e }: { e: ExternalEndpoint }) {
  if (e.domain)
    return (
      <span className="block truncate font-medium" title={e.domain}>
        {e.domain}
      </span>
    );
  return e.domainRedacted ? (
    <span className="inline-flex items-center gap-1 text-muted" title={DOMAIN_HIDDEN_NOTICE}>
      <EyeOff size={12} aria-hidden /> hidden for your role
    </span>
  ) : (
    <span className="font-mono text-xs text-muted" title="No domain name was seen for this address">
      {e.ip || 'no name'}
    </span>
  );
}

/** View switch, or the way back to the matrix when the table shows one cell. */
function FlowsToolbar({
  view,
  onView,
  cell,
  count,
  mapHref,
  onBack,
  onClear,
}: {
  view: 'matrix' | 'table';
  onView: (v: 'matrix' | 'table') => void;
  cell: { src: Axis; dst: Axis } | null;
  count?: number;
  mapHref?: string;
  onBack: () => void;
  onClear: () => void;
}) {
  const seg = (v: 'matrix' | 'table', label: string, icon: ReactNode) => (
    <button
      type="button"
      aria-pressed={view === v}
      onClick={() => view !== v && onView(v)}
      className={cn(
        'inline-flex h-7 items-center gap-1.5 rounded px-2.5 text-sm font-medium',
        view === v ? 'bg-surface text-fg shadow-sm ring-1 ring-border-strong' : 'text-muted hover:text-fg',
      )}
    >
      {icon}
      {label}
    </button>
  );
  return (
    <div className="flex min-h-11 flex-wrap items-center gap-3 border-b border-border px-4 py-1.5">
      <div role="group" aria-label="View" className="flex rounded-md bg-surface-3 p-0.5">
        {seg('matrix', 'Matrix', <Grid3x3 size={14} aria-hidden />)}
        {seg('table', 'Table', <Table2 size={14} aria-hidden />)}
      </div>
      {cell ? (
        <nav aria-label="Breadcrumb" className="flex min-w-0 flex-1 items-center gap-2 text-sm">
          <ol className="flex min-w-0 items-center gap-1.5">
            <li>
              <button type="button" onClick={onBack} className="font-medium text-accent hover:underline">
                Zone matrix
              </button>
            </li>
            <li aria-hidden>
              <ChevronRight size={14} className="text-muted" />
            </li>
            <li aria-current="page" className="flex min-w-0 items-center gap-1.5">
              <AxisLabel axis={cell.src} />
              <span className="text-muted" aria-label="to">
                →
              </span>
              <AxisLabel axis={cell.dst} />
            </li>
          </ol>
          {count !== undefined && (
            <span className="shrink-0 text-muted tabular-nums">
              · {count.toLocaleString()} conversation{count === 1 ? '' : 's'}
            </span>
          )}
          <span className="flex-1" />
          {mapHref && (
            <Link
              to={mapHref}
              className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-border-strong bg-surface px-2 text-sm font-medium hover:bg-surface-2"
            >
              <LocateFixed size={14} aria-hidden /> Show on map
            </Link>
          )}
          <IconButton label="Show every conversation of this filter" onClick={onClear}>
            <X size={14} />
          </IconButton>
        </nav>
      ) : view === 'matrix' ? (
        <p className="text-sm text-muted">
          Which zones talk to which. Click a cell to list its conversations.
        </p>
      ) : null}
    </div>
  );
}
