/**
 * Renders the slide-over for the `sel` URL parameter:
 *   d:<device id>  c:<conversation id>  x:<external id>
 *   g:<group key>  e:<edge id>  l:<edge id of a physical link>   (need the map model)
 */
import { ChevronsDownUp, ChevronsUpDown, EyeOff, LocateFixed, Share2, Table2 } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';

import { deviceKindLabel, linkKindLabel } from '@/api/labels';
import { useConversationsInfinite } from '@/api/queries';
import {
  ClassBadge,
  KV,
  ProtoLabel,
  SectionTitle,
  SimpleTable,
  Time,
  ConversationVolume,
  WritesBadge,
  ZoneBadge,
} from '@/components/bits';
import { ConversationPanel } from '@/components/ConversationPanel';
import type { DevicePanelActions } from '@/components/DevicePanel';
import { DevicePanel } from '@/components/DevicePanel';
import { DeviceSite } from '@/components/DeviceSite';
import { PanelHeader, SidePanel } from '@/components/SidePanel';
import { Badge, Button, EmptyState, ErrorState, LoadingState, Mono, Spinner } from '@/components/ui';
import type { Conversation, DeviceSummary, ExternalEndpoint, Zone } from '@/gen/scanit/v1/query_pb';
import type { GEdge, GraphModel } from '@/graph/model';
import type { GNode } from '@/graph/model';
import {
  clusterNodeId,
  conversationClass,
  conversationDirection,
  edgeConversationCount,
  edgeFlags,
  summaryProtocols,
  edgeLinkCount,
  groupId,
  topProtocols,
  nodeCount,
  zoneNodeId,
} from '@/graph/model';
import { UNZONED_KEY } from '@/graph/summary';
import { formatTerm } from '@/lib/filter/tokenize';
import { formatBytes, toNumber, tsToMs } from '@/lib/format';
import { volumeText } from '@/lib/proto';
import { INTERNET_KEY } from '@/graph/aggregate';
import { DOMAIN_HIDDEN_NOTICE } from '@/lib/privacy';
import { useSite } from '@/lib/site';
import { useGlobalSearch, useTimeWindow, useUrlState } from '@/lib/url';

/** What the current page already loaded: used to name endpoints and list related conversations. */
export interface PanelData {
  devices: readonly DeviceSummary[];
  externals: readonly ExternalEndpoint[];
  conversations: readonly Conversation[];
}

export interface MapActions {
  showOnMap?: (nodeId: string) => void;
  focus?: (nodeId: string) => void;
  pathFrom?: (nodeId: string) => void;
  toggleGroup?: (key: string) => void;
  isExpanded?: (key: string) => boolean;
  toggleZone?: (zoneId: string, extra?: Record<string, string | null>) => void;
  toggleCluster?: (clusterKey: string) => void;
}

export function DetailHost({
  graph,
  model,
  map,
}: {
  graph?: PanelData;
  model?: GraphModel;
  map?: MapActions;
}) {
  const { params, patch } = useUrlState();
  const sel = params.get('sel') ?? '';
  if (!sel) return null;
  const kind = sel.slice(0, 1);
  const id = sel.slice(2);
  const open = (s: string) => patch({ sel: s, tab: null });
  const close = () => patch({ sel: null, tab: null });
  const names = new Map<string, string>();
  for (const d of graph?.devices ?? []) names.set(d.id, d.displayName || d.primaryIp || d.id);

  const deviceActions: DevicePanelActions = {
    onOpenConversation: (c) => open(`c:${c}`),
    onOpenDevice: (d) => open(`d:${d}`),
    onOpenExternal: (x) => open(`x:${x}`),
    // On the map, isolating keeps the panel and the rest of the view; elsewhere it links to /map.
    onMap: map ? (p) => patch(p) : undefined,
    onResolvedId: (d) => patch({ sel: `d:${d}` }, { replace: true }),
    onShowOnMap: map?.showOnMap ? () => map.showOnMap!(id) : undefined,
    onFocus: map?.focus ? () => map.focus!(id) : undefined,
    onPathFrom: map?.pathFrom ? () => map.pathFrom!(id) : undefined,
    back: (
      <Button size="sm" onClick={close}>
        Close this panel
      </Button>
    ),
  };

  let body: ReactNode;
  let label = 'Details';
  if (kind === 'd') {
    label = 'Device details';
    body = (
      <>
        <DeviceSite deviceId={id} />
        <DevicePanel deviceId={id} actions={deviceActions} />
      </>
    );
  } else if (kind === 'c') {
    label = 'Conversation details';
    body = (
      <ConversationPanel
        conversationId={id}
        onOpenDevice={(d) => open(`d:${d}`)}
        onOpenExternal={(x) => open(`x:${x}`)}
      />
    );
  } else if (kind === 'x') {
    label = 'External endpoint details';
    body = <ExternalPanel id={id} graph={graph} open={open} map={map} model={model} />;
  } else if (kind === 'g') {
    label = 'External group details';
    const node = model?.nodeById.get(groupId(id));
    const group = node?.group ?? model?.nodes.find((n) => n.groupKey === id)?.group;
    body = group ? (
      <div className="flex min-h-0 flex-1 flex-col">
        <PanelHeader
          eyebrow={group.thirdParty ? 'Third-party organisation' : 'External organisation'}
          title={group.label}
          badges={
            <>
              <ClassBadge cls={group.thirdParty ? 'third_party' : 'internet'} />
              {group.category && <Badge>{group.category}</Badge>}
              <span className="text-xs text-muted">
                {nodeCount({ type: 'group', group }).toLocaleString()} endpoints ·{' '}
                {group.countries.join(', ') || 'unknown country'}
              </span>
            </>
          }
          actions={
            <>
              {map?.toggleGroup && (
                <Button size="sm" onClick={() => map.toggleGroup!(group.key)}>
                  {map.isExpanded?.(group.key) ? (
                    <ChevronsDownUp size={14} aria-hidden />
                  ) : (
                    <ChevronsUpDown size={14} aria-hidden />
                  )}
                  {map.isExpanded?.(group.key) ? 'Collapse on map' : 'Expand on map'}
                </Button>
              )}
              {map?.focus && node && (
                <Button size="sm" onClick={() => map.focus!(node.id)}>
                  <Share2 size={14} aria-hidden /> Neighbourhood
                </Button>
              )}
            </>
          }
        />
        <div className="min-h-0 flex-1 overflow-auto p-4">
          <SectionTitle count={nodeCount({ type: 'group', group })}>Endpoints</SectionTitle>
          {group.members.length < nodeCount({ type: 'group', group }) && (
            <p className="mb-2 text-sm text-muted">
              The overview counts{' '}
              {group.key === INTERNET_KEY ? 'the endpoints of every organisation' : 'these endpoints'} without
              loading them.{' '}
              {group.key === INTERNET_KEY
                ? 'Unfold the internet on the map to see each organisation.'
                : 'Expand the group on the map to list them.'}
              {group.members.length > 0 && ` Already loaded: ${group.members.length}.`}
            </p>
          )}
          {group.members.length > 0 && <ExternalTable members={group.members} graph={graph} open={open} />}
        </div>
      </div>
    ) : (
      <EmptyState title="Group not in the current view">
        Adjust the filter or enable the external flows layer.
      </EmptyState>
    );
  } else if (kind === 'z' || kind === 'k') {
    label = kind === 'z' ? 'Zone summary' : 'Cluster summary';
    const node = model?.nodeById.get(kind === 'z' ? zoneNodeId(id) : clusterNodeId(id));
    body = node?.zoneGroup ? (
      <ZoneGroupPanel
        node={node}
        onToggle={map?.toggleZone && (() => map.toggleZone!(id, { sel: null, tab: null }))}
        onOpenZone={map?.toggleZone && ((zid) => map.toggleZone!(zid, { sel: null, tab: null }))}
      />
    ) : node ? (
      <AggregatePanel
        node={node}
        zone={model?.zones.find((z) => z.id === node.zoneId)}
        open={open}
        onExpand={
          kind === 'z'
            ? map?.toggleZone && (() => map.toggleZone!(id, { sel: null, tab: null }))
            : id === UNZONED_KEY
              ? map?.toggleZone && (() => map.toggleZone!(UNZONED_KEY, { sel: null, tab: null }))
              : map?.toggleCluster && (() => map.toggleCluster!(id))
        }
      />
    ) : (
      <EmptyState title={kind === 'z' ? 'This zone is expanded' : 'This cluster is expanded'}>
        Its devices are shown individually on the map.
      </EmptyState>
    );
  } else if (kind === 'e' || kind === 'l') {
    label = 'Edge details';
    const edge = model?.edgeById.get(id);
    body =
      edge && model ? (
        <EdgePanel edge={edge} model={model} open={open} names={names} map={map} />
      ) : (
        <EmptyState title="Edge not in the current view">
          It may be hidden by the current filter, layers or time window.
        </EmptyState>
      );
  } else {
    body = <EmptyState title="Nothing selected" />;
  }

  return (
    <SidePanel label={label} onClose={close} panelKey={sel}>
      {body}
    </SidePanel>
  );
}

function ExternalTable({
  members,
  graph,
  open,
}: {
  members: ExternalEndpoint[];
  graph?: PanelData;
  open: (s: string) => void;
}) {
  const volume = new Map<string, { bytes: number; peers: Set<string> }>();
  for (const c of graph?.conversations ?? []) {
    if (!c.dstExternalId) continue;
    const v = volume.get(c.dstExternalId) ?? { bytes: 0, peers: new Set<string>() };
    v.bytes += toNumber(c.bytesIn) + toNumber(c.bytesOut);
    v.peers.add(c.srcDeviceId);
    volume.set(c.dstExternalId, v);
  }
  return (
    <SimpleTable label="External endpoints" head={['Domain / address', 'Country', 'Devices', 'Volume']}>
      {members.map((m) => (
        <tr key={m.id} className="cursor-pointer hover:bg-surface-2" onClick={() => open(`x:${m.id}`)}>
          <td>
            <button
              type="button"
              className="rounded text-left font-medium underline decoration-border-strong underline-offset-2"
            >
              {m.domain || m.ip}
            </button>
            {m.domain && (
              <div>
                <Mono className="text-muted">{m.ip}</Mono>
              </div>
            )}
          </td>
          <td>{m.country || '—'}</td>
          <td className="tabular-nums">{volume.get(m.id)?.peers.size ?? 0}</td>
          <td className="whitespace-nowrap tabular-nums">{formatBytes(volume.get(m.id)?.bytes ?? 0)}</td>
        </tr>
      ))}
    </SimpleTable>
  );
}

function ConversationRows({
  convs,
  names,
  open,
  showSrc,
  pair,
}: {
  convs: Conversation[];
  names: Map<string, string>;
  open: (s: string) => void;
  showSrc?: boolean;
  /** Show "source → destination" (for edges that stand for several devices). */
  pair?: (c: Conversation) => string;
}) {
  return (
    <SimpleTable
      label="Conversations"
      head={[pair ? 'Between' : showSrc ? 'Source' : 'Class', 'Protocol', 'Volume', 'Last seen']}
    >
      {convs.map((c) => (
        <tr key={c.id} className="cursor-pointer hover:bg-surface-2" onClick={() => open(`c:${c.id}`)}>
          <td>
            {pair ? (
              <span className="font-medium">{pair(c)}</span>
            ) : showSrc ? (
              <button
                type="button"
                className="rounded text-left font-medium underline decoration-border-strong underline-offset-2"
              >
                {names.get(c.srcDeviceId) ?? c.srcDeviceId}
              </button>
            ) : (
              <ClassBadge cls={conversationClass(c)} />
            )}
          </td>
          <td>
            <button
              type="button"
              className="rounded text-left underline decoration-border-strong underline-offset-2"
            >
              <ProtoLabel c={c} withPort />
            </button>
          </td>
          <td className="whitespace-nowrap tabular-nums">
            <ConversationVolume c={c} />
          </td>
          <td className="whitespace-nowrap">
            <Time ms={tsToMs(c.lastSeen)} />
          </td>
        </tr>
      ))}
    </SimpleTable>
  );
}

/**
 * One external endpoint: its facts and every conversation with it, fetched with
 * `endpoint:<id>` and paged, whatever the current page had loaded.
 */
function ExternalPanel({
  id,
  graph,
  open,
  map,
  model,
}: {
  id: string;
  graph?: PanelData;
  open: (s: string) => void;
  map?: MapActions;
  model?: GraphModel;
}) {
  const { siteId } = useSite();
  const window = useTimeWindow();
  const global = useGlobalSearch();
  const filter = formatTerm('endpoint', [id]);
  const convs = useConversationsInfinite({ siteId, filter, window, orderBy: 'bytes desc' });
  const pages = convs.data?.pages ?? [];
  const rows = pages.flatMap((p) => p.conversations);
  const devices = new Map<string, DeviceSummary>();
  for (const p of pages) for (const d of p.devices) devices.set(d.id, d);
  for (const d of graph?.devices ?? []) if (!devices.has(d.id)) devices.set(d.id, d);
  const e =
    pages.flatMap((p) => p.externals).find((x) => x.id === id) ?? graph?.externals.find((x) => x.id === id);
  const total = pages[0]?.total ?? 0;
  // The server marks a domain withheld from the caller's role (personal devices talked to it).
  const domainHidden = !!e?.domainRedacted;
  const thirdParty = rows.some((c) => conversationClass(c) === 'third_party');
  const nodeId = model?.externalNode.get(id);

  if (convs.isLoading && !e) return <LoadingState label="Loading external endpoint…" />;
  if (convs.isError && !e)
    return (
      <ErrorState
        error={convs.error}
        title="Could not load this endpoint"
        onRetry={() => void convs.refetch()}
      />
    );
  if (!e)
    return (
      <EmptyState title="No conversation with this endpoint in the time window">
        Widen the time window to find it.
      </EmptyState>
    );
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <PanelHeader
        eyebrow="External endpoint"
        title={e.domain || e.ip}
        subtitle={e.domain ? <Mono>{e.ip}</Mono> : undefined}
        badges={
          <>
            <ClassBadge cls={thirdParty ? 'third_party' : 'internet'} />
            {e.category && <Badge>{e.category}</Badge>}
          </>
        }
        actions={
          <>
            {map?.showOnMap && nodeId && (
              <Button size="sm" onClick={() => map.showOnMap!(nodeId)}>
                <LocateFixed size={14} aria-hidden /> Show on map
              </Button>
            )}
            <Link
              to={{
                pathname: '/flows',
                search: `${global ? `${global}&` : '?'}q=${encodeURIComponent(filter)}`,
              }}
              className="inline-flex h-7 items-center gap-1.5 rounded-md px-2 text-sm font-medium hover:bg-surface-3"
            >
              <Table2 size={14} aria-hidden /> In the Flows table
            </Link>
          </>
        }
      />
      <div className="min-h-0 flex-1 overflow-auto p-4">
        <dl>
          <KV label="Address">
            <Mono>{e.ip || '—'}</Mono>
          </KV>
          <KV label="Domain">
            {e.domain ||
              (domainHidden ? (
                <span className="inline-flex items-center gap-1 text-muted">
                  <EyeOff size={13} aria-hidden /> Hidden for your role
                </span>
              ) : (
                '—'
              ))}
          </KV>
          <KV label="Network">{e.asn ? `AS${e.asn} ${e.asOrg}` : e.asOrg || '—'}</KV>
          <KV label="Country">{e.country || '—'}</KV>
          <KV label="Category">{e.category || '—'}</KV>
        </dl>
        {domainHidden && <p className="mt-1 text-xs text-muted">{DOMAIN_HIDDEN_NOTICE}</p>}
        <SectionTitle count={total}>Internal devices talking to it</SectionTitle>
        {rows.length ? (
          <>
            <SimpleTable
              label="Conversations with this endpoint"
              head={['Device', 'Protocol', 'Volume', 'Last seen']}
            >
              {rows.map((c) => (
                <tr
                  key={c.id}
                  className="cursor-pointer hover:bg-surface-2"
                  onClick={() => open(`c:${c.id}`)}
                >
                  <td>
                    <button
                      type="button"
                      className="rounded text-left font-medium underline decoration-border-strong underline-offset-2"
                    >
                      {devices.get(c.srcDeviceId)?.displayName || c.srcDeviceId}
                    </button>
                    {conversationDirection(c) === 'inbound' && (
                      <span className="ml-1 text-xs font-medium text-warn">inbound</span>
                    )}
                  </td>
                  <td>
                    <ProtoLabel c={c} withPort />
                  </td>
                  <td className="whitespace-nowrap tabular-nums">
                    <ConversationVolume c={c} />
                  </td>
                  <td className="whitespace-nowrap">
                    <Time ms={tsToMs(c.lastSeen)} />
                  </td>
                </tr>
              ))}
            </SimpleTable>
            <div className="mt-1 flex items-center gap-2 text-xs text-muted">
              <span className="tabular-nums">
                {rows.length.toLocaleString()} of {total.toLocaleString()}
              </span>
              {convs.hasNextPage && (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={convs.isFetchingNextPage}
                  onClick={() => void convs.fetchNextPage()}
                >
                  {convs.isFetchingNextPage && <Spinner />} Load more
                </Button>
              )}
            </div>
          </>
        ) : (
          <p className="text-sm text-muted">No conversation in this time window.</p>
        )}
      </div>
    </div>
  );
}

function EdgePanel({
  edge,
  model,
  open,
  names,
  map,
}: {
  edge: GEdge;
  model: GraphModel;
  open: (s: string) => void;
  names: Map<string, string>;
  map?: MapActions;
}) {
  const MAX_ROWS = 200;
  const externals = new Map<string, string>();
  for (const n of model.nodes) for (const m of n.group?.members ?? []) externals.set(m.id, m.domain || m.ip);
  const endName = (c: Conversation) => {
    const src = names.get(c.srcDeviceId) ?? c.srcDeviceId;
    const dst = c.dstDeviceId
      ? (names.get(c.dstDeviceId) ?? c.dstDeviceId)
      : (externals.get(c.dstExternalId) ?? c.dstExternalId);
    return conversationDirection(c) === 'inbound' ? `${dst} → ${src}` : `${src} → ${dst}`;
  };
  const nodeName = (n: GNode | undefined, fallback: string) =>
    !n
      ? fallback
      : n.type === 'cluster'
        ? `${n.members?.length ?? 0} × ${deviceKindLabel(n.kind ?? 0)}`
        : n.label;
  const sorted = [...edge.conversations].sort(
    (x, y) => toNumber(y.bytesIn) + toNumber(y.bytesOut) - toNumber(x.bytesIn) - toNumber(x.bytesOut),
  );
  const flags = edgeFlags(edge);
  const protos = edge.summaries ? summaryProtocols(edge.summaries) : topProtocols(edge.conversations, 5);
  const a = model.nodeById.get(edge.source);
  const b = model.nodeById.get(edge.target);
  const nodeSel = (id: string) => {
    const n = model.nodeById.get(id);
    return n?.type === 'device'
      ? `d:${id}`
      : n?.type === 'group'
        ? `g:${n.group!.key}`
        : n?.type === 'zone'
          ? `z:${n.zoneId}`
          : n?.type === 'cluster'
            ? `k:${n.clusterKey}`
            : `x:${id}`;
  };
  const link = 'rounded text-left underline decoration-border-strong underline-offset-2 hover:decoration-fg';
  const l = edge.link;
  const many = edge.links;
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <PanelHeader
        eyebrow={
          l
            ? 'Physical link'
            : many
              ? `${edgeLinkCount(edge).toLocaleString()} physical link${edgeLinkCount(edge) === 1 ? '' : 's'}`
              : `${edgeConversationCount(edge).toLocaleString()} conversations`
        }
        title={
          <span className="flex flex-wrap items-center gap-x-2">
            <button type="button" className={link} onClick={() => open(nodeSel(edge.source))}>
              {nodeName(a, edge.source)}
            </button>
            <span
              className="text-muted"
              aria-label={l || many ? 'connected to' : edge.bidirectional ? 'both ways with' : 'to'}
            >
              {l || many ? '—' : edge.bidirectional ? '↔' : '→'}
            </span>
            <button type="button" className={link} onClick={() => open(nodeSel(edge.target))}>
              {nodeName(b, edge.target)}
            </button>
          </span>
        }
        badges={
          <>
            <ClassBadge cls={edge.cls} />
            {!l && !many && (
              <span className="text-xs text-muted">
                {flags.sightingsOnly
                  ? 'agent sightings, no byte count'
                  : `${volumeText(edge.bytes, flags.sampled)} in this window`}
                {protos.length ? ` · ${protos.join(', ')}` : ''}
              </span>
            )}
            {flags.writes && <WritesBadge />}
            {flags.tools.length > 0 && <Badge tone="third_party">tool {flags.tools.join(', ')}</Badge>}
            {flags.accounts.length > 0 && <Badge>account {flags.accounts.join(', ')}</Badge>}
          </>
        }
      />
      <div className="min-h-0 flex-1 overflow-auto p-4">
        {l ? (
          <dl>
            <KV label={`Port on ${a?.label ?? 'A'}`}>
              <Mono>{l.aInterface || 'unknown'}</Mono>
            </KV>
            <KV label={`Port on ${b?.label ?? 'B'}`}>
              <Mono>{l.bInterface || 'unknown'}</Mono>
            </KV>
            <KV label="Evidence">
              {linkKindLabel(l.kind)}
              {l.kind === 5 && <span className="ml-1.5 text-muted">deduced, never observed directly</span>}
            </KV>
            <KV label="VLAN">{l.vlan || '—'}</KV>
            <KV label="Last seen">
              <Time ms={tsToMs(l.lastSeen)} />
            </KV>
            <KV label="Endpoints">
              {[a, b].map((n) => (n?.device ? deviceKindLabel(n.device.kind) : '?')).join(' ↔ ')}
            </KV>
          </dl>
        ) : many && many.length === 0 ? (
          <SummaryHint edge={edge} model={model} map={map}>
            {edgeLinkCount(edge).toLocaleString()} cables join these two zones (counted by the server). Expand
            a zone to see each link with its ports.
          </SummaryHint>
        ) : many ? (
          <SimpleTable label="Physical links" head={['Device', 'Port', 'Device', 'Port', 'Evidence']}>
            {many.slice(0, MAX_ROWS).map((x) => (
              <tr key={x.id}>
                <td className="font-medium">{names.get(x.aDeviceId) ?? x.aDeviceId}</td>
                <td>
                  <Mono>{x.aInterface || '—'}</Mono>
                </td>
                <td className="font-medium">{names.get(x.bDeviceId) ?? x.bDeviceId}</td>
                <td>
                  <Mono>{x.bInterface || '—'}</Mono>
                </td>
                <td>{linkKindLabel(x.kind)}</td>
              </tr>
            ))}
          </SimpleTable>
        ) : edge.summaries ? (
          <SummaryRows edge={edge} model={model} map={map} />
        ) : (
          <>
            <p className="mb-2 text-sm text-muted">
              {edge.aggregated ? 'This edge stands for every conversation between the two regions. ' : ''}
              Select a conversation for its timeline, processes and domains.
              {sorted.length > MAX_ROWS
                ? ` Showing the ${MAX_ROWS} largest of ${sorted.length.toLocaleString()}.`
                : ''}
            </p>
            <ConversationRows
              convs={sorted.slice(0, MAX_ROWS)}
              names={names}
              open={open}
              pair={edge.aggregated ? endName : undefined}
            />
          </>
        )}
      </div>
    </div>
  );
}

/**
 * A collapsed zone group (graph/zoneGroups.ts): its zones with their device counts, a way to
 * open the group or one of its zones, and the group's devices as a table.
 */
function ZoneGroupPanel({
  node,
  onToggle,
  onOpenZone,
}: {
  node: GNode;
  onToggle?: () => void;
  onOpenZone?: (zoneId: string) => void;
}) {
  const g = node.zoneGroup!;
  const global = useGlobalSearch();
  const zones = [...g.zones].sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true }));
  const counts = new Map<number, number>(node.kindCounts ?? []);
  const kinds = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <PanelHeader
        eyebrow="Zone group (collapsed)"
        title={node.label}
        badges={
          <>
            <ZoneBadge zone={node.zone} />
            <span className="text-xs text-muted">
              {zones.length} zones · {nodeCount(node).toLocaleString()} devices · {node.degree} edges to other
              regions · {formatBytes(node.bytes)}
            </span>
          </>
        }
        actions={
          onToggle ? (
            <Button size="sm" variant="primary" onClick={onToggle}>
              <ChevronsUpDown size={14} aria-hidden /> Show the zones
            </Button>
          ) : undefined
        }
      />
      <div className="min-h-0 flex-1 overflow-auto p-4">
        <p className="text-sm text-muted">{g.title}. Edges to these zones are summed on the map.</p>
        {kinds.length > 0 && (
          <>
            <SectionTitle count={kinds.length}>Device kinds</SectionTitle>
            <ul className="flex flex-wrap gap-1">
              {kinds.map(([k, c]) => (
                <li key={k}>
                  <Badge>
                    {deviceKindLabel(k)} <b className="tabular-nums">{c}</b>
                  </Badge>
                </li>
              ))}
            </ul>
          </>
        )}
        <SectionTitle count={zones.length}>Zones</SectionTitle>
        <SimpleTable label={`Zones in ${node.label}`} head={['Zone', 'Devices', '']}>
          {zones.map((z) => (
            <tr key={z.id}>
              <td className="font-medium">{z.name}</td>
              <td className="tabular-nums">{z.deviceCount.toLocaleString()}</td>
              <td className="text-right">
                {onOpenZone && (
                  <Button size="sm" variant="ghost" onClick={() => onOpenZone(z.id)}>
                    Show devices<span className="sr-only"> of {z.name}</span>
                  </Button>
                )}
              </td>
            </tr>
          ))}
        </SimpleTable>
        {g.filter && (
          <Link
            to={{
              pathname: '/devices',
              search: `${global ? `${global}&` : '?'}q=${encodeURIComponent(g.filter)}`,
            }}
            className="mt-3 inline-flex h-7 items-center gap-1.5 rounded-md border border-border px-2 text-sm font-medium hover:bg-surface-3"
          >
            <Table2 size={14} aria-hidden /> Devices of these zones
          </Link>
        )}
      </div>
    </div>
  );
}

/** A collapsed zone or a cluster: what is folded into it, and a way to unfold it. */
function AggregatePanel({
  node,
  zone,
  open,
  onExpand,
}: {
  node: GNode;
  zone?: Zone;
  open: (s: string) => void;
  onExpand?: (() => void) | false;
}) {
  const members = node.members ?? [];
  const counts = new Map<number, number>();
  if (node.kindCounts) for (const [k, c] of node.kindCounts) counts.set(k, c);
  else for (const d of members) counts.set(d.kind, (counts.get(d.kind) ?? 0) + 1);
  const kinds = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  const shown = [...members]
    .sort((a, b) => a.displayName.localeCompare(b.displayName, 'en', { numeric: true }))
    .slice(0, 300);
  const isZone = node.type === 'zone';
  const total = nodeCount(node);
  const global = useGlobalSearch();
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <PanelHeader
        eyebrow={isZone ? 'Zone (collapsed)' : 'Cluster'}
        title={
          isZone
            ? node.label
            : node.clusterKey === UNZONED_KEY
              ? `${total.toLocaleString()} without a zone (unplaced, pending review)`
              : `${total.toLocaleString()} × ${deviceKindLabel(node.kind ?? 0)}`
        }
        badges={
          <>
            <ZoneBadge zone={zone} />
            <span className="text-xs text-muted">
              {total.toLocaleString()} devices · {node.degree} edges to other regions ·{' '}
              {formatBytes(node.bytes)}
            </span>
          </>
        }
        actions={
          onExpand ? (
            <Button size="sm" variant="primary" onClick={onExpand}>
              <ChevronsUpDown size={14} aria-hidden /> Show the devices
            </Button>
          ) : undefined
        }
      />
      <div className="min-h-0 flex-1 overflow-auto p-4">
        {isZone && zone && (
          <dl>
            <KV label="Address ranges">
              <Mono>{zone.cidrs.join(', ') || '—'}</Mono>
            </KV>
            <KV label="Active scanning">
              {zone.passiveOnly
                ? 'Never (passive-only zone)'
                : zone.policy?.allowedCidrs.length
                  ? 'Opted in for some subnets'
                  : 'Not opted in'}
            </KV>
            <KV label="Inside the zone">
              {(node.innerConversations ?? 0).toLocaleString()} conversations between its own devices
            </KV>
          </dl>
        )}
        {total > members.length ? (
          <>
            {kinds.length > 0 && (
              <>
                <SectionTitle count={kinds.length}>Device kinds</SectionTitle>
                <ul className="flex flex-wrap gap-1">
                  {kinds.map(([k, c]) => (
                    <li key={k}>
                      <Badge>
                        {deviceKindLabel(k)} <b className="tabular-nums">{c}</b>
                      </Badge>
                    </li>
                  ))}
                </ul>
              </>
            )}
            <SectionTitle count={total}>Devices</SectionTitle>
            <p className="text-sm text-muted">
              The overview counts this zone&apos;s devices without loading them
              {members.length
                ? ` (${members.length.toLocaleString()} already loaded through other detail)`
                : ''}
              . Show the devices to draw them, or list them in the Devices table.
            </p>
            {(zone || node.clusterKey === UNZONED_KEY) && (
              <Link
                to={{
                  pathname: '/devices',
                  search: `${global ? `${global}&` : '?'}q=${encodeURIComponent(zone ? formatTerm('zone', [zone.name]) : 'zone:none')}`,
                }}
                className="mt-2 inline-flex h-7 items-center gap-1.5 rounded-md border border-border px-2 text-sm font-medium hover:bg-surface-3"
              >
                <Table2 size={14} aria-hidden /> {zone ? `Devices of ${zone.name}` : 'Devices without a zone'}
              </Link>
            )}
          </>
        ) : (
          <>
            <SectionTitle count={kinds.length}>Device kinds</SectionTitle>
            <ul className="flex flex-wrap gap-1">
              {kinds.map(([k, c]) => (
                <li key={k}>
                  <Badge>
                    {deviceKindLabel(k)} <b className="tabular-nums">{c}</b>
                  </Badge>
                </li>
              ))}
            </ul>
            <SectionTitle count={members.length}>Devices</SectionTitle>
            <SimpleTable label="Devices in this group" head={['Name', 'Kind', 'Address']}>
              {shown.map((d) => (
                <tr
                  key={d.id}
                  className="cursor-pointer hover:bg-surface-2"
                  onClick={() => open(`d:${d.id}`)}
                >
                  <td>
                    <button
                      type="button"
                      className="rounded text-left font-medium underline decoration-border-strong underline-offset-2"
                    >
                      {d.displayName || d.primaryIp || d.id}
                    </button>
                  </td>
                  <td>{deviceKindLabel(d.kind)}</td>
                  <td>
                    <Mono>{d.primaryIp || '—'}</Mono>
                  </td>
                </tr>
              ))}
            </SimpleTable>
            {members.length > shown.length && (
              <p className="mt-1 text-xs text-muted">
                First {shown.length} of {members.length.toLocaleString()}. Use the Devices table for the full
                list.
              </p>
            )}
          </>
        )}
      </div>
    </div>
  );
}

/** Buttons to expand the collapsed zones at either end of an overview edge. */
function ExpandEnds({ edge, model, map }: { edge: GEdge; model: GraphModel; map?: MapActions }) {
  const ends = [edge.source, edge.target]
    .map((id) => model.nodeById.get(id))
    .filter((n): n is GNode => n?.type === 'zone' && !!n.zoneId);
  if (!map?.toggleZone || !ends.length) return null;
  return (
    <div className="mt-2 flex flex-wrap gap-2">
      {ends.map((n) => (
        <Button key={n.id} size="sm" onClick={() => map.toggleZone!(n.zoneId!)}>
          <ChevronsUpDown size={14} aria-hidden /> Expand {n.label}
        </Button>
      ))}
    </div>
  );
}

function SummaryHint({
  edge,
  model,
  map,
  children,
}: {
  edge: GEdge;
  model: GraphModel;
  map?: MapActions;
  children: ReactNode;
}) {
  return (
    <div>
      <p className="text-sm text-muted">{children}</p>
      <ExpandEnds edge={edge} model={model} map={map} />
    </div>
  );
}

/** An overview edge: the server's grouped rows, since its conversations are not loaded. */
function SummaryRows({ edge, model, map }: { edge: GEdge; model: GraphModel; map?: MapActions }) {
  const zoneName = (id: string) => model.zones.find((z) => z.id === id)?.name ?? id;
  const rows = [...(edge.summaries ?? [])].sort(
    (x, y) => toNumber(y.bytesOut) + toNumber(y.bytesIn) - toNumber(x.bytesOut) - toNumber(x.bytesIn),
  );
  return (
    <div>
      <p className="mb-2 text-sm text-muted">
        Totals grouped by the server for the overview. Expand a zone to see the devices and each conversation,
        with decoded and guessed protocols told apart.
      </p>
      <SimpleTable
        label="Overview rows"
        head={['From → to', 'Conversations', 'Devices', 'Peers', 'Volume', 'Top protocols']}
      >
        {rows.map((r, i) => {
          const dst = r.dstZoneId
            ? zoneName(r.dstZoneId)
            : [r.dstAsOrg || 'Unknown network', r.dstCountry].filter(Boolean).join(' · ');
          const src = zoneName(r.srcZoneId);
          return (
            <tr key={i}>
              <td className="font-medium">{r.inbound ? `${dst} → ${src}` : `${src} → ${dst}`}</td>
              <td className="tabular-nums">{r.conversations.toLocaleString()}</td>
              <td className="tabular-nums">{r.srcDevices.toLocaleString()}</td>
              <td className="tabular-nums">{r.dstEndpoints.toLocaleString()}</td>
              <td className="whitespace-nowrap tabular-nums">
                {volumeText(toNumber(r.bytesOut) + toNumber(r.bytesIn), r.sampled)}
              </td>
              <td>
                <Mono>{summaryProtocols([r]).join(', ') || '—'}</Mono>
                {r.writesObserved && <WritesBadge />}
              </td>
            </tr>
          );
        })}
      </SimpleTable>
      <ExpandEnds edge={edge} model={model} map={map} />
    </div>
  );
}
