/**
 * Device inspector: used in the slide-over and as a full page (/devices/:id).
 *
 * Built around the questions an operator asks first:
 *   1. What is this? (header: kind, zone and Purdue level, vendor, identity, last seen)
 *   2. Who reaches it, and over which third-party path? (access callout)
 *   3. What does it depend on, and what talks to it? (dependencies, grouped by zone, flagged
 *      with the flow-matrix rules)
 *   4. What breaks if it fails? (impact / blast radius)
 * Everything else (characteristics, identifiers, software, processes, evidence) is kept in
 * collapsible sections below. Open sections live in the URL (`tab=a,b`).
 */
import {
  Factory,
  GitMerge,
  Undo2,
  ArrowDownLeft,
  ArrowUpRight,
  ChevronDown,
  ChevronRight,
} from 'lucide-react';
import { Code } from '@connectrpc/connect';
import type { ReactNode } from 'react';
import { useEffect, useMemo, useState } from 'react';

import { deviceKindLabel, linkKindLabel, sourceLabel, transportLabel } from '@/api/labels';
import {
  isCode,
  useAllConversations,
  useDevice,
  useGraph,
  useIdentityMutations,
  useMe,
  useZones,
} from '@/api/queries';
import {
  ClassBadge,
  Confidence,
  KV,
  ProtoLabel,
  SEEN_FROM_OUTSIDE_HINT,
  SectionTitle,
  SimpleTable,
  SourceBadges,
  Time,
  ConversationVolume,
} from '@/components/bits';
import { accessChainsTo } from '@/components/device/access';
import { AccessCallout } from '@/components/device/AccessCallout';
import type { Peer } from '@/components/device/dependencies';
import { buildDependencies } from '@/components/device/dependencies';
import { DependencySection } from '@/components/device/DependencySection';
import { DetailSection } from '@/components/device/DetailSection';
import { DeviceHeader } from '@/components/device/DeviceHeader';
import {
  cablingImpact,
  compareCritical,
  dependents,
  isGateway,
  isInfrastructure,
} from '@/components/device/impact';
import { EndpointImpact, InfraImpact } from '@/components/device/ImpactSection';
import { IdentifiersTab } from '@/components/IdentifiersTab';
import { ProcessView, SoftwareView } from '@/components/ProcessView';
import {
  Badge,
  Button,
  Dialog,
  EmptyState,
  ErrorState,
  errorMessage,
  Field,
  InlineError,
  Input,
  LoadingState,
  Mono,
  Spinner,
} from '@/components/ui';
import { toastUndone, undoDescription } from '@/components/device/mergeUndo';
import type {
  Conversation,
  Device,
  DeviceSummary,
  ExternalEndpoint,
  Fact,
  MergeRecord,
} from '@/gen/scanit/v1/query_pb';
import { conversationClass, conversationDirection } from '@/graph/model';
import type { EdgeClass } from '@/graph/palette';
import { cn } from '@/lib/cn';
import { formatTerm } from '@/lib/filter/tokenize';
import { formatDateTime, toNumber, tsToMs } from '@/lib/format';
import { isRedacted } from '@/lib/privacy';
import { buildAccessPaths } from '@/lib/remoteAccess';
import type { ParamPatch } from '@/lib/url';
import { parseList, useTimeWindow, useUrlState } from '@/lib/url';

const WELL_KNOWN = [
  'vendor',
  'model',
  'os_family',
  'os_version',
  'firmware',
  'device_kind',
  'description',
  'location',
  'contact',
];
const FACT_LABEL: Record<string, string> = {
  vendor: 'Vendor',
  model: 'Model',
  os_family: 'OS family',
  os_version: 'OS version',
  firmware: 'Firmware',
  device_kind: 'Device kind',
  description: 'Description',
  location: 'Location',
  contact: 'Contact',
};

/** Everything one device takes part in. */
export function deviceFilter(d: Pick<DeviceSummary, 'id'>): string {
  return formatTerm('device', [d.id]);
}

export interface DevicePanelActions {
  onShowOnMap?: () => void;
  onFocus?: () => void;
  onPathFrom?: () => void;
  onOpenConversation: (id: string) => void;
  onOpenDevice: (id: string) => void;
  onOpenExternal?: (id: string) => void;
  /** On the map: apply map parameters (focus, dir, hops, lens, sel) to the current view. */
  onMap?: (p: ParamPatch) => void;
  /** The server answered with another device (the requested id was merged into it). */
  onResolvedId?: (id: string) => void;
  /** The way back shown when the device no longer exists (close the panel, back to the list). */
  back?: ReactNode;
}

/** Collapsible detail sections, in display order. `tab` values of the former tabs still open them. */
const SECTIONS = [
  'characteristics',
  'identifiers',
  'interfaces',
  'services',
  'software',
  'processes',
  'connections',
] as const;
type SectionId = (typeof SECTIONS)[number];
const LEGACY: Record<string, SectionId> = { overview: 'characteristics' };

export function openSections(raw: string | null): SectionId[] {
  return parseList(raw)
    .map((t) => LEGACY[t] ?? t)
    .filter((t): t is SectionId => (SECTIONS as readonly string[]).includes(t));
}

const CONNECTION_LIMIT = 5000;
const PHYSICAL_ONLY = ['p'] as const;

export function DevicePanel({
  deviceId,
  actions,
  page,
}: {
  deviceId: string;
  actions: DevicePanelActions;
  page?: boolean;
}) {
  const me = useMe();
  const device = useDevice(deviceId);
  const d = device.data;
  const zones = useZones(d?.summary?.siteId);
  const zone = zones.data?.find((z) => z.id === d?.summary?.zoneId);

  // GetDevice on a merged id returns the survivor: follow it so the URL stays canonical.
  const resolvedId = d?.summary?.id;
  const { onResolvedId } = actions;
  useEffect(() => {
    if (resolvedId && resolvedId !== deviceId) onResolvedId?.(resolvedId);
  }, [resolvedId, deviceId, onResolvedId]);

  const facts = useMemo(() => bestFacts(d?.facts ?? []), [d?.facts]);

  // isPending, not isLoading: a first fetch cancelled by a remount leaves the query pending and
  // idle, which must not read as "Device not found".
  if (device.isPending) return <LoadingState label="Loading device…" />;
  // A merged id answers with the survivor, so NotFound means it was purged or deleted: no retry.
  if ((device.isError && isCode(device.error, Code.NotFound)) || (device.isSuccess && !d?.summary))
    return (
      <EmptyState title="This device no longer exists">
        <p>It was merged or deleted.</p>
        {actions.back && <div className="mt-3">{actions.back}</div>}
      </EmptyState>
    );
  if (device.isError)
    return (
      <ErrorState
        error={device.error}
        title="Could not load this device"
        onRetry={() => void device.refetch()}
      />
    );
  if (!d?.summary) return null;
  const s = d.summary;
  const canReview = me.data?.role === 'operator' || me.data?.role === 'admin';

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <DeviceHeader
        s={s}
        zone={zone}
        canReview={canReview}
        kindConfidence={facts.get('device_kind')?.confidence}
        firmware={facts.get('firmware')?.value}
        page={page}
        actions={actions}
      />
      <div className="min-h-0 flex-1 overflow-auto">
        <div
          className={cn(
            page
              ? 'grid gap-6 p-5 xl:grid-cols-[minmax(0,1fr)_26rem] xl:items-start'
              : 'flex flex-col gap-5 p-4',
          )}
        >
          <div className="flex min-w-0 flex-col gap-5">
            {s.seenFromOutside && (
              <p className="flex items-start gap-2 rounded-md border border-dashed border-border-strong px-2.5 py-2 text-sm">
                <span aria-hidden className="text-muted">
                  ◌
                </span>
                <span>
                  <b className="font-semibold">Seen from outside.</b> {SEEN_FROM_OUTSIDE_HINT}
                </span>
              </p>
            )}
            <Relations summary={s} actions={actions} page={page} />
          </div>
          <div className={cn('min-w-0', page && 'xl:sticky xl:top-0')}>
            <h3 className="mb-1 text-2xs font-semibold tracking-wide text-muted uppercase">
              Details and evidence
            </h3>
            <Details device={d} actions={actions} facts={facts} />
          </div>
        </div>
      </div>
    </div>
  );
}

/** Best value per characteristic key (highest confidence, then newest). */
function bestFacts(facts: readonly Fact[]): Map<string, Fact> {
  const m = new Map<string, Fact>();
  for (const f of facts) {
    const cur = m.get(f.key);
    if (
      !cur ||
      f.confidence > cur.confidence ||
      (f.confidence === cur.confidence && (tsToMs(f.observedAt) ?? 0) > (tsToMs(cur.observedAt) ?? 0))
    )
      m.set(f.key, f);
  }
  return m;
}

// ---------------------------------------------------------------------------- relations

function Relations({
  summary: s,
  actions,
  page,
}: {
  summary: DeviceSummary;
  actions: DevicePanelActions;
  page?: boolean;
}) {
  const window = useTimeWindow();
  const filter = deviceFilter(s);
  const zones = useZones(s.siteId);
  const flows = useAllConversations({
    siteId: s.siteId,
    filter,
    window,
    orderBy: 'bytes desc',
    limit: CONNECTION_LIMIT,
  });
  const own = flows.isPlaceholderData ? undefined : flows.data;
  const hasThirdParty = !!own?.conversations.some((c) => c.flowClass === 3);
  // The site's third-party conversations rebuild the vendor paths (same query as Remote access).
  const third = useAllConversations({
    siteId: s.siteId,
    filter: 'class:third_party',
    window,
    orderBy: 'last_seen desc',
    limit: CONNECTION_LIMIT,
    enabled: hasThirdParty,
  });
  const infra = isInfrastructure(s.kind);
  // Cabling: the whole site's for infrastructure (blast radius), the device's own otherwise.
  const siteCabling = useGraph({
    siteId: s.siteId,
    filter: '',
    layers: PHYSICAL_ONLY,
    window,
    enabled: infra,
  });
  const ownCabling = useGraph({ siteId: s.siteId, filter, layers: PHYSICAL_ONLY, window, enabled: !infra });

  const zoneMap = useMemo(() => new Map((zones.data ?? []).map((z) => [z.id, z])), [zones.data]);
  const deps = useMemo(
    () =>
      own
        ? buildDependencies({
            self: s,
            conversations: own.conversations,
            devices: own.devices,
            externals: own.externals,
            zones: zones.data ?? [],
          })
        : undefined,
    [own, s, zones.data],
  );
  const chains = useMemo(() => {
    const t = third.data;
    if (!hasThirdParty || !t || third.isPlaceholderData) return [];
    return accessChainsTo(buildAccessPaths(t.conversations, t.devices, t.externals, zoneMap), s.id);
  }, [hasThirdParty, third.data, third.isPlaceholderData, zoneMap, s.id]);

  const names = useMemo(() => {
    const m = new Map<string, DeviceSummary>();
    for (const src of [own?.devices, third.data?.devices]) for (const [k, v] of src ?? []) m.set(k, v);
    for (const v of siteCabling.data?.devices ?? []) m.set(v.id, v);
    for (const v of ownCabling.data?.devices ?? []) m.set(v.id, v);
    return m;
  }, [own, third.data, siteCabling.data, ownCabling.data]);

  const impact = useMemo(() => {
    const g = siteCabling.data;
    if (!infra || !g || siteCabling.isPlaceholderData) return undefined;
    const kind = new Map(g.devices.map((x) => [x.id, x.kind]));
    return cablingImpact(
      g.links.map((l) => ({ a: l.aDeviceId, b: l.bDeviceId })),
      s.id,
      (id) => isGateway(kind.get(id)),
    );
  }, [infra, siteCabling.data, siteCabling.isPlaceholderData, s.id]);
  const uplinks = useMemo(() => {
    const g = ownCabling.data;
    if (infra || !g || ownCabling.isPlaceholderData) return [];
    const ids = new Set(
      g.links
        .filter((l) => l.aDeviceId === s.id || l.bDeviceId === s.id)
        .map((l) => (l.aDeviceId === s.id ? l.bDeviceId : l.aDeviceId)),
    );
    return [...ids].map((id) => g.devices.find((x) => x.id === id)).filter((x) => x !== undefined);
  }, [infra, ownCabling.data, ownCabling.isPlaceholderData, s.id]);

  const name = s.displayName || s.primaryIp || s.id;
  const openPeer = (p: Peer) =>
    p.type === 'device' ? actions.onOpenDevice(p.id) : actions.onOpenExternal?.(p.id);
  const label = (id: string) => {
    const x = names.get(id);
    return x?.displayName || x?.primaryIp || id;
  };

  const depsEl = (
    <section aria-labelledby="dev-deps">
      <h3 id="dev-deps" className="mb-2 flex items-baseline gap-2">
        <span className="text-base font-semibold">Dependencies</span>
        <span className="text-xs text-muted">
          {own
            ? `${own.conversations.length.toLocaleString()} conversation${own.conversations.length === 1 ? '' : 's'} in this time window`
            : ''}
        </span>
      </h3>
      {flows.isError ? (
        <ErrorState
          error={flows.error}
          title="Could not load dependencies"
          onRetry={() => void flows.refetch()}
        />
      ) : !deps ? (
        <LoadingState label="Loading dependencies…" className="py-6" />
      ) : (
        <DependencySection
          deps={deps}
          deviceId={s.id}
          onOpenPeer={openPeer}
          onMap={actions.onMap}
          wide={page}
        />
      )}
      {own?.capped && (
        <p className="mt-2 text-xs text-warn">
          Built from the {CONNECTION_LIMIT.toLocaleString()} largest of {own.total.toLocaleString()}{' '}
          conversations.
        </p>
      )}
    </section>
  );
  const impactEl = (
    <section aria-labelledby="dev-impact">
      <h3 id="dev-impact" className="mb-2 flex items-baseline gap-2">
        <span className="text-base font-semibold">Impact if it fails</span>
        <span className="text-xs text-muted">{infra ? 'cabling' : 'consumers'}</span>
      </h3>
      {infra ? (
        siteCabling.isError ? (
          <ErrorState
            error={siteCabling.error}
            title="Could not load the site cabling"
            onRetry={() => void siteCabling.refetch()}
          />
        ) : (
          <InfraImpact
            deviceId={s.id}
            name={name}
            zones={zoneMap}
            loading={!impact}
            truncated={!!siteCabling.data?.truncated}
            cutOff={(impact?.cutOff ?? [])
              .map((id) => names.get(id))
              .filter((x) => x !== undefined)
              .sort(compareCritical)}
            neighbours={impact?.neighbours.length ?? 0}
            onOpenDevice={actions.onOpenDevice}
            onMap={actions.onMap}
          />
        )
      ) : !deps ? (
        <LoadingState label="Loading…" className="py-4" />
      ) : (
        <EndpointImpact
          deviceId={s.id}
          name={name}
          zones={zoneMap}
          dependents={dependents(deps)}
          uplinks={uplinks}
          onOpenPeer={openPeer}
          onOpenDevice={actions.onOpenDevice}
          onMap={actions.onMap}
        />
      )}
    </section>
  );
  return (
    <>
      {chains.length > 0 && (
        <AccessCallout chains={chains} name={label} onOpenDevice={actions.onOpenDevice} />
      )}
      {/* Infrastructure carries other devices' traffic: what it would cut off comes first. */}
      {infra ? impactEl : depsEl}
      {infra ? depsEl : impactEl}
    </>
  );
}

// ---------------------------------------------------------------------------- details

function Details({
  device: d,
  actions,
  facts,
}: {
  device: Device;
  actions: DevicePanelActions;
  facts: Map<string, Fact>;
}) {
  const { params, patch } = useUrlState();
  const open = openSections(params.get('tab'));
  // Sections opened by the link the panel was opened with scroll into view once.
  const [initial] = useState(() => open[0]);
  const toggle = (id: SectionId) => {
    const next = open.includes(id) ? open.filter((x) => x !== id) : [...open, id];
    patch({ tab: next.join(',') || null }, { replace: true });
  };
  const s = d.summary!;
  const processesHidden = isRedacted(d.redacted, 'processes');
  const up = d.interfaces.filter((i) => i.up).length;
  const strong = d.identifiers.length;
  const section = (id: SectionId) => ({
    open: open.includes(id),
    onToggle: () => toggle(id),
    scrollOnMount: initial === id,
  });
  const charKeys = facts.size;
  return (
    <div className="rounded-md border border-border bg-surface px-2">
      <DetailSection
        title="Characteristics"
        count={charKeys}
        summary={[
          s.os,
          `${s.sources.length} source${s.sources.length === 1 ? '' : 's'}`,
          d.mergeHistory.length && `${d.mergeHistory.length} merge${d.mergeHistory.length === 1 ? '' : 's'}`,
        ]
          .filter(Boolean)
          .join(' · ')}
        {...section('characteristics')}
      >
        <Characteristics device={d} actions={actions} />
      </DetailSection>
      <DetailSection
        title="Identifiers"
        count={strong}
        summary={[s.primaryMac && 'MAC', s.primaryIp && 'IP'].filter(Boolean).join(', ') || undefined}
        {...section('identifiers')}
      >
        <IdentifiersTab device={d} onOpenDevice={actions.onOpenDevice} />
      </DetailSection>
      <DetailSection
        title="Interfaces"
        count={d.interfaces.length}
        summary={d.interfaces.length ? `${up} up` : 'none reported'}
        {...section('interfaces')}
      >
        <Interfaces device={d} />
      </DetailSection>
      <DetailSection
        title="Services"
        count={d.services.length}
        summary={
          d.services.length
            ? d.services
                .slice(0, 4)
                .map((v) => v.name || `${transportLabel(v.transport)}/${v.port}`)
                .join(', ')
            : 'none seen'
        }
        {...section('services')}
      >
        <Services device={d} />
      </DetailSection>
      <DetailSection
        title="Software"
        count={d.software.length}
        summary={d.software.length ? undefined : 'no inventory'}
        {...section('software')}
      >
        <SoftwareView device={d} />
      </DetailSection>
      <DetailSection
        title="Processes and connections"
        count={processesHidden ? undefined : d.processes.length}
        summary={processesHidden ? 'hidden for your role' : d.processes.length ? undefined : 'no agent data'}
        {...section('processes')}
      >
        <ProcessView
          device={d}
          onOpenConversation={actions.onOpenConversation}
          onOpenDevice={actions.onOpenDevice}
        />
      </DetailSection>
      <DetailSection
        title="All connections"
        summary="cabling and every conversation"
        {...section('connections')}
      >
        <Connections summary={s} actions={actions} />
      </DetailSection>
    </div>
  );
}

function Interfaces({ device: d }: { device: Device }) {
  if (d.interfaces.length === 0)
    return <EmptyState title="No interfaces reported">Interfaces come from SNMP, agents or LLDP.</EmptyState>;
  return (
    <SimpleTable label="Interfaces" head={['Name', 'State', 'MAC', 'Addresses', 'VLAN', 'Description']}>
      {d.interfaces.map((i, k) => (
        <tr key={k}>
          <td className="font-medium">{i.name || '—'}</td>
          <td>{i.up ? <Badge tone="ok">up</Badge> : <Badge>down</Badge>}</td>
          <td>
            <Mono>{i.mac || '—'}</Mono>
          </td>
          <td>
            <Mono>{i.ips.join(', ') || '—'}</Mono>
          </td>
          <td className="tabular-nums">{i.vlan || '—'}</td>
          <td>{i.description || '—'}</td>
        </tr>
      ))}
    </SimpleTable>
  );
}

function Services({ device: d }: { device: Device }) {
  if (d.services.length === 0) return <EmptyState title="No listening services seen" />;
  return (
    <SimpleTable label="Services" head={['Port', 'Service', 'Product', 'Address', 'Source', 'Last seen']}>
      {d.services.map((v, k) => (
        <tr key={k}>
          <td>
            <Mono>
              {transportLabel(v.transport)}/{v.port}
            </Mono>
          </td>
          <td className="font-medium">{v.name || '—'}</td>
          <td>{[v.product, v.version].filter(Boolean).join(' ') || '—'}</td>
          <td>
            <Mono>{v.ip || '—'}</Mono>
          </td>
          <td>{sourceLabel(v.source)}</td>
          <td>
            <Time ms={tsToMs(v.lastSeen)} />
          </td>
        </tr>
      ))}
    </SimpleTable>
  );
}

/** Prefixes of industrial identity keys (`proto.field`), with how to name the protocol. */
const INDUSTRIAL: Record<string, string> = {
  ot: '',
  s7: 'S7',
  s7comm: 'S7',
  enip: 'EtherNet/IP',
  cip: 'CIP',
  modbus: 'Modbus',
  dnp3: 'DNP3',
  opcua: 'OPC UA',
  profinet: 'PROFINET',
  bacnet: 'BACnet',
  iec104: 'IEC 104',
  iec61850: 'IEC 61850',
  mms: 'MMS',
  goose: 'GOOSE',
};

const humanize = (field: string) => {
  const s = field.replace(/[_.]+/g, ' ').trim();
  return s ? s[0]!.toUpperCase() + s.slice(1) : field;
};

/** "s7.module" -> { section: "Industrial", label: "S7 module" }; "snmp.sys_object_id" -> "SNMP". */
export function factPlacement(key: string): { section: string; label: string } {
  const dot = key.indexOf('.');
  if (dot <= 0) return { section: '', label: FACT_LABEL[key] ?? key };
  const prefix = key.slice(0, dot).toLowerCase();
  const field = key.slice(dot + 1);
  if (prefix in INDUSTRIAL) {
    const proto = INDUSTRIAL[prefix]!;
    return {
      section: 'Industrial',
      label: proto ? `${proto} ${humanize(field).toLowerCase()}` : humanize(field),
    };
  }
  return { section: prefix.toUpperCase(), label: humanize(field) };
}

function Characteristics({ device, actions }: { device: Device; actions: DevicePanelActions }) {
  const s = device.summary!;
  const sections = useMemo(() => {
    const m = new Map<string, Fact[]>();
    for (const f of device.facts) (m.get(f.key) ?? m.set(f.key, []).get(f.key)!).push(f);
    for (const list of m.values())
      list.sort(
        (a, b) => b.confidence - a.confidence || (tsToMs(b.observedAt) ?? 0) - (tsToMs(a.observedAt) ?? 0),
      );
    const bySection = new Map<string, Array<{ key: string; label: string; facts: Fact[] }>>();
    for (const [key, facts] of m) {
      const { section, label } = factPlacement(key);
      (bySection.get(section) ?? bySection.set(section, []).get(section)!).push({ key, label, facts });
    }
    for (const list of bySection.values())
      list.sort((a, b) => {
        const ia = WELL_KNOWN.indexOf(a.key);
        const ib = WELL_KNOWN.indexOf(b.key);
        return (
          (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) ||
          (a.key === 'ot.protocols' ? -1 : b.key === 'ot.protocols' ? 1 : 0) ||
          a.key.localeCompare(b.key)
        );
      });
    // Characteristics first, then Industrial, then the other namespaces alphabetically.
    const order = (k: string) => (k === '' ? 0 : k === 'Industrial' ? 1 : 2);
    return [...bySection.entries()].sort((a, b) => order(a[0]) - order(b[0]) || a[0].localeCompare(b[0]));
  }, [device.facts]);

  return (
    <div>
      <SectionTitle>Summary</SectionTitle>
      <dl>
        <KV label="Primary address">
          <Mono>{s.primaryIp || '—'}</Mono>
        </KV>
        <KV label="Primary MAC">
          <Mono>{s.primaryMac || '—'}</Mono>
        </KV>
        <KV label="Operating system">{s.os || '—'}</KV>
        <KV label="Seen by">
          <SourceBadges sources={s.sources} />
        </KV>
        <KV label="First seen">{formatDateTime(tsToMs(s.firstSeen))}</KV>
        <KV label="Last seen">{formatDateTime(tsToMs(s.lastSeen))}</KV>
      </dl>
      {sections.length === 0 && (
        <>
          <SectionTitle count={0}>Characteristics</SectionTitle>
          <p className="text-sm text-muted">No characteristics observed yet.</p>
        </>
      )}
      {sections.map(([section, rows]) => (
        <section key={section || 'main'} aria-label={section || 'Characteristics'}>
          <SectionTitle count={rows.length}>
            {section === 'Industrial' && <Factory size={12} aria-hidden />}
            {section || 'Characteristics'}
          </SectionTitle>
          <ul className="divide-y divide-border rounded-md border border-border">
            {rows.map((g) => (
              <FactRow key={g.key} label={g.label} facts={g.facts} />
            ))}
          </ul>
        </section>
      ))}
      <p className="mt-2 text-xs text-muted">
        Each value shows the source and the collector that reported it, how much that source is trusted and
        how old it is. When sources disagree, the most trusted value is shown first.
      </p>
      <MergeHistory device={device} actions={actions} />
    </div>
  );
}

function Provenance({ f }: { f: Fact }) {
  return (
    <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
      <Badge>{sourceLabel(f.source)}</Badge>
      <span className="text-xs text-muted" title={f.collectorId ? `Collector ${f.collectorId}` : undefined}>
        {f.collectorName ? (
          <>
            <span className="sr-only">reported by collector </span>
            {f.collectorName}
          </>
        ) : f.collectorId ? (
          <Mono>{f.collectorId.slice(0, 8)}</Mono>
        ) : (
          'no collector'
        )}
      </span>
      <Confidence value={f.confidence} />
      <span className="text-xs text-muted">
        <Time ms={tsToMs(f.observedAt)} />
      </span>
    </span>
  );
}

function FactRow({ label, facts }: { label: string; facts: Fact[] }) {
  const [open, setOpen] = useState(false);
  const best = facts[0]!;
  const others = facts.slice(1);
  const conflicting = others.filter((f) => f.value !== best.value).length;
  return (
    <li className="px-2.5 py-1.5">
      <div className="grid grid-cols-[7.5rem_1fr] items-baseline gap-2">
        <span className="text-xs text-muted">{label}</span>
        <div className="min-w-0">
          <div className="break-words">{best.value}</div>
          <div className="mt-0.5">
            <Provenance f={best} />
          </div>
        </div>
      </div>
      {others.length > 0 && (
        <div className="mt-1 ml-[8rem]">
          <button
            type="button"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
            className="flex items-center gap-1 rounded text-xs text-muted hover:text-fg"
          >
            {open ? <ChevronDown size={13} aria-hidden /> : <ChevronRight size={13} aria-hidden />}
            {others.length} other value{others.length > 1 ? 's' : ''}
            {conflicting > 0 && <Badge tone="warn">{conflicting} conflicting</Badge>}
          </button>
          {open && (
            <ul className="mt-1 flex flex-col gap-1" aria-label={`Other values for ${label}`}>
              {others.map((f, i) => (
                <li key={i} className="flex flex-col gap-0.5 rounded bg-surface-2 px-2 py-1">
                  <span
                    className={
                      f.value !== best.value ? 'min-w-0 break-words' : 'min-w-0 break-words text-muted'
                    }
                  >
                    {f.value}
                    {f.value === best.value && <span className="sr-only"> (same value)</span>}
                  </span>
                  <Provenance f={f} />
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </li>
  );
}

/** Merges into this device and the way back (operators). */
function MergeHistory({ device, actions }: { device: Device; actions: DevicePanelActions }) {
  const me = useMe();
  const { undoMerge } = useIdentityMutations();
  const [undoing, setUndoing] = useState<MergeRecord | null>(null);
  const [reason, setReason] = useState('');
  const s = device.summary!;
  const records = device.mergeHistory;
  if (!records.length) return null;
  const canUndo = me.data?.role === 'operator' || me.data?.role === 'admin';
  return (
    <section aria-label="Merge history">
      <SectionTitle count={records.length}>Merge history</SectionTitle>
      <ul className="flex flex-col divide-y divide-border rounded-md border border-border text-sm">
        {records.map((m) => (
          <li key={m.decisionId} className="flex flex-wrap items-center gap-x-2 gap-y-1 px-2.5 py-1.5">
            <GitMerge size={13} className="shrink-0 text-muted" aria-hidden />
            <span className="min-w-0 flex-1">
              <b className="font-medium">{m.mergedDeviceName}</b> merged in{' '}
              <span className="text-muted">
                by {m.decidedBy === 'auto' ? 'automatic identity matching' : m.decidedBy || 'unknown'} ·{' '}
                <Time ms={tsToMs(m.at)} />
                {m.reason && <> · {m.reason}</>}
              </span>
            </span>
            {canUndo && m.undoable ? (
              <Button
                size="sm"
                onClick={() => {
                  undoMerge.reset();
                  setReason('');
                  setUndoing(m);
                }}
              >
                <Undo2 size={14} aria-hidden /> Undo merge…
              </Button>
            ) : !m.undoable ? (
              <span className="text-xs text-muted">no longer undoable</span>
            ) : null}
          </li>
        ))}
      </ul>
      <Dialog
        open={!!undoing}
        onOpenChange={(o) => !o && setUndoing(null)}
        title="Undo this merge?"
        // The names the merge recorded: the kept record may have taken the other one's hostname.
        description={undoDescription(
          undoing?.mergedDeviceName ?? '',
          undoing?.keptDeviceName || s.displayName || s.primaryIp || s.id,
        )}
        footer={
          <>
            <Button onClick={() => setUndoing(null)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={undoMerge.isPending}
              onClick={() =>
                undoing &&
                undoMerge.mutate(
                  { decisionId: undoing.decisionId, deviceId: '', reason: reason.trim() },
                  {
                    onSuccess: (res) => {
                      setUndoing(null);
                      toastUndone(res.restored?.summary?.displayName || undoing.mergedDeviceName);
                      const restored = res.restored?.summary?.id;
                      if (restored) actions.onOpenDevice(restored);
                    },
                  },
                )
              }
            >
              {undoMerge.isPending && <Spinner />} Undo merge
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-3">
          <Field label="Reason (optional, kept in the audit log)">
            {(id) => (
              <Input id={id} value={reason} maxLength={200} onChange={(e) => setReason(e.target.value)} />
            )}
          </Field>
          {undoMerge.isError && <InlineError message={errorMessage(undoMerge.error)} />}
        </div>
      </Dialog>
    </section>
  );
}

function Connections({ summary, actions }: { summary: DeviceSummary; actions: DevicePanelActions }) {
  const window = useTimeWindow();
  const filter = deviceFilter(summary);
  // Cabling comes from the graph (physical layer only); flows from the paged conversation list.
  const graph = useGraph({ siteId: summary.siteId, filter, layers: PHYSICAL_ONLY, window });
  const flows = useAllConversations({
    siteId: summary.siteId,
    filter,
    window,
    orderBy: 'bytes desc',
    limit: CONNECTION_LIMIT,
  });
  const view = useMemo(() => {
    const g = graph.data;
    const f = flows.data;
    if (!g || !f) return null;
    const devs = new Map([...g.devices.map((d) => [d.id, d] as const), ...f.devices]);
    const exts = f.externals;
    const links = g.links.filter((l) => l.aDeviceId === summary.id || l.bDeviceId === summary.id);
    const convs = f.conversations.filter((c) => c.srcDeviceId === summary.id || c.dstDeviceId === summary.id);
    const byClass: Record<Exclude<EdgeClass, 'physical'>, Conversation[]> = {
      internal: [],
      internet: [],
      third_party: [],
    };
    for (const c of convs) byClass[conversationClass(c) as Exclude<EdgeClass, 'physical'>].push(c);
    for (const list of Object.values(byClass))
      list.sort(
        (a, b) => toNumber(b.bytesIn) + toNumber(b.bytesOut) - toNumber(a.bytesIn) - toNumber(a.bytesOut),
      );
    return { devs, exts, links, byClass };
  }, [graph.data, flows.data, summary.id]);

  if (graph.isLoading || flows.isLoading) return <LoadingState label="Loading connections…" />;
  if (graph.isError || flows.isError)
    return (
      <ErrorState
        error={graph.error ?? flows.error}
        title="Could not load connections"
        onRetry={() => {
          void graph.refetch();
          void flows.refetch();
        }}
      />
    );
  if (!view) return null;

  return (
    <div>
      <SectionTitle count={view.links.length}>Physical</SectionTitle>
      {view.links.length === 0 ? (
        <p className="text-sm text-muted">
          No cabling information. Physical links come from LLDP/CDP and switch MAC tables.
        </p>
      ) : (
        <SimpleTable
          label="Physical links"
          head={['Local port', 'Connected to', 'Remote port', 'Evidence', 'VLAN', 'Last seen']}
        >
          {view.links.map((l) => {
            const local = l.aDeviceId === summary.id;
            const peerId = local ? l.bDeviceId : l.aDeviceId;
            const peer = view.devs.get(peerId);
            return (
              <tr key={l.id}>
                <td>
                  <Mono>{(local ? l.aInterface : l.bInterface) || '—'}</Mono>
                </td>
                <td>
                  <button
                    type="button"
                    className="rounded text-left font-medium underline decoration-border-strong underline-offset-2 hover:decoration-fg"
                    onClick={() => actions.onOpenDevice(peerId)}
                  >
                    {peer?.displayName || peerId}
                  </button>
                  {peer && <span className="ml-1 text-muted">{deviceKindLabel(peer.kind)}</span>}
                </td>
                <td>
                  <Mono>{(local ? l.bInterface : l.aInterface) || '—'}</Mono>
                </td>
                <td>{linkKindLabel(l.kind)}</td>
                <td className="tabular-nums">{l.vlan || '—'}</td>
                <td>
                  <Time ms={tsToMs(l.lastSeen)} />
                </td>
              </tr>
            );
          })}
        </SimpleTable>
      )}
      {(['third_party', 'internet', 'internal'] as const).map((cls) => (
        <FlowSection
          key={cls}
          cls={cls}
          convs={view.byClass[cls]}
          self={summary.id}
          devs={view.devs}
          exts={view.exts}
          actions={actions}
        />
      ))}
      {flows.data?.capped && (
        <p className="mt-2 text-xs text-warn">
          Showing the {CONNECTION_LIMIT.toLocaleString()} largest of {flows.data.total.toLocaleString()}{' '}
          conversations.
        </p>
      )}
    </div>
  );
}

function FlowSection({
  cls,
  convs,
  self,
  devs,
  exts,
  actions,
}: {
  cls: Exclude<EdgeClass, 'physical'>;
  convs: Conversation[];
  self: string;
  devs: Map<string, DeviceSummary>;
  exts: Map<string, ExternalEndpoint>;
  actions: DevicePanelActions;
}) {
  const [all, setAll] = useState(false);
  const shown = all ? convs : convs.slice(0, 25);
  return (
    <>
      <SectionTitle count={convs.length}>
        <ClassBadge cls={cls} /> flows
      </SectionTitle>
      {convs.length === 0 ? (
        <p className="text-sm text-muted">None in this time window.</p>
      ) : (
        <>
          <SimpleTable label={`${cls} flows`} head={['Dir.', 'Peer', 'Protocol', 'Volume', 'Last seen']}>
            {shown.map((c) => {
              const mine = c.srcDeviceId === self;
              // Inbound conversations are stored from the internal side: the external end started them.
              const out = mine ? conversationDirection(c) === 'outbound' : false;
              const peerDev = devs.get(mine ? c.dstDeviceId : c.srcDeviceId);
              const peerExt = mine && c.dstExternalId ? exts.get(c.dstExternalId) : undefined;
              const peer =
                peerDev?.displayName || peerExt?.domain || peerExt?.ip || c.dstExternalId || c.dstDeviceId;
              return (
                <tr
                  key={c.id}
                  className="cursor-pointer hover:bg-surface-2"
                  onClick={() => actions.onOpenConversation(c.id)}
                >
                  <td className="whitespace-nowrap">
                    {out ? (
                      <ArrowUpRight size={13} className="inline" aria-hidden />
                    ) : (
                      <ArrowDownLeft size={13} className="inline" aria-hidden />
                    )}{' '}
                    {out ? 'out' : 'in'}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="rounded text-left font-medium underline decoration-border-strong underline-offset-2 hover:decoration-fg"
                      onClick={(e) => {
                        e.stopPropagation();
                        actions.onOpenConversation(c.id);
                      }}
                    >
                      {peer}
                    </button>
                    {peerExt && (
                      <div className="text-muted">
                        {[peerExt.asOrg, peerExt.country].filter(Boolean).join(' · ')}
                      </div>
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
              );
            })}
          </SimpleTable>
          {convs.length > shown.length && (
            <Button size="sm" variant="ghost" className="mt-1" onClick={() => setAll(true)}>
              Show all {convs.length}
            </Button>
          )}
        </>
      )}
    </>
  );
}
