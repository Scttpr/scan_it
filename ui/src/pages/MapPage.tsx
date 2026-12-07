import { ArrowLeft, CircleHelp, Maximize, Minus, Plus, Route, SlidersHorizontal, Table2 } from 'lucide-react';
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router';

import type { LayerKey } from '@/api/queries';
import type { GraphPartSpec } from '@/api/queries';
import {
  MAX_GRAPH_NODES,
  PART_MAX_NODES,
  useCollectors,
  useGraph,
  useGraphParts,
  useGraphSummary,
  useMe,
  useZones,
} from '@/api/queries';
import { DetailHost } from '@/components/DetailHost';
import type { FirstRunState } from '@/components/FirstRun';
import { FirstRun } from '@/components/FirstRun';
import { Legend } from '@/components/Legend';
import { TIPS_SLOT_ID } from '@/components/shell/Orientation';
import { ContextBar } from '@/components/map/ContextBar';
import { GroupControl } from '@/components/map/GroupControl';
import { LensBar } from '@/components/map/LensBar';
import type { NodeMenuState } from '@/components/map/NodeMenu';
import { NodeMenu } from '@/components/map/NodeMenu';
import { ExampleQueries, QueryBar } from '@/components/QueryBar';
import { SelectionTable } from '@/components/SelectionTable';
import {
  Banner,
  Button,
  EmptyState,
  ErrorState,
  errorMessage,
  IconButton,
  LoadingState,
  Popover,
  PopoverContent,
  PopoverTrigger,
  Dialog,
  Menu,
  MenuCheckboxItem,
  MenuContent,
  MenuItem,
  MenuLabel,
  MenuSeparator,
  MenuTrigger,
  Spinner,
} from '@/components/ui';
import { forceLayout } from '@/graph/force';
import type { GraphCanvasHandle } from '@/graph/GraphCanvas';
import type { Point } from '@/graph/layout';
import { computeLayout } from '@/graph/layout';
import { aggregateGraph, INTERNET_KEY } from '@/graph/aggregate';
import type { LensKey } from '@/graph/lens';
import { applyLens, LENSES, parseLens } from '@/graph/lens';
import type { FocusDir } from '@/graph/neighbourhood';
import { parseDir, parseHops } from '@/graph/neighbourhood';
import type { DetailPart } from '@/graph/summary';
import { mergeDetail, summaryFilter, summaryGroupKey, summaryModel, UNZONED_KEY } from '@/graph/summary';
import {
  FOCUS_MIN_ZONES,
  foldGroups,
  groupKeyOf,
  groupOfZone,
  groupZoneId,
  onlyGroupZones,
  openGroupKeys,
  parseGroupBy,
  resolveGrouping,
} from '@/graph/zoneGroups';
import type { GroupBy, GroupDim } from '@/graph/zoneGroups';
import type { GNode } from '@/graph/model';
import { clusterNodeId, groupId, zoneNodeId } from '@/graph/model';
import { plural } from '@/graph/nodeStyle';
import { shortestPath } from '@/graph/path';
import type { ProtoChip } from '@/graph/protoFilter';
import { activeProtocols, clearProtocols, toggleProtocol, visibleProtocols } from '@/graph/protoFilter';
import { writesOnly, writeTargets } from '@/graph/writes';
import { newHighlight } from '@/graph/newness';
import { useNewConversations, useNewDevices } from '@/components/home/useWhatsNew';
import { SINCE_CHOICES, sinceLink, useSince } from '@/lib/since';
import { cn } from '@/lib/cn';
import { appendTerm, formatTerm, hasFlowTerms } from '@/lib/filter/tokenize';
import { useSite } from '@/lib/site';
import { loadJson, saveJson } from '@/lib/storage';
import { useThemeVersion } from '@/lib/theme';
import {
  formatKeyList,
  parseKeyList,
  parseList,
  useGlobalSearch,
  useTimeWindow,
  useUrlState,
} from '@/lib/url';
import { buildVocabulary } from '@/lib/vocab';
import { isCode } from '@/api/queries';
import { Code } from '@connectrpc/connect';
import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import { downloadMapImage } from '@/graph/exportImage';

const GraphCanvas = lazy(() => import('@/graph/GraphCanvas'));

const LAYERS: Array<{ key: LayerKey; label: string; hint: string }> = [
  { key: 'p', label: 'Physical', hint: 'Cabling from LLDP / CDP and switch MAC tables' },
  { key: 'i', label: 'Internal flows', hint: 'Who talks to whom inside the site' },
  { key: 'e', label: 'External flows', hint: 'Internet and third-party access' },
];

const selForNode = (n: GNode) =>
  n.type === 'device'
    ? `d:${n.id}`
    : n.type === 'group'
      ? `g:${n.group!.key}`
      : n.type === 'zone'
        ? `z:${n.zoneId}`
        : n.type === 'cluster'
          ? `k:${n.clusterKey}`
          : `x:${n.id}`;

/** Below this many devices a filtered result is shown fully expanded: no need for an overview. */
const SMALL_RESULT = 150;
/** Expanding every zone past this many devices asks first and recommends the clustered view. */
const LARGE_EXPAND = 2_000;
/** Detail part of the devices without a zone (the "No zone" node opened). */
const UNZONED_PART = 'u:none';

export function MapPage() {
  const { siteId, sites } = useSite();
  const me = useMe();
  const window_ = useTimeWindow();
  const { params, patch } = useUrlState();
  const global = useGlobalSearch();
  const themeVersion = useThemeVersion();
  const canvas = useRef<GraphCanvasHandle>(null);

  const q = params.get('q') ?? '';
  const lens = parseLens(params.get('lens'));
  const layersRaw = params.get('layers');
  // A lens picks the layers; `layers=` (View menu, old links) overrides them.
  const layers = useMemo(
    () =>
      (layersRaw === null
        ? [...lens.layers]
        : parseList(layersRaw).filter((l) => l === 'p' || l === 'i' || l === 'e')) as LayerKey[],
    [layersRaw, lens],
  );
  const layoutMode = params.get('layout') === 'force' ? 'force' : 'structured';
  const focusId = params.get('focus');
  const hops = parseHops(params.get('hops'));
  const dir = parseDir(params.get('dir'));
  const sel = params.get('sel') ?? '';
  const expandedRaw = params.get('x') ?? '';
  const zonesRaw = params.get('z');
  const clustersRaw = params.get('c') ?? '';
  const pathRaw = params.get('path') ?? '';
  const writesOn = params.get('w') === '1';
  // Zone groups: `grp=` the dimension (absent = automatic), `gx=` the open groups (`*` = all),
  // `gf=` an open group shown on its own.
  const groupBy = parseGroupBy(params.get('grp'));
  const groupOpenRaw = params.get('gx') ?? '';
  const groupFocusRaw = params.get('gf') ?? '';

  const [multi, setMulti] = useState<ReadonlySet<string>>(new Set());
  const [pathFrom, setPathFrom] = useState<string | null>(null);
  const [tableOpen, setTableOpen] = useState(false);
  const [expandWarn, setExpandWarn] = useState(false);
  const [nodeMenu, setNodeMenu] = useState<NodeMenuState | null>(null);
  /** Polite announcements of group and zone actions (the canvas announces the selection). */
  const [announce, setAnnounce] = useState('');
  /** After a group opens: frame its zones once they are drawn. */
  const [pendingFrame, setPendingFrame] = useState<readonly string[] | null>(null);
  const [pins, setPins] = useState<Record<string, Point>>({});
  // Arriving with a selected device ("show on map" from a table): centre on it once drawn.
  const [pendingZoom, setPendingZoom] = useState<readonly string[] | null>(null);
  // A path in the link wins: the camera frames the whole path instead (see below).
  const [pendingCenter, setPendingCenter] = useState<string | null>(() => {
    const s0 = params.get('sel') ?? '';
    return s0.startsWith('d:') && !params.get('path') ? s0.slice(2) : null;
  });

  const zones = useZones(siteId);
  const collectors = useCollectors(siteId);
  // Overview from the server summary whenever the filter allows it (zone and flow keys);
  // a filter with device terms is drawn from GetGraph, bounded.
  const summaryMode = summaryFilter(q);
  const summary = useGraphSummary({
    siteId,
    filter: q,
    window: window_,
    enabled: summaryMode && layers.length > 0,
  });
  const graph = useGraph({ siteId, filter: q, layers, window: window_, enabled: !summaryMode });
  const primary = summaryMode ? summary : graph;
  const filterError =
    primary.isError &&
    (isCode(primary.error, Code.InvalidArgument) || isCode(primary.error, Code.PermissionDenied))
      ? errorMessage(primary.error)
      : undefined;
  // Moved node positions are a per-user preference: keyed by user and site.
  const pinKey = `pins.${me.data?.subject ?? 'anonymous'}.${siteId ?? ''}`;

  useEffect(() => {
    setPins(siteId ? loadJson<Record<string, Point>>(pinKey, {}) : {});
    setMulti(new Set());
    setPathFrom(null);
  }, [siteId, pinKey]);

  const expanded = useMemo(() => new Set(parseKeyList(expandedRaw)), [expandedRaw]);
  const deviceTotal = summaryMode
    ? (summary.data?.zones.reduce((a, z) => a + z.deviceCount, 0) ?? 0)
    : (graph.data?.devices.length ?? 0);
  // Level of detail. No `z` parameter = overview (every zone collapsed), except for a
  // small filtered result, which is shown in full. `z=all` expands everything.
  const autoExpand =
    !summaryMode && zonesRaw === null && q !== '' && deviceTotal > 0 && deviceTotal <= SMALL_RESULT;
  // Site zones (not the filtered summary): a protocol filter must not fold the OT lens.
  const otZoneIdsKey = (zones.data ?? summary.data?.zones ?? [])
    .filter((z) => z.kind === ZoneKind.OT && z.deviceCount > 0)
    .map((z) => z.id)
    .join(',');
  const otZoneIds = useMemo(() => parseList(otZoneIdsKey), [otZoneIdsKey]);
  // The OT lens opens the OT zones unless the URL says otherwise.
  const lensZones = zonesRaw === null && lens.expandOt && otZoneIds.length > 0;
  const expandedZones = useMemo<ReadonlySet<string> | 'all'>(
    () =>
      zonesRaw === 'all' || autoExpand
        ? 'all'
        : lensZones
          ? new Set(otZoneIds)
          : new Set(parseKeyList(zonesRaw)),
    [zonesRaw, autoExpand, lensZones, otZoneIds],
  );
  const expandedClusters = useMemo(
    () => new Set(parseKeyList(clustersRaw === '*' ? '' : clustersRaw)),
    [clustersRaw],
  );
  const pinnedDevice = sel.startsWith('d:') ? sel.slice(2) : '';

  // ---- zone groups: from the site's zones, so a filter does not reshuffle them ------------
  const groupSource = zones.data ?? summary.data?.zones ?? graph.data?.zones;
  const grouping = useMemo(() => resolveGrouping(groupBy, groupSource ?? []), [groupBy, groupSource]);
  // What "Automatic" would pick, and how many groups each choice makes, for the Groups control.
  const groupChoices = useMemo(() => {
    const counts: Partial<Record<GroupDim, number>> = {};
    for (const dim of ['prefix', 'purdue', 'kind'] as const)
      counts[dim] = resolveGrouping(dim, groupSource ?? []).groups.length;
    return { autoDim: resolveGrouping('auto', groupSource ?? []).dim, counts };
  }, [groupSource]);
  const groupOpenSet = useMemo<ReadonlySet<string> | 'all'>(
    () => (groupOpenRaw === '*' ? 'all' : new Set(parseKeyList(groupOpenRaw))),
    [groupOpenRaw],
  );
  const openGroups = useMemo(
    () => openGroupKeys(grouping.groups, groupOpenSet, expandedZones),
    [grouping, groupOpenSet, expandedZones],
  );
  const focusGroup = openGroups.has(groupFocusRaw)
    ? grouping.groups.find((g) => g.key === groupFocusRaw)
    : undefined;
  const unzonedCount = summary.data
    ? (summary.data.zoneKinds.find((z) => z.zoneId === '')?.kinds.reduce((a, k) => a + k.count, 0) ?? 0)
    : 0;
  const unzonedOpen =
    summaryMode && unzonedCount > 0 && (expandedZones === 'all' || expandedZones.has(UNZONED_KEY));
  // The internet is one node until asked otherwise (`o=1`), or as soon as detail is wanted.
  const outsideOpen = params.get('o') === '1' || expanded.size > 0 || expandedZones === 'all';

  // ---- detail merged into the summary: expanded zones, selection, focus, organisations -----
  const summaryZones = summary.data?.zones;
  const partSpecs = useMemo<GraphPartSpec[]>(() => {
    if (!summaryMode || !summaryZones) return [];
    const specs: GraphPartSpec[] = [];
    const want =
      expandedZones === 'all'
        ? summaryZones.filter((z) => z.deviceCount > 0)
        : summaryZones.filter((z) => expandedZones.has(z.id));
    for (const z of want)
      specs.push({ id: `z:${z.id}`, zoneId: z.id, filter: appendTerm(q, formatTerm('zone', [z.name])) });
    // The "No zone" node opened: the devices without a zone (zone:none).
    if (unzonedOpen) specs.push({ id: UNZONED_PART, filter: appendTerm(q, 'zone:none') });
    for (const id of new Set([pinnedDevice, focusId ?? ''].filter(Boolean)))
      specs.push({ id: `d:${id}`, filter: appendTerm(q, formatTerm('device', [id])) });
    if (outsideOpen) {
      for (const key of expanded) {
        const row = summary.data?.flows.find(
          (r) => !r.dstZoneId && r.dstAsn && summaryGroupKey(r.dstAsOrg).key === key,
        );
        if (row) specs.push({ id: `g:${key}`, filter: appendTerm(q, `asn:${row.dstAsn}`) });
      }
    }
    return specs;
  }, [
    summaryMode,
    summaryZones,
    summary.data,
    expandedZones,
    q,
    pinnedDevice,
    focusId,
    outsideOpen,
    expanded,
    unzonedOpen,
  ]);
  const partQueries = useGraphParts({ siteId, layers, window: window_, parts: partSpecs });
  const partsKey = partQueries.map((p) => p.dataUpdatedAt).join(',');
  const { parts, loadedZones, loadingZones, partError } = useMemo(() => {
    const loaded = new Set<string>();
    const loading = new Set<string>();
    const out: DetailPart[] = [];
    let error: unknown;
    partSpecs.forEach((spec, i) => {
      const r = partQueries[i];
      const unzoned = spec.id === UNZONED_PART;
      const zid = spec.zoneId ?? (unzoned ? UNZONED_KEY : undefined);
      if (r?.data) {
        out.push({ res: r.data, zoneId: spec.zoneId, unzoned });
        if (zid) loaded.add(zid);
      } else if (zid && r?.isFetching) loading.add(zid);
      if (r?.isError) error ??= r.error;
    });
    return { parts: out, loadedZones: loaded, loadingZones: loading, partError: error };
    // partQueries is a new array on every render; its data changes are tracked by partsKey.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [partSpecs, partsKey]);

  const layerSet = useMemo(
    () => ({
      physical: layers.includes('p'),
      internal: layers.includes('i'),
      external: layers.includes('e'),
    }),
    [layers],
  );
  const lensModel = useMemo(() => {
    const opts = {
      expandedZones,
      expandedGroups: expanded,
      expandedClusters,
      internetCollapsed: !outsideOpen,
      // The selected device and the focused one are drawn individually even in a collapsed zone.
      pinned: pinnedDevice || focusId ? new Set([pinnedDevice, focusId ?? ''].filter(Boolean)) : undefined,
      clusterMin: autoExpand || clustersRaw === '*' ? 0 : undefined,
      focus: focusId ? { id: focusId, hops, dir } : undefined,
    };
    const base = summaryMode
      ? summary.data
        ? summaryModel({ summary: summary.data, parts, loadedZones, layers: layerSet }, opts)
        : null
      : graph.data
        ? aggregateGraph(graph.data, opts)
        : null;
    // Collapsed zone groups fold into one node each, before the lens picks what to keep.
    return base ? applyLens(foldGroups(base, grouping.groups, openGroups), lens) : null;
  }, [
    grouping,
    openGroups,
    lens,
    dir,
    summaryMode,
    summary.data,
    parts,
    loadedZones,
    layerSet,
    graph.data,
    expandedZones,
    expanded,
    expandedClusters,
    clustersRaw,
    outsideOpen,
    pinnedDevice,
    autoExpand,
    focusId,
    hops,
  ]);
  // Devices written to in this view, and "Writes only" (`w=1`): the write flows alone.
  const writeTargetCount = useMemo(() => (lensModel ? writeTargets(lensModel).size : 0), [lensModel]);
  const model = useMemo(() => {
    const m = lensModel && writesOn ? writesOnly(lensModel) : lensModel;
    return m && focusGroup ? onlyGroupZones(m, focusGroup.zoneIds) : m;
  }, [lensModel, writesOn, focusGroup]);
  // "New" lens: items first seen after the cut-off, read with Home's queries (the overview
  // has no first-seen dates), then placed on whatever the map draws (graph/newness.ts).
  const since = useSince();
  const newOn = !!lens.highlightNew;
  const newDevices = useNewDevices({
    siteId,
    filter: hasFlowTerms(q) ? '' : q,
    from: since.from,
    enabled: newOn,
  });
  const newConvs = useNewConversations({ siteId, filter: q, from: since.from, enabled: newOn });
  const highlight = useMemo(
    () =>
      newOn && model && newDevices.data && newConvs.data
        ? newHighlight(model, {
            devices: newDevices.data.devices,
            conversations: newConvs.data.conversations,
            zoneOf: (id) => newConvs.data.devices.get(id)?.zoneId,
          })
        : undefined,
    [newOn, model, newDevices.data, newConvs.data],
  );
  /** What the panels can name and list: everything loaded for this view. */
  const panelData = useMemo(
    () =>
      summaryMode
        ? summary.data
          ? mergeDetail(summary.data.zones, parts, summary.data)
          : undefined
        : graph.data,
    [summaryMode, summary.data, parts, graph.data],
  );
  const layout = useMemo(() => (model ? computeLayout(model) : null), [model]);
  const positions = useMemo(() => {
    if (!model || !layout) return new Map<string, Point>();
    if (layoutMode === 'force') return forceLayout(model, layout.positions);
    const withPins = new Map(layout.positions);
    for (const [id, p] of Object.entries(pins)) if (withPins.has(id)) withPins.set(id, p);
    return withPins;
  }, [model, layout, layoutMode, pins]);
  const vocabulary = useMemo(
    () =>
      buildVocabulary({
        zones: zones.data,
        devices: panelData?.devices,
        conversations: panelData?.conversations,
        externals: panelData?.externals,
      }),
    [zones.data, panelData],
  );

  // Protocol quick filter. The chips come from the edges on screen; once one is picked the
  // data narrows to it, so the list seen before the pick stays (per lens and zones).
  const activeProtos = useMemo(() => activeProtocols(q), [q]);
  const visibleProtos = useMemo(() => (model ? visibleProtocols(model.edges) : []), [model]);
  const protoViewKey = `${siteId}|${lens.key}|${zonesRaw ?? ''}|${layers.join(',')}`;
  const [protoMemory, setProtoMemory] = useState<{ key: string; items: ProtoChip[] }>({ key: '', items: [] });
  useEffect(() => {
    if (!activeProtos.length && visibleProtos.length)
      setProtoMemory({ key: protoViewKey, items: visibleProtos });
  }, [activeProtos.length, visibleProtos, protoViewKey]);
  const protoItems = useMemo(() => {
    if (!activeProtos.length || protoMemory.key !== protoViewKey) return visibleProtos;
    const known = new Set(protoMemory.items.map((c) => c.proto));
    return [...protoMemory.items, ...visibleProtos.filter((c) => !known.has(c.proto))];
  }, [activeProtos.length, protoMemory, protoViewKey, visibleProtos]);

  const path = useMemo(() => {
    const [a, b] = pathRaw.split('~').map(decodeURIComponent);
    if (!model || !a || !b) return undefined;
    const resolve = (id: string) =>
      model.nodeById.has(id) ? id : (model.externalNode.get(id) ?? model.deviceNode.get(id));
    const from = resolve(a);
    const to = resolve(b);
    return from && to ? shortestPath(model, from, to) : null;
  }, [pathRaw, model]);

  const selectedNode = useMemo(() => {
    if (!model || !sel) return undefined;
    const id = sel.slice(2);
    if (sel.startsWith('d:')) return model.nodeById.has(id) ? id : undefined;
    if (sel.startsWith('x:')) return model.externalNode.get(id);
    if (sel.startsWith('g:')) return model.nodeById.has(groupId(id)) ? groupId(id) : undefined;
    if (sel.startsWith('z:')) return model.nodeById.has(zoneNodeId(id)) ? zoneNodeId(id) : undefined;
    if (sel.startsWith('k:')) return model.nodeById.has(clusterNodeId(id)) ? clusterNodeId(id) : undefined;
    return undefined;
  }, [sel, model]);
  const selected = useMemo(() => {
    const s = new Set(multi);
    if (selectedNode) s.add(selectedNode);
    return s;
  }, [multi, selectedNode]);
  const selectedEdge = sel.startsWith('e:') || sel.startsWith('l:') ? sel.slice(2) : undefined;

  // After an expansion (a zone opened, or the OT view), frame the opened zones once their
  // devices are drawn, so labels inside them are readable without zooming by hand.
  useEffect(() => {
    if (!pendingZoom?.length || !model) return;
    const drawn = pendingZoom.every((id) => !model.nodeById.has(zoneNodeId(id)));
    if (!drawn) return;
    const ids = pendingZoom;
    const t = window.setTimeout(() => {
      canvas.current?.zoomToZones(ids);
      setPendingZoom(null);
    }, 480);
    return () => window.clearTimeout(t);
  }, [pendingZoom, model]);

  // A group just opened: frame its zones once they are drawn as zones.
  useEffect(() => {
    if (!pendingFrame?.length || !layout) return;
    const ids = pendingFrame;
    if (!ids.some((id) => layout.regions.some((r) => r.zone?.id === id))) return;
    const t = window.setTimeout(() => {
      canvas.current?.zoomToZones(ids);
      setPendingFrame(null);
    }, 480);
    return () => window.clearTimeout(t);
  }, [pendingFrame, layout]);

  // Arriving on the OT lens (link, palette): frame the OT zones once drawn.
  useEffect(() => {
    if (lens.expandOt && otZoneIds.length && !pathRaw) setPendingZoom(otZoneIds);
    // A path set later frames itself; only the lens and its zones re-trigger this.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lens.expandOt, otZoneIds]);

  // A traced path (also arriving from Remote access with `path=` and `sel=`): frame its nodes
  // once drawn, in the canvas as narrowed by the side panel. Keyed by the nodes and their
  // positions, so it re-frames when a folded end gets its own node or the layout moves.
  const pathFrameKey = useMemo(
    () =>
      path
        ? path.nodes
            .map((id) => {
              const q = positions.get(id);
              return q ? `${id}@${Math.round(q.x)},${Math.round(q.y)}` : id;
            })
            .join('|')
        : '',
    [path, positions],
  );
  useEffect(() => {
    if (!pathFrameKey || !path) return;
    const ids = path.nodes;
    let tries = 0;
    let t = 0;
    const attempt = () => {
      // The renderer is lazy: wait for it rather than drop the framing.
      if (!canvas.current && tries++ < 12) {
        t = window.setTimeout(attempt, 250);
        return;
      }
      canvas.current?.frameNodes(ids);
      setPendingCenter(null);
      setPendingZoom(null);
    };
    t = window.setTimeout(attempt, 520);
    return () => window.clearTimeout(t);
    // path is read through pathFrameKey (same nodes, same positions).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pathFrameKey]);

  useEffect(() => {
    if (pendingCenter && model?.nodeById.has(pendingCenter)) {
      const id = pendingCenter;
      const t = window.setTimeout(() => {
        canvas.current?.centerOn(id);
        setPendingCenter(null);
      }, 420);
      return () => window.clearTimeout(t);
    }
  }, [pendingCenter, model]);

  const onNodeClick = useCallback(
    (id: string, additive: boolean) => {
      const node = model?.nodeById.get(id);
      if (!node) return;
      if (pathFrom && pathFrom !== id) {
        patch({ path: `${encodeURIComponent(pathFrom)}~${encodeURIComponent(id)}` });
        setPathFrom(null);
        return;
      }
      if (additive) {
        setMulti((prev) => {
          const next = new Set(prev);
          if (selectedNode) next.add(selectedNode);
          if (next.has(id)) next.delete(id);
          else next.add(id);
          return next;
        });
        patch({ sel: null, tab: null }, { replace: true });
        return;
      }
      setMulti(new Set());
      patch({ sel: selForNode(node), tab: null });
    },
    [model, pathFrom, patch, selectedNode],
  );
  const onEdgeClick = useCallback(
    (id: string) => {
      const e = model?.edgeById.get(id);
      if (!e) return;
      setMulti(new Set());
      patch({
        sel:
          e.link || e.links
            ? `l:${id}`
            : e.conversations.length === 1
              ? `c:${e.conversations[0]!.id}`
              : `e:${id}`,
        tab: null,
      });
    },
    [model, patch],
  );
  const onStageClick = useCallback(() => {
    setMulti(new Set());
    setPathFrom(null);
    if (sel) patch({ sel: null, tab: null });
  }, [patch, sel]);
  const setZones = useCallback(
    (next: ReadonlySet<string> | 'all', extra: Record<string, string | null> = {}) =>
      patch({
        z: next === 'all' ? 'all' : (formatKeyList(next) ?? (q ? 'none' : null)),
        ...extra,
      }),
    [patch, q],
  );
  /** Every real zone id of the view, and the unzoned devices (what `z=all` stands for). */
  const allZoneIds = useCallback(
    () => [
      ...(summary.data?.zones ?? graph.data?.zones ?? []).filter((z) => z.deviceCount > 0).map((z) => z.id),
      ...(unzonedCount > 0 ? [UNZONED_KEY] : []),
    ],
    [summary.data, graph.data, unzonedCount],
  );
  const zoneName = (id: string) =>
    id === UNZONED_KEY
      ? 'No zone'
      : ((summary.data?.zones ?? graph.data?.zones ?? []).find((z) => z.id === id)?.name ?? id);

  /** Opens or folds a zone group; folding it also folds its zones and moves a selection inside onto it. */
  const toggleZoneGroup = useCallback(
    (key: string, extra: Record<string, string | null> = {}) => {
      const g = grouping.groups.find((x) => x.key === key);
      if (!g) return;
      if (!openGroups.has(key)) {
        const next = new Set(groupOpenSet === 'all' ? [] : groupOpenSet);
        next.add(key);
        // A large group opens on its own (see FOCUS_MIN_ZONES); "Whole map" brings the rest back.
        const alone = g.zoneIds.length >= FOCUS_MIN_ZONES;
        patch({
          gx: groupOpenSet === 'all' ? '*' : formatKeyList(next),
          gf: alone ? key : null,
          ...extra,
        });
        setPendingFrame(g.zoneIds);
        setAnnounce(`Group ${g.label} opened${alone ? ' on its own' : ''}: ${g.zoneIds.length} zones shown.`);
        return;
      }
      const members = new Set(g.zoneIds);
      const keys =
        groupOpenSet === 'all'
          ? grouping.groups.map((x) => x.key).filter((k) => k !== key)
          : [...groupOpenSet].filter((k) => k !== key);
      const zonesNow = expandedZones === 'all' ? allZoneIds() : [...expandedZones];
      const zonesNext = zonesNow.filter((id) => !members.has(id));
      const selInside = sel.startsWith('z:') && members.has(sel.slice(2));
      patch({
        gx: formatKeyList(keys),
        ...(groupFocusRaw === key ? { gf: null } : {}),
        ...(zonesNext.length !== zonesNow.length || expandedZones === 'all'
          ? { z: formatKeyList(zonesNext) ?? (q ? 'none' : null) }
          : {}),
        ...(selInside ? { sel: `z:${groupZoneId(key)}`, tab: null } : {}),
        ...extra,
      });
      setAnnounce(`Group ${g.label} folded into one node: ${g.zoneIds.length} zones.`);
    },
    [grouping, openGroups, groupOpenSet, groupFocusRaw, expandedZones, allZoneIds, sel, patch, q],
  );
  const toggleZone = useCallback(
    (zoneId: string, extra: Record<string, string | null> = {}) => {
      const gk = groupKeyOf(zoneId);
      if (gk) return toggleZoneGroup(gk, extra);
      if (zoneId === UNZONED_KEY && !summaryMode) return;
      // Collapsing one zone out of "all" means listing the others explicitly.
      const next = new Set(expandedZones === 'all' ? allZoneIds() : expandedZones);
      const opening = !next.has(zoneId);
      if (!opening) next.delete(zoneId);
      else {
        next.add(zoneId);
        if (zoneId !== UNZONED_KEY) setPendingZoom([zoneId]);
      }
      // Opening a zone opens its group; it stays open when the zone closes again.
      const g = opening ? groupOfZone(grouping.groups, zoneId) : undefined;
      const gx: Record<string, string | null> =
        g && groupOpenSet !== 'all' && !groupOpenSet.has(g.key)
          ? {
              gx: formatKeyList([...groupOpenSet, g.key]),
              ...(g.zoneIds.length >= FOCUS_MIN_ZONES ? { gf: g.key } : {}),
            }
          : {};
      setZones(next, { ...gx, ...extra });
      setAnnounce(
        `${zoneId === UNZONED_KEY ? 'Devices without a zone' : `Zone ${zoneName(zoneId)}`} ${opening ? 'expanded' : 'collapsed'}.`,
      );
    },
    // zoneName reads current data only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [expandedZones, allZoneIds, setZones, toggleZoneGroup, grouping, groupOpenSet, summaryMode],
  );
  const setGroupBy = (by: GroupBy) => {
    const next = resolveGrouping(by, groupSource ?? []);
    patch({ grp: by === 'auto' ? null : by, gx: null, gf: null });
    setAnnounce(
      next.groups.length
        ? `Zones grouped: ${next.groups.length} groups, folded.`
        : 'Zones not grouped: every zone on its own.',
    );
  };
  const expandAllGroups = () => {
    patch({ gx: '*', gf: null });
    setAnnounce(`All ${grouping.groups.length} groups opened.`);
  };
  const collapseAllGroups = () => {
    const members = new Set(grouping.groups.flatMap((g) => g.zoneIds));
    const zonesNow = expandedZones === 'all' ? allZoneIds() : [...expandedZones];
    const zonesNext = zonesNow.filter((id) => !members.has(id));
    patch({
      gx: null,
      gf: null,
      ...(zonesNext.length !== zonesNow.length || expandedZones === 'all'
        ? { z: formatKeyList(zonesNext) ?? (q ? 'none' : null) }
        : {}),
    });
    setAnnounce(`All ${grouping.groups.length} groups folded.`);
  };
  const toggleOutside = useCallback(
    () => patch({ o: outsideOpen ? null : '1', x: null }),
    [patch, outsideOpen],
  );
  const toggleCluster = useCallback(
    (key: string) => {
      const next = new Set(expandedClusters);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      patch({ c: formatKeyList(next), sel: null });
    },
    [expandedClusters, patch],
  );
  const onNodeDoubleClick = useCallback(
    (id: string) => {
      const n = model?.nodeById.get(id);
      // Double-click drills down: a zone or cluster opens, anything else shows its neighbourhood.
      if (n?.group?.key === INTERNET_KEY) patch({ o: '1', sel: null });
      else if (n?.type === 'zone' && n.zoneId) {
        // One URL update: two in a row would build the second from stale parameters.
        toggleZone(n.zoneId, { sel: null });
      } else if (n?.type === 'cluster' && n.clusterKey === UNZONED_KEY) {
        if (summaryMode) toggleZone(UNZONED_KEY, { sel: null });
      } else if (n?.type === 'cluster' && n.clusterKey) toggleCluster(n.clusterKey);
      else patch({ focus: id, hops: null, dir: null, sel: null });
    },
    [model, patch, toggleZone, toggleCluster, summaryMode],
  );
  const onBoxSelect = useCallback(
    (ids: string[]) => {
      setMulti(new Set(ids));
      patch({ sel: null }, { replace: true });
    },
    [patch],
  );
  const onNodeMoved = useCallback(
    (id: string, p: Point) => {
      if (!siteId || layoutMode !== 'structured') return;
      setPins((prev) => {
        const next = { ...prev, [id]: p };
        saveJson(pinKey, next);
        return next;
      });
    },
    [siteId, layoutMode, pinKey],
  );

  const toggleLayer = (k: LayerKey) => {
    const next = layers.includes(k) ? layers.filter((l) => l !== k) : [...layers, k];
    const same = next.length === lens.layers.length && next.every((l) => lens.layers.includes(l));
    patch({ layers: same ? null : next.join(',') || 'none' });
  };
  const toggleGroup = (key: string) => {
    if (key === INTERNET_KEY) return toggleOutside();
    const next = new Set(expanded);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    patch({ x: formatKeyList(next) });
  };
  /** A lens is a preset: layers, classes and the starting level of detail. Focus and path stay. */
  const pickLens = (key: LensKey) => {
    const next = LENSES.find((l) => l.key === key)!;
    patch({
      lens: key === 'overview' ? null : key,
      layers: null,
      z: next.expandOt ? null : q ? 'none' : null,
      c: null,
      o: null,
      x: null,
    });
  };
  const isolate = useCallback(
    (id: string, d: FocusDir) => {
      setPathFrom(null);
      patch({ focus: id, dir: d === 'both' ? null : d, path: null });
    },
    [patch],
  );
  const startTrace = useCallback(
    (id: string) => {
      setPathFrom(id);
      patch({ path: null });
    },
    [patch],
  );
  const clearFocus = useCallback(() => patch({ focus: null, hops: null, dir: null }), [patch]);

  const multiList = [...selected];
  const multiNodes = model
    ? multiList.map((id) => model.nodeById.get(id)).filter((n) => n !== undefined)
    : [];
  const focusNode = model?.focus ? model.nodeById.get(model.focus.start) : undefined;
  const deviceName = (id: string) => {
    const d = panelData?.devices.find((x) => x.id === id);
    return d ? d.displayName || d.primaryIp || d.id : undefined;
  };
  const label = (id: string | undefined) => {
    const n = id ? model?.nodeById.get(id) : undefined;
    return n ? (n.type === 'cluster' ? `${n.members?.length ?? 0} devices` : n.label) : id || '';
  };
  const zoneCount = model?.zones.length ?? 0;
  const openCount =
    expandedZones === 'all' ? zoneCount : (model?.zones.filter((z) => expandedZones.has(z.id)).length ?? 0);
  const allOpen = zoneCount > 0 && openCount === zoneCount;
  // The list in the Groups popover: every group of the view, with its totals.
  const presentGroups = new Map((model?.zoneGroups ?? []).map((g) => [g.key, g]));
  const zoneDevices = new Map((groupSource ?? []).map((z) => [z.id, z.deviceCount]));
  const groupRows = grouping.groups
    .filter((g) => presentGroups.has(g.key))
    .map((g) => ({
      key: g.key,
      label: g.label,
      title: g.title,
      zones: presentGroups.get(g.key)!.zoneIds.length,
      devices: presentGroups.get(g.key)!.zoneIds.reduce((a, id) => a + (zoneDevices.get(id) ?? 0), 0),
      open: openGroups.has(g.key),
    }));
  const groupZoneCount = (summary.data?.zones ?? graph.data?.zones ?? []).filter(
    (z) => z.deviceCount > 0,
  ).length;
  const directional = layers.includes('i') || layers.includes('e');

  // Escape steps back one level: trace in progress, path, focus, the selection, then a group
  // shown on its own.
  const escRef = useRef<() => boolean>(() => false);
  escRef.current = () => {
    if (nodeMenu) return false;
    if (pathFrom) setPathFrom(null);
    else if (pathRaw) patch({ path: null });
    else if (focusId) clearFocus();
    else if (sel || multi.size) onStageClick();
    else if (focusGroup) patch({ gf: null });
    else return false;
    return true;
  };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return;
      const t = e.target as HTMLElement | null;
      if (t?.closest('input, textarea, select, [contenteditable=true], [role=dialog], [role=menu]')) return;
      if (document.querySelector('[role=dialog][data-state=open], [role=menu][data-state=open]')) return;
      if (escRef.current()) e.preventDefault();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const onNodeContextMenu = useCallback(
    (id: string, x: number, y: number) => {
      const n = model?.nodeById.get(id);
      if (!n) return;
      setNodeMenu({
        id,
        label: n.type === 'cluster' ? `${n.members?.length ?? 0} devices` : n.label,
        x,
        y,
        expandable: n.type === 'zone' || n.type === 'cluster' || n.group?.key === INTERNET_KEY,
        canIsolate: true,
      });
    },
    [model],
  );
  const selectedSingle = selectedNode && multi.size === 0 ? model?.nodeById.get(selectedNode) : undefined;
  const pinCount = Object.keys(pins).length;
  const exportMap = async (format: 'svg' | 'png') => {
    if (!model || !layout) return;
    const site = (siteId ?? 'map').replace(/[^a-z0-9-]+/gi, '-');
    await downloadMapImage(format, {
      model,
      layout,
      positions,
      showRegions: layoutMode === 'structured',
      filename: `scanit-${site}-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '')}`,
    });
  };
  const siteZoneList = summary.data?.zones ?? zones.data;
  const empty = model && model.nodes.length === 0;
  const flowTermsWithoutLayer = hasFlowTerms(q) && !layers.includes('i') && !layers.includes('e');
  // First run: no site, a site without zones, or zones nobody reports on yet.
  const firstRun: FirstRunState | null =
    sites.data && !siteId
      ? { hasSite: false, zoneCount: 0, collectorCount: 0 }
      : siteId &&
          siteZoneList &&
          collectors.data &&
          !q &&
          (siteZoneList.length === 0 || siteZoneList.every((z) => z.deviceCount === 0))
        ? {
            hasSite: true,
            zoneCount: siteZoneList.length,
            collectorCount: collectors.data.filter((c) => !c.revoked).length,
          }
        : null;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <h1 className="sr-only">Infrastructure map</h1>
      <QueryBar
        value={q}
        onSubmit={(v) => patch({ q: v || null, focus: null, path: null })}
        vocabulary={vocabulary}
        error={filterError}
        busy={primary.isFetching || loadingZones.size > 0}
        summary={
          model
            ? `${model.counts.devices.toLocaleString()} devices · ${model.counts.externals.toLocaleString()} external · ${(model.counts.links + model.counts.conversations).toLocaleString()} edges`
            : undefined
        }
      />
      <div className="flex flex-wrap items-center gap-2 border-b border-border bg-surface px-3 py-1.5">
        <LensBar
          value={lens.key}
          onChange={pickLens}
          disabled={otZoneIds.length ? undefined : { ot: 'This site has no OT zone with devices' }}
        />
        {!allOpen && openCount > 0 && (
          <span className="text-xs text-muted tabular-nums">
            {openCount} of {zoneCount} zones open
          </span>
        )}
        <div className="flex-1" />
        <div aria-live="polite" className="sr-only">
          {announce}
        </div>
        {primary.isFetching && !primary.isLoading && (
          <span className="flex items-center gap-1 text-xs text-muted" role="status">
            <Spinner /> Refreshing
          </span>
        )}
        <span className="flex items-center gap-1 text-xs text-muted" role="status">
          {loadingZones.size > 0 && (
            <>
              <Spinner />
              Loading{' '}
              {loadingZones.size === 1
                ? loadingZones.has(UNZONED_KEY)
                  ? 'devices without a zone'
                  : `zone ${summary.data?.zones.find((z) => loadingZones.has(z.id))?.name ?? ''}`
                : `${loadingZones.size} zones`}
              …
            </>
          )}
        </span>
        {/* The first-visit tips dock here (shell/Orientation), clear of the graph. */}
        <div id={TIPS_SLOT_ID} className="contents" />
        {model && (grouping.groups.length > 0 || zoneCount > 1) && (
          <GroupControl
            groupBy={groupBy}
            dim={grouping.dim}
            autoDim={groupChoices.autoDim}
            groupCounts={groupChoices.counts}
            zoneCount={groupZoneCount}
            groups={groupRows}
            onGroupBy={setGroupBy}
            onToggle={(k) => toggleZoneGroup(k)}
            onExpandAll={expandAllGroups}
            onCollapseAll={collapseAllGroups}
            clustering={clustersRaw !== '*'}
            onClustering={(on) => patch({ c: on ? null : '*' })}
            unzoned={
              summaryMode && unzonedCount > 0
                ? { count: unzonedCount, open: unzonedOpen, onToggle: () => toggleZone(UNZONED_KEY) }
                : undefined
            }
          />
        )}
        <Menu>
          <MenuTrigger asChild>
            <Button
              size="sm"
              variant="ghost"
              title="Layout, level of detail, layers and export"
              aria-label={layoutMode === 'force' || layersRaw !== null ? 'View (customised)' : 'View'}
            >
              <SlidersHorizontal size={14} aria-hidden /> <span className="hidden sm:inline">View</span>
              {(layoutMode === 'force' || layersRaw !== null) && (
                <span className="h-1.5 w-1.5 rounded-full bg-accent" aria-hidden />
              )}
            </Button>
          </MenuTrigger>
          <MenuContent align="end" className="min-w-64">
            <MenuLabel>Layout</MenuLabel>
            <MenuCheckboxItem checked={layoutMode === 'structured'} onSelect={() => patch({ layout: null })}>
              Structured
              <span className="ml-auto text-2xs text-muted">zones by kind, Purdue level</span>
            </MenuCheckboxItem>
            <MenuCheckboxItem checked={layoutMode === 'force'} onSelect={() => patch({ layout: 'force' })}>
              Force-directed
              <span className="ml-auto text-2xs text-muted">by connectivity</span>
            </MenuCheckboxItem>
            <MenuSeparator />
            <MenuLabel>Detail</MenuLabel>
            <MenuItem onSelect={() => patch({ z: q ? 'none' : null, c: null, o: null, x: null })}>
              Collapse every zone
            </MenuItem>
            <MenuItem
              disabled={allOpen}
              onSelect={() => (deviceTotal > LARGE_EXPAND ? setExpandWarn(true) : patch({ z: 'all' }))}
            >
              Expand all
            </MenuItem>
            {expanded.size > 0 && (
              <MenuItem onSelect={() => patch({ x: null })}>Collapse external groups</MenuItem>
            )}
            {layoutMode === 'structured' && pinCount > 0 && (
              <MenuItem
                onSelect={() => {
                  setPins({});
                  if (siteId) saveJson(pinKey, {});
                }}
              >
                Reset {pinCount} moved node{pinCount > 1 ? 's' : ''}
              </MenuItem>
            )}
            <MenuSeparator />
            <MenuLabel>Layers fetched</MenuLabel>
            {LAYERS.map((l) => (
              <MenuCheckboxItem
                key={l.key}
                checked={layers.includes(l.key)}
                title={l.hint}
                onSelect={(e) => {
                  e.preventDefault();
                  toggleLayer(l.key);
                }}
              >
                {l.label}
              </MenuCheckboxItem>
            ))}
            {model && layout && !empty && (
              <>
                <MenuSeparator />
                <MenuLabel>Export the map as drawn</MenuLabel>
                <MenuItem onSelect={() => void exportMap('svg')}>Map as SVG (vector)</MenuItem>
                <MenuItem onSelect={() => void exportMap('png')}>Map as PNG (image)</MenuItem>
              </>
            )}
          </MenuContent>
        </Menu>
        <Popover>
          <PopoverTrigger asChild>
            {/* Text from 2xl: the toolbar keeps one row at laptop widths. */}
            <Button size="sm" variant="ghost" aria-label="Legend" title="Legend">
              <CircleHelp size={14} aria-hidden />
              <span className="hidden 2xl:inline">Legend</span>
            </Button>
          </PopoverTrigger>
          <PopoverContent align="end" className="w-[40rem] max-w-[92vw]">
            <Legend />
            <p className="mt-3 border-t border-border pt-2 text-xs text-muted">
              Click selects · right-click for actions (isolate, who reaches this, trace a path) · double-click
              isolates · Esc steps back · Shift-click adds to the selection · Shift-drag selects a box · drag
              a node to move it.
            </p>
          </PopoverContent>
        </Popover>
        {/* The text alternative to the canvas: the same devices and filter as a table. */}
        <Link
          to={{
            pathname: '/devices',
            search: `${global ? `${global}&` : '?'}${q ? `q=${encodeURIComponent(q)}` : ''}`,
          }}
          className="inline-flex h-7 items-center gap-1.5 rounded-md px-2 text-sm font-medium whitespace-nowrap hover:bg-surface-3"
          title="The devices of this map, with the same filter, as a table"
          aria-label="As a table"
        >
          {/* Icon only below 2xl, so the toolbar keeps one row at laptop widths. */}
          <Table2 size={14} aria-hidden /> <span className="hidden 2xl:inline">As a table</span>
        </Link>
      </div>

      {!summaryMode && graph.data?.truncated && (
        <Banner tone="warn">
          The server truncated this graph at {MAX_GRAPH_NODES.toLocaleString()} nodes, so some devices and
          edges are missing. Narrow the filter (for example <code className="font-mono">zone:ot</code>) or
          turn off a layer.
        </Banner>
      )}
      {summaryMode && summary.data?.truncated && (
        <Banner tone="warn">
          The overview was limited by the server to its largest flows, so some small zone-to-zone edges are
          missing. Expand a zone or narrow the filter to see all of its traffic.
        </Banner>
      )}
      {summaryMode && parts.some((p) => p.res.truncated) && (
        <Banner tone="warn">
          An expanded zone has more than {PART_MAX_NODES.toLocaleString()} devices and external endpoints;
          only part of it is shown. Narrow the filter to see the rest.
        </Banner>
      )}
      {focusGroup && (
        <Banner
          tone="info"
          action={
            <Button size="sm" onClick={() => patch({ gf: null })}>
              <ArrowLeft size={14} aria-hidden /> Whole map
            </Button>
          }
        >
          Only the group <b className="font-semibold">{focusGroup.label}</b> (
          {plural(focusGroup.zoneIds.length, 'zone')}); edges to the other zones are hidden.
        </Banner>
      )}
      {summaryMode && partError !== undefined && (
        <Banner tone="warn">Some detail could not be loaded: {errorMessage(partError)}</Banner>
      )}
      <div className="relative min-h-0 flex-1 overflow-hidden bg-bg">
        {firstRun ? (
          <FirstRun state={firstRun} user={me.data ?? undefined} />
        ) : !siteId ? (
          <LoadingState label="Loading sites…" />
        ) : layers.length === 0 ? (
          <EmptyState title="All layers are off">
            Pick a lens above, or turn on a layer in the View menu.
          </EmptyState>
        ) : primary.isLoading ? (
          <LoadingState label="Loading the map…" />
        ) : primary.isError && !filterError ? (
          <ErrorState
            error={primary.error}
            title="Could not load the map"
            onRetry={() => void primary.refetch()}
          />
        ) : filterError && !model ? (
          <EmptyState title="The filter is not valid">
            Fix the filter above, or start from an example.
            <ExampleQueries onPick={(v) => patch({ q: v })} />
          </EmptyState>
        ) : empty ? (
          <EmptyState title={q ? 'Nothing matches this filter' : 'Nothing to show in this time window'}>
            {flowTermsWithoutLayer
              ? 'The filter has flow terms but both flow layers are off.'
              : q
                ? 'Try a wider filter or time window. Examples:'
                : 'Widen the time window, or check that collectors are reporting.'}
            {q && <ExampleQueries onPick={(v) => patch({ q: v })} />}
          </EmptyState>
        ) : model && layout ? (
          <Suspense fallback={<LoadingState label="Starting the renderer…" />}>
            <div
              className={cn(
                'absolute inset-y-0 left-0 flex flex-col',
                sel ? 'right-[min(30rem,92vw)]' : 'right-0',
              )}
            >
              <div className="z-20 flex shrink-0 border-b border-border bg-surface/70 px-3 py-1.5">
                <ContextBar
                  lens={lens}
                  onHome={() => {
                    setPathFrom(null);
                    patch({ focus: null, hops: null, dir: null, path: null, sel: null, tab: null });
                  }}
                  focus={
                    model.focus && focusId
                      ? {
                          label: deviceName(focusId) ?? label(model.focus.start),
                          via:
                            model.focus.start !== focusId && focusNode ? label(model.focus.start) : undefined,
                          dir: model.focus.dir,
                          hops: model.focus.hops,
                          upstream: model.focus.upstream,
                          downstream: model.focus.downstream,
                          directional,
                        }
                      : undefined
                  }
                  onDir={(d) => patch({ dir: d === 'both' ? null : d })}
                  onHops={(h) => patch({ hops: h === 1 ? null : String(h) })}
                  onClearFocus={clearFocus}
                  path={
                    path === undefined
                      ? undefined
                      : path && { labels: path.nodes.map((n) => label(n)), hops: path.edges.length }
                  }
                  onClearPath={() => patch({ path: null })}
                  pathFrom={pathFrom ? label(pathFrom) : undefined}
                  onCancelPathFrom={() => setPathFrom(null)}
                  selection={
                    selectedSingle && !focusId
                      ? { label: label(selectedSingle.id), canIsolate: true }
                      : undefined
                  }
                  onIsolate={(d) => selectedSingle && isolate(selectedSingle.id, d)}
                  onTrace={() => selectedSingle && startTrace(selectedSingle.id)}
                  newSince={
                    newOn
                      ? {
                          label: since.fallback ? `${since.label} (no earlier visit known)` : since.label,
                          devices: newDevices.data?.devices.length,
                          conversations: newConvs.data?.conversations.length,
                          capped: !!newDevices.data?.capped || !!newConvs.data?.capped,
                          spec: since.spec,
                          choices: SINCE_CHOICES,
                          onPick: (sp) => since.setSince(sp),
                          listHref: sinceLink('/devices', since.spec),
                        }
                      : undefined
                  }
                  writes={{
                    targets: writeTargetCount,
                    on: writesOn,
                    onToggle: () => patch({ w: writesOn ? null : '1' }),
                  }}
                  protocols={
                    layers.includes('i') || layers.includes('e')
                      ? {
                          items: protoItems,
                          active: activeProtos,
                          onToggle: (p) => patch({ q: toggleProtocol(q, p) || null }),
                          onClear: () => patch({ q: clearProtocols(q) || null }),
                        }
                      : undefined
                  }
                />
              </div>
              <div className="relative min-h-0 flex-1">
                <GraphCanvas
                  ref={canvas}
                  model={model}
                  layout={layout}
                  positions={positions}
                  showRegions={layoutMode === 'structured'}
                  selected={selected}
                  selectedEdge={selectedEdge}
                  path={path ?? null}
                  themeVersion={themeVersion}
                  viewKey={`${siteId}|${layoutMode}|${lens.key}|${focusId ?? ''}|${hops}|${dir}|${focusGroup?.key ?? ''}`}
                  onNodeClick={onNodeClick}
                  onEdgeClick={onEdgeClick}
                  onStageClick={onStageClick}
                  onNodeDoubleClick={onNodeDoubleClick}
                  onBoxSelect={onBoxSelect}
                  onNodeMoved={onNodeMoved}
                  onZoneToggle={toggleZone}
                  canToggleUnzoned={summaryMode}
                  onOutsideToggle={toggleOutside}
                  loadingZones={loadingZones}
                  onNodeContextMenu={onNodeContextMenu}
                  escapeHandledByPage
                  focusNode={model.focus?.start}
                  hero={lens.hero}
                  highlight={highlight}
                />
                <NodeMenu
                  state={nodeMenu}
                  onClose={() => setNodeMenu(null)}
                  onIsolate={isolate}
                  onTrace={startTrace}
                  onDetails={(id) => {
                    const n = model.nodeById.get(id);
                    if (n) {
                      setMulti(new Set());
                      patch({ sel: selForNode(n), tab: null });
                    }
                  }}
                  onExpand={(id) => onNodeDoubleClick(id)}
                />
              </div>
            </div>
          </Suspense>
        ) : null}

        {model && !empty && (
          <div
            className={cn(
              'absolute bottom-3 left-3 z-20 flex flex-col gap-1 rounded-lg border border-border bg-surface p-1 shadow-pop',
            )}
          >
            <IconButton
              label="Zoom in"
              size="sm"
              tooltipSide="right"
              onClick={() => canvas.current?.zoomIn()}
            >
              <Plus size={15} aria-hidden />
            </IconButton>
            <IconButton
              label="Zoom out"
              size="sm"
              tooltipSide="right"
              onClick={() => canvas.current?.zoomOut()}
            >
              <Minus size={15} aria-hidden />
            </IconButton>
            <IconButton
              label="Fit to screen"
              size="sm"
              tooltipSide="right"
              onClick={() => canvas.current?.fit()}
            >
              <Maximize size={15} aria-hidden />
            </IconButton>
          </div>
        )}

        {multiNodes.length > 1 && (
          <div
            role="region"
            aria-label="Selection"
            className="absolute bottom-3 left-1/2 z-20 flex -translate-x-1/2 items-center gap-2 rounded-lg border border-border bg-surface px-3 py-1.5 shadow-pop"
          >
            <span className="text-sm font-medium tabular-nums">{multiNodes.length} selected</span>
            <Button size="sm" onClick={() => setTableOpen(true)}>
              <Table2 size={14} aria-hidden /> Show as table
            </Button>
            {multiNodes.length === 2 && (
              <Button
                size="sm"
                onClick={() =>
                  patch({
                    path: `${encodeURIComponent(multiNodes[0]!.id)}~${encodeURIComponent(multiNodes[1]!.id)}`,
                  })
                }
              >
                <Route size={14} aria-hidden /> Path between them
              </Button>
            )}
            <Button size="sm" variant="ghost" onClick={() => setMulti(new Set())}>
              Clear
            </Button>
          </div>
        )}

        <DetailHost
          graph={panelData}
          model={model ?? undefined}
          map={{
            showOnMap: (id) => {
              const target = model?.nodeById.has(id) ? id : model?.externalNode.get(id);
              if (target) canvas.current?.centerOn(target);
              else if (model?.deviceNode.has(id)) {
                // Folded into a zone or cluster: selecting it pins it, then centre on it.
                patch({ sel: `d:${id}` });
                setPendingCenter(id);
              } else {
                // Not in the current view: drop the filter and focus, then centre on it.
                patch({ q: null, focus: null, sel: `d:${id}` });
                setPendingCenter(id);
              }
            },
            focus: (id) => isolate(id, 'both'),
            pathFrom: startTrace,
            toggleGroup,
            isExpanded: (k) => expanded.has(k),
            toggleZone,
            toggleCluster,
          }}
        />
      </div>
      <Dialog
        open={expandWarn}
        onOpenChange={setExpandWarn}
        title={`Expand all ${deviceTotal.toLocaleString()} devices?`}
        description="Every zone will be fetched and drawn. In the clustered view, large groups of same-kind end devices in a zone are one node each until you open them, which keeps the map readable and responsive. Drawing every device individually can make the map slow."
        footer={
          <>
            <Button onClick={() => setExpandWarn(false)}>Cancel</Button>
            <Button
              onClick={() => {
                setExpandWarn(false);
                patch({ z: 'all', c: '*' });
              }}
            >
              Every device
            </Button>
            <Button
              variant="primary"
              onClick={() => {
                setExpandWarn(false);
                patch({ z: 'all', c: null });
              }}
            >
              Clustered view
            </Button>
          </>
        }
      />
      <SelectionTable
        open={tableOpen}
        onOpenChange={setTableOpen}
        nodes={multiNodes}
        zones={model?.zones ?? []}
      />
    </div>
  );
}
