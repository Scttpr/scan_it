/**
 * WebGL map (Sigma.js v4 + graphology). The component owns the renderer; React only
 * passes data and selection down and receives interaction callbacks.
 *
 * Layers, bottom to top:
 *   regions (2D canvas)  zone boxes and the outside band, with their headers
 *   stage   (WebGL)      edges and nodes
 *   deco    (2D canvas)  kind glyphs, outlines, selection rings and all node labels
 *
 * Labels are drawn here rather than by Sigma so they can be decluttered by priority and
 * get a halo that keeps them readable over edges in both themes.
 *
 * Every string drawn here comes from the API and is untrusted: it is only ever passed to
 * canvas text drawing or set as `textContent`, never to the DOM as markup.
 */
import { MultiGraph } from 'graphology';
import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from 'react';
import Sigma from 'sigma';
import {
  extremityArrow,
  layerDashed,
  layerFill,
  layerPlain,
  pathCurved,
  pathLine,
  sdfCircle,
  sdfDiamond,
  sdfSquare,
  sdfTriangle,
} from 'sigma/rendering';

import { deviceKindLabel } from '@/api/labels';
import { clip } from '@/lib/format';
import { ESTIMATE_MARK, GUESSED_MARK, volumeText, WRITES_MARK } from '@/lib/proto';
import { prefersReducedMotion } from '@/lib/theme';

import { mix, withAlpha } from './color';
import type { Layout, Point, Region } from './layout';
import { HEADER, nodeRadius, TIER_CELL_W, TIER_ROW_H } from './layout';
import type { GEdge, GNode, GraphModel } from './model';
import {
  edgeConversationCount,
  edgeFlags,
  edgeLinkCount,
  edgeWidth,
  nodeCount,
  summaryProtocols,
  topProtocols,
  zoneNodeId,
} from './model';
import type { Obstacle, LabelCandidate, Rect } from './labels';
import { placeLabels } from './labels';
import type { EdgeClass, Palette } from './palette';
import { FAMILY_SHAPE, kindFamily, kindGlyph, readPalette, zoneTone } from './palette';
import type { PathResult } from './path';
import type { Routing, Side, Trunk } from './routing';
import { distanceToPolyline, routeEdges } from './routing';
import { framingBox } from './frame';
import { getLinkHover, subscribeLinkHover } from './linkHover';
import { nodeColor, nodeLabel, plural } from './nodeStyle';
import type { NewHighlight } from './newness';
import type { WriteTarget } from './writes';
import { writeTargets, writeTargetText } from './writes';
import { groupZoneId } from './zoneGroups';

export interface GraphCanvasHandle {
  fit(): void;
  zoomIn(): void;
  zoomOut(): void;
  centerOn(id: string): void;
  /** Frames these zones (after an expansion), so their devices are drawn at a readable size. */
  zoomToZones(zoneIds: readonly string[]): void;
  /**
   * Frames these nodes (a traced path, an isolated neighbourhood) with some padding, in the
   * canvas as it is now (it already leaves room for the side panel). Never zooms out past
   * the full view, nor in so far that the nodes lose their context.
   */
  frameNodes(ids: readonly string[]): void;
}

export interface GraphCanvasProps {
  model: GraphModel;
  layout: Layout;
  /** Final node positions (structured layout or force layout), screen-like coordinates. */
  positions: ReadonlyMap<string, Point>;
  showRegions: boolean;
  selected: ReadonlySet<string>;
  selectedEdge?: string;
  path?: PathResult | null;
  themeVersion: number;
  /** Changes when the camera should be reset (site or layout mode change). */
  viewKey: string;
  onNodeClick: (id: string, additive: boolean) => void;
  onEdgeClick: (id: string) => void;
  onStageClick: () => void;
  onNodeDoubleClick: (id: string) => void;
  onBoxSelect: (ids: string[]) => void;
  onNodeMoved?: (id: string, p: Point) => void;
  /** A zone header was clicked: expand or collapse that zone. */
  onZoneToggle?: (zoneId: string) => void;
  /** Zones whose devices are being fetched: their header shows a spinner. */
  loadingZones?: ReadonlySet<string>;
  /** The "No zone" box header opens and closes the unzoned devices (`onZoneToggle('__nozone')`). */
  canToggleUnzoned?: boolean;
  /** The Internet header was clicked: fold or unfold the organisations. */
  onOutsideToggle?: () => void;
  /** Right click (or the context-menu key) on a node, at viewport coordinates of the canvas. */
  onNodeContextMenu?: (id: string, x: number, y: number) => void;
  /** Escape is handled by the page (one level at a time) instead of clearing the selection. */
  escapeHandledByPage?: boolean;
  /** Node the view is isolated around: drawn with a distinct ring. */
  focusNode?: string;
  /**
   * The edge class the current lens is about: drawn strongest while the others recede.
   * Edges with observed OT writes always stand out.
   */
  hero?: EdgeClass;
  /**
   * "New" lens: these nodes and edges at full strength, the rest muted (until something is
   * hovered, selected or traced); new devices get a "NEW" tag and zones a "3 new" badge.
   */
  highlight?: NewHighlight;
}

interface NodeState {
  lit: boolean;
  selected: boolean;
}
interface EdgeState {
  lit: boolean;
}
interface GraphState {
  spot: boolean;
  /** Converts an edge width in screen pixels to Sigma size units at the current zoom. */
  edgeK: number;
}

type Renderer = Sigma<
  Record<string, unknown>,
  Record<string, unknown>,
  Record<string, unknown>,
  NodeState,
  EdgeState,
  GraphState
>;

/** Region of the devices without a zone (layout.ts). */
const UNZONED_REGION = '__nozone';
const LABEL_FONT = 'Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';
const MAX_ANIMATED_NODES = 3000;
const MAX_LABELS = 260;
const TIER_FONT = `600 9px ${LABEL_FONT}`;
/** Smallest frame fitted to the screen, in layout units (see the data effect). */
const MIN_FRAME_W = 920;
const MIN_FRAME_H = 540;

function describe(n: GNode, model: GraphModel): string {
  const zone = model.zones.find((z) => z.id === n.zoneId)?.name ?? 'no zone';
  if (n.type === 'zone' && n.zoneGroup)
    return `Zone group ${n.label}, collapsed, ${plural(n.zoneGroup.zones.length, 'zone')}, ${plural(nodeCount(n), 'device')}, ${n.degree} connections. Press Enter to show its zones.`;
  if (n.type === 'zone')
    return `Zone ${n.label}, collapsed, ${plural(nodeCount(n), 'device')}, ${n.degree} connections. Press Enter to expand.`;
  if (n.type === 'cluster')
    return `${nodeLabel(n)} in zone ${zone}, shown as one cluster, ${n.degree} connections. Press Enter to expand.`;
  if (n.type === 'group')
    return `${n.label}, group of ${nodeCount(n)} external endpoints${n.thirdParty ? ', third party' : ''}, ${n.degree} connections`;
  if (n.type === 'external')
    return `${n.label}, external endpoint${n.thirdParty ? ', third party' : ''}, ${n.degree} connections`;
  return `${n.label}, ${deviceKindLabel(n.kind ?? 0)}${n.provisional ? ', provisional' : ''}, zone ${zone}, ${n.degree} connections`;
}

function labelPriority(n: GNode): number {
  switch (n.type) {
    case 'zone':
      return n.zoneGroup ? 520 : 500;
    case 'cluster':
      return 400;
    case 'group':
      return 300 + Math.min(60, n.degree) + (n.thirdParty ? 80 : 0);
    case 'external':
      return 150 + (n.thirdParty ? 150 : 0);
    default: {
      const f = kindFamily(n.kind);
      return (n.pinned ? 260 : f === 'network' || f === 'security' ? 200 : 100) + Math.min(50, n.degree);
    }
  }
}

function edgeSummary(e: GEdge, model: GraphModel): string[] {
  const name = (id: string) => {
    const n = model.nodeById.get(id);
    return n ? (n.type === 'cluster' ? nodeLabel(n) : n.label) : id;
  };
  if (e.cls === 'physical') {
    if (e.links)
      return [
        `${name(e.source)} — ${name(e.target)}`,
        plural(edgeLinkCount(e), 'physical link'),
        'Click for ports',
      ];
    return [
      `${name(e.source)} — ${name(e.target)}`,
      `Physical link${e.link?.aInterface ? ` · ${e.link.aInterface}` : ''}${e.link?.bInterface ? ` ↔ ${e.link.bInterface}` : ''}`,
    ];
  }
  const cls = e.cls === 'third_party' ? 'Third-party access' : e.cls === 'internet' ? 'Internet' : 'Internal';
  const f = edgeFlags(e);
  const writes = f.writes ? `${WRITES_MARK} Writes to OT devices observed on this path` : '';
  if (e.summaries) {
    const protos = summaryProtocols(e.summaries, 4);
    return [
      `${name(e.source)} ${e.bidirectional ? '↔' : '→'} ${name(e.target)}`,
      `${cls} · ${plural(edgeConversationCount(e), 'conversation')} · ${volumeText(e.bytes, f.sampled)}`,
      protos.join(', '),
      writes,
      protos.some((p) => p.endsWith(GUESSED_MARK)) ? `${GUESSED_MARK} = guessed from the port number` : '',
      f.sampled ? `${ESTIMATE_MARK} = estimated from sampled traffic` : '',
      'Overview total · click for detail',
    ].filter(Boolean);
  }
  const guessed = e.conversations.some((c) => c.appProto && !c.appProtoDecoded);
  const flows = e.conversations.reduce((a, c) => a + Number(c.flows), 0);
  return [
    `${name(e.source)} ${e.bidirectional ? '↔' : '→'} ${name(e.target)}`,
    `${cls} · ${plural(edgeConversationCount(e), 'conversation')} · ${
      f.sightingsOnly
        ? `seen ${plural(flows, 'time')} (agent, no byte count)`
        : volumeText(e.bytes, f.sampled)
    }`,
    f.tools.length ? `Tool: ${f.tools.join(', ')}` : '',
    f.accounts.length ? `Account: ${f.accounts.join(', ')}` : '',
    topProtocols(e.conversations).join(', '),
    writes,
    guessed ? `${GUESSED_MARK} = guessed from the port number` : '',
    f.sampled ? `${ESTIMATE_MARK} = estimated from sampled traffic` : '',
  ].filter(Boolean);
}

/**
 * How strongly an edge class is drawn under the current lens: the hero class leads, routine
 * classes (above all internet traffic) recede, and observed OT writes always stand out.
 */
export function emphasis(
  cls: EdgeClass,
  writes: boolean,
  hero: EdgeClass | undefined,
): { alpha: number; width: number; hero: boolean } {
  if (writes || (hero !== undefined && cls === hero)) return { alpha: 1.5, width: 1.25, hero: true };
  if (hero === undefined) return { alpha: 1, width: 1, hero: false };
  switch (cls) {
    case 'internet':
      return { alpha: 0.55, width: 0.6, hero: false };
    case 'third_party':
      return { alpha: 0.85, width: 0.9, hero: false };
    default:
      return { alpha: 0.7, width: 0.8, hero: false };
  }
}

function buildGraph(
  model: GraphModel,
  start: ReadonlyMap<string, Point>,
  p: Palette,
  hero: EdgeClass | undefined,
  routed: ReadonlyMap<string, string> | undefined,
  /** Final positions (the start ones can be mid-animation): edges running along a row bow. */
  final: ReadonlyMap<string, Point> = start,
): MultiGraph {
  const g = new MultiGraph();
  const zoneKinds = new Map(model.zones.map((z) => [z.id, zoneTone(z.kind)]));
  for (const n of model.nodes) {
    const pos = start.get(n.id) ?? { x: 0, y: 0 };
    g.addNode(n.id, {
      x: pos.x,
      y: -pos.y,
      size: nodeRadius(n),
      color: nodeColor(n, zoneKinds, p),
      shape: n.type === 'device' ? FAMILY_SHAPE[kindFamily(n.kind)] : n.type === 'zone' ? 'square' : 'circle',
    });
  }
  const pairOf = (e: GEdge) => (e.source < e.target ? `${e.source}|${e.target}` : `${e.target}|${e.source}`);
  const cabled = new Set(model.edges.filter((e) => e.cls === 'physical').map(pairOf));
  const pairSeen = new Map<string, number>();
  for (const e of model.edges) {
    if (!g.hasNode(e.source) || !g.hasNode(e.target)) continue;
    const flow = e.cls !== 'physical';
    const pair = pairOf(e);
    // Parallel flows between the same two nodes (and a flow over a cable) fan out; a lone
    // flow is drawn almost straight so the overview does not turn into crossing arcs.
    const nth = (pairSeen.get(pair) ?? 0) + (flow && cabled.has(pair) && !pairSeen.has(pair) ? 1 : 0);
    pairSeen.set(pair, nth + 1);
    const inferred = e.link?.kind === 5;
    const writes = edgeFlags(e).writes;
    const em = emphasis(e.cls, writes, hero);
    // Inside a box (routing on, the edge not routed): detail that recedes until a node or
    // the edge is hovered or selected. Third-party hops, OT writes and cabling under the
    // cabling lens keep their full weight.
    const quiet =
      routed !== undefined &&
      !routed.has(e.id) &&
      !writes &&
      e.cls !== 'third_party' &&
      !(hero === 'physical' && e.cls === 'physical');
    // An edge running along a row (or down a column) of the grid would pass over the nodes
    // in between: it bows out instead.
    const pa = final.get(e.source);
    const pb = final.get(e.target);
    const along =
      !!pa &&
      !!pb &&
      ((Math.abs(pa.y - pb.y) < 6 && Math.abs(pa.x - pb.x) > TIER_CELL_W * 1.3) ||
        (Math.abs(pa.x - pb.x) < 6 && Math.abs(pa.y - pb.y) > TIER_ROW_H * 1.3));
    const attrs = {
      size: quiet ? Math.min(1, edgeWidth(e) * em.width) : edgeWidth(e) * em.width,
      color: quiet
        ? mix(p.edge[e.cls], p.muted, 0.3)
        : em.hero || e.cls !== 'internet' || !hero
          ? p.edge[e.cls]
          : mix(p.edge.internet, p.muted, 0.4),
      // Edges between two boxes are drawn as routed trunks on the 2D layer instead.
      routed: routed?.has(e.id) ?? false,
      // Cabling inside a box under a flow lens: shown only with its node or edge lit.
      reveal: quiet && e.cls === 'physical',
      // Flows are curved so that edges sharing an end do not fan out as straight spokes
      // and a flow never hides the cable it runs over; parallel edges get more curvature.
      path: flow || (along && quiet) ? 'curved' : 'straight',
      head: flow ? 'arrow' : 'none',
      tail: flow && e.bidirectional ? 'arrow' : 'none',
      curvature: flow ? (nth === 0 ? (along ? 0.2 : 0.035) : 0.06 + nth * 0.11) : along && quiet ? 0.2 : 0,
      baseOpacity: quiet
        ? em.hero
          ? 0.2
          : 0.12
        : Math.min(
            0.95,
            em.alpha *
              (e.cls === 'physical'
                ? 0.8
                : e.cls === 'third_party'
                  ? 0.95
                  : e.aggregated
                    ? 0.62
                    : e.cls === 'internet'
                      ? 0.3
                      : 0.34),
          ),
      dash: e.cls === 'third_party' ? 9 : inferred ? 3 : 0,
      gap: e.cls === 'third_party' ? 5 : inferred ? 4 : 0,
      gapColor: p.bg,
      z: quiet
        ? 0
        : em.hero
          ? 4
          : e.cls === 'third_party'
            ? 3
            : e.cls === 'internet'
              ? 2
              : e.cls === 'internal'
                ? 1
                : 0,
    };
    if (flow) g.addDirectedEdgeWithKey(e.id, e.source, e.target, attrs);
    else g.addUndirectedEdgeWithKey(e.id, e.source, e.target, attrs);
  }
  return g;
}

/** Like fitText, but a name ending in a number keeps its end: "office-b012" -> "offi…b012". */
function fitMiddle(ctx: CanvasRenderingContext2D, text: string, maxWidth: number): string {
  if (ctx.measureText(text).width <= maxWidth) return text;
  const tail = text.slice(-Math.min(5, Math.floor(text.length / 3)));
  if (tail.length < 3 || !/\d$/.test(text)) return fitText(ctx, text, maxWidth);
  const head = fitText(ctx, text.slice(0, text.length - tail.length), maxWidth - ctx.measureText(tail).width);
  return head.length > 1 ? `${head}${tail}` : fitText(ctx, text, maxWidth);
}

/** Truncates with an ellipsis so the text fits `maxWidth` pixels. */
function fitText(ctx: CanvasRenderingContext2D, text: string, maxWidth: number): string {
  if (maxWidth <= 0) return '';
  if (ctx.measureText(text).width <= maxWidth) return text;
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (ctx.measureText(`${text.slice(0, mid)}…`).width <= maxWidth) lo = mid;
    else hi = mid - 1;
  }
  return lo > 0 ? `${text.slice(0, lo)}…` : '';
}

const easeOut = (t: number) => 1 - (1 - t) ** 3;

export const GraphCanvas = forwardRef<GraphCanvasHandle, GraphCanvasProps>(function GraphCanvas(props, ref) {
  const containerRef = useRef<HTMLDivElement>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  const tipRef = useRef<HTMLDivElement>(null);
  const rendererRef = useRef<Renderer | null>(null);
  const propsRef = useRef(props);
  propsRef.current = props;
  const paletteRef = useRef<Palette>(readPalette());
  const hoverRef = useRef<string | null>(null);
  const litRef = useRef<{ nodes: string[]; edges: string[] }>({ nodes: [], edges: [] });
  const selectedRef = useRef<string[]>([]);
  const lastViewKey = useRef('');
  const edgeScaleRef = useRef<() => void>(() => undefined);
  /** What is on screen right now (mid-animation included), in layout coordinates. */
  const shownPos = useRef<Map<string, Point>>(new Map());
  const shownRegions = useRef<Region[]>([]);
  const animRef = useRef(0);
  const labelWidths = useRef<Map<string, number>>(new Map());
  /** Trunks between boxes (structured layout only). */
  const routingRef = useRef<Routing | null>(null);
  /** Boxes are moving: trunks are routed for the final layout, so they wait. */
  const animatingRef = useRef(false);
  const hoverTrunkRef = useRef<string | null>(null);
  /** Edges with observed OT writes: their stubs and outlines always show. */
  const writeEdgesRef = useRef<ReadonlySet<string>>(new Set());
  /** Written-to node -> its writers: one "W" marker per node rather than one per edge. */
  const writeTargetsRef = useRef<ReadonlyMap<string, WriteTarget>>(new Map());
  /** Peer lit from outside the map (a row hovered in the device panel). */
  const linkPeerRef = useRef<string | null>(null);
  const [announce, setAnnounce] = useState('');
  const [webglError, setWebglError] = useState('');

  // ---- spotlight (hover neighbourhood, path or selected edge) -----------------------------
  const applySpotlight = () => {
    const r = rendererRef.current;
    if (!r) return;
    const g = r.getGraph();
    const prev = litRef.current;
    const prevNodes = prev.nodes.filter((n) => g.hasNode(n));
    const prevEdges = prev.edges.filter((e) => g.hasEdge(e));
    if (prevNodes.length) r.setNodesState(prevNodes, { lit: false });
    if (prevEdges.length) r.setEdgesState(prevEdges, { lit: false });
    let nodes: string[] = [];
    let edges: string[] = [];
    const hover = hoverRef.current;
    const { path, selectedEdge, selected, model } = propsRef.current;
    const trunk = hoverTrunkRef.current
      ? routingRef.current?.trunks.find((t) => t.id === hoverTrunkRef.current)
      : undefined;
    // A peer row hovered in the device panel: that peer, the device and the edges between.
    const link = getLinkHover();
    const resolve = (id: string) =>
      g.hasNode(id) ? id : (model.deviceNode.get(id) ?? model.externalNode.get(id));
    const la = link ? resolve(link.from) : undefined;
    const lb = link ? resolve(link.to) : undefined;
    linkPeerRef.current = null;
    // A single selected device (or endpoint): it and its edges at full strength.
    const one = selected.size === 1 ? [...selected][0]! : undefined;
    const selNode = one && g.hasNode(one) && model.nodeById.get(one)?.type !== 'zone' ? one : undefined;
    if (hover && g.hasNode(hover)) {
      nodes = [hover, ...g.neighbors(hover)];
      edges = g.edges(hover);
    } else if (trunk) {
      nodes = [...new Set([...trunk.a.nodes, ...trunk.b.nodes].map((n) => n.id))].filter((n) => g.hasNode(n));
      edges = trunk.edges.filter((e) => g.hasEdge(e));
    } else if (la && lb && la !== lb && g.hasNode(la) && g.hasNode(lb)) {
      nodes = [la, lb];
      edges = g.edges(la).filter((e) => g.opposite(la, e) === lb);
      linkPeerRef.current = lb;
    } else if (path) {
      nodes = path.nodes.filter((n) => g.hasNode(n));
      edges = path.edges.filter((e) => g.hasEdge(e));
    } else if (selectedEdge && g.hasEdge(selectedEdge)) {
      nodes = [g.source(selectedEdge), g.target(selectedEdge)];
      edges = [selectedEdge];
    } else if (selNode) {
      nodes = [selNode, ...g.neighbors(selNode)];
      edges = g.edges(selNode);
    } else if (propsRef.current.highlight?.nodes.size) {
      const h = propsRef.current.highlight;
      nodes = [...h.nodes].filter((n) => g.hasNode(n));
      edges = [...h.edges].filter((e) => g.hasEdge(e));
    }
    if (nodes.length) r.setNodesState(nodes, { lit: true });
    if (edges.length) r.setEdgesState(edges, { lit: true });
    litRef.current = { nodes, edges };
    r.setGraphState({ spot: nodes.length > 0 });
    r.scheduleRender();
  };

  const applySelection = () => {
    const r = rendererRef.current;
    if (!r) return;
    const g = r.getGraph();
    const prev = selectedRef.current.filter((n) => g.hasNode(n));
    if (prev.length) r.setNodesState(prev, { selected: false });
    const next = [...propsRef.current.selected].filter((n) => g.hasNode(n));
    if (next.length) r.setNodesState(next, { selected: true });
    selectedRef.current = next;
    r.scheduleRender();
  };

  // ---- tooltip ----------------------------------------------------------------------------
  const showTip = (lines: string[], x: number, y: number) => {
    const tip = tipRef.current;
    const host = containerRef.current;
    if (!tip || !host) return;
    tip.replaceChildren(
      ...lines.map((line, i) => {
        const div = document.createElement('div');
        div.textContent = line;
        if (i === 0) div.className = 'font-medium';
        else div.className = 'text-muted';
        return div;
      }),
    );
    tip.style.display = 'block';
    const w = host.clientWidth;
    tip.style.left = `${Math.min(Math.max(8, x + 14), Math.max(8, w - tip.offsetWidth - 8))}px`;
    tip.style.top = `${Math.max(8, y + 16)}px`;
  };
  const hideTip = () => {
    if (tipRef.current) tipRef.current.style.display = 'none';
  };

  // ---- 2D layers --------------------------------------------------------------------------
  const prepare = (canvas: HTMLCanvasElement): CanvasRenderingContext2D | null => {
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;
    const ratio = canvas.clientWidth ? canvas.width / canvas.clientWidth : 1;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, canvas.clientWidth, canvas.clientHeight);
    return ctx;
  };

  /** Header rectangle of a region in viewport pixels, for drawing and hit-testing. */
  const headerRect = (r: Renderer, reg: Region) => {
    const a = r.graphToViewport({ x: reg.x, y: -reg.y });
    const b = r.graphToViewport({ x: reg.x + reg.w, y: -(reg.y + HEADER) });
    return { x: a.x, y: a.y, w: b.x - a.x, h: Math.max(18, b.y - a.y) };
  };

  /** Tier separators and captions of an expanded zone, in viewport pixels (none when small). */
  const tierMarks = (r: Renderer, reg: Region) => {
    if (!reg.tiers) return [];
    const a = r.graphToViewport({ x: reg.x, y: -reg.y });
    const b = r.graphToViewport({ x: reg.x + reg.w, y: -(reg.y + reg.h) });
    // Too small to read: the grid speaks for itself.
    if (b.x - a.x < 220 || (b.x - a.x) / reg.w < 0.45) return [];
    return reg.tiers.map((t) => {
      const lineY = r.graphToViewport({ x: reg.x, y: -t.y }).y;
      return {
        text: t.label.toUpperCase(),
        first: t.first,
        lineY,
        x: a.x + 10,
        y: t.first ? lineY + 1 : lineY + 4,
      };
    });
  };

  /** The "No zone" box opens and closes like a zone when the page allows it (overview). */
  const unzonedToggle = (reg: Region) =>
    reg.id === UNZONED_REGION && !reg.zone && !!propsRef.current.canToggleUnzoned;

  /** Captions of open zone groups drawn last, viewport pixels (hit-testing, label obstacles). */
  const pillsRef = useRef<Array<{ key: string; label: string; zones: number; rect: Rect }>>([]);
  const pillAt = (x: number, y: number) =>
    propsRef.current.showRegions
      ? pillsRef.current.find((p) => x >= p.rect[0] && x <= p.rect[2] && y >= p.rect[1] && y <= p.rect[3])
      : undefined;

  const regionAt = (r: Renderer, x: number, y: number): Region | undefined => {
    if (!propsRef.current.showRegions) return undefined;
    for (const reg of shownRegions.current) {
      if (reg.type === 'third_party' || (reg.type === 'zone' && !reg.zone && !unzonedToggle(reg))) continue;
      const h = headerRect(r, reg);
      if (x >= h.x && x <= h.x + h.w && y >= h.y && y <= h.y + h.h) return reg;
    }
    return undefined;
  };

  const drawRegions = (r: Renderer, canvas: HTMLCanvasElement) => {
    const ctx = prepare(canvas);
    if (!ctx) return;
    if (!propsRef.current.showRegions) {
      pillsRef.current = [];
      drawWriteCasings(r, ctx);
      return;
    }
    const p = paletteRef.current;
    const frames = animatingRef.current ? [] : propsRef.current.layout.groupFrames;
    // Open zone groups: a dashed frame around their zones (one per row), under everything.
    for (const f of frames) {
      const a = r.graphToViewport({ x: f.x, y: -f.y });
      const b = r.graphToViewport({ x: f.x + f.w, y: -(f.y + f.h) });
      ctx.beginPath();
      ctx.roundRect(a.x, a.y, b.x - a.x, b.y - a.y, Math.max(0, Math.min(14, (b.x - a.x) / 10)));
      ctx.fillStyle = withAlpha(p.muted, 0.04);
      ctx.fill();
      ctx.setLineDash([6, 4]);
      ctx.lineWidth = 1.25;
      ctx.strokeStyle = withAlpha(p.muted, 0.7);
      ctx.stroke();
      ctx.setLineDash([]);
    }
    // Two passes: box frames, then the write outlines, the trunks and their stubs, then the
    // headers on top (a stub entering through the top of a box must not run over its title).
    for (const pass of [0, 1] as const) {
      if (pass === 1) {
        drawWriteCasings(r, ctx);
        drawTrunks(r, ctx);
      }
      for (const reg of shownRegions.current) {
        const a = r.graphToViewport({ x: reg.x, y: -reg.y });
        const b = r.graphToViewport({ x: reg.x + reg.w, y: -(reg.y + reg.h) });
        const w = b.x - a.x;
        const h = b.y - a.y;
        if (b.x < 0 || b.y < 0 || a.x > canvas.clientWidth || a.y > canvas.clientHeight) continue;
        const color = regionColor(reg, p);
        if (w <= 0 || h <= 0) continue;
        const fill = reg.type !== 'zone' ? 0.05 : reg.collapsed ? 0.1 : 0.06;
        if (pass === 0) {
          const radius = Math.max(0, Math.min(10, w / 8, h / 8));
          if (reg.groupZones) {
            // A collapsed zone group reads as a stack of boxes: shape, not colour alone.
            const off = Math.max(3, Math.min(7, w / 36));
            for (const k of [2, 1]) {
              ctx.beginPath();
              ctx.roundRect(a.x + off * k, a.y - off * k, w, h, radius);
              ctx.fillStyle = mix(p.bg, color, fill * (3 - k) * 0.5);
              ctx.fill();
              ctx.lineWidth = 1;
              ctx.strokeStyle = withAlpha(color, 0.7);
              ctx.stroke();
            }
          }
          ctx.beginPath();
          ctx.roundRect(a.x, a.y, w, h, radius);
          // Opaque over the stack behind a group; translucent otherwise (frames show through).
          ctx.fillStyle = reg.groupZones ? mix(p.bg, color, fill) : withAlpha(color, fill);
          ctx.fill();
          ctx.lineWidth = 1.25;
          ctx.strokeStyle = withAlpha(color, 0.6);
          // Outside band and passive-only zones get a dashed frame: not colour alone.
          ctx.setLineDash(reg.type !== 'zone' ? [6, 4] : reg.zone?.passiveOnly ? [2, 3] : []);
          ctx.stroke();
          ctx.setLineDash([]);
          continue;
        }
        if (w < 54 || h < 22) continue;
        // Text halo in the box's own tint masks the stubs running under the header.
        const halo = mix(p.bg, color, fill);
        ctx.lineJoin = 'round';

        // Tiers of an expanded zone: a hairline between them and a small caption.
        for (const m of tierMarks(r, reg)) {
          if (!m.first) {
            ctx.beginPath();
            ctx.moveTo(a.x + 8, m.lineY);
            ctx.lineTo(b.x - 8, m.lineY);
            ctx.setLineDash([3, 4]);
            ctx.lineWidth = 1;
            ctx.strokeStyle = withAlpha(color, 0.35);
            ctx.stroke();
            ctx.setLineDash([]);
          }
          ctx.font = TIER_FONT;
          ctx.textAlign = 'left';
          ctx.textBaseline = 'top';
          ctx.lineWidth = 4;
          ctx.strokeStyle = halo;
          ctx.strokeText(m.text, m.x, m.y);
          ctx.fillStyle = withAlpha(mix(color, p.muted, 0.5), 0.95);
          ctx.fillText(m.text, m.x, m.y);
        }

        // Header: tag, title, subtitle and an expand / collapse mark. Everything is fitted
        // to the box width and truncated with an ellipsis (the full text is in the tooltip).
        const scale = w / reg.w;
        const size = Math.max(10.5, Math.min(15, 13 * scale * 1.5));
        const pad = Math.max(5, Math.min(10, 8 * scale * 1.5));
        const toggle =
          (reg.type === 'zone' && reg.zone) || reg.type === 'internet' || unzonedToggle(reg) ? size + 4 : 0;
        const loading = !!reg.zone && !!propsRef.current.loadingZones?.has(reg.zone.id);
        let x = a.x + pad;
        const y = a.y + pad;
        let room = w - 2 * pad - toggle;
        ctx.textBaseline = 'top';
        ctx.textAlign = 'left';
        ctx.font = `700 ${size - 1.5}px ${LABEL_FONT}`;
        const tag = regionTag(reg);
        if (tag) {
          const tagW = ctx.measureText(tag).width + 9;
          if (tagW < room * 0.6) {
            ctx.fillStyle = color;
            ctx.beginPath();
            ctx.roundRect(x, y - 1, tagW, size + 4, 3);
            ctx.fill();
            ctx.fillStyle = p.bg;
            ctx.fillText(tag, x + 4.5, y + 1.5);
            x += tagW + 6;
            room -= tagW + 6;
          }
        }
        ctx.font = `600 ${size}px ${LABEL_FONT}`;
        ctx.fillStyle = mix(color, p.fg, 0.5);
        // Numbered zone names differ at the end (office-b012, office-b013): keep the end.
        const title = fitMiddle(ctx, clip(reg.title, 60), room);
        ctx.lineWidth = 5;
        ctx.strokeStyle = halo;
        ctx.strokeText(title, x, y + 1);
        ctx.fillText(title, x, y + 1);
        const titleW = ctx.measureText(title).width;
        room -= titleW + 10;
        if (room > 60 && title === clip(reg.title, 60)) {
          ctx.font = `400 ${Math.max(10, size - 2)}px ${LABEL_FONT}`;
          ctx.fillStyle = p.muted;
          // Drop trailing parts rather than cut words: "11 devices · Purdue L3 · 10.100.0.0/24"
          // becomes "11 devices · Purdue L3", then "11 devices" (the full text is in the tooltip).
          const parts = (
            reg.groupZones
              ? // A group: its zone count is in the tag; then its devices.
                [plural(reg.count, 'device'), `${reg.groupZones} zones`]
              : reg.type === 'zone'
                ? [loading ? 'loading devices…' : plural(reg.count, 'device'), ...reg.subtitle.split(' · ')]
                : reg.subtitle.split(' · ')
          ).filter(Boolean);
          for (let k = parts.length; k > 0; k--) {
            const sub = clip(parts.slice(0, k).join(' · '), 90);
            if (ctx.measureText(sub).width <= room) {
              ctx.lineWidth = 5;
              ctx.strokeStyle = halo;
              ctx.strokeText(sub, x + titleW + 10, y + 2);
              ctx.fillText(sub, x + titleW + 10, y + 2);
              break;
            }
          }
        }
        if (toggle && loading) {
          // Spinner in place of the toggle while the zone's devices load (a still arc when
          // the user prefers reduced motion; the header text says "loading" either way).
          const cx = a.x + w - pad - size / 2;
          const cy = y + size / 2;
          const start = prefersReducedMotion() ? 0 : ((performance.now() / 600) % 1) * Math.PI * 2;
          ctx.strokeStyle = mix(color, p.fg, 0.4);
          ctx.lineWidth = 2;
          ctx.beginPath();
          ctx.arc(cx, cy, size / 2 - 1.5, start, start + Math.PI * 1.4);
          ctx.stroke();
        } else if (toggle) {
          const tx = a.x + w - pad - size;
          ctx.strokeStyle = mix(color, p.fg, 0.4);
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          ctx.roundRect(tx, y - 0.5, size + 1, size + 1, 3);
          ctx.stroke();
          ctx.beginPath();
          ctx.moveTo(tx + 3.5, y + size / 2);
          ctx.lineTo(tx + size - 2.5, y + size / 2);
          if (reg.collapsed) {
            ctx.moveTo(tx + size / 2 + 0.5, y + 3);
            ctx.lineTo(tx + size / 2 + 0.5, y + size - 3);
          }
          ctx.stroke();
        }
      }
    }
    // Captions of open groups, on the frame's top line like a fieldset legend: name, zone
    // count and a fold mark. A click folds the group back into one node.
    const pills: typeof pillsRef.current = [];
    ctx.font = `600 11px ${LABEL_FONT}`;
    ctx.textBaseline = 'middle';
    ctx.textAlign = 'left';
    for (const f of frames) {
      if (!f.first) continue;
      const a = r.graphToViewport({ x: f.x, y: -f.y });
      const b = r.graphToViewport({ x: f.x + f.w, y: -f.y });
      if (b.x < 0 || a.x > canvas.clientWidth || a.y < -12 || a.y > canvas.clientHeight + 12) continue;
      const text = fitText(ctx, `${clip(f.label, 40)} · ${f.zones} zones`, Math.max(40, b.x - a.x - 44));
      if (!text) continue;
      const tw = ctx.measureText(text).width;
      const hgt = 20;
      const x0 = a.x + 10;
      const w = tw + 34;
      ctx.beginPath();
      ctx.roundRect(x0, a.y - hgt / 2, w, hgt, hgt / 2);
      ctx.fillStyle = p.surface;
      ctx.fill();
      ctx.lineWidth = 1.25;
      ctx.strokeStyle = withAlpha(p.muted, 0.9);
      ctx.stroke();
      ctx.fillStyle = p.fg;
      ctx.fillText(text, x0 + 10, a.y + 0.5);
      // Fold mark: a minus in a small box.
      const mx = x0 + w - 18;
      ctx.beginPath();
      ctx.roundRect(mx, a.y - 6, 12, 12, 2.5);
      ctx.moveTo(mx + 3, a.y);
      ctx.lineTo(mx + 9, a.y);
      ctx.lineWidth = 1.2;
      ctx.strokeStyle = p.fg;
      ctx.stroke();
      pills.push({
        key: f.key,
        label: f.label,
        zones: f.zones,
        rect: [x0, a.y - hgt / 2, x0 + w, a.y + hgt / 2],
      });
    }
    pillsRef.current = pills;
  };

  // ---- write flows: outlined ("cased") edges ----------------------------------------------
  /**
   * Edges with observed OT writes get an outline drawn under the WebGL stage: a stroke in the
   * text colour with a page-colour core, so the edge itself runs inside a rail. A stroke
   * style, not a colour, so it reads in both themes and next to any edge class.
   */
  const drawWriteCasings = (r: Renderer, ctx: CanvasRenderingContext2D) => {
    const writes = writeEdgesRef.current;
    if (!writes.size || animatingRef.current) return;
    const { model } = propsRef.current;
    const p = paletteRef.current;
    const g = r.getGraph();
    const routed = routingRef.current?.byEdge;
    const lit = litRef.current.edges.length ? new Set(litRef.current.edges) : null;
    const k = zoomK(r);
    const { width: W, height: H } = r.getDimensions();
    ctx.lineCap = 'round';
    for (const id of writes) {
      if (!g.hasEdge(id) || routed?.has(id) || (lit && !lit.has(id))) continue;
      const e = model.edgeById.get(id);
      const a = r.getNodeDisplayData(g.source(id));
      const b = r.getNodeDisplayData(g.target(id));
      if (!e || !a || !b) continue;
      const va = r.framedGraphToViewport(a);
      const vb = r.framedGraphToViewport(b);
      if (Math.max(va.x, vb.x) < -20 || Math.min(va.x, vb.x) > W + 20) continue;
      if (Math.max(va.y, vb.y) < -20 || Math.min(va.y, vb.y) > H + 20) continue;
      const c = Number(g.getEdgeAttribute(id, 'curvature') ?? 0);
      const cx = (va.x + vb.x) / 2 + (vb.y - va.y) * c;
      const cy = (va.y + vb.y) / 2 - (vb.x - va.x) * c;
      const w = Math.max(1.4, edgeWidth(e) * 1.25 * k * (lit ? 1.5 : 1));
      ctx.beginPath();
      ctx.moveTo(va.x, va.y);
      ctx.quadraticCurveTo(cx, cy, vb.x, vb.y);
      ctx.lineWidth = w + 5;
      ctx.strokeStyle = withAlpha(p.fg, lit ? 0.75 : 0.5);
      ctx.stroke();
      ctx.lineWidth = w + 2;
      ctx.strokeStyle = p.bg;
      ctx.stroke();
    }
    ctx.lineCap = 'butt';
  };

  // ---- trunks: bundled, routed edges between boxes ----------------------------------------
  /** Edge widths grow gently with zoom, like Sigma's edges (see updateEdgeScale). */
  const zoomK = (r: Renderer) => Math.min(2.2, Math.max(0.75, r.getCamera().ratio ** -0.3));

  const trunkPoints = (r: Renderer, t: Trunk) => t.points.map((q) => r.graphToViewport({ x: q.x, y: -q.y }));

  const trunkStyle = (t: Trunk, k: number) => {
    const p = paletteRef.current;
    const hero = propsRef.current.hero;
    const em = emphasis(t.cls, t.writes, hero);
    const base = edgeWidth({
      cls: t.cls,
      bytes: t.bytes,
      aggregated: true,
      links: t.cls === 'physical' ? [] : undefined,
      linkCount: t.count,
    });
    // Dashed third-party trunks read as heavy early: they top out lower.
    const max = em.hero
      ? t.cls === 'third_party'
        ? 3.4
        : 8
      : (t.cls === 'internet' || t.cls === 'physical') && hero
        ? 1.6
        : 4;
    const width = Math.max(em.hero ? 2 : 1, Math.min(max, base * em.width)) * k;
    const color =
      !em.hero && hero && t.cls === 'internet' ? mix(p.edge.internet, p.muted, 0.45) : p.edge[t.cls];
    const alpha = em.hero
      ? 0.95
      : !hero
        ? 0.7
        : t.cls === 'internet'
          ? 0.42
          : t.cls === 'third_party'
            ? 0.8
            : t.cls === 'physical'
              ? 0.28
              : 0.6;
    return { width, color, alpha, hero: em.hero };
  };

  /** A trunk's state under the spotlight: 'lit', 'dim' or 'normal'. */
  const trunkState = (t: Trunk, lit: ReadonlySet<string> | null): 'lit' | 'dim' | 'normal' =>
    hoverTrunkRef.current === t.id
      ? 'lit'
      : lit === null
        ? 'normal'
        : t.edges.some((e) => lit.has(e))
          ? 'lit'
          : 'dim';

  const drawTrunks = (r: Renderer, ctx: CanvasRenderingContext2D) => {
    const routing = routingRef.current;
    if (!routing || animatingRef.current) return;
    const p = paletteRef.current;
    const g = r.getGraph();
    const regionById = new Map(shownRegions.current.map((x) => [x.id, x]));
    const lit = litRef.current.edges.length ? new Set(litRef.current.edges) : null;
    const k = zoomK(r);
    // Routine trunks first, the lens' hero class and lit trunks on top.
    const rank = (t: Trunk) =>
      (trunkState(t, lit) === 'lit' ? 4 : 0) +
      (trunkStyle(t, 1).hero ? 2 : 0) +
      (t.cls === 'third_party' ? 1 : 0);
    const order = [...routing.trunks].sort((a, b) => rank(a) - rank(b));
    ctx.lineJoin = 'round';
    ctx.lineCap = 'round';
    for (const t of order) {
      const st = trunkStyle(t, k);
      const state = trunkState(t, lit);
      const alpha = state === 'lit' ? 1 : state === 'dim' ? 0.06 : st.alpha;
      const width = state === 'lit' ? Math.max(st.width * 1.3, 2.5) : st.width;
      const dash = t.cls === 'third_party' ? [8, 5] : [];
      // Stubs: each node joins the trunk's port (drawn under the nodes, from their live position).
      for (const end of [t.a, t.b]) {
        const port = r.graphToViewport({ x: end.port.x, y: -end.port.y });
        // In an expanded zone the trunk stops at the zone's port: one stub per device would
        // cover the zone. A device's stub shows when it (or the trunk) is hovered or
        // selected. OT writes always show theirs, and vendor hops do under a vendor lens.
        const reg = regionById.get(end.region);
        const quietFan = reg?.type === 'zone' && reg.collapsed === false;
        const keep = t.cls === 'third_party' && propsRef.current.hero === 'third_party';
        let hidden = 0;
        for (const n of end.nodes) {
          const d = g.hasNode(n.id) ? r.getNodeDisplayData(n.id) : undefined;
          if (!d) continue;
          const v = r.framedGraphToViewport(d);
          const nodeLit =
            hoverTrunkRef.current === t.id || lit === null
              ? state !== 'dim'
              : n.edges.some((e) => lit.has(e));
          const lead = hoverTrunkRef.current === t.id || (lit !== null && nodeLit);
          if (quietFan && !lead && !keep && !n.edges.some((e) => writeEdgesRef.current.has(e))) {
            hidden++;
            continue;
          }
          // A fan inside an expanded box is detail: thin and faint until lit, so the trunk
          // carries the picture and the devices stay readable.
          const fan = end.nodes.length > 1;
          const sw = !fan ? width : state === 'lit' && nodeLit ? Math.min(width, 2) : Math.min(width, 1.1);
          ctx.beginPath();
          ctx.moveTo(port.x, port.y);
          ctx.lineTo(v.x, v.y);
          if (nodeLit && n.edges.some((e) => writeEdgesRef.current.has(e))) {
            // A stub carrying writes keeps the write outline (see drawWriteCasings).
            ctx.setLineDash([]);
            ctx.lineWidth = sw + 5;
            ctx.strokeStyle = withAlpha(p.fg, 0.5);
            ctx.stroke();
            ctx.lineWidth = sw + 2;
            ctx.strokeStyle = p.bg;
            ctx.stroke();
          }
          ctx.setLineDash(fan && t.cls === 'third_party' ? [4, 3] : dash);
          ctx.lineWidth = sw;
          ctx.strokeStyle = withAlpha(
            st.color,
            !nodeLit ? 0.06 : fan && state !== 'lit' ? Math.min(0.32, alpha * 0.45) : alpha * 0.9,
          );
          ctx.stroke();
        }
        if (hidden && state !== 'dim') {
          // The trunk plugs into the zone: a short lead and a dot just inside its border.
          const [dx, dy] = inward(end.side);
          const len = Math.max(6, Math.min(12, width * 3));
          ctx.setLineDash([]);
          ctx.beginPath();
          ctx.moveTo(port.x, port.y);
          ctx.lineTo(port.x + dx * len, port.y + dy * len);
          ctx.lineWidth = Math.min(width, 2.5);
          ctx.strokeStyle = withAlpha(st.color, alpha);
          ctx.stroke();
          ctx.beginPath();
          ctx.arc(port.x + dx * len, port.y + dy * len, Math.max(2.5, Math.min(4, width)), 0, Math.PI * 2);
          ctx.fillStyle = withAlpha(st.color, alpha);
          ctx.fill();
        }
      }
      const pts = trunkPoints(r, t);
      roundedPath(ctx, pts, 9);
      ctx.setLineDash([]);
      if (t.writes) {
        // Writes to OT devices: the trunk runs inside an outline (see drawWriteCasings).
        ctx.lineWidth = width + 6;
        ctx.strokeStyle = withAlpha(p.fg, Math.min(0.6, alpha));
        ctx.stroke();
      }
      // A halo in the page colour separates trunks where they cross.
      ctx.lineWidth = width + 3;
      ctx.strokeStyle = withAlpha(p.bg, Math.min(0.9, alpha));
      ctx.stroke();
      ctx.setLineDash(dash);
      ctx.lineWidth = width;
      ctx.strokeStyle = withAlpha(st.color, alpha);
      ctx.stroke();
      ctx.setLineDash([]);
      const head = Math.max(5, Math.min(10, 3.5 + width * 1.1));
      if (t.forward) arrowHead(ctx, pts[pts.length - 1]!, t.b.side, head, withAlpha(st.color, alpha));
      if (t.backward) arrowHead(ctx, pts[0]!, t.a.side, head, withAlpha(st.color, alpha));
    }
    ctx.lineCap = 'butt';
  };

  /**
   * Count badges on trunks (above the nodes); returns their rectangles for labels. Writes
   * show as the trunk's outline and a "W" on the written-to nodes, not on the badge.
   */
  const drawTrunkBadges = (r: Renderer, ctx: CanvasRenderingContext2D): Obstacle[] => {
    const routing = routingRef.current;
    const out: Obstacle[] = [];
    if (!routing || animatingRef.current) return out;
    // Group captions are click targets: a badge never covers one.
    const pills: Obstacle[] = pillsRef.current.map((pl) => ({ rect: pl.rect }));
    const p = paletteRef.current;
    const lit = litRef.current.edges.length ? new Set(litRef.current.edges) : null;
    const k = zoomK(r);
    const items = routing.trunks
      .map((t) => ({ t, st: trunkStyle(t, k), state: trunkState(t, lit) }))
      .filter((x) => x.state !== 'dim')
      .sort((a, b) => Number(b.st.hero) - Number(a.st.hero) || b.t.count - a.t.count);
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    for (const { t, st, state } of items) {
      const c = r.graphToViewport({ x: t.badge.x, y: -t.badge.y });
      const showCount = t.count > 1 && (st.hero || state === 'lit' || t.cls !== 'internet');
      const text = showCount ? compactCount(t.count) : '';
      ctx.font = `700 10px ${LABEL_FONT}`;
      if (!text) continue;
      const w = ctx.measureText(text).width + 10;
      const x0 = c.x - w / 2;
      const rect: [number, number, number, number] = [x0 - 2, c.y - 10, x0 + w + 2, c.y + 10];
      if (
        [...out, ...pills].some(
          (o) => rect[0] < o.rect[2] && rect[2] > o.rect[0] && rect[1] < o.rect[3] && rect[3] > o.rect[1],
        )
      )
        continue;
      out.push({ rect });
      ctx.beginPath();
      ctx.roundRect(x0, c.y - 8, w, 16, 8);
      ctx.fillStyle = st.hero || state === 'lit' ? st.color : p.surface;
      ctx.fill();
      ctx.lineWidth = 1.2;
      ctx.strokeStyle = withAlpha(st.color, 0.9);
      ctx.stroke();
      ctx.fillStyle = st.hero || state === 'lit' ? p.bg : mix(p.fg, p.muted, 0.4);
      ctx.fillText(text, x0 + w / 2, c.y + 0.5);
    }
    return out;
  };

  /**
   * "New" lens: a "NEW" tag at the top left of each new device drawn on its own, and a
   * "3 new" badge on the top border of each zone holding new devices (collapsed or not).
   * Returns their rectangles for label placement.
   */
  const drawNewTags = (r: Renderer, ctx: CanvasRenderingContext2D): Obstacle[] => {
    const h = propsRef.current.highlight;
    const out: Obstacle[] = [];
    if (!h || animatingRef.current) return out;
    const p = paletteRef.current;
    const g = r.getGraph();
    const { width: W, height: H } = r.getDimensions();
    const pill = (text: string, x: number, y: number, size: number, anchor: 'left' | 'right' | 'center') => {
      ctx.font = `800 ${size}px ${LABEL_FONT}`;
      const w = ctx.measureText(text).width + size;
      const hh = size + 6;
      const x0 = anchor === 'left' ? x : anchor === 'right' ? x - w : x - w / 2;
      ctx.beginPath();
      ctx.roundRect(x0, y - hh / 2, w, hh, hh / 2);
      ctx.fillStyle = p.accent;
      ctx.fill();
      ctx.lineWidth = 1.5;
      ctx.strokeStyle = p.bg;
      ctx.stroke();
      ctx.fillStyle = p.bg;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(text, x0 + w / 2, y + 0.5);
      out.push({ rect: [x0 - 1, y - hh / 2 - 1, x0 + w + 1, y + hh / 2 + 1] });
    };
    for (const id of h.marked) {
      if (!g.hasNode(id)) continue;
      const d = r.getNodeDisplayData(id);
      if (!d) continue;
      const v = r.framedGraphToViewport(d);
      const rad = r.scaleSize(d.size);
      if (v.x < -40 || v.y < -20 || v.x > W + 20 || v.y > H + 20) continue;
      pill('NEW', v.x - rad * 0.7 - 2, v.y - rad * 0.7 - 4, 8, 'right');
    }
    if (propsRef.current.showRegions)
      for (const reg of shownRegions.current) {
        const n = reg.zone ? h.zoneCounts.get(reg.zone.id) : undefined;
        if (!n) continue;
        const a = r.graphToViewport({ x: reg.x, y: -reg.y });
        const b = r.graphToViewport({ x: reg.x + reg.w, y: -reg.y });
        if (b.x - a.x < 60 || b.x < 0 || a.x > W || a.y < -10 || a.y > H) continue;
        pill(`${compactCount(n)} new`, b.x - 14, a.y, 10, 'right');
      }
    return out;
  };

  const trunkAt = (r: Renderer, x: number, y: number): Trunk | undefined => {
    const routing = routingRef.current;
    if (!routing || animatingRef.current) return undefined;
    const lit = litRef.current.edges.length ? new Set(litRef.current.edges) : null;
    const k = zoomK(r);
    let best: Trunk | undefined;
    let bestD = Infinity;
    for (const t of routing.trunks) {
      if (trunkState(t, lit) === 'dim') continue;
      const d = distanceToPolyline({ x, y }, trunkPoints(r, t));
      const tol = Math.max(5, trunkStyle(t, k).width / 2 + 3);
      if (d <= tol && d < bestD) {
        bestD = d;
        best = t;
      }
    }
    return best;
  };

  const trunkSummary = (t: Trunk, model: GraphModel): string[] => {
    const reg = (id: string) => shownRegions.current.find((x) => x.id === id)?.title ?? id;
    const cls =
      t.cls === 'third_party'
        ? 'Third-party access'
        : t.cls === 'internet'
          ? 'Internet'
          : t.cls === 'internal'
            ? 'Internal'
            : 'Physical';
    const edges = t.edges.map((id) => model.edgeById.get(id)).filter((e): e is GEdge => !!e);
    const heaviest = [...edges].sort((a, b) => b.bytes - a.bytes)[0];
    const sampled = edges.some((e) => edgeFlags(e).sampled);
    const arrow = t.forward && t.backward ? '↔' : t.backward ? '←' : t.cls === 'physical' ? '—' : '→';
    const name = (id: string) => {
      const n = model.nodeById.get(id);
      return n ? (n.type === 'cluster' ? nodeLabel(n) : n.label) : id;
    };
    return [
      `${reg(t.a.region)} ${arrow} ${reg(t.b.region)}`,
      t.cls === 'physical'
        ? `${cls} · ${plural(t.count, 'link')}`
        : `${cls} · ${plural(t.count, 'conversation')} · ${volumeText(t.bytes, sampled)}`,
      edges.length > 1 ? `${plural(edges.length, 'connection')} bundled in this trunk` : '',
      t.writes ? `${WRITES_MARK} Writes to OT devices observed on this path` : '',
      heaviest && edges.length > 1
        ? `Largest: ${name(heaviest.source)} → ${name(heaviest.target)} · click for detail`
        : 'Click for detail',
    ].filter(Boolean);
  };

  const drawDeco = (r: Renderer, canvas: HTMLCanvasElement) => {
    const ctx = prepare(canvas);
    if (!ctx) return;
    const { model, selected } = propsRef.current;
    const p = paletteRef.current;
    const g = r.getGraph();
    const W = canvas.clientWidth;
    const H = canvas.clientHeight;
    const spot = litRef.current.nodes.length > 0;
    const lit = spot ? new Set(litRef.current.nodes) : null;
    const hover = hoverRef.current;
    let glyphs = 0;
    const labels: LabelCandidate[] = [];
    const labelText = new Map<string, { text: string; forced: boolean; bold: boolean }>();
    const obstacles: Obstacle[] = [];
    const widths = labelWidths.current;
    if (widths.size > 20000) widths.clear();
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    for (const n of model.nodes) {
      if (!g.hasNode(n.id)) continue;
      const d = r.getNodeDisplayData(n.id);
      if (!d) continue;
      const v = r.framedGraphToViewport(d);
      const rad = r.scaleSize(d.size);
      if (v.x < -rad - 60 || v.y < -rad - 30 || v.x > W + rad + 60 || v.y > H + rad + 30) continue;
      const dim = lit !== null && !lit.has(n.id);
      const isSel = selected.has(n.id);
      if (isSel) {
        ctx.beginPath();
        ctx.arc(v.x, v.y, rad + 5, 0, Math.PI * 2);
        ctx.lineWidth = 2.5;
        ctx.strokeStyle = p.accent;
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(v.x, v.y, rad + 8.5, 0, Math.PI * 2);
        ctx.lineWidth = 1;
        ctx.strokeStyle = withAlpha(p.accent, 0.45);
        ctx.stroke();
      }
      if (n.id === linkPeerRef.current && !isSel) {
        // The peer hovered in the device panel.
        ctx.beginPath();
        ctx.arc(v.x, v.y, rad + 5, 0, Math.PI * 2);
        ctx.fillStyle = withAlpha(p.accent, 0.16);
        ctx.fill();
        ctx.lineWidth = 2.5;
        ctx.strokeStyle = p.accent;
        ctx.stroke();
      }
      if (n.id === propsRef.current.focusNode) {
        // The node the view is isolated around: a dashed halo, distinct from the selection.
        ctx.beginPath();
        ctx.arc(v.x, v.y, rad + (isSel ? 12 : 6), 0, Math.PI * 2);
        ctx.lineWidth = 2;
        ctx.setLineDash([4, 3]);
        ctx.strokeStyle = p.accent;
        ctx.stroke();
        ctx.setLineDash([]);
      }
      const aggregate = n.type === 'zone' || n.type === 'cluster' || n.type === 'group';
      const forced = isSel || n.id === propsRef.current.focusNode || n.id === hover || (lit !== null && !dim);
      if (!dim)
        obstacles.push({ rect: [v.x - rad - 1, v.y - rad - 1, v.x + rad + 1, v.y + rad + 1], owner: n.id });
      // A collapsed zone's breakdown ("200 WS · 4 SW") only once its box is big enough to
      // hold it: a wall of small zones keeps just its headers (the tooltip and panel say more).
      const roomy = n.type !== 'zone' || rad >= 13;
      if (!dim && (forced || (aggregate && roomy) || (!aggregate && rad >= 5.5))) {
        const text = nodeLabel(n);
        const bold = forced || n.type === 'cluster';
        if (text) {
          const key = bold ? `b${text}` : text;
          let w = widths.get(key);
          if (w === undefined) {
            ctx.font = `${bold ? 600 : 500} 11px ${LABEL_FONT}`;
            w = ctx.measureText(text).width;
            widths.set(key, w);
          }
          labels.push({
            id: n.id,
            x: v.x,
            y: v.y,
            r: rad,
            w,
            h: 14,
            gap: n.type === 'cluster' || n.type === 'group' ? 2 : 0,
            prio: forced ? 2000 + labelPriority(n) : labelPriority(n),
            forced,
          });
          labelText.set(n.id, { text, forced, bold });
        }
      }
      if (rad < 3.5 || dim) continue;
      const color = String(g.getNodeAttribute(n.id, 'color'));
      if (n.type === 'device' && (n.provisional || n.inferred || n.device?.seenFromOutside)) {
        // Dashed outline: "we are not sure about this one".
        ctx.beginPath();
        ctx.arc(v.x, v.y, rad + 2, 0, Math.PI * 2);
        ctx.lineWidth = 1.4;
        ctx.setLineDash([3, 2.5]);
        ctx.strokeStyle = mix(color, p.fg, 0.5);
        ctx.stroke();
        ctx.setLineDash([]);
      }
      if (n.type === 'group' || n.type === 'cluster' || n.zoneGroup) {
        // Double ring: an aggregate of several things (a zone group: of several zones).
        ctx.beginPath();
        ctx.arc(v.x, v.y, rad + 2.5, 0, Math.PI * 2);
        ctx.lineWidth = 1.2;
        ctx.strokeStyle = color;
        ctx.stroke();
      }
      if (rad >= 8.5 && glyphs < 900) {
        glyphs++;
        const count =
          n.type === 'group'
            ? nodeCount(n)
            : n.type === 'zone' || n.type === 'cluster'
              ? nodeCount(n)
              : undefined;
        const text =
          count !== undefined
            ? count >= 10000
              ? `${Math.round(count / 1000)}k`
              : String(count)
            : n.type === 'external'
              ? 'EXT'
              : n.provisional && n.kind === 0
                ? '?'
                : kindGlyph(n.kind);
        const fontSize =
          count !== undefined
            ? Math.min(20, Math.max(8, rad * (text.length > 3 ? 0.5 : 0.62)))
            : Math.min(15, Math.max(6.5, rad * (text.length > 2 ? 0.62 : 0.8)));
        ctx.font = `700 ${fontSize}px ${LABEL_FONT}`;
        ctx.fillStyle = n.inferred || n.provisional || n.device?.seenFromOutside ? p.fg : p.bg;
        ctx.fillText(text, v.x, v.y + 0.5);
      }
    }

    // Writes to OT devices: one "W" marker per written-to node, at its top right (shape and
    // letter, not colour alone; the node's tooltip names the writers, the legend explains it).
    // Per edge, a real OT cell where every HMI writes to every PLC would be all badges.
    for (const [id] of writeTargetsRef.current) {
      if (!g.hasNode(id) || (lit !== null && !lit.has(id))) continue;
      const d = r.getNodeDisplayData(id);
      if (!d) continue;
      const v = r.framedGraphToViewport(d);
      const rad = r.scaleSize(d.size);
      const mr = Math.max(6.5, Math.min(8.5, rad * 0.55));
      const mx = v.x + rad * 0.72 + mr * 0.45;
      const my = v.y - rad * 0.72 - mr * 0.45;
      if (mx < -10 || my < -10 || mx > W + 10 || my > H + 10) continue;
      obstacles.push({ rect: [mx - mr - 1, my - mr - 1, mx + mr + 1, my + mr + 1] });
      ctx.beginPath();
      ctx.arc(mx, my, mr, 0, Math.PI * 2);
      ctx.fillStyle = p.fg;
      ctx.fill();
      ctx.lineWidth = 1.5;
      ctx.strokeStyle = p.bg;
      ctx.stroke();
      ctx.font = `800 ${Math.round(mr * 1.25)}px ${LABEL_FONT}`;
      ctx.fillStyle = p.bg;
      ctx.fillText('W', mx, my + 0.5);
    }
    obstacles.push(...drawTrunkBadges(r, ctx));
    obstacles.push(...drawNewTags(r, ctx));
    // Zone headers and group captions keep their text clear of node labels.
    if (propsRef.current.showRegions) for (const pl of pillsRef.current) obstacles.push({ rect: pl.rect });
    if (propsRef.current.showRegions)
      for (const reg of shownRegions.current) {
        const h = headerRect(r, reg);
        if (h.w > 54) obstacles.push({ rect: [h.x, h.y, h.x + h.w, h.y + h.h] });
        ctx.font = TIER_FONT;
        for (const m of tierMarks(r, reg))
          obstacles.push({ rect: [m.x - 2, m.y - 1, m.x + ctx.measureText(m.text).width + 2, m.y + 11] });
      }

    // Labels: highest priority first, each at the first free spot around its node (below,
    // above, right, left); dropped when there is none. Forced labels (selection, hover,
    // spotlight) are always drawn.
    ctx.lineJoin = 'round';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    for (const l of placeLabels(labels, obstacles, MAX_LABELS)) {
      const t = labelText.get(l.id)!;
      ctx.font = `${t.bold ? 600 : 500} 11px ${LABEL_FONT}`;
      // Halo in the page colour keeps text legible over edges, in both themes.
      ctx.lineWidth = 4;
      ctx.strokeStyle = withAlpha(p.bg, 0.94);
      ctx.strokeText(t.text, l.x, l.y);
      ctx.fillStyle = t.forced ? p.fg : mix(p.fg, p.muted, 0.55);
      ctx.fillText(t.text, l.x, l.y);
    }
  };

  // ---- renderer lifecycle -----------------------------------------------------------------
  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    let renderer: Renderer;
    const p = paletteRef.current;
    try {
      renderer = new Sigma(new MultiGraph(), container, {
        primitives: {
          nodes: {
            shapes: [
              sdfCircle(),
              sdfSquare({ cornerRadius: 0.22 }),
              sdfDiamond({ cornerRadius: 0.12 }),
              sdfTriangle({ cornerRadius: 0.12 }),
            ],
            layers: [layerFill()],
          },
          edges: {
            paths: [pathLine(), pathCurved()],
            extremities: [extremityArrow({ lengthRatio: 3.2, widthRatio: 2.6 })],
            layers: [
              layerPlain(),
              layerDashed({
                dashSize: { attribute: 'dash', default: 0, mode: 'pixels' },
                gapSize: { attribute: 'gap', default: 0, mode: 'pixels' },
                dashColor: { attribute: 'color' },
                gapColor: { attribute: 'gapColor', default: p.bg },
                solidExtremities: true,
              }),
            ],
          },
        },
        customNodeState: { lit: false, selected: false },
        customEdgeState: { lit: false },
        customGraphState: { spot: false, edgeK: 1 },
        styles: {
          nodes: {
            x: { attribute: 'x' },
            y: { attribute: 'y' },
            size: { attribute: 'size', defaultValue: 8 },
            color: { attribute: 'color', defaultValue: '#888888' },
            shape: { attribute: 'shape', defaultValue: 'circle' },
            opacity: (_a, s, gs) => (gs.spot && !s.lit ? 0.13 : 1),
            depth: (_a, s) => (s.lit || s.isHovered ? 'topNodes' : 'nodes'),
            zIndex: (_a, s) => (s.selected || s.lit ? 2 : 0),
            backdropVisibility: 'hidden',
            cursor: 'pointer',
          },
          edges: {
            size: (a, s, gs) => Number(a.size ?? 1) * gs.edgeK * (s.lit ? 1.5 : s.isHovered ? 1.35 : 1),
            color: { attribute: 'color', defaultValue: '#999999' },
            path: { attribute: 'path', defaultValue: 'straight' },
            head: { attribute: 'head', defaultValue: 'none' },
            tail: { attribute: 'tail', defaultValue: 'none' },
            // Variables consumed by the curved path and the dashed layer (not visible to the style types).
            ...({
              curvature: { attribute: 'curvature', defaultValue: 0 },
              dash: { attribute: 'dash', defaultValue: 0 },
              gap: { attribute: 'gap', defaultValue: 0 },
              gapColor: { attribute: 'gapColor', defaultValue: '#000000' },
            } as object),
            opacity: (a, s, gs) =>
              gs.spot ? (s.lit ? 1 : 0.05) : s.isHovered ? 1 : Number(a.baseOpacity ?? 0.6),
            // Edges between two boxes are drawn as routed trunks on the 2D layer instead.
            visibility: (a, s) => (a.routed || (a.reveal && !s.lit) ? 'hidden' : 'visible'),
            depth: (_a, s) => (s.lit || s.isHovered ? 'topEdges' : 'edges'),
            zIndex: (a, s) => (s.lit ? 10 : Number(a.z ?? 0)),
            cursor: 'pointer',
          },
        },
        settings: {
          itemSizesReference: 'positions',
          zoomToSizeRatioFunction: (ratio) => ratio,
          autoRescale: true,
          stagePadding: 36,
          renderLabels: false,
          enableEdgeEvents: true,
          enableCameraRotation: false,
          enableNodeDrag: true,
          minEdgeThickness: 0.6,
          hideEdgesOnMove: false,
          minCameraRatio: 0.05,
          maxCameraRatio: 3,
          doubleClickZoomingRatio: 1.7,
          zoomDuration: prefersReducedMotion() ? 0 : 180,
          inertiaDuration: prefersReducedMotion() ? 0 : 200,
        },
      }) as unknown as Renderer;
    } catch (e) {
      setWebglError(e instanceof Error ? e.message : 'WebGL 2 is not available');
      return;
    }
    rendererRef.current = renderer;

    const regions = renderer.createCanvas('regions', {
      beforeLayer: 'stage',
      style: { pointerEvents: 'none' },
    });
    const deco = renderer.createCanvas('deco', { afterLayer: 'stage', style: { pointerEvents: 'none' } });
    const sizeCanvas = (c: HTMLCanvasElement) => {
      const { width, height } = renderer.getDimensions();
      const ratio = window.devicePixelRatio || 1;
      if (c.width !== Math.round(width * ratio) || c.height !== Math.round(height * ratio)) {
        c.width = Math.round(width * ratio);
        c.height = Math.round(height * ratio);
        c.style.width = `${width}px`;
        c.style.height = `${height}px`;
      }
    };
    renderer.on('afterRender', () => {
      sizeCanvas(regions);
      sizeCanvas(deco);
      drawRegions(renderer, regions);
      drawDeco(renderer, deco);
    });

    // Nodes are sized in layout units (they grow as you zoom in, like a diagram), but edges
    // should stay thin: keep their width close to a pixel value, growing only gently.
    let lastK = 0;
    const updateEdgeScale = () => {
      const perUnit = renderer.scaleSize(1);
      if (!Number.isFinite(perUnit) || perUnit <= 0) return;
      const ratio = renderer.getCamera().ratio;
      const k = Math.min(2.2, Math.max(0.75, ratio ** -0.3)) / perUnit;
      if (lastK && Math.abs(k - lastK) / lastK < 0.1) return;
      lastK = k;
      renderer.setGraphState({ edgeK: k });
    };
    edgeScaleRef.current = () => {
      lastK = 0;
      // Do not let nodes grow beyond ~28 px radius.
      const atFit = renderer.scaleSize(11, 1);
      if (Number.isFinite(atFit) && atFit > 0)
        renderer.setSetting('minCameraRatio', Math.min(0.9, Math.max(0.01, atFit / 28)));
      updateEdgeScale();
    };
    renderer.getCamera().on('updated', () => {
      updateEdgeScale();
      hideTip();
    });
    renderer.on('resize', () => edgeScaleRef.current());

    // Hover: light up the neighbourhood, dim the rest. Debounced to stay smooth on sweeps.
    let hoverTimer = 0;
    const setHover = (id: string | null) => {
      window.clearTimeout(hoverTimer);
      hoverTimer = window.setTimeout(
        () => {
          if (hoverRef.current === id) return;
          hoverRef.current = id;
          applySpotlight();
        },
        // Restyling a very large graph is not free: wait a little longer before reacting.
        (id ? 45 : 90) * (renderer.getGraph().size > 4000 ? 3 : 1),
      );
    };
    renderer.on('enterNode', ({ node, event }) => {
      setHover(node);
      const w = writeTargetsRef.current.get(node);
      const m = propsRef.current.model;
      const n = m.nodeById.get(node);
      if (w && n) {
        const name = (id: string) => {
          const x = m.nodeById.get(id);
          return x ? nodeLabel(x) : id;
        };
        showTip(
          [nodeLabel(n), writeTargetText(w, name), 'Values or state changed, not only read'],
          event.x,
          event.y,
        );
      }
    });
    renderer.on('leaveNode', () => {
      setHover(null);
      hideTip();
    });
    renderer.on('enterEdge', ({ edge, event }) => {
      const e = propsRef.current.model.edgeById.get(edge);
      if (e) showTip(edgeSummary(e, propsRef.current.model), event.x, event.y);
    });
    renderer.on('leaveEdge', hideTip);

    let boxJustEnded = false;
    renderer.on('clickNode', ({ node, event }) => {
      const additive =
        'shiftKey' in event.original &&
        (event.original.shiftKey || event.original.ctrlKey || event.original.metaKey);
      propsRef.current.onNodeClick(node, !!additive);
    });
    renderer.on('doubleClickNode', (payload) => {
      payload.preventSigmaDefault();
      propsRef.current.onNodeDoubleClick(payload.node);
    });
    renderer.on('clickEdge', ({ edge }) => propsRef.current.onEdgeClick(edge));
    renderer.on('rightClickNode', ({ node, event }) => {
      if (!propsRef.current.onNodeContextMenu) return;
      event.original.preventDefault();
      event.preventSigmaDefault();
      hideTip();
      propsRef.current.onNodeContextMenu(node, event.x, event.y);
    });
    renderer.on('clickStage', ({ event }) => {
      if (boxJustEnded) return;
      const reg = regionAt(renderer, event.x, event.y);
      const pill = pillAt(event.x, event.y);
      if (pill && propsRef.current.onZoneToggle) propsRef.current.onZoneToggle(groupZoneId(pill.key));
      else if (reg && unzonedToggle(reg) && propsRef.current.onZoneToggle)
        propsRef.current.onZoneToggle(UNZONED_REGION);
      else if (reg?.zone && propsRef.current.onZoneToggle) propsRef.current.onZoneToggle(reg.zone.id);
      else if (reg?.type === 'internet' && propsRef.current.onOutsideToggle)
        propsRef.current.onOutsideToggle();
      else {
        // A trunk stands for several edges: open the largest one (the tooltip says so).
        const t = reg ? undefined : trunkAt(renderer, event.x, event.y);
        const m = propsRef.current.model;
        const top = t?.edges
          .map((id) => m.edgeById.get(id))
          .filter((x): x is GEdge => !!x)
          .sort((a, b) => b.bytes - a.bytes || (a.id < b.id ? -1 : 1))[0];
        if (top) propsRef.current.onEdgeClick(top.id);
        else propsRef.current.onStageClick();
      }
    });
    renderer.on('doubleClickStage', (payload) => {
      // A double click on a header must not also zoom the camera.
      if (regionAt(renderer, payload.event.x, payload.event.y) || pillAt(payload.event.x, payload.event.y))
        payload.preventSigmaDefault();
    });
    renderer.on('nodeDragEnd', ({ node }) => {
      const g = renderer.getGraph();
      if (!g.hasNode(node)) return;
      const pos = { x: Number(g.getNodeAttribute(node, 'x')), y: -Number(g.getNodeAttribute(node, 'y')) };
      shownPos.current.set(node, pos);
      propsRef.current.onNodeMoved?.(node, pos);
    });

    // Box selection: shift + drag on the background. Zone headers: tooltip and pointer.
    const captor = renderer.getMouseCaptor();
    let boxStart: Point | null = null;
    const boxEl = boxRef.current;
    captor.on('mousedown', (e) => {
      const orig = e.original;
      if (!('shiftKey' in orig) || !orig.shiftKey || hoverRef.current) return;
      e.preventSigmaDefault();
      boxStart = { x: e.x, y: e.y };
    });
    let overHeader = '';
    captor.on('mousemovebody', (e) => {
      if (!boxStart || !boxEl) {
        const pill = hoverRef.current ? undefined : pillAt(e.x, e.y);
        const reg = hoverRef.current || pill ? undefined : regionAt(renderer, e.x, e.y);
        const trunk = reg || pill || hoverRef.current ? undefined : trunkAt(renderer, e.x, e.y);
        if ((trunk?.id ?? null) !== hoverTrunkRef.current) {
          hoverTrunkRef.current = trunk?.id ?? null;
          applySpotlight();
        }
        if (pill) {
          container.style.cursor = 'pointer';
          overHeader = `pill:${pill.key}`;
          showTip(
            [pill.label, plural(pill.zones, 'zone'), 'Click to fold these zones into one node'],
            e.x,
            e.y,
          );
        } else if (trunk) {
          container.style.cursor = 'pointer';
          overHeader = `trunk:${trunk.id}`;
          showTip(trunkSummary(trunk, propsRef.current.model), e.x, e.y);
        } else if (reg) {
          container.style.cursor = 'pointer';
          overHeader = reg.id;
          showTip(
            reg.type === 'internet'
              ? [
                  reg.title,
                  reg.subtitle,
                  reg.collapsed ? 'Click to show the organisations' : 'Click to fold into one node',
                ]
              : [
                  reg.title,
                  [plural(reg.count, 'device'), reg.subtitle].filter(Boolean).join(' · '),
                  reg.zone && propsRef.current.highlight?.zoneCounts.get(reg.zone.id)
                    ? `${plural(propsRef.current.highlight.zoneCounts.get(reg.zone.id)!, 'new device')}`
                    : '',
                  reg.groupZones
                    ? `Click to show its ${reg.groupZones} zones`
                    : reg.collapsed
                      ? 'Click to show the devices'
                      : 'Click to collapse',
                ].filter(Boolean),
            e.x,
            e.y,
          );
        } else if (overHeader) {
          overHeader = '';
          container.style.cursor = '';
          hideTip();
        }
        return;
      }
      e.preventSigmaDefault();
      const x = Math.min(boxStart.x, e.x);
      const y = Math.min(boxStart.y, e.y);
      boxEl.style.display = 'block';
      boxEl.style.left = `${x}px`;
      boxEl.style.top = `${y}px`;
      boxEl.style.width = `${Math.abs(e.x - boxStart.x)}px`;
      boxEl.style.height = `${Math.abs(e.y - boxStart.y)}px`;
    });
    captor.on('mouseleave', () => {
      hideTip();
      if (hoverTrunkRef.current) {
        hoverTrunkRef.current = null;
        applySpotlight();
      }
    });
    captor.on('mouseup', (e) => {
      if (!boxStart) return;
      const a = boxStart;
      boxStart = null;
      if (boxEl) boxEl.style.display = 'none';
      const x1 = Math.min(a.x, e.x);
      const x2 = Math.max(a.x, e.x);
      const y1 = Math.min(a.y, e.y);
      const y2 = Math.max(a.y, e.y);
      if (x2 - x1 < 4 && y2 - y1 < 4) return;
      const ids: string[] = [];
      renderer.getGraph().forEachNode((id) => {
        const d = renderer.getNodeDisplayData(id);
        if (!d) return;
        const v = renderer.framedGraphToViewport(d);
        if (v.x >= x1 && v.x <= x2 && v.y >= y1 && v.y <= y2) ids.push(id);
      });
      boxJustEnded = true;
      window.setTimeout(() => (boxJustEnded = false), 50);
      propsRef.current.onBoxSelect(ids);
    });

    // Follow container size changes (side panel opening, window resize).
    const ro =
      typeof ResizeObserver === 'undefined'
        ? null
        : new ResizeObserver(() => {
            renderer.resize();
            renderer.scheduleRefresh();
          });
    ro?.observe(container);

    const offLink = subscribeLinkHover(() => applySpotlight());

    return () => {
      offLink();
      ro?.disconnect();
      window.clearTimeout(hoverTimer);
      cancelAnimationFrame(animRef.current);
      rendererRef.current = null;
      renderer.kill();
    };
    // The renderer is created once; data flows through the effects below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // ---- data -------------------------------------------------------------------------------
  const { model, positions, layout, showRegions, themeVersion, viewKey, hero } = props;
  useEffect(() => {
    const r = rendererRef.current;
    if (!r) return;
    cancelAnimationFrame(animRef.current);
    hideTip();
    paletteRef.current = readPalette();
    hoverRef.current = null;
    // Node and edge states outlive a graph swap (they are keyed by id): clear them first, or
    // a node lit by an earlier hover stays bright under the next spotlight.
    const old = r.getGraph();
    const staleNodes = [...new Set([...litRef.current.nodes, ...selectedRef.current])].filter((n) =>
      old.hasNode(n),
    );
    const staleEdges = litRef.current.edges.filter((e) => old.hasEdge(e));
    if (staleNodes.length) r.setNodesState(staleNodes, { lit: false, selected: false });
    if (staleEdges.length) r.setEdgesState(staleEdges, { lit: false });
    litRef.current = { nodes: [], edges: [] };
    selectedRef.current = [];

    const sameView = lastViewKey.current === viewKey;
    const prevPos = shownPos.current;
    const prevRegions = new Map(shownRegions.current.map((x) => [x.id, x]));
    const targetRegions = showRegions ? layout.regions : [];
    const animate =
      sameView && prevPos.size > 0 && !prefersReducedMotion() && model.nodes.length <= MAX_ANIMATED_NODES;
    animatingRef.current = animate;

    // Where each node starts: where it was; or, when it has just been unfolded, where the
    // node that stood for it was (its zone or cluster); or its final place.
    const start = new Map<string, Point>();
    const moving: Array<[string, Point, Point]> = [];
    for (const n of model.nodes) {
      const to = positions.get(n.id) ?? { x: 0, y: 0 };
      let from = to;
      if (animate) {
        from =
          prevPos.get(n.id) ??
          (n.zoneId ? (prevPos.get(zoneNodeId(n.zoneId)) ?? centre(prevRegions.get(n.zoneId))) : undefined) ??
          to;
        if (from.x !== to.x || from.y !== to.y) moving.push([n.id, from, to]);
      }
      start.set(n.id, from);
    }
    const regionMoves = targetRegions.map((to) => ({ to, from: (animate && prevRegions.get(to.id)) || to }));

    hoverTrunkRef.current = null;
    routingRef.current =
      showRegions && layout.regions.length ? routeEdges(layout, positions, model.nodes, model.edges) : null;
    writeEdgesRef.current = new Set(
      model.edges.filter((e) => e.cls !== 'physical' && edgeFlags(e).writes).map((e) => e.id),
    );
    writeTargetsRef.current = writeTargets(model);
    const g = buildGraph(model, start, paletteRef.current, hero, routingRef.current?.byEdge, positions);
    // Frame the regions and the trunks between them, not just the nodes, so zone boxes and
    // routes through the outer channels are never clipped.
    if (showRegions && layout.regions.length) {
      const b = layout.bounds;
      const t = routingRef.current?.bounds;
      const x0 = Math.min(b.x, t?.x ?? Infinity);
      const y0 = Math.min(b.y, t?.y ?? Infinity);
      const x1 = Math.max(b.x + b.w, t ? t.x + t.w : -Infinity);
      const y1 = Math.max(b.y + b.h, t ? t.y + t.h : -Infinity);
      // A small view (an isolated neighbourhood, two boxes) keeps the diagram's scale
      // instead of blowing nodes up to fill the screen.
      const w = Math.max(x1 - x0, MIN_FRAME_W);
      const h = Math.max(y1 - y0, MIN_FRAME_H);
      const cx = (x0 + x1) / 2;
      const cy = (y0 + y1) / 2;
      r.setCustomBBox({ x: [cx - w / 2, cx + w / 2], y: [-(cy + h / 2), -(cy - h / 2)] });
    } else r.setCustomBBox(null);
    r.setGraph(g as never);
    r.setGraphState({ spot: false });
    shownPos.current = start;
    shownRegions.current = regionMoves.map((m) => m.from);
    r.refresh();
    if (!sameView) {
      lastViewKey.current = viewKey;
      r.getCamera().setState({ x: 0.5, y: 0.5, ratio: 1, angle: 0 });
    }
    edgeScaleRef.current();
    applySelection();
    applySpotlight();

    const finish = () => {
      animatingRef.current = false;
      shownPos.current = new Map(model.nodes.map((n) => [n.id, positions.get(n.id) ?? { x: 0, y: 0 }]));
      shownRegions.current = targetRegions;
    };
    const regionsChanged = regionMoves.some(
      (m) =>
        m.from !== m.to &&
        (m.from.x !== m.to.x || m.from.y !== m.to.y || m.from.w !== m.to.w || m.from.h !== m.to.h),
    );
    if (!animate || (!moving.length && !regionsChanged)) {
      finish();
      r.scheduleRender();
      return;
    }
    const t0 = performance.now();
    const duration = 280;
    const step = (now: number) => {
      if (rendererRef.current !== r || r.getGraph() !== (g as never)) return;
      const t = Math.min(1, (now - t0) / duration);
      const k = easeOut(t);
      const cur = shownPos.current;
      for (const [id, from, to] of moving) {
        const x = from.x + (to.x - from.x) * k;
        const y = from.y + (to.y - from.y) * k;
        cur.set(id, { x, y });
        g.mergeNodeAttributes(id, { x, y: -y });
      }
      shownRegions.current = regionMoves.map(({ from, to }) =>
        from === to
          ? to
          : {
              ...to,
              x: from.x + (to.x - from.x) * k,
              y: from.y + (to.y - from.y) * k,
              w: from.w + (to.w - from.w) * k,
              h: from.h + (to.h - from.h) * k,
            },
      );
      if (t < 1) animRef.current = requestAnimationFrame(step);
      else {
        finish();
        r.scheduleRender();
      }
    };
    animRef.current = requestAnimationFrame(step);
  }, [model, positions, layout, showRegions, themeVersion, viewKey, hero]);

  useEffect(() => {
    applySelection();
    applySpotlight();
    // Announce the selection however it was made (click, keyboard, table, URL).
    const ids = [...props.selected];
    const m = propsRef.current.model;
    const one = ids.length === 1 ? m.nodeById.get(ids[0]!) : undefined;
    if (one) setAnnounce(`Selected: ${describe(one, m)}`);
    else if (ids.length > 1) setAnnounce(`${ids.length} nodes selected`);
  }, [props.selected]);

  useEffect(() => {
    applySpotlight();
  }, [props.path, props.selectedEdge, props.highlight]);

  // Redraw zone headers while a zone loads, so the spinner turns (once when motion is reduced).
  useEffect(() => {
    const r = rendererRef.current;
    if (!r) return;
    r.scheduleRender();
    if (!props.loadingZones?.size || prefersReducedMotion()) return;
    const t = window.setInterval(() => rendererRef.current?.scheduleRender(), 80);
    return () => window.clearInterval(t);
  }, [props.loadingZones]);

  const duration = () => (prefersReducedMotion() ? 0 : 220);

  /** Animates the camera onto a box in layout coordinates, padded by `pad`. */
  const frameBox = (box: { x0: number; y0: number; x1: number; y1: number }, pad: number) => {
    const r = rendererRef.current;
    if (!r) return;
    // Bounding box in viewport pixels under the current camera; the camera transform is
    // linear, so the target ratio and centre follow from it directly.
    const a = r.graphToViewport({ x: box.x0, y: -box.y0 });
    const b = r.graphToViewport({ x: box.x1, y: -box.y1 });
    const { width, height } = r.getDimensions();
    if (!width || !height) return;
    const cam = r.getCamera();
    const k = Math.max(Math.abs(b.x - a.x) / width, Math.abs(b.y - a.y) / height) * pad;
    const c = r.viewportToFramedGraph({ x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 });
    void cam.animate({ x: c.x, y: c.y, ratio: Math.min(1, cam.ratio * k) }, { duration: duration() });
  };

  useImperativeHandle(ref, () => ({
    fit: () =>
      void rendererRef.current
        ?.getCamera()
        .animate({ x: 0.5, y: 0.5, ratio: 1, angle: 0 }, { duration: duration() }),
    zoomIn: () => void rendererRef.current?.getCamera().zoomIn({ duration: duration(), factor: 1.5 }),
    zoomOut: () => void rendererRef.current?.getCamera().zoomOut({ duration: duration(), factor: 1.5 }),
    centerOn: (id: string) => {
      const r = rendererRef.current;
      const d = r?.getNodeDisplayData(id);
      if (!r || !d) return;
      const cam = r.getCamera();
      void cam.animate({ x: d.x, y: d.y, ratio: Math.min(cam.ratio, 0.45) }, { duration: duration() });
    },
    zoomToZones: (zoneIds: readonly string[]) => {
      const regs = propsRef.current.layout.regions.filter((g) => g.zone && zoneIds.includes(g.zone.id));
      if (!regs.length) return;
      frameBox(
        {
          x0: Math.min(...regs.map((g) => g.x)),
          y0: Math.min(...regs.map((g) => g.y)),
          x1: Math.max(...regs.map((g) => g.x + g.w)),
          y1: Math.max(...regs.map((g) => g.y + g.h)),
        },
        1.08,
      );
    },
    frameNodes: (ids: readonly string[]) => {
      const pos = propsRef.current.positions;
      const pts = ids.map((id) => pos.get(id)).filter((q): q is Point => !!q);
      if (!pts.length) return;
      const box = framingBox(pts);
      frameBox(box, 1.18);
    },
  }));

  // ---- keyboard ---------------------------------------------------------------------------
  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const r = rendererRef.current;
    if (!r || e.target !== e.currentTarget) return;
    const cam = r.getCamera();
    const { selected, model: m } = propsRef.current;
    const current = [...selected].pop();
    if (e.key === '+' || e.key === '=') void cam.zoomIn({ duration: duration() });
    else if (e.key === '-') void cam.zoomOut({ duration: duration() });
    else if (e.key === '0') void cam.animate({ x: 0.5, y: 0.5, ratio: 1 }, { duration: duration() });
    else if (e.key === 'Escape') {
      if (!propsRef.current.escapeHandledByPage) propsRef.current.onStageClick();
    } else if ((e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) && current) {
      const d = r.getNodeDisplayData(current);
      if (d && propsRef.current.onNodeContextMenu) {
        e.preventDefault();
        const v = r.framedGraphToViewport(d);
        propsRef.current.onNodeContextMenu(current, v.x, v.y);
      }
    } else if (e.key === 'Enter' && current) propsRef.current.onNodeDoubleClick(current);
    else if (e.key.startsWith('Arrow')) {
      e.preventDefault();
      const dir = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] }[e.key] as
        [number, number] | undefined;
      if (!dir) return;
      const pos = propsRef.current.positions;
      let next: string | undefined;
      if (!current || !pos.has(current)) {
        // Start from the node closest to the centre of the view.
        const c = r.viewportToGraph({ x: r.getDimensions().width / 2, y: r.getDimensions().height / 2 });
        let best = Infinity;
        for (const n of m.nodes) {
          const q = pos.get(n.id);
          if (!q) continue;
          const dist = (q.x - c.x) ** 2 + (-q.y - c.y) ** 2;
          if (dist < best) {
            best = dist;
            next = n.id;
          }
        }
      } else {
        const o = pos.get(current)!;
        let best = Infinity;
        for (const n of m.nodes) {
          if (n.id === current) continue;
          const q = pos.get(n.id);
          if (!q) continue;
          const dx = q.x - o.x;
          const dy = q.y - o.y;
          const along = dx * dir[0] + dy * dir[1];
          const across = Math.abs(dx * dir[1]) + Math.abs(dy * dir[0]);
          if (along <= 0 || across > along * 1.5) continue;
          const score = along + across * 2;
          if (score < best) {
            best = score;
            next = n.id;
          }
        }
      }
      if (next) {
        propsRef.current.onNodeClick(next, e.shiftKey);
        const d = r.getNodeDisplayData(next);
        if (d) {
          const v = r.framedGraphToViewport(d);
          const { width, height } = r.getDimensions();
          if (v.x < 40 || v.y < 40 || v.x > width - 40 || v.y > height - 40)
            void cam.animate({ x: d.x, y: d.y }, { duration: duration() });
        }
      }
    }
  };

  if (webglError) {
    return (
      <div
        role="alert"
        className="flex h-full items-center justify-center p-6 text-center text-sm text-muted"
      >
        The map needs WebGL 2, which this browser could not provide ({webglError}). The Devices and Flows
        tables show the same data.
      </div>
    );
  }

  return (
    <div className="relative h-full w-full">
      <div
        ref={containerRef}
        tabIndex={0}
        role="application"
        aria-label="Infrastructure map. Arrow keys move between nodes, Enter expands a zone or cluster or shows a device's neighbourhood, plus and minus zoom, 0 fits the view, Escape clears the selection."
        className="graph-container absolute inset-0 focus-visible:outline-2 focus-visible:-outline-offset-2"
        onKeyDown={onKeyDown}
      />
      <div
        ref={boxRef}
        aria-hidden
        className="pointer-events-none absolute hidden rounded-sm border border-accent bg-accent/10"
      />
      <div
        ref={tipRef}
        role="tooltip"
        className="pointer-events-none absolute z-20 hidden max-w-sm rounded-md border border-border bg-surface px-2 py-1 text-xs shadow-pop"
      />
      <div aria-live="polite" className="sr-only">
        {announce}
      </div>
    </div>
  );
});

function centre(r: Region | undefined): Point | undefined {
  return r ? { x: r.x + r.w / 2, y: r.y + r.h / 2 } : undefined;
}

function regionColor(reg: Region, p: Palette): string {
  if (reg.type === 'internet') return p.edge.internet;
  if (reg.type === 'third_party') return p.edge.third_party;
  return p.zone[zoneTone(reg.zone?.kind)];
}

function regionTag(reg: Region): string {
  if (reg.type === 'internet') return 'OUTSIDE';
  if (reg.type === 'third_party') return 'VENDOR';
  const z = reg.zone;
  if (!z) return '';
  const kind = ['', 'IT', 'OT', 'DMZ', 'GUEST'][z.kind] ?? '';
  const tag = z.kind === 2 && z.purdueLevel >= 0 ? `${kind} L${z.purdueLevel}` : kind;
  // A collapsed group says how many zones it folds even when its header has no room left.
  return reg.groupZones ? `${tag || 'ZONES'} ×${reg.groupZones}` : tag;
}

export default GraphCanvas;

/** Strokes-ready path through orthogonal points with rounded corners. */
function roundedPath(ctx: CanvasRenderingContext2D, pts: readonly Point[], radius: number) {
  ctx.beginPath();
  if (!pts.length) return;
  ctx.moveTo(pts[0]!.x, pts[0]!.y);
  for (let i = 1; i < pts.length - 1; i++) {
    const a = pts[i - 1]!;
    const b = pts[i]!;
    const c = pts[i + 1]!;
    const rad = Math.min(radius, Math.hypot(b.x - a.x, b.y - a.y) / 2, Math.hypot(c.x - b.x, c.y - b.y) / 2);
    ctx.arcTo(b.x, b.y, c.x, c.y, rad);
  }
  const last = pts[pts.length - 1]!;
  ctx.lineTo(last.x, last.y);
}

/** Arrowhead at a port, pointing into the box through `side`. */
function arrowHead(ctx: CanvasRenderingContext2D, at: Point, side: Side, size: number, color: string) {
  const [dx, dy] = side === 'top' ? [0, 1] : side === 'bottom' ? [0, -1] : side === 'left' ? [1, 0] : [-1, 0];
  const tipX = at.x + dx * 1.5;
  const tipY = at.y + dy * 1.5;
  const bx = tipX - dx * size;
  const by = tipY - dy * size;
  ctx.beginPath();
  ctx.moveTo(tipX, tipY);
  ctx.lineTo(bx - dy * size * 0.55, by + dx * size * 0.55);
  ctx.lineTo(bx + dy * size * 0.55, by - dx * size * 0.55);
  ctx.closePath();
  ctx.fillStyle = color;
  ctx.fill();
}

function compactCount(n: number): string {
  if (n >= 10_000) return `${Math.round(n / 1000)}k`;
  if (n >= 1000) return `${(n / 1000).toFixed(1).replace(/\.0$/, '')}k`;
  return String(n);
}

/** Unit vector pointing into a box through one of its sides (viewport coordinates). */
function inward(side: Side): [number, number] {
  return side === 'top' ? [0, 1] : side === 'bottom' ? [0, -1] : side === 'left' ? [1, 0] : [-1, 0];
}
