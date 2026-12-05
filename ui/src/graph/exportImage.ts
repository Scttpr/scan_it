/**
 * Client-side export of the map as drawn now (current level of detail, layout and theme),
 * as SVG or PNG. Nothing leaves the browser.
 *
 * Labels come from the API and are untrusted: the SVG is built with DOM calls and every
 * string is set with `textContent` / `setAttribute`, then serialised by `XMLSerializer`,
 * which escapes it. No markup is ever assembled from strings. The PNG is the same SVG
 * rasterised through a `data:` image (allowed by the CSP's `img-src 'self' data:`).
 */
import type { Layout, Point } from './layout';
import { nodeRadius } from './layout';
import type { GraphModel } from './model';
import { edgeWidth } from './model';
import { nodeColor, nodeLabel } from './nodeStyle';
import type { Palette } from './palette';
import { FAMILY_SHAPE, kindFamily, readPalette, zoneTone } from './palette';
import { routeEdges } from './routing';

const NS = 'http://www.w3.org/2000/svg';
const FONT = 'ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';
const MARGIN = 40;

export interface MapImageInput {
  model: GraphModel;
  layout: Layout;
  positions: ReadonlyMap<string, Point>;
  showRegions: boolean;
  filename: string;
}

function el<K extends keyof SVGElementTagNameMap>(
  doc: Document,
  tag: K,
  attrs: Record<string, string | number>,
  text?: string,
): SVGElementTagNameMap[K] {
  const e = doc.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  if (text !== undefined) e.textContent = text;
  return e;
}

/** Builds the SVG document for the current map. Exported for tests. */
export function buildMapSvg(
  input: Omit<MapImageInput, 'filename'>,
  p: Palette = readPalette(),
): SVGSVGElement {
  const { model, layout, positions, showRegions } = input;
  const doc = document;
  const pts = [...model.nodes.map((n) => positions.get(n.id)).filter((q): q is Point => !!q)];
  let minX = Math.min(...pts.map((q) => q.x), ...(showRegions ? layout.regions.map((r) => r.x) : []));
  let minY = Math.min(...pts.map((q) => q.y), ...(showRegions ? layout.regions.map((r) => r.y) : []));
  let maxX = Math.max(...pts.map((q) => q.x), ...(showRegions ? layout.regions.map((r) => r.x + r.w) : []));
  let maxY = Math.max(...pts.map((q) => q.y), ...(showRegions ? layout.regions.map((r) => r.y + r.h) : []));
  // Between boxes, edges are the same bundled, routed trunks as on screen (graph/routing.ts);
  // they can leave the boxes through the outer channels.
  const routing = showRegions ? routeEdges(layout, positions, model.nodes, model.edges) : null;
  const rb = routing?.bounds;
  if (rb) {
    minX = Math.min(minX, rb.x);
    minY = Math.min(minY, rb.y);
    maxX = Math.max(maxX, rb.x + rb.w);
    maxY = Math.max(maxY, rb.y + rb.h);
  }
  if (!Number.isFinite(minX)) [minX, minY, maxX, maxY] = [0, 0, 1, 1];
  minX -= MARGIN;
  minY -= MARGIN;
  maxX += MARGIN;
  maxY += MARGIN + 20;
  const w = Math.ceil(maxX - minX);
  const h = Math.ceil(maxY - minY);
  const svg = el(doc, 'svg', {
    xmlns: NS,
    width: w,
    height: h,
    viewBox: `${minX} ${minY} ${w} ${h}`,
    'font-family': FONT,
  });
  svg.append(el(doc, 'title', {}, 'scanit map export'));
  svg.append(el(doc, 'rect', { x: minX, y: minY, width: w, height: h, fill: p.bg }));

  // Arrowheads per edge class.
  const defs = el(doc, 'defs', {});
  for (const [cls, color] of Object.entries(p.edge)) {
    const m = el(doc, 'marker', {
      id: `arrow-${cls}`,
      viewBox: '0 0 10 10',
      refX: 9,
      refY: 5,
      // Fixed size in user units: a thick (high-volume) edge must not get a huge arrowhead.
      markerUnits: 'userSpaceOnUse',
      markerWidth: 9,
      markerHeight: 9,
      orient: 'auto-start-reverse',
    });
    m.append(el(doc, 'path', { d: 'M0 0 L10 5 L0 10 z', fill: color }));
    defs.append(m);
  }
  svg.append(defs);

  if (showRegions) {
    const g = el(doc, 'g', { 'aria-label': 'zones' });
    for (const r of layout.regions) {
      const color =
        r.type === 'internet'
          ? p.edge.internet
          : r.type === 'third_party'
            ? p.edge.third_party
            : p.zone[zoneTone(r.zone?.kind)];
      g.append(
        el(doc, 'rect', {
          x: r.x,
          y: r.y,
          width: r.w,
          height: r.h,
          rx: 8,
          fill: color,
          'fill-opacity': r.type !== 'zone' ? 0.05 : r.collapsed ? 0.1 : 0.06,
          stroke: color,
          'stroke-opacity': 0.6,
          'stroke-dasharray': r.type !== 'zone' ? '6 4' : r.zone?.passiveOnly ? '2 3' : '',
        }),
      );
      const sub =
        r.type === 'zone'
          ? `${r.count.toLocaleString()} devices${r.subtitle ? ` · ${r.subtitle}` : ''}`
          : r.subtitle;
      g.append(
        el(
          doc,
          'text',
          { x: r.x + 10, y: r.y + 20, 'font-size': 14, 'font-weight': 600, fill: p.fg },
          r.title,
        ),
      );
      if (sub) g.append(el(doc, 'text', { x: r.x + 10, y: r.y + 36, 'font-size': 11, fill: p.muted }, sub));
    }
    svg.append(g);
  }

  const edges = el(doc, 'g', { 'aria-label': 'edges', fill: 'none' });
  // Trunks first, so the edges inside boxes and the nodes are drawn over their stubs.
  if (routing) {
    for (const t of [...routing.trunks].sort(
      (a, b) => (a.cls === 'third_party' ? 1 : 0) - (b.cls === 'third_party' ? 1 : 0),
    )) {
      const color = p.edge[t.cls];
      const width = Math.min(
        t.cls === 'third_party' ? 3.4 : 8,
        Math.max(
          1.2,
          edgeWidth({
            cls: t.cls,
            bytes: t.bytes,
            aggregated: true,
            links: t.cls === 'physical' ? [] : undefined,
            linkCount: t.count,
          }),
        ),
      );
      const dash = t.cls === 'third_party' ? '8 5' : '';
      for (const end of [t.a, t.b])
        for (const n of end.nodes) {
          const q = positions.get(n.id);
          if (!q) continue;
          edges.append(
            el(doc, 'line', {
              x1: end.port.x,
              y1: end.port.y,
              x2: q.x,
              y2: q.y,
              stroke: color,
              'stroke-width': end.nodes.length > 1 ? 1 : width,
              'stroke-opacity': end.nodes.length > 1 ? 0.35 : 0.85,
              'stroke-dasharray': dash,
            }),
          );
        }
      const attrs: Record<string, string | number> = {
        d: t.points.map((q, i) => `${i ? 'L' : 'M'}${q.x} ${q.y}`).join(' '),
        stroke: color,
        'stroke-width': width,
        'stroke-opacity': t.cls === 'third_party' ? 0.95 : 0.75,
        'stroke-linejoin': 'round',
        'stroke-dasharray': dash,
      };
      if (t.forward) attrs['marker-end'] = `url(#arrow-${t.cls})`;
      if (t.backward) attrs['marker-start'] = `url(#arrow-${t.cls})`;
      edges.append(el(doc, 'path', attrs));
    }
  }
  for (const e of [...model.edges].sort(
    (a, b) => (a.cls === 'third_party' ? 1 : 0) - (b.cls === 'third_party' ? 1 : 0),
  )) {
    if (routing?.byEdge.has(e.id)) continue;
    const a = positions.get(e.source);
    const b = positions.get(e.target);
    if (!a || !b) continue;
    const color = p.edge[e.cls];
    const flow = e.cls !== 'physical';
    const attrs: Record<string, string | number> = {
      stroke: color,
      'stroke-width': edgeWidth(e),
      'stroke-opacity':
        e.cls === 'physical' ? 0.8 : e.cls === 'third_party' ? 0.95 : e.aggregated ? 0.62 : 0.4,
      'stroke-linecap': 'round',
    };
    if (e.cls === 'third_party') attrs['stroke-dasharray'] = '9 5';
    else if (e.link?.kind === 5) attrs['stroke-dasharray'] = '3 4';
    if (flow) {
      // Same gentle curve as on screen, ending at the target's rim with an arrowhead.
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const k = e.aggregated ? 0.22 : 0.16;
      const cx = (a.x + b.x) / 2 - dy * k;
      const cy = (a.y + b.y) / 2 + dx * k;
      const tn = model.nodeById.get(e.target);
      const rt = tn ? nodeRadius(tn) + 3 : 6;
      const ex = b.x - ((b.x - cx) / Math.hypot(b.x - cx, b.y - cy || 1)) * rt;
      const ey = b.y - ((b.y - cy) / Math.hypot(b.x - cx, b.y - cy || 1)) * rt;
      attrs.d = `M${a.x} ${a.y} Q${cx} ${cy} ${ex} ${ey}`;
      attrs['marker-end'] = `url(#arrow-${e.cls})`;
      if (e.bidirectional) attrs['marker-start'] = `url(#arrow-${e.cls})`;
      edges.append(el(doc, 'path', attrs));
    } else edges.append(el(doc, 'line', { ...attrs, x1: a.x, y1: a.y, x2: b.x, y2: b.y }));
  }
  svg.append(edges);

  const zoneKinds = new Map(model.zones.map((z) => [z.id, zoneTone(z.kind)]));
  const nodes = el(doc, 'g', { 'aria-label': 'nodes' });
  const labels = el(doc, 'g', {
    'aria-label': 'labels',
    'font-size': 11,
    'text-anchor': 'middle',
    fill: p.fg,
    stroke: p.bg,
    'stroke-width': 3,
    'paint-order': 'stroke',
  });
  for (const n of model.nodes) {
    const q = positions.get(n.id);
    if (!q) continue;
    const r = nodeRadius(n);
    const color = nodeColor(n, zoneKinds, p);
    const shape =
      n.type === 'device' ? FAMILY_SHAPE[kindFamily(n.kind)] : n.type === 'zone' ? 'square' : 'circle';
    const dashed = n.type === 'device' && (n.provisional || n.inferred || n.device?.seenFromOutside);
    const common = { fill: color, stroke: dashed ? p.fg : 'none', 'stroke-dasharray': dashed ? '3 2.5' : '' };
    if (shape === 'square')
      nodes.append(
        el(doc, 'rect', { ...common, x: q.x - r, y: q.y - r, width: 2 * r, height: 2 * r, rx: r * 0.25 }),
      );
    else if (shape === 'diamond')
      nodes.append(
        el(doc, 'path', {
          ...common,
          d: `M${q.x} ${q.y - r} L${q.x + r} ${q.y} L${q.x} ${q.y + r} L${q.x - r} ${q.y} z`,
        }),
      );
    else if (shape === 'triangle')
      nodes.append(
        el(doc, 'path', {
          ...common,
          d: `M${q.x} ${q.y - r} L${q.x + r} ${q.y + r * 0.8} L${q.x - r} ${q.y + r * 0.8} z`,
        }),
      );
    else nodes.append(el(doc, 'circle', { ...common, cx: q.x, cy: q.y, r }));
    if (n.type === 'group' || n.type === 'cluster')
      nodes.append(el(doc, 'circle', { cx: q.x, cy: q.y, r: r + 2.5, fill: 'none', stroke: color }));
    const text = nodeLabel(n);
    if (text) labels.append(el(doc, 'text', { x: q.x, y: q.y + r + 13 }, text));
  }
  svg.append(nodes, labels);
  return svg;
}

function save(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function downloadMapImage(format: 'svg' | 'png', input: MapImageInput): Promise<void> {
  const svg = buildMapSvg(input);
  const text = new XMLSerializer().serializeToString(svg);
  if (format === 'svg') {
    save(new Blob([text], { type: 'image/svg+xml' }), `${input.filename}.svg`);
    return;
  }
  const w = Number(svg.getAttribute('width'));
  const h = Number(svg.getAttribute('height'));
  // Keep the bitmap within what browsers accept for a canvas.
  const scale = Math.min(2, 16_000 / Math.max(w, h));
  const img = new Image();
  img.decoding = 'async';
  img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(text)}`;
  await img.decode();
  const canvas = document.createElement('canvas');
  canvas.width = Math.max(1, Math.round(w * scale));
  canvas.height = Math.max(1, Math.round(h * scale));
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('This browser cannot draw the image');
  ctx.scale(scale, scale);
  ctx.drawImage(img, 0, 0, w, h);
  const blob = await new Promise<Blob | null>((res) => canvas.toBlob(res, 'image/png'));
  if (!blob) throw new Error('This browser could not encode the image');
  save(blob, `${input.filename}.png`);
}
