/**
 * Colours shared by the legend, the graph and the tables. The CSS custom properties in
 * index.css are the source of truth; the WebGL canvas reads them at run time so both
 * themes stay in sync. The fallbacks below are only used outside a browser (tests).
 */
import { DeviceKind, ZoneKind } from '@/gen/scanit/v1/model_pb';

export type EdgeClass = 'physical' | 'internal' | 'internet' | 'third_party';
export type ZoneTone = 'it' | 'ot' | 'dmz' | 'guest' | 'unknown';

export function zoneTone(kind: ZoneKind | undefined): ZoneTone {
  switch (kind) {
    case ZoneKind.IT:
      return 'it';
    case ZoneKind.OT:
      return 'ot';
    case ZoneKind.DMZ:
      return 'dmz';
    case ZoneKind.GUEST:
      return 'guest';
    default:
      return 'unknown';
  }
}

export interface Palette {
  bg: string;
  surface: string;
  fg: string;
  muted: string;
  border: string;
  accent: string;
  zone: Record<ZoneTone, string>;
  edge: Record<EdgeClass, string>;
  external: string;
  dim: string;
}

const FALLBACK: Palette = {
  bg: '#f6f7f9',
  surface: '#ffffff',
  fg: '#111827',
  muted: '#667085',
  border: '#d5d9e0',
  accent: '#0d7a6f',
  zone: { it: '#3565d8', ot: '#b7600a', dmz: '#7c4fd6', guest: '#0f8a8a', unknown: '#667085' },
  edge: { physical: '#8a93a3', internal: '#3d7be0', internet: '#c97a06', third_party: '#d02670' },
  external: '#667085',
  dim: '#c9ced6',
};

export function readPalette(
  el: Element | null = typeof document === 'undefined' ? null : document.documentElement,
): Palette {
  if (!el || typeof getComputedStyle === 'undefined') return FALLBACK;
  const cs = getComputedStyle(el);
  const v = (name: string, fb: string) => cs.getPropertyValue(name).trim() || fb;
  return {
    bg: v('--bg', FALLBACK.bg),
    surface: v('--surface', FALLBACK.surface),
    fg: v('--fg', FALLBACK.fg),
    muted: v('--muted', FALLBACK.muted),
    border: v('--border-strong', FALLBACK.border),
    accent: v('--accent', FALLBACK.accent),
    zone: {
      it: v('--zone-it', FALLBACK.zone.it),
      ot: v('--zone-ot', FALLBACK.zone.ot),
      dmz: v('--zone-dmz', FALLBACK.zone.dmz),
      guest: v('--zone-guest', FALLBACK.zone.guest),
      unknown: v('--zone-unknown', FALLBACK.zone.unknown),
    },
    edge: {
      physical: v('--edge-physical', FALLBACK.edge.physical),
      internal: v('--edge-internal', FALLBACK.edge.internal),
      internet: v('--edge-internet', FALLBACK.edge.internet),
      third_party: v('--edge-third-party', FALLBACK.edge.third_party),
    },
    external: v('--external', FALLBACK.external),
    dim: v('--graph-dim', FALLBACK.dim),
  };
}

/** Node silhouette on the map. Colour carries the zone; shape carries the role. */
export type NodeShape = 'circle' | 'square' | 'diamond' | 'triangle';

export type KindFamily =
  'network' | 'security' | 'server' | 'endpoint' | 'controller' | 'operator' | 'unknown';

export function kindFamily(kind: DeviceKind | undefined): KindFamily {
  switch (kind) {
    case DeviceKind.SWITCH:
    case DeviceKind.ROUTER:
    case DeviceKind.ACCESS_POINT:
    case DeviceKind.UNKNOWN_SWITCH:
      return 'network';
    case DeviceKind.FIREWALL:
      return 'security';
    case DeviceKind.SERVER:
    case DeviceKind.HYPERVISOR:
    case DeviceKind.HISTORIAN:
    case DeviceKind.VIRTUAL_IP:
      return 'server';
    case DeviceKind.PLC:
    case DeviceKind.RTU:
      return 'controller';
    case DeviceKind.HMI:
    case DeviceKind.ENGINEERING_STATION:
      return 'operator';
    case DeviceKind.WORKSTATION:
    case DeviceKind.PRINTER:
    case DeviceKind.IOT:
    case DeviceKind.MOBILE:
      return 'endpoint';
    default:
      return 'unknown';
  }
}

export const FAMILY_SHAPE: Record<KindFamily, NodeShape> = {
  network: 'diamond',
  security: 'triangle',
  server: 'square',
  controller: 'square',
  operator: 'circle',
  endpoint: 'circle',
  unknown: 'circle',
};

/** Two- or three-letter glyph drawn inside a node once it is large enough on screen. */
export function kindGlyph(kind: DeviceKind | undefined): string {
  switch (kind) {
    case DeviceKind.SERVER:
      return 'SRV';
    case DeviceKind.WORKSTATION:
      return 'WS';
    case DeviceKind.SWITCH:
      return 'SW';
    case DeviceKind.ROUTER:
      return 'RT';
    case DeviceKind.FIREWALL:
      return 'FW';
    case DeviceKind.ACCESS_POINT:
      return 'AP';
    case DeviceKind.PRINTER:
      return 'PRN';
    case DeviceKind.IOT:
      return 'IoT';
    case DeviceKind.PLC:
      return 'PLC';
    case DeviceKind.HMI:
      return 'HMI';
    case DeviceKind.RTU:
      return 'RTU';
    case DeviceKind.ENGINEERING_STATION:
      return 'ENG';
    case DeviceKind.HISTORIAN:
      return 'HIS';
    case DeviceKind.VIRTUAL_IP:
      return 'VIP';
    case DeviceKind.UNKNOWN_SWITCH:
      return 'SW?';
    case DeviceKind.MOBILE:
      return 'MOB';
    case DeviceKind.HYPERVISOR:
      return 'HV';
    default:
      return '?';
  }
}
