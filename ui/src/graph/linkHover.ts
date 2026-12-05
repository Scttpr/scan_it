/**
 * A pair of things hovered outside the map (a peer row in the device panel) that the map
 * should light up: the device the panel is about, the peer, and the edge between them.
 *
 * A tiny module-level store rather than React state: the panel and the canvas are far
 * apart in the tree, the map redraws itself imperatively, and hovering must not re-render
 * either side.
 */

export interface LinkHover {
  /** Device id the panel is about. */
  from: string;
  /** Peer: a device id or an external endpoint id. */
  to: string;
}

type Listener = (v: LinkHover | null) => void;

let current: LinkHover | null = null;
const listeners = new Set<Listener>();

export function getLinkHover(): LinkHover | null {
  return current;
}

export function setLinkHover(v: LinkHover | null): void {
  if (v === current || (v && current && v.from === current.from && v.to === current.to)) return;
  current = v;
  for (const l of listeners) l(v);
}

/** Returns the unsubscribe function. */
export function subscribeLinkHover(l: Listener): () => void {
  listeners.add(l);
  return () => void listeners.delete(l);
}
