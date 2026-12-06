import type { ReactNode } from 'react';

function Swatch({ children, label }: { children: ReactNode; label: string }) {
  return (
    <li className="flex items-center gap-2">
      <span className="flex h-4 w-7 shrink-0 items-center justify-center" aria-hidden>
        {children}
      </span>
      <span>{label}</span>
    </li>
  );
}

const Line = ({
  color,
  dash,
  width = 2,
  arrow,
}: {
  color: string;
  dash?: string;
  width?: number;
  arrow?: boolean;
}) => (
  <svg width="28" height="10" viewBox="0 0 28 10">
    <line
      x1="1"
      y1="5"
      x2={arrow ? 21 : 27}
      y2="5"
      stroke={color}
      strokeWidth={width}
      strokeDasharray={dash}
      strokeLinecap="round"
    />
    {arrow && <path d="M20 1.5 27 5l-7 3.5z" fill={color} />}
  </svg>
);

const Shape = ({
  shape,
  color = 'var(--muted)',
  dashed,
}: {
  shape: 'circle' | 'square' | 'diamond' | 'triangle';
  color?: string;
  dashed?: boolean;
}) => (
  <svg width="14" height="14" viewBox="0 0 14 14">
    {shape === 'circle' && (
      <circle
        cx="7"
        cy="7"
        r="5.5"
        fill={dashed ? 'none' : color}
        stroke={color}
        strokeWidth="1.3"
        strokeDasharray={dashed ? '2.5 2' : undefined}
      />
    )}
    {shape === 'square' && <rect x="2" y="2" width="10" height="10" rx="2" fill={color} />}
    {shape === 'diamond' && <path d="M7 1 13 7 7 13 1 7z" fill={color} />}
    {shape === 'triangle' && <path d="M7 1.5 13 12.5H1z" fill={color} />}
  </svg>
);

const Box = ({ color, dash }: { color: string; dash?: string }) => (
  <svg width="22" height="14" viewBox="0 0 22 14">
    <rect
      x="1"
      y="1"
      width="20"
      height="12"
      rx="3"
      fill={color}
      fillOpacity="0.12"
      stroke={color}
      strokeWidth="1.3"
      strokeDasharray={dash}
    />
  </svg>
);

/** The map's "W" marker: a disc with the letter, in the text colour (both themes). */
const WriteMark = () => (
  <span className="inline-flex h-4 w-4 items-center justify-center rounded-full bg-fg text-[9px] font-extrabold text-bg">
    W
  </span>
);

/** Same colours and shapes as the map, read from the same CSS variables. */
export function Legend() {
  return (
    <div className="grid grid-cols-1 gap-x-6 gap-y-3 text-xs sm:grid-cols-3">
      <section aria-label="Edges">
        <h3 className="mb-1 text-2xs font-semibold tracking-wide text-muted uppercase">Edges</h3>
        <ul className="flex flex-col gap-1">
          <Swatch label="Physical link">
            <Line color="var(--edge-physical)" width={1.5} />
          </Swatch>
          <Swatch label="Inferred link">
            <Line color="var(--edge-physical)" width={1.5} dash="2 3" />
          </Swatch>
          <Swatch label="Internal flow">
            <Line color="var(--edge-internal)" arrow />
          </Swatch>
          <Swatch label="Internet flow">
            <Line color="var(--edge-internet)" arrow />
          </Swatch>
          <Swatch label="Third-party access (dashed; tooltip names tool and account)">
            <Line color="var(--edge-third-party)" dash="5 3" width={2.6} arrow />
          </Swatch>
          <Swatch label="Writes to OT observed: the edge runs inside an outline (trunks too)">
            <svg width="28" height="10" viewBox="0 0 28 10">
              <line
                x1="2"
                y1="5"
                x2="26"
                y2="5"
                stroke="var(--fg)"
                strokeOpacity="0.55"
                strokeWidth="6"
                strokeLinecap="round"
              />
              <line x1="2" y1="5" x2="26" y2="5" stroke="var(--bg)" strokeWidth="3.6" strokeLinecap="round" />
              <line
                x1="2"
                y1="5"
                x2="26"
                y2="5"
                stroke="var(--edge-internal)"
                strokeWidth="1.6"
                strokeLinecap="round"
              />
            </svg>
          </Swatch>
          <Swatch label="Trunk: every connection of one kind between two zones, routed around the boxes; the badge counts conversations (or links)">
            <svg width="28" height="14" viewBox="0 0 28 14">
              <path
                d="M2 1v5a3 3 0 0 0 3 3h18a3 3 0 0 1 3 3v1"
                fill="none"
                stroke="var(--edge-internal)"
                strokeWidth="2.4"
              />
              <rect x="9" y="5" width="10" height="8" rx="4" fill="var(--edge-internal)" />
            </svg>
          </Swatch>
          <li className="text-muted">
            Width = volume (log scale). Each lens draws the kind it is about strongest; the others recede.
          </li>
          <li className="text-muted">
            Inside an open zone, edges are faint and trunks stop at the zone border (dot); hover or select a
            device to see all its edges at full strength. Writes to OT stay visible.
          </li>
        </ul>
      </section>
      <section aria-label="Nodes">
        <h3 className="mb-1 text-2xs font-semibold tracking-wide text-muted uppercase">Nodes</h3>
        <ul className="flex flex-col gap-1">
          <Swatch label="Switch, router, AP">
            <Shape shape="diamond" />
          </Swatch>
          <Swatch label="Firewall">
            <Shape shape="triangle" />
          </Swatch>
          <Swatch label="Server, PLC, RTU">
            <Shape shape="square" />
          </Swatch>
          <Swatch label="Workstation, HMI, other">
            <Shape shape="circle" />
          </Swatch>
          <Swatch label="Provisional, inferred, seen from outside">
            <Shape shape="circle" dashed />
          </Swatch>
          <Swatch label="Written to: writes to this device were observed (hover: who wrote)">
            <svg width="18" height="16" viewBox="0 0 18 16">
              <rect x="1" y="5" width="10" height="10" rx="2" fill="var(--muted)" />
              <circle cx="12" cy="5.5" r="5" fill="var(--fg)" stroke="var(--bg)" strokeWidth="1.2" />
              <text x="12" y="8.3" textAnchor="middle" fontSize="7.5" fontWeight="800" fill="var(--bg)">
                W
              </text>
            </svg>
          </Swatch>
          <Swatch label="New since the cut-off (New lens); zones show how many">
            <span className="rounded-full bg-accent px-1 text-[8px] leading-3 font-extrabold text-bg">
              NEW
            </span>
          </Swatch>
          <Swatch label="Isolated around (focus)">
            <svg width="16" height="16" viewBox="0 0 16 16">
              <circle cx="8" cy="8" r="3.5" fill="var(--muted)" />
              <circle
                cx="8"
                cy="8"
                r="6.5"
                fill="none"
                stroke="var(--accent)"
                strokeWidth="1.5"
                strokeDasharray="2.5 2"
              />
            </svg>
          </Swatch>
          <li className="text-muted">Colour = zone kind; letters = kind</li>
          <li className="text-muted">
            Arrow = who initiated: upstream initiates to a node, downstream is what it initiates to
          </li>
        </ul>
      </section>
      <section aria-label="Zones">
        <h3 className="mb-1 text-2xs font-semibold tracking-wide text-muted uppercase">Zones</h3>
        <ul className="flex flex-col gap-1">
          <Swatch label="IT">
            <Box color="var(--zone-it)" />
          </Swatch>
          <Swatch label="DMZ">
            <Box color="var(--zone-dmz)" />
          </Swatch>
          <Swatch label="OT (Purdue level in tag)">
            <Box color="var(--zone-ot)" />
          </Swatch>
          <Swatch label="OT, passive-only (dotted)">
            <Box color="var(--zone-ot)" dash="1.5 2.5" />
          </Swatch>
          <Swatch label="Guest">
            <Box color="var(--zone-guest)" />
          </Swatch>
          <Swatch label="Outside (dashed)">
            <Box color="var(--edge-internet)" dash="5 3" />
          </Swatch>
          <Swatch label="Zone group, folded (stacked boxes, tag ×count): click the header to show its zones">
            <svg width="22" height="14" viewBox="0 0 22 14">
              <rect
                x="5"
                y="0.6"
                width="16"
                height="9"
                rx="2"
                fill="none"
                stroke="var(--zone-it)"
                strokeWidth="1"
              />
              <rect
                x="1"
                y="4"
                width="16"
                height="9.4"
                rx="2.5"
                fill="var(--surface)"
                stroke="var(--zone-it)"
                strokeWidth="1.3"
              />
            </svg>
          </Swatch>
          <Swatch label="Zone group, open (grey dashed frame): its caption folds it again">
            <Box color="var(--muted)" dash="4 3" />
          </Swatch>
          <li className="text-muted">
            An open zone stacks its devices by role: network, servers and stations, controllers, then field
            devices and endpoints
          </li>
        </ul>
      </section>
      <section aria-label="Protocols and volumes" className="sm:col-span-3">
        <h3 className="mb-1 text-2xs font-semibold tracking-wide text-muted uppercase">
          Protocols and volumes (tables, panels, tooltips, exports)
        </h3>
        <dl className="grid grid-cols-[5.5rem_1fr] gap-x-3 gap-y-1">
          <dt className="font-mono">modbus</dt>
          <dd>decoded from the traffic (passive sensor or host agent)</dd>
          <dt className="font-mono text-muted">modbus?</dt>
          <dd>guessed from the port number only (flow export): the device may speak something else</dd>
          <dt className="font-mono">≈ 12 MB</dt>
          <dd>estimated from sampled packets, not counted exactly</dd>
          <dt className="font-mono">tool anydesk</dt>
          <dd>remote-access tool established by an access log or by the tool's own process</dd>
          <dt className="font-mono text-muted">tool anydesk?</dt>
          <dd>tool only hinted at by a relay domain or a well-known port</dd>
          <dt className="text-muted">seen ×12</dt>
          <dd>
            host-agent sightings: the agent samples open connections and has no byte counters, so these edges
            show how often they were seen, never a volume (drawn at a fixed width)
          </dd>
          <dt aria-label="W marker">
            <WriteMark />
          </dt>
          <dd>
            writes to OT devices observed (values or state changed, not only read): on the map, one W per
            written-to device and an outline on the write flows; "Writes only" isolates them. Tooltips say{' '}
            <span className="font-mono">W!</span>
          </dd>
          <dt aria-label="Dashed ring">
            <Shape shape="circle" dashed />
          </dt>
          <dd>
            device seen from outside: only the far end of conversations; no collector in its zone has
            described it yet (also provisional and inferred devices)
          </dd>
        </dl>
      </section>
    </div>
  );
}
