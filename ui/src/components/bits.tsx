/** Small shared display pieces: badges for zones, classes and sources, key/value rows. */
import type { ReactNode, RefObject } from 'react';
import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';

import { flowClassLabel, sourceLabel, zoneKindLabel } from '@/api/labels';
import type { Tone } from '@/components/ui';
import { Badge, Mono } from '@/components/ui';
import type { FlowClass, Source } from '@/gen/scanit/v1/model_pb';
import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Conversation, Zone } from '@/gen/scanit/v1/query_pb';
import type { EdgeClass } from '@/graph/palette';
import { zoneTone } from '@/graph/palette';
import { formatBytes, formatDateTime, formatRelative } from '@/lib/format';
import { useGlobalSearch } from '@/lib/url';
import {
  PROTO_GUESSED_HINT,
  protoPortText,
  protoText,
  VOLUME_SAMPLED_HINT,
  volumeText,
  WRITES_HINT,
  EVIDENCE_HINT,
  evidenceEstablished,
  toolText,
} from '@/lib/proto';

export function ZoneBadge({
  zone,
}: {
  zone: Pick<Zone, 'name' | 'kind' | 'purdueLevel' | 'passiveOnly'> | undefined;
}) {
  if (!zone) return <Badge>no zone</Badge>;
  const tone = zoneTone(zone.kind);
  const kind = zoneKindLabel(zone.kind);
  const title = `${kind} zone${zone.kind === ZoneKind.OT && zone.purdueLevel >= 0 ? `, Purdue level ${zone.purdueLevel}` : ''}${zone.passiveOnly ? ', passive-only' : ''}`;
  return (
    <Badge tone={tone === 'unknown' ? 'neutral' : (tone as Tone)} title={title}>
      <span className="font-semibold">{kind}</span>
      <span className="truncate">{zone.name}</span>
    </Badge>
  );
}

const CLASS_TONE: Record<EdgeClass, Tone> = {
  physical: 'physical',
  internal: 'internal',
  internet: 'internet',
  third_party: 'third_party',
};
const CLASS_LABEL: Record<EdgeClass, string> = {
  physical: 'Physical',
  internal: 'Internal',
  internet: 'Internet',
  third_party: 'Third party',
};

export function ClassBadge({ cls }: { cls: EdgeClass }) {
  return <Badge tone={CLASS_TONE[cls]}>{CLASS_LABEL[cls]}</Badge>;
}

export function FlowClassBadge({ flowClass, external }: { flowClass: FlowClass; external: boolean }) {
  const cls: EdgeClass = flowClass === 3 ? 'third_party' : external ? 'internet' : 'internal';
  return (
    <Badge tone={CLASS_TONE[cls]} title={flowClassLabel(flowClass)}>
      {CLASS_LABEL[cls]}
    </Badge>
  );
}

export function SourceBadges({ sources }: { sources: readonly Source[] }) {
  if (!sources.length) return <span className="text-muted">—</span>;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {sources.map((s) => (
        <Badge key={s}>{sourceLabel(s)}</Badge>
      ))}
    </span>
  );
}

export function Time({ ms }: { ms: number | undefined }) {
  if (!ms) return <span className="text-muted">—</span>;
  return (
    <time dateTime={new Date(ms).toISOString()} title={formatDateTime(ms)}>
      {formatRelative(ms)}
    </time>
  );
}

export function KV({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[8.5rem_1fr] items-baseline gap-2 py-1">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

export function SectionTitle({ children, count }: { children: ReactNode; count?: number }) {
  return (
    <h3 className="mt-4 mb-1.5 flex items-center gap-2 text-2xs font-semibold tracking-wide text-muted uppercase first:mt-0">
      {children}
      {count !== undefined && <span className="rounded bg-surface-3 px-1 tabular-nums">{count}</span>}
    </h3>
  );
}

/** 0..100 confidence as a labelled meter. */
export function Confidence({ value }: { value: number }) {
  const v = Math.max(0, Math.min(100, value));
  return (
    <span
      className="inline-flex items-center gap-1.5 text-xs text-muted tabular-nums"
      title={`Confidence ${v} / 100`}
    >
      <span className="h-1.5 w-10 overflow-hidden rounded-full bg-surface-3" aria-hidden>
        <span
          className="block h-full rounded-full"
          style={{
            width: `${v}%`,
            background: v >= 75 ? 'var(--ok)' : v >= 50 ? 'var(--warn)' : 'var(--muted)',
          }}
        />
      </span>
      <span>
        <span className="sr-only">confidence </span>
        {v}%
      </span>
    </span>
  );
}

/** True while the element's content is wider than the element (it scrolls sideways). */
export function useOverflowsX(ref: RefObject<HTMLElement | null>): boolean {
  const [overflows, setOverflows] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const check = () => setOverflows(el.scrollWidth > el.clientWidth + 1);
    check();
    const ro = new ResizeObserver(check);
    ro.observe(el);
    if (el.firstElementChild) ro.observe(el.firstElementChild);
    return () => ro.disconnect();
  }, [ref]);
  return overflows;
}

export function SimpleTable({
  head,
  children,
  label,
}: {
  head: ReactNode[];
  children: ReactNode;
  label: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const scrolls = useOverflowsX(ref);
  return (
    // When the table is wider than its box it scrolls: keyboard users then need a tab stop to
    // scroll it (WCAG 2.1.1), and that stop needs a name.
    <div
      ref={ref}
      className="overflow-x-auto rounded-md border border-border"
      {...(scrolls ? { tabIndex: 0, role: 'group', 'aria-label': `${label} (scrolls sideways)` } : {})}
    >
      <table className="w-full text-left text-xs" aria-label={label}>
        <thead className="bg-surface-2 text-muted">
          <tr>
            {head.map((h, i) => (
              <th key={i} scope="col" className="px-2 py-1.5 font-medium whitespace-nowrap">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="[&>tr]:border-t [&>tr]:border-border [&_td]:px-2 [&_td]:py-1.5 [&_td]:align-top">
          {children}
        </tbody>
      </table>
    </div>
  );
}

/** An application protocol: plain when decoded, "name?" when guessed from the port. */
export function ProtoLabel({
  c,
  withPort,
}: {
  c: Pick<Conversation, 'appProto' | 'appProtoDecoded' | 'transport' | 'dstPort'>;
  withPort?: boolean;
}) {
  const text = withPort ? protoPortText(c) : protoText(c) || '—';
  if (!c.appProto || c.appProtoDecoded) return <Mono>{text}</Mono>;
  return (
    <span title={PROTO_GUESSED_HINT} className="text-muted">
      <Mono>{text}</Mono>
      <span className="sr-only"> (guessed from the port number)</span>
    </span>
  );
}

/** A byte volume, prefixed with "≈" and explained when it is estimated from sampled traffic. */
export function Volume({ bytes, sampled }: { bytes: number | bigint; sampled: boolean }) {
  if (!sampled) return <>{formatBytes(bytes)}</>;
  return (
    <span title={VOLUME_SAMPLED_HINT}>
      {volumeText(bytes, true)}
      <span className="sr-only"> (estimate from sampled traffic)</span>
    </span>
  );
}

/** Marks a device that only appears as the far end of conversations reported elsewhere. */
export const SEEN_FROM_OUTSIDE_HINT =
  'Only seen as the far end of a conversation; no collector in its zone has described it yet.';

export function SeenFromOutsideBadge() {
  return (
    <Badge tone="neutral" title={SEEN_FROM_OUTSIDE_HINT}>
      <span aria-hidden>◌</span> Seen from outside
    </Badge>
  );
}

/** Writes to an industrial device were observed on this conversation or path. */
export function WritesBadge() {
  return (
    <Badge tone="danger" title={WRITES_HINT}>
      <span aria-hidden className="font-bold">
        W
      </span>{' '}
      writes to OT
    </Badge>
  );
}

export const SIGHTINGS_HINT =
  'Reported by the host agent as socket sightings: the agent samples open connections and has no byte counters, so there is no volume to show.';

/**
 * A conversation's volume, or, for agent sightings without byte counters, how often and
 * when it was seen. Never "0 B" for something that did happen.
 */
export function ConversationVolume({
  c,
}: {
  c: Pick<Conversation, 'bytesIn' | 'bytesOut' | 'sampled' | 'flows' | 'presenceOnly'>;
}) {
  const bytes = Number(c.bytesIn) + Number(c.bytesOut);
  if (c.presenceOnly)
    return (
      <span title={SIGHTINGS_HINT} className="text-muted">
        seen ×{Number(c.flows).toLocaleString()}
        <span className="sr-only"> (agent sightings, no byte count)</span>
      </span>
    );
  return <Volume bytes={bytes} sampled={c.sampled} />;
}

/** A remote-access tool, plain when established (log, process), "name?" when only hinted. */
export function ToolBadge({ tool, evidence }: { tool: string; evidence: number }) {
  const sure = evidenceEstablished(evidence);
  return (
    <Badge tone={sure ? 'third_party' : 'neutral'} title={EVIDENCE_HINT[evidence] ?? EVIDENCE_HINT[0]}>
      tool {toolText(tool, evidence)}
      <span className="sr-only"> ({EVIDENCE_HINT[evidence] ?? EVIDENCE_HINT[0]})</span>
    </Badge>
  );
}

export const UNPLACED_HINT =
  'Several collectors claim this device for their own zone; it stays unplaced until an operator decides in Review.';

/** A device whose zone is disputed (conflicting authority) and waits for a decision. */
export function UnplacedBadge({ canReview }: { canReview: boolean }) {
  const global = useGlobalSearch();
  const badge = (
    <Badge tone="warn" title={UNPLACED_HINT}>
      Unplaced: zone pending review
    </Badge>
  );
  if (!canReview) return badge;
  return (
    <Link
      to={{ pathname: '/review', search: `${global ? `${global}&` : '?'}queue=quarantine` }}
      className="rounded underline decoration-border-strong underline-offset-2"
      aria-label="Unplaced: zone pending review. Open the review queue"
    >
      {badge}
    </Link>
  );
}
