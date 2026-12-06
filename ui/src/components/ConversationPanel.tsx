import { ArrowRight } from 'lucide-react';

import { deviceKindLabel } from '@/api/labels';
import { useConversation } from '@/api/queries';
import { DOMAIN_HIDDEN_NOTICE, domainRedacted, HIDDEN_NOTICE, isRedacted } from '@/lib/privacy';
import {
  ESTIMATE_MARK,
  PROTO_DECODED_HINT,
  PROTO_GUESSED_HINT,
  VOLUME_SAMPLED_HINT,
  WRITES_HINT,
} from '@/lib/proto';
import {
  FlowClassBadge,
  KV,
  ProtoLabel,
  SectionTitle,
  SIGHTINGS_HINT,
  ToolBadge,
  SourceBadges,
  WritesBadge,
} from '@/components/bits';
import { isSightingsOnly } from '@/graph/model';
import { FlowChart } from '@/components/FlowChart';
import { PanelHeader } from '@/components/SidePanel';
import { Badge, EmptyState, ErrorState, LoadingState, Mono } from '@/components/ui';
import { formatBytes, formatCount, formatDateTime, tsToMs } from '@/lib/format';
import { windowLabel } from '@/lib/time';
import { useTimeWindow } from '@/lib/url';

export function ConversationPanel({
  conversationId,
  onOpenDevice,
  onOpenExternal,
}: {
  conversationId: string;
  onOpenDevice: (id: string) => void;
  onOpenExternal: (id: string) => void;
}) {
  const window = useTimeWindow();
  const q = useConversation(conversationId, window);
  const c = q.data?.conversation;
  // The response carries the endpoint summaries: no extra lookups.
  const src = q.data?.srcDevice;
  const dst = q.data?.dstDevice;
  const ext = q.data?.dstExternal;
  const redacted = q.data?.redacted;
  const domainHidden = domainRedacted(redacted) || !!q.data?.dstExternal?.domainRedacted;

  if (q.isLoading) return <LoadingState label="Loading conversation…" />;
  if (q.isError)
    return (
      <ErrorState error={q.error} title="Could not load this conversation" onRetry={() => void q.refetch()} />
    );
  if (!c || !q.data) return <EmptyState title="Conversation not found" />;

  const srcName = src?.displayName || c.srcDeviceId;
  const dstName = c.dstDeviceId
    ? dst?.displayName || c.dstDeviceId
    : ext?.domain || ext?.ip || c.dstExternalId;
  const sampledMark = c.sampled ? `${ESTIMATE_MARK} ` : '';
  const sightings = isSightingsOnly(c);
  const link = 'rounded text-left underline decoration-border-strong underline-offset-2 hover:decoration-fg';

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <PanelHeader
        eyebrow="Conversation"
        title={
          <span className="flex flex-wrap items-center gap-x-2">
            <button type="button" className={link} onClick={() => onOpenDevice(c.srcDeviceId)}>
              {srcName}
            </button>
            <ArrowRight size={16} className="text-muted" aria-label="to" />
            <button
              type="button"
              className={link}
              onClick={() => (c.dstDeviceId ? onOpenDevice(c.dstDeviceId) : onOpenExternal(c.dstExternalId))}
            >
              {dstName}
            </button>
          </span>
        }
        badges={
          <>
            <FlowClassBadge flowClass={c.flowClass} external={!!c.dstExternalId} />
            <Badge>
              <ProtoLabel c={c} withPort />
            </Badge>
          </>
        }
      />
      <div className="min-h-0 flex-1 overflow-auto p-4">
        <SectionTitle>Endpoints</SectionTitle>
        <dl>
          <KV label="Source (initiator)">
            {srcName}
            {src && (
              <span className="ml-1.5 text-muted">
                {[deviceKindLabel(src.kind), src.primaryIp].filter(Boolean).join(' · ')}
              </span>
            )}
          </KV>
          <KV label="Destination">
            {dstName}
            {dst && (
              <span className="ml-1.5 text-muted">
                {[deviceKindLabel(dst.kind), dst.primaryIp].filter(Boolean).join(' · ')}
              </span>
            )}
            {c.dstExternalId && (
              <span className="ml-1.5 text-muted">
                {ext
                  ? ['external', ext.ip, ext.asOrg && `AS${ext.asn} ${ext.asOrg}`, ext.country]
                      .filter(Boolean)
                      .join(' · ')
                  : 'external endpoint'}
              </span>
            )}
            {domainHidden && <span className="mt-1 block text-xs text-muted">{DOMAIN_HIDDEN_NOTICE}</span>}
          </KV>
          <KV label="Protocol / port">
            <ProtoLabel c={c} withPort />
            {c.appProto && (
              <span className="ml-1.5 text-xs text-muted">
                {c.appProtoDecoded ? PROTO_DECODED_HINT.toLowerCase() : PROTO_GUESSED_HINT.toLowerCase()}
              </span>
            )}
          </KV>
          {(q.data.srcProcesses.length > 0 || q.data.dstProcesses.length > 0) && (
            <KV label="Programs">
              <Mono>{q.data.srcProcesses.join(', ') || '?'}</Mono>
              <span className="text-muted"> → </span>
              <Mono>{q.data.dstProcesses.join(', ') || '?'}</Mono>
              <span className="ml-1.5 text-xs text-muted">(source → destination, host agent)</span>
            </KV>
          )}
          {(c.remoteAccessTool || c.remoteAccessAccount || c.remoteAccessViaExternalId) && (
            <KV label="Remote access">
              {c.remoteAccessTool && (
                <ToolBadge tool={c.remoteAccessTool} evidence={c.remoteAccessEvidence} />
              )}{' '}
              {c.remoteAccessAccount ? <Badge>account {c.remoteAccessAccount}</Badge> : null}
              {/* Set for every role from the account, which a viewer does not see. */}
              {c.remoteAccessViaExternalId && (
                <span className="block text-xs text-muted">
                  Part of a third-party session:{' '}
                  <button
                    type="button"
                    className="font-medium text-accent hover:underline"
                    onClick={() => onOpenExternal(c.remoteAccessViaExternalId)}
                  >
                    open the third party&apos;s endpoint
                  </button>
                </span>
              )}
            </KV>
          )}
          {c.writesObserved && (
            <KV label="Industrial writes">
              <WritesBadge /> <span className="text-xs text-muted">{WRITES_HINT}</span>
            </KV>
          )}
          <KV label="Observed by">
            <SourceBadges sources={c.sources} />
          </KV>
          <KV label="First seen">{formatDateTime(tsToMs(c.firstSeen))}</KV>
          <KV label="Last seen">{formatDateTime(tsToMs(c.lastSeen))}</KV>
        </dl>

        <SectionTitle>Totals · {windowLabel(window).toLowerCase()}</SectionTitle>
        <div className="grid grid-cols-4 gap-2">
          {(sightings
            ? [
                ['Sightings', formatCount(c.flows)],
                ['First seen', formatDateTime(tsToMs(c.firstSeen))],
                ['Last seen', formatDateTime(tsToMs(c.lastSeen))],
              ]
            : [
                ['Bytes out', `${sampledMark}${formatBytes(c.bytesOut)}`],
                ['Bytes in', `${sampledMark}${formatBytes(c.bytesIn)}`],
                ['Packets', `${sampledMark}${formatCount(c.packets)}`],
                ['Flows', formatCount(c.flows)],
              ]
          ).map(([k, v]) => (
            <div key={k} className="rounded-md border border-border px-2.5 py-1.5">
              <div className="text-2xs text-muted">{k}</div>
              <div className="text-base font-semibold tabular-nums">{v}</div>
            </div>
          ))}
        </div>
        {sightings && <p className="mt-1 text-xs text-muted">{SIGHTINGS_HINT}</p>}
        {c.sampled && (
          <p className="mt-1 text-xs text-muted">
            {ESTIMATE_MARK} {VOLUME_SAMPLED_HINT}.
          </p>
        )}

        <SectionTitle>Traffic over time</SectionTitle>
        <FlowChart buckets={q.data.buckets} />

        <SectionTitle count={q.data.dstDomains.length}>Destination domains</SectionTitle>
        {q.data.dstDomains.length ? (
          <ul className="flex flex-wrap gap-1">
            {q.data.dstDomains.map((d) => (
              <li key={d}>
                <Badge>
                  <Mono>{d}</Mono>
                </Badge>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-muted">
            {isRedacted(redacted, 'dst_domains')
              ? HIDDEN_NOTICE
              : 'None observed (needs DNS or TLS server-name visibility).'}
          </p>
        )}

        <SectionTitle>Processes</SectionTitle>
        {q.data.srcProcesses.length + q.data.dstProcesses.length ? (
          <dl>
            <KV label="On the source">
              <Mono>{q.data.srcProcesses.join(', ') || '—'}</Mono>
            </KV>
            <KV label="On the destination">
              <Mono>{q.data.dstProcesses.join(', ') || '—'}</Mono>
            </KV>
          </dl>
        ) : (
          <p className="text-sm text-muted">
            {isRedacted(redacted, 'src_processes') || isRedacted(redacted, 'dst_processes')
              ? HIDDEN_NOTICE
              : 'Not available: neither end runs a host agent.'}
          </p>
        )}
      </div>
    </div>
  );
}
