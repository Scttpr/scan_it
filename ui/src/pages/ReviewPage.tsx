/**
 * Review: decisions the evidence cannot settle alone. Two queues:
 *   - merge candidates: pairs of devices that may be the same machine. A human decides:
 *     merge (choosing which record survives) or "different devices" (never proposed again);
 *   - quarantined sightings: what a collector reported outside its zone, applied once or
 *     discarded.
 */
import { GitMerge, ArrowRight, Check, PanelRightOpen, ShieldAlert, Trash2, Undo2, X } from 'lucide-react';
import { useQueryClient } from '@tanstack/react-query';
import { useRef, useState } from 'react';

import type { User } from '@/api/backend';
import { useApi } from '@/api/context';
import { deviceKindLabel, identifierKindLabel, sourceLabel } from '@/api/labels';
import {
  useCollectors,
  useIdentityMutations,
  useMergeCandidates,
  useQuarantine,
  useZones,
} from '@/api/queries';
import { diffAgreement, identityDiff, stepIndex } from '@/components/assess/logic';
import { MergeDiff } from '@/components/assess/MergeDiff';
import { useTriage } from '@/components/assess/useTriage';
import { Confidence, SimpleTable, SourceBadges, Time, ZoneBadge } from '@/components/bits';
import { factPlacement } from '@/components/DevicePanel';
import { DetailHost } from '@/components/DetailHost';
import { PageBody, PageFrame } from '@/components/page/PageFrame';
import {
  Badge,
  Banner,
  Button,
  Dialog,
  EmptyState,
  ErrorState,
  errorMessage,
  Field,
  InlineError,
  Kbd,
  Input,
  LoadingState,
  Mono,
  Spinner,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from '@/components/ui';
import { toastUndone } from '@/components/device/mergeUndo';
import { IdentifierKind } from '@/gen/scanit/v1/model_pb';
import type { DeviceSummary, MergeCandidate, QuarantinedSighting, Zone } from '@/gen/scanit/v1/query_pb';
import { cn } from '@/lib/cn';
import { tsToMs } from '@/lib/format';
import { useSite } from '@/lib/site';
import { useUrlState } from '@/lib/url';

function DeviceCard({
  d,
  zone,
  onOpen,
  chosen,
  onChoose,
}: {
  d: DeviceSummary;
  zone?: Zone;
  onOpen: () => void;
  chosen?: boolean;
  onChoose?: () => void;
}) {
  const name = d.displayName || d.primaryIp || d.id;
  return (
    <div
      className={cn(
        'min-w-0 flex-1 rounded-md border p-3',
        chosen ? 'border-accent bg-accent-soft' : 'border-border bg-surface',
      )}
    >
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <p className="truncate text-base font-semibold">{name}</p>
          <p className="truncate text-xs text-muted">
            {[d.vendor, d.model].filter(Boolean).join(' ') || 'Unknown hardware'}
          </p>
        </div>
        <Button size="sm" variant="ghost" onClick={onOpen} aria-label={`Open ${name} in the panel`}>
          <PanelRightOpen size={14} aria-hidden /> Open
        </Button>
      </div>
      <div className="mt-2 flex flex-wrap gap-1.5">
        <Badge tone="accent">{deviceKindLabel(d.kind)}</Badge>
        <ZoneBadge zone={zone} />
        {d.provisional && <Badge tone="warn">Provisional</Badge>}
      </div>
      <dl className="mt-2 grid grid-cols-[6.5rem_1fr] gap-x-2 gap-y-1 text-xs">
        <dt className="text-muted">Address</dt>
        <dd>
          <Mono>{d.primaryIp || '—'}</Mono>
        </dd>
        <dt className="text-muted">MAC</dt>
        <dd>
          <Mono>{d.primaryMac || '—'}</Mono>
        </dd>
        <dt className="text-muted">OS / firmware</dt>
        <dd>{d.os || '—'}</dd>
        <dt className="text-muted">Seen by</dt>
        <dd>
          <SourceBadges sources={d.sources} />
        </dd>
        <dt className="text-muted">First seen</dt>
        <dd>
          <Time ms={tsToMs(d.firstSeen)} />
        </dd>
        <dt className="text-muted">Last seen</dt>
        <dd>
          <Time ms={tsToMs(d.lastSeen)} />
        </dd>
      </dl>
      {onChoose && (
        <label className="mt-3 flex cursor-pointer items-center gap-2 text-sm">
          <input
            type="radio"
            name="keep"
            checked={!!chosen}
            onChange={onChoose}
            className="accent-[var(--accent)]"
          />
          Keep this record
        </label>
      )}
    </div>
  );
}

export function ReviewPage({ user }: { user: User }) {
  const { siteId } = useSite();
  const allowed = user.role !== 'viewer';
  const candidates = useMergeCandidates(siteId, allowed);
  const quarantine = useQuarantine(siteId, allowed);
  const { params, patch } = useUrlState();
  const queue = params.get('queue') === 'quarantine' ? 'quarantine' : 'merge';

  if (!allowed)
    return (
      <>
        <h1 className="sr-only">Review</h1>
        <EmptyState title="Not available for your role">
          Reviewing identities requires the operator or admin role.
        </EmptyState>
      </>
    );

  return (
    <Tabs
      value={queue}
      onValueChange={(v) => patch({ queue: v === 'merge' ? null : v }, { replace: true })}
      className="flex min-h-0 flex-1 flex-col"
    >
      <PageFrame
        icon={<GitMerge />}
        title="Review"
        question="Decisions the evidence cannot settle alone: records that may be the same machine, and reports from outside a collector's zone."
        tabs={
          <TabsList aria-label="Review queues">
            <TabsTrigger value="merge" count={candidates.data?.total}>
              Merge candidates
            </TabsTrigger>
            <TabsTrigger value="quarantine" count={quarantine.data?.total}>
              Quarantined sightings
            </TabsTrigger>
          </TabsList>
        }
        aside={<DetailHost />}
      >
        <PageBody>
          <TabsContent value="merge">
            <MergeQueue candidates={candidates} active={queue === 'merge'} />
          </TabsContent>
          <TabsContent value="quarantine">
            <QuarantineQueue quarantine={quarantine} active={queue === 'quarantine'} />
          </TabsContent>
        </PageBody>
      </PageFrame>
    </Tabs>
  );
}

/** Progress through a queue and the keys that drive it. */
function TriageBar({
  index,
  total,
  noun,
  keys,
  note,
}: {
  index: number;
  total: number;
  noun: string;
  keys: ReadonlyArray<[string, string]>;
  /** Why the tab count differs from the queue length, when it does. */
  note?: string;
}) {
  return (
    <div className="sticky top-0 z-10 -mx-4 mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-border bg-bg/95 px-4 py-2 backdrop-blur">
      <span className="text-sm font-medium tabular-nums" aria-live="polite">
        {noun} {Math.min(index + 1, total)} of {total}
      </span>
      <span className="h-1.5 w-32 overflow-hidden rounded-full bg-surface-3" aria-hidden>
        <span
          className="block h-full rounded-full bg-accent"
          style={{ width: `${total ? ((index + 1) / total) * 100 : 0}%` }}
        />
      </span>
      {note && <span className="text-xs text-muted">{note}</span>}
      <span
        className="ml-auto flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted"
        aria-label="Keyboard"
      >
        {keys.map(([k, label]) => (
          <span key={k} className="inline-flex items-center gap-1">
            {k.split(' ').map((x) => (
              <Kbd key={x}>{x}</Kbd>
            ))}
            {label}
          </span>
        ))}
      </span>
    </div>
  );
}

function MergeQueue({
  candidates,
  active,
}: {
  candidates: ReturnType<typeof useMergeCandidates>;
  active: boolean;
}) {
  const { siteId } = useSite();
  const zones = useZones(siteId);
  const { patch } = useUrlState();
  const { merge, dismiss, undoMerge } = useIdentityMutations();
  const [merging, setMerging] = useState<MergeCandidate | null>(null);
  const [keep, setKeep] = useState<'a' | 'b'>('a');
  const [reason, setReason] = useState('');
  const [dismissing, setDismissing] = useState<MergeCandidate | null>(null);
  const [done, setDone] = useState<{
    keep: DeviceSummary;
    gone: DeviceSummary;
    undone?: { id: string; name: string };
  } | null>(null);
  const undoButton = useRef<HTMLButtonElement>(null);
  const [current, setCurrent] = useState(0);
  const zoneOf = (d?: DeviceSummary) => zones.data?.find((z) => z.id === d?.zoneId);
  const zoneName = (id: string) => zones.data?.find((z) => z.id === id)?.name;
  const open = (d?: DeviceSummary) => d && patch({ sel: `d:${d.id}`, tab: 'identifiers' });
  const list = candidates.data?.candidates ?? [];
  const index = Math.min(current, Math.max(0, list.length - 1));
  const focused = list[index];
  const startMerge = (c: MergeCandidate) => {
    merge.reset();
    setReason('');
    // Default: keep the record with the stronger identity.
    setKeep(c.deviceA?.provisional && !c.deviceB?.provisional ? 'b' : 'a');
    setMerging(c);
  };
  const startDismiss = (c: MergeCandidate) => {
    dismiss.reset();
    setReason('');
    setDismissing(c);
  };
  const move = (i: number) => {
    setCurrent(i);
    document.getElementById(`candidate-${list[i]?.id}`)?.scrollIntoView({ block: 'nearest' });
  };
  useTriage(active && list.length > 0, (a) => {
    if (a === 'next') move(stepIndex(index, list.length, 1));
    else if (a === 'prev') move(stepIndex(index, list.length, -1));
    else if (a === 'merge' && focused) startMerge(focused);
    else if (a === 'separate' && focused) startDismiss(focused);
    else if (a === 'open' && focused) open(focused.deviceA);
    else if (a === 'quarantine') patch({ queue: 'quarantine' }, { replace: true });
    else return false;
  });

  return (
    <>
      {done && (
        <div className="mb-3 overflow-hidden rounded-md border border-border">
          <Banner
            tone="info"
            action={
              // One button that stays in place (focus with it): Undo, then open the restored record.
              <Button
                ref={undoButton}
                size="sm"
                aria-disabled={undoMerge.isPending || undefined}
                onClick={() => {
                  if (done.undone) return patch({ sel: `d:${done.undone.id}`, tab: null });
                  if (undoMerge.isPending) return;
                  undoMerge.mutate(
                    { deviceId: done.keep.id, reason: 'undone right after merging' },
                    {
                      onSuccess: (res) => {
                        const name =
                          res.restored?.summary?.displayName || done.gone.displayName || done.gone.id;
                        toastUndone(name);
                        setDone({ ...done, undone: { id: res.restored?.summary?.id || done.gone.id, name } });
                      },
                    },
                  );
                }}
              >
                {done.undone ? (
                  <>
                    <PanelRightOpen size={14} aria-hidden /> Open {done.undone.name}
                  </>
                ) : (
                  <>{undoMerge.isPending ? <Spinner /> : <Undo2 size={14} aria-hidden />} Undo</>
                )}
              </Button>
            }
          >
            {done.undone ? (
              <span>
                Merge undone: <b className="font-semibold">{done.undone.name}</b> is a separate device again.
              </span>
            ) : (
              <span>
                Merged <b className="font-semibold">{done.gone.displayName || done.gone.id}</b> into{' '}
                <b className="font-semibold">{done.keep.displayName || done.keep.id}</b>.
              </span>
            )}
            {undoMerge.isError && <InlineError message={errorMessage(undoMerge.error)} className="mt-1" />}
          </Banner>
        </div>
      )}
      {candidates.isLoading ? (
        <LoadingState label="Loading the review queue…" />
      ) : candidates.isError ? (
        <ErrorState
          error={candidates.error}
          title="Could not load the review queue"
          onRetry={() => void candidates.refetch()}
        />
      ) : list.length === 0 ? (
        <EmptyState title="Nothing to review" icon={<Check size={28} strokeWidth={1.5} />}>
          No pair of devices is waiting for a decision.
        </EmptyState>
      ) : (
        <>
          <TriageBar
            index={index}
            total={list.length}
            noun="Pair"
            keys={[
              ['J K', 'move'],
              ['M', 'merge'],
              ['S', 'different devices'],
              ['O', 'open'],
              ['Q', 'quarantine queue'],
            ]}
          />
          <p className="mb-3 max-w-3xl text-sm text-muted">
            Pairs of devices that may be the same machine, when the evidence is not strong enough to merge
            them automatically. Only the fields where they differ are shown in full. Merges are recorded and
            can be undone from the device panel.
          </p>
          <ul className="flex flex-col gap-2" aria-label="Merge candidates">
            {list.map((c, i) => {
              const rows = c.deviceA && c.deviceB ? identityDiff(c.deviceA, c.deviceB, zoneName) : [];
              const agreement = diffAgreement(rows);
              const isCurrent = i === index;
              return (
                <li
                  key={c.id}
                  id={`candidate-${c.id}`}
                  aria-current={isCurrent || undefined}
                  onClick={() => setCurrent(i)}
                  className={cn(
                    'scroll-mt-14 rounded-lg border bg-surface p-3',
                    isCurrent ? 'border-focus ring-1 ring-focus' : 'border-border',
                  )}
                  aria-label={`Candidate: ${c.deviceA?.displayName} and ${c.deviceB?.displayName}`}
                >
                  <div className="mb-2 flex flex-wrap items-center gap-2">
                    <span className="text-xs text-muted tabular-nums">{i + 1}.</span>
                    <Badge tone="warn">Possible duplicate</Badge>
                    <span className="text-sm font-medium">{c.reason || 'No reason given'}</span>
                    <span className="text-xs text-muted">
                      raised <Time ms={tsToMs(c.createdAt)} /> · {agreement.same} of {agreement.known} fields
                      agree
                    </span>
                    <div className="flex-1" />
                    <Button size="sm" onClick={() => startDismiss(c)}>
                      <X size={14} aria-hidden /> Different devices
                      {isCurrent && (
                        <span aria-hidden>
                          <Kbd>S</Kbd>
                        </span>
                      )}
                    </Button>
                    <Button size="sm" variant="primary" onClick={() => startMerge(c)}>
                      Merge…
                      {isCurrent && (
                        <kbd
                          aria-hidden
                          className="rounded border border-accent-fg/40 px-1 font-mono text-2xs"
                        >
                          M
                        </kbd>
                      )}
                    </Button>
                  </div>
                  <MergeDiff candidate={c} rows={rows} onOpen={open} />
                </li>
              );
            })}
          </ul>
        </>
      )}

      <Dialog
        open={!!merging}
        onOpenChange={(o) => !o && setMerging(null)}
        title="Merge these two devices?"
        // The pair leaves the queue with the button that opened the dialog: focus goes to Undo.
        returnFocus={() => (done && !done.undone ? undoButton.current : null)}
        description="Identifiers, characteristics, links and flows of the other record move to the one you keep. The merge is recorded and can be undone from the kept device's panel."
        wide
        footer={
          <>
            <Button onClick={() => setMerging(null)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={merge.isPending}
              onClick={() => {
                const a = merging?.deviceA;
                const b = merging?.deviceB;
                if (!a || !b) return;
                const [kept, gone] = keep === 'a' ? [a, b] : [b, a];
                merge.mutate(
                  { keepId: kept.id, mergeId: gone.id, reason: reason.trim() },
                  {
                    onSuccess: () => {
                      undoMerge.reset();
                      setDone({ keep: kept, gone });
                      setMerging(null);
                    },
                  },
                );
              }}
            >
              {merge.isPending && <Spinner />} Merge into the kept record
            </Button>
          </>
        }
      >
        {merging?.deviceA && merging.deviceB && (
          <div className="flex flex-col gap-3">
            <div role="radiogroup" aria-label="Record to keep" className="flex items-stretch gap-2">
              <DeviceCard
                d={merging.deviceA}
                zone={zoneOf(merging.deviceA)}
                onOpen={() => open(merging.deviceA)}
                chosen={keep === 'a'}
                onChoose={() => setKeep('a')}
              />
              <DeviceCard
                d={merging.deviceB}
                zone={zoneOf(merging.deviceB)}
                onOpen={() => open(merging.deviceB)}
                chosen={keep === 'b'}
                onChoose={() => setKeep('b')}
              />
            </div>
            <Field label="Reason (kept in the audit log)">
              {(id) => (
                <Input
                  id={id}
                  value={reason}
                  maxLength={200}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Same machine after a network card replacement"
                />
              )}
            </Field>
            {merge.isError && <InlineError message={errorMessage(merge.error)} />}
          </div>
        )}
      </Dialog>

      <Dialog
        open={!!dismissing}
        onOpenChange={(o) => !o && setDismissing(null)}
        title="Mark as different devices?"
        description={`"${dismissing?.deviceA?.displayName ?? ''}" and "${dismissing?.deviceB?.displayName ?? ''}" will stay separate and this pair will not be proposed again.`}
        footer={
          <>
            <Button onClick={() => setDismissing(null)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={dismiss.isPending}
              onClick={() =>
                dismissing &&
                dismiss.mutate(
                  { id: dismissing.id, reason: reason.trim() },
                  { onSuccess: () => setDismissing(null) },
                )
              }
            >
              {dismiss.isPending && <Spinner />} They are different devices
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
          {dismiss.isError && <InlineError message={errorMessage(dismiss.error)} />}
        </div>
      </Dialog>
    </>
  );
}

function QuarantineQueue({
  quarantine,
  active,
}: {
  quarantine: ReturnType<typeof useQuarantine>;
  active: boolean;
}) {
  const { siteId } = useSite();
  const zones = useZones(siteId);
  const { patch } = useUrlState();
  const { resolveSighting } = useIdentityMutations();
  const [acting, setActing] = useState<{ s: QuarantinedSighting; apply: boolean } | null>(null);
  const [reason, setReason] = useState('');
  const [current, setCurrent] = useState(0);
  const zone = (id: string) => zones.data?.find((z) => z.id === id);
  const list = quarantine.data?.sightings ?? [];
  const collectors = useCollectors(siteId);
  // Competing zone claims arrive as entries sharing a conflict group: shown together.
  const byGroup = new Map<string, QuarantinedSighting[]>();
  for (const s of list)
    if (s.conflictGroup)
      (byGroup.get(s.conflictGroup) ?? byGroup.set(s.conflictGroup, []).get(s.conflictGroup)!).push(s);
  const pairs = [...byGroup.values()].filter((g) => g.length > 1);
  const paired = new Set(pairs.flat().map((s) => s.id));
  const singles = list.filter((s) => !paired.has(s.id));
  const revoked = new Set((collectors.data ?? []).filter((c) => c.revoked).map((c) => c.id));
  const targetName = (s: QuarantinedSighting) =>
    s.targetDevice
      ? s.targetDevice.displayName || s.targetDevice.primaryIp || s.targetDevice.id
      : `a new device in ${zone(s.targetZoneId)?.name ?? 'the target zone'}`;
  const index = Math.min(current, Math.max(0, singles.length - 1));
  const focused = singles[index];
  // The tab counts every report; competing claims are decided together below the queue.
  const reports = quarantine.data?.total ?? list.length;
  const queueNote =
    reports > singles.length
      ? [
          `${reports} reports in all`,
          paired.size > 0 &&
            `${paired.size} in ${pairs.length} competing ${pairs.length === 1 ? 'claim' : 'claims'} below`,
          reports > list.length && `${list.length} loaded`,
        ]
          .filter(Boolean)
          .join(' · ')
      : undefined;
  const act = (s: QuarantinedSighting, apply: boolean) => {
    resolveSighting.reset();
    setReason('');
    setActing({ s, apply });
  };
  const move = (i: number) => {
    setCurrent(i);
    document.getElementById(`sighting-${singles[i]?.id}`)?.scrollIntoView({ block: 'nearest' });
  };
  useTriage(active && singles.length > 0, (a) => {
    if (a === 'next') move(stepIndex(index, singles.length, 1));
    else if (a === 'prev') move(stepIndex(index, singles.length, -1));
    else if (a === 'apply' && focused && !revoked.has(focused.collectorId)) act(focused, true);
    else if (a === 'discard' && focused) act(focused, false);
    else if (a === 'open' && focused?.targetDevice) patch({ sel: `d:${focused.targetDevice.id}`, tab: null });
    else return false;
  });

  return (
    <>
      {singles.length > 0 && (
        <TriageBar
          index={index}
          total={singles.length}
          noun="Sighting"
          note={queueNote}
          keys={[
            ['J K', 'move'],
            ['A', 'apply once'],
            ['D', 'discard'],
            ['O', 'open'],
          ]}
        />
      )}
      <p className="mb-3 max-w-3xl text-sm text-muted">
        A collector only has authority over its own zone. When it reports a device or an address outside it,
        the sighting is stored here instead of being applied. Apply it if the collector is right this time, or
        discard it.
      </p>
      {quarantine.isLoading ? (
        <LoadingState label="Loading quarantined sightings…" />
      ) : quarantine.isError ? (
        <ErrorState
          error={quarantine.error}
          title="Could not load quarantined sightings"
          onRetry={() => void quarantine.refetch()}
        />
      ) : list.length === 0 ? (
        <EmptyState title="Nothing in quarantine" icon={<Check size={28} strokeWidth={1.5} />}>
          Every collector has stayed within its zone.
        </EmptyState>
      ) : (
        <ul className="flex flex-col gap-4" aria-label="Quarantined sightings">
          {singles.map((s, i) => (
            <li
              key={s.id}
              id={`sighting-${s.id}`}
              aria-current={i === index || undefined}
              onClick={() => setCurrent(i)}
              className={cn(
                'scroll-mt-14 rounded-lg border bg-surface p-3',
                i === index ? 'border-focus ring-1 ring-focus' : 'border-border',
              )}
              aria-label={`Sighting from ${s.collectorName} about ${targetName(s)}`}
            >
              <div className="mb-2 flex flex-wrap items-center gap-2">
                <Badge tone="warn">
                  <ShieldAlert size={12} aria-hidden /> Outside its zone
                </Badge>
                <span className="text-xs text-muted">
                  {s.occurrences > 1 ? `${s.occurrences.toLocaleString()} occurrences · last ` : ''}
                  <Time ms={tsToMs(s.observedAt)} />
                </span>
              </div>
              <p className="mb-3 text-sm">{s.reason}</p>
              <div className="grid gap-3 sm:grid-cols-[1fr_auto_1fr]">
                <div className="min-w-0 rounded-md border border-border bg-surface-2 px-3 py-2">
                  <p className="text-2xs font-semibold tracking-wide text-muted uppercase">Reported by</p>
                  <p className="mt-1 truncate font-semibold">{s.collectorName || s.collectorId}</p>
                  <div className="mt-1">
                    <ZoneBadge zone={zone(s.collectorZoneId)} />
                  </div>
                </div>
                <div className="hidden items-center text-muted sm:flex" aria-hidden>
                  <ArrowRight size={18} />
                </div>
                <div className="min-w-0 rounded-md border border-border bg-surface-2 px-3 py-2">
                  <p className="text-2xs font-semibold tracking-wide text-muted uppercase">Would change</p>
                  {s.targetDevice ? (
                    <div className="mt-1 flex items-center gap-2">
                      <span className="min-w-0 flex-1 truncate font-semibold">{targetName(s)}</span>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => patch({ sel: `d:${s.targetDevice!.id}`, tab: null })}
                        aria-label={`Open ${targetName(s)} in the panel`}
                      >
                        <PanelRightOpen size={14} aria-hidden /> Open
                      </Button>
                    </div>
                  ) : (
                    <p className="mt-1 font-semibold">New device (none known yet)</p>
                  )}
                  <div className="mt-1">
                    <ZoneBadge zone={zone(s.targetZoneId)} />
                  </div>
                </div>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <span className="text-xs text-muted">Identifiers:</span>
                {s.identifiers.length ? (
                  s.identifiers.map((i, k) => (
                    <Badge key={k}>
                      {identifierKindLabel(i.kind)} <Mono>{i.value}</Mono>
                    </Badge>
                  ))
                ) : (
                  <span className="text-xs text-muted">none</span>
                )}
              </div>
              {s.facts.length > 0 && (
                <div className="mt-2">
                  <SimpleTable
                    label="Facts the collector wanted to write"
                    head={['Characteristic', 'Value', 'Source', 'Confidence']}
                  >
                    {s.facts.map((f, k) => (
                      <tr key={k}>
                        <td className="text-muted">{factPlacement(f.key).label}</td>
                        <td className="break-words">{f.value}</td>
                        <td>{sourceLabel(f.source)}</td>
                        <td>
                          <Confidence value={f.confidence} />
                        </td>
                      </tr>
                    ))}
                  </SimpleTable>
                </div>
              )}
              <div className="mt-3 flex flex-wrap items-center justify-end gap-2">
                {revoked.has(s.collectorId) && (
                  <span className="mr-auto text-xs text-muted">
                    The collector is revoked: this sighting can only be discarded.
                  </span>
                )}
                <Button
                  size="sm"
                  onClick={() => {
                    resolveSighting.reset();
                    setReason('');
                    setActing({ s, apply: false });
                  }}
                >
                  <Trash2 size={14} aria-hidden /> Discard
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  disabled={revoked.has(s.collectorId)}
                  title={
                    revoked.has(s.collectorId)
                      ? 'This collector is revoked: its sightings can only be discarded'
                      : undefined
                  }
                  onClick={() => {
                    resolveSighting.reset();
                    setReason('');
                    setActing({ s, apply: true });
                  }}
                >
                  <Check size={14} aria-hidden /> Apply…
                </Button>
              </div>
            </li>
          ))}
          {pairs.map((g) => (
            <li key={g[0]!.conflictGroup}>
              <ConflictPair group={g} zone={zone} revoked={revoked} />
            </li>
          ))}
        </ul>
      )}

      <Dialog
        open={!!acting}
        onOpenChange={(o) => !o && setActing(null)}
        title={acting?.apply ? 'Apply this sighting once?' : 'Discard this sighting?'}
        description={
          acting?.apply
            ? `This overrides the zone boundary once: the identifiers and facts are written to ${acting ? targetName(acting.s) : ''} in zone ${zone(acting?.s.targetZoneId ?? '')?.name ?? '?'} as if collector "${acting?.s.collectorName ?? ''}" had authority there. Later sightings of the same kind stay quarantined. The decision is recorded in the audit log.`
            : 'Nothing is written and the sighting is deleted. If the collector keeps reporting the same thing, it is quarantined again.'
        }
        footer={
          <>
            <Button onClick={() => setActing(null)}>Cancel</Button>
            <Button
              variant={acting?.apply ? 'primary' : 'danger'}
              disabled={resolveSighting.isPending}
              onClick={() =>
                acting &&
                resolveSighting.mutate(
                  { id: acting.s.id, apply: acting.apply, reason: reason.trim() },
                  { onSuccess: () => setActing(null) },
                )
              }
            >
              {resolveSighting.isPending && <Spinner />} {acting?.apply ? 'Apply once' : 'Discard'}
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
          {resolveSighting.isError && <InlineError message={errorMessage(resolveSighting.error)} />}
        </div>
      </Dialog>
    </>
  );
}

/**
 * Conflicting authority: several collectors claim the same device or address for their own
 * zone. Shown side by side; the server's suggested zone (its address range contains the
 * address) is marked as a suggestion. Applying one side discards the others in one step.
 */
function ConflictPair({
  group,
  zone,
  revoked,
}: {
  group: QuarantinedSighting[];
  zone: (id: string) => Zone | undefined;
  revoked: ReadonlySet<string>;
}) {
  const { admin } = useApi();
  const qc = useQueryClient();
  const [choice, setChoice] = useState<QuarantinedSighting | 'none' | null>(null);
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const suggested = group[0]!.suggestedZoneId;
  const address = group.flatMap((s) => s.identifiers).find((i) => i.kind === IdentifierKind.IP)?.value;
  const run = async () => {
    if (!choice) return;
    setBusy(true);
    setError('');
    try {
      // Apply the chosen claim first, then discard the competing ones.
      if (choice !== 'none')
        await admin.resolveQuarantinedSighting({ id: choice.id, apply: true, reason: reason.trim() });
      for (const s of group)
        if (choice === 'none' || s.id !== choice.id)
          await admin.resolveQuarantinedSighting({
            id: s.id,
            apply: false,
            reason:
              reason.trim() || (choice === 'none' ? 'discarded both claims' : 'competing claim applied'),
          });
      // One refresh after every decision, so the pair stays together until it is settled.
      await Promise.all(
        ['quarantine', 'devices', 'graph', 'graph-summary'].map((k) =>
          qc.invalidateQueries({ queryKey: [k] }),
        ),
      );
      setChoice(null);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <article
      aria-label={`Conflicting authority over ${address ?? 'a device'}`}
      className="rounded-lg border border-warn bg-surface-2 p-3"
    >
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <Badge tone="warn">
          <ShieldAlert size={12} aria-hidden /> Conflicting authority
        </Badge>
        <span className="text-sm font-medium">
          {group.length} collectors claim {address ? <Mono>{address}</Mono> : 'the same device'} for their own
          zone
        </span>
      </div>
      <p className="mb-3 text-sm">{group[0]!.reason}</p>
      <div className="grid gap-3 sm:grid-cols-2">
        {group.map((s) => {
          const isSuggested = !!suggested && s.targetZoneId === suggested;
          return (
            <section
              key={s.id}
              aria-label={`Claim by ${s.collectorName}`}
              className={cn(
                'min-w-0 rounded-md border bg-surface p-3',
                isSuggested ? 'border-accent' : 'border-border',
              )}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold">{s.collectorName || s.collectorId}</span>
                <ZoneBadge zone={zone(s.collectorZoneId)} />
              </div>
              <p className="mt-1 text-xs text-muted">
                Would place it in <b className="font-medium text-fg">{zone(s.targetZoneId)?.name ?? '?'}</b> ·{' '}
                {s.occurrences.toLocaleString()} occurrence{s.occurrences === 1 ? '' : 's'} · last{' '}
                <Time ms={tsToMs(s.observedAt)} />
              </p>
              {isSuggested && (
                <p className="mt-2 rounded bg-accent-soft px-2 py-1 text-xs">
                  <b className="font-semibold">Suggested</b> (not applied): the address range of{' '}
                  {zone(suggested)?.name ?? 'this zone'} contains {address ?? 'the address'}.
                </p>
              )}
              <div className="mt-2 flex flex-wrap gap-1">
                {s.identifiers.map((i, k) => (
                  <Badge key={k}>
                    {identifierKindLabel(i.kind)} <Mono>{i.value}</Mono>
                  </Badge>
                ))}
              </div>
              {s.facts.length > 0 && (
                <ul className="mt-2 text-xs">
                  {s.facts.map((f, k) => (
                    <li key={k}>
                      <span className="text-muted">{factPlacement(f.key).label}:</span> {f.value}{' '}
                      <span className="text-muted">
                        ({sourceLabel(f.source)}, {f.confidence}%)
                      </span>
                    </li>
                  ))}
                </ul>
              )}
              <Button
                size="sm"
                variant={isSuggested ? 'primary' : 'default'}
                className="mt-3"
                disabled={revoked.has(s.collectorId)}
                onClick={() => {
                  setReason('');
                  setError('');
                  setChoice(s);
                }}
              >
                <Check size={14} aria-hidden /> Apply this claim, discard the other
                {group.length > 2 ? 's' : ''}…
              </Button>
              {revoked.has(s.collectorId) && (
                <p className="mt-1 text-xs text-muted">
                  This collector is revoked: its claim can only be discarded.
                </p>
              )}
            </section>
          );
        })}
      </div>
      <div className="mt-3 flex justify-end">
        <Button
          size="sm"
          onClick={() => {
            setReason('');
            setError('');
            setChoice('none');
          }}
        >
          <Trash2 size={14} aria-hidden /> Discard all claims…
        </Button>
      </div>
      <Dialog
        open={!!choice}
        onOpenChange={(o) => !o && setChoice(null)}
        title={choice === 'none' ? 'Discard every claim?' : 'Apply this claim and discard the other?'}
        description={
          choice === 'none'
            ? 'Nothing is written. If the collectors keep reporting it, the conflict comes back.'
            : choice
              ? `The device is placed in zone ${zone(choice.targetZoneId)?.name ?? '?'} as reported by "${choice.collectorName}", overriding the zone boundary once; the competing claim${group.length > 2 ? 's are' : ' is'} discarded. Both decisions are recorded in the audit log.`
              : undefined
        }
        footer={
          <>
            <Button onClick={() => setChoice(null)}>Cancel</Button>
            <Button
              variant={choice === 'none' ? 'danger' : 'primary'}
              disabled={busy}
              onClick={() => void run()}
            >
              {busy && <Spinner />} {choice === 'none' ? 'Discard all' : 'Apply and discard the other'}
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
          {error && <InlineError message={error} />}
        </div>
      </Dialog>
    </article>
  );
}
