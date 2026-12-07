import { create } from '@bufbuild/protobuf';
import { Code } from '@connectrpc/connect';
import { CircleAlert, CircleCheck, Pencil, Plus, Settings, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';

import type { User } from '@/api/backend';
import { collectorModeLabel, jobKindLabel, jobStatusLabel, zoneKindLabel } from '@/api/labels';
import { isCode, useAdminMutations, useCollectors, useJobs, useZones } from '@/api/queries';
import { SimpleTable, Time, ZoneBadge } from '@/components/bits';
import { PageBody, PageFrame } from '@/components/page/PageFrame';
import type { Tone } from '@/components/ui';
import {
  Badge,
  Button,
  ConfirmDialog,
  CopyButton,
  Dialog,
  EmptyState,
  ErrorState,
  errorMessage,
  Field,
  InlineError,
  Input,
  LoadingState,
  Mono,
  Select,
  Spinner,
  Switch,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from '@/components/ui';
import { toast } from '@/components/ui/toast';
import type { PolicyDraft } from '@/components/ZonePolicyFields';
import {
  draftToPolicy,
  policyProblem,
  policyToDraft,
  scanPosture,
  ZonePolicyFields,
} from '@/components/ZonePolicyFields';
import {
  CollectorMode,
  JobKind,
  JobSchema,
  JobStatus,
  NmapScanSpecSchema,
  SnmpWalkSpecSchema,
} from '@/gen/scanit/v1/collector_pb';
import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Collector, JobRecord, Zone } from '@/gen/scanit/v1/query_pb';
import { ZoneSchema } from '@/gen/scanit/v1/query_pb';
import { reusedRanges } from '@/components/assess/logic';
import { UsersTab, UsersTabLabel } from '@/components/users/UsersTab';
import { RetentionTab } from '@/components/RetentionTab';
import { JobWindowNotice, MaintenanceSection, useJobWindow } from '@/components/MaintenanceWindows';
import { cn } from '@/lib/cn';
import { formatDateTime, tsToMs } from '@/lib/format';
import type { HealthState } from '@/lib/health';
import { blindZones, CERT_WARN_DAYS, collectorHealth } from '@/lib/health';
import { useSite } from '@/lib/site';
import { useUrlState } from '@/lib/url';

export function AdminPage({ user }: { user: User }) {
  const { params, patch } = useUrlState();
  const isAdmin = user.role === 'admin';
  // Minimum roles (docs/ARCHITECTURE.md): viewer reads collectors and jobs, operator creates jobs, admin does the rest.
  const canCreateJob = user.role !== 'viewer';
  const tabs = isAdmin
    ? ['zones', 'collectors', 'enrolment', 'jobs', 'users', 'retention']
    : ['collectors', 'jobs'];
  const tab = tabs.includes(params.get('tab') ?? '') ? params.get('tab')! : tabs[0]!;
  return (
    <Tabs
      value={tab}
      onValueChange={(v) => patch({ tab: v, zone: null }, { replace: true })}
      className="flex min-h-0 flex-1 flex-col"
    >
      <PageFrame
        icon={<Settings />}
        title="Administration"
        question={
          isAdmin
            ? 'Where the site is split into zones, which collectors watch them, what active jobs ran, who may sign in, and how long data is kept.'
            : 'Which collectors watch the site, how healthy they are, and what active jobs ran.'
        }
        tabs={
          <TabsList aria-label="Administration sections">
            {isAdmin && <TabsTrigger value="zones">Sites and zones</TabsTrigger>}
            <TabsTrigger value="collectors">Collectors</TabsTrigger>
            {isAdmin && <TabsTrigger value="enrolment">Enrolment</TabsTrigger>}
            <TabsTrigger value="jobs">Jobs</TabsTrigger>
            {isAdmin && (
              <TabsTrigger value="users">
                <UsersTabLabel />
              </TabsTrigger>
            )}
            {isAdmin && <TabsTrigger value="retention">Retention</TabsTrigger>}
          </TabsList>
        }
      >
        <PageBody>
          {isAdmin && (
            <TabsContent value="zones">
              <ZonesTab />
            </TabsContent>
          )}
          <TabsContent value="collectors">
            <CollectorsTab canRevoke={isAdmin} />
          </TabsContent>
          {isAdmin && (
            <TabsContent value="enrolment">
              <EnrolmentTab />
            </TabsContent>
          )}
          <TabsContent value="jobs">
            <JobsTab canCreate={canCreateJob} />
          </TabsContent>
          {isAdmin && (
            <TabsContent value="users">
              <UsersTab me={user} />
            </TabsContent>
          )}
          {isAdmin && (
            <TabsContent value="retention">
              <RetentionTab />
            </TabsContent>
          )}
        </PageBody>
      </PageFrame>
    </Tabs>
  );
}

function Heading({
  title,
  children,
  action,
}: {
  title: string;
  children?: React.ReactNode;
  action?: React.ReactNode;
}) {
  return (
    <div className="mb-3 flex items-start gap-3">
      <div className="min-w-0 flex-1">
        <h2 className="text-base font-semibold">{title}</h2>
        {children && <p className="mt-0.5 max-w-3xl text-sm text-muted">{children}</p>}
      </div>
      {action}
    </div>
  );
}

// ------------------------------------------------------------------------------ zones

const PASSIVE_EXPLANATION =
  'A passive-only zone can never be the target of an active job (nmap scan, SNMP walk). The server refuses to create such a job and the collector independently refuses to run it. Devices are discovered only by listening: flow export, Zeek sensors, switch tables. Use it for OT cells where a stray packet can disturb a controller.';

function ZonesTab() {
  const { site, siteId, sites } = useSite();
  const zones = useZones(siteId);
  const { createSite, upsertZone } = useAdminMutations();
  const [editing, setEditing] = useState<Zone | 'new' | null>(null);
  const [siteDialog, setSiteDialog] = useState(false);
  const [siteName, setSiteName] = useState('');
  const [saved, setSaved] = useState('');
  const reused = reusedRanges(zones.data ?? []);
  useEffect(() => {
    if (!saved) return;
    const t = setTimeout(() => setSaved(''), 8000);
    return () => clearTimeout(t);
  }, [saved]);

  return (
    <div>
      {/* Always mounted so screen readers announce the confirmation when it appears. */}
      <p role="status" className={cn('text-sm', saved && 'mb-3 rounded-md bg-ok-soft px-2.5 py-1.5')}>
        {saved && <CircleCheck size={14} aria-hidden className="mr-1 inline align-[-2px]" />}
        {saved}
      </p>
      <Heading
        title="Sites"
        action={
          <Button
            size="sm"
            onClick={() => {
              setSiteName('');
              createSite.reset();
              setSiteDialog(true);
            }}
          >
            <Plus size={14} aria-hidden /> New site
          </Button>
        }
      >
        A site is one physical location. Zones, collectors and devices belong to a site. Switch site with the
        selector in the top bar.
      </Heading>
      <ul className="mb-6 flex flex-wrap gap-2">
        {sites.data?.map((s) => (
          <li key={s.id} className="rounded-md border border-border bg-surface px-3 py-1.5">
            <span className="font-medium">{s.name}</span>{' '}
            {s.id === siteId && <Badge tone="accent">current</Badge>}
          </li>
        ))}
      </ul>

      <Heading
        title={`Zones of ${site?.name ?? '…'}`}
        action={
          <Button
            size="sm"
            variant="primary"
            disabled={!siteId}
            onClick={() => {
              upsertZone.reset();
              setEditing('new');
            }}
          >
            <Plus size={14} aria-hidden /> New zone
          </Button>
        }
      >
        A zone is a network segment with its own address space. Weak identifiers (IP, hostname) are scoped to
        a zone, so two OT cells can reuse the same range.
      </Heading>
      {zones.isLoading ? (
        <LoadingState />
      ) : zones.isError ? (
        <ErrorState error={zones.error} onRetry={() => void zones.refetch()} />
      ) : !zones.data?.length ? (
        <EmptyState title="No zones yet">Create a zone, then enrol a collector into it.</EmptyState>
      ) : (
        <SimpleTable
          label="Zones"
          head={[
            'Zone',
            'Kind',
            'Purdue',
            'CIDRs',
            'Active scanning',
            'Devices',
            <span key="a" className="sr-only">
              Actions
            </span>,
          ]}
        >
          {zones.data.map((z) => {
            const posture = scanPosture(z);
            return (
              <tr key={z.id}>
                <td>
                  <ZoneBadge zone={z} />
                </td>
                <td>{zoneKindLabel(z.kind)}</td>
                <td className="tabular-nums">
                  {z.purdueLevel >= 0 ? `L${z.purdueLevel}` : <span className="text-muted">n/a</span>}
                </td>
                <td>
                  <span className="flex flex-col gap-0.5">
                    {z.cidrs.length ? (
                      z.cidrs.map((c) => (
                        <span key={c} className="flex flex-wrap items-center gap-1">
                          <Mono>{c}</Mono>
                          {(reused.get(c)?.length ?? 0) > 1 && (
                            <Badge
                              title={`Also declared in ${reused
                                .get(c)!
                                .filter((n) => n !== z.name)
                                .join(
                                  ', ',
                                )}. Addresses and names are scoped to a zone, so the same range in two cells is kept apart.`}
                            >
                              reused range
                            </Badge>
                          )}
                        </span>
                      ))
                    ) : (
                      <span className="text-muted">—</span>
                    )}
                  </span>
                </td>
                <td>
                  <Badge
                    tone={posture.tone}
                    title={z.passiveOnly ? PASSIVE_EXPLANATION : posture.hint}
                    className="max-w-[18rem]"
                  >
                    {posture.tone === 'warn' ? (
                      <ShieldAlert size={12} aria-hidden />
                    ) : (
                      <ShieldCheck size={12} aria-hidden />
                    )}
                    <span className="truncate">{posture.label}</span>
                  </Badge>
                </td>
                <td className="tabular-nums">{z.deviceCount}</td>
                <td className="text-right">
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`Edit zone ${z.name}`}
                    onClick={() => {
                      upsertZone.reset();
                      setEditing(z);
                    }}
                  >
                    <Pencil size={13} aria-hidden /> Edit
                  </Button>
                </td>
              </tr>
            );
          })}
        </SimpleTable>
      )}

      {siteId && !!zones.data?.length && (
        <MaintenanceSection siteId={siteId} zones={zones.data} onSaved={setSaved} />
      )}

      {editing && siteId && (
        <ZoneDialog
          key={editing === 'new' ? 'new' : editing.id}
          zone={editing === 'new' ? undefined : editing}
          siteId={siteId}
          busy={upsertZone.isPending}
          error={upsertZone.isError ? errorMessage(upsertZone.error) : undefined}
          onClose={() => setEditing(null)}
          onSave={(z) =>
            upsertZone.mutate(z, {
              onSuccess: () => {
                setSaved(`${editing === 'new' ? 'Zone created' : 'Zone saved'}: ${z.name}.`);
                setEditing(null);
              },
            })
          }
        />
      )}
      <Dialog
        open={siteDialog}
        onOpenChange={setSiteDialog}
        title="New site"
        footer={
          <>
            <Button onClick={() => setSiteDialog(false)}>Cancel</Button>
            <Button
              variant="primary"
              form="site-form"
              type="submit"
              disabled={createSite.isPending || !siteName.trim()}
            >
              {createSite.isPending && <Spinner />} Create site
            </Button>
          </>
        }
      >
        <form
          id="site-form"
          className="flex flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            createSite.mutate(siteName.trim(), { onSuccess: () => setSiteDialog(false) });
          }}
        >
          <Field label="Name">
            {(id) => (
              <Input
                id={id}
                autoFocus
                required
                maxLength={80}
                value={siteName}
                onChange={(e) => setSiteName(e.target.value)}
                placeholder="Plant Lyon"
              />
            )}
          </Field>
          {createSite.isError && <InlineError message={errorMessage(createSite.error)} />}
        </form>
      </Dialog>
    </div>
  );
}

function ZoneDialog({
  zone,
  siteId,
  onClose,
  onSave,
  busy,
  error,
}: {
  zone?: Zone;
  siteId: string;
  onClose: () => void;
  onSave: (z: Zone) => void;
  busy: boolean;
  error?: string;
}) {
  const [name, setName] = useState(zone?.name ?? '');
  const [kind, setKind] = useState<ZoneKind>(zone?.kind ?? ZoneKind.IT);
  const [purdue, setPurdue] = useState(zone?.purdueLevel ?? -1);
  const [cidrs, setCidrs] = useState(zone?.cidrs.join('\n') ?? '');
  const [passive, setPassive] = useState(zone?.passiveOnly ?? false);
  const [confirmUnlock, setConfirmUnlock] = useState(false);
  const [policy, setPolicy] = useState<PolicyDraft>(() => policyToDraft(zone?.policy));
  const policyError = policyProblem(policy);
  const list = cidrs
    .split(/[\s,]+/)
    .map((c) => c.trim())
    .filter(Boolean);
  const bad = list.find((c) => !/^[0-9a-f.:]+\/\d{1,3}$/i.test(c));
  const save = () =>
    onSave(
      create(ZoneSchema, {
        id: zone?.id ?? '',
        siteId,
        name: name.trim(),
        kind,
        // Purdue levels apply to every kind (IT and DMZ sit at L3 to L5): never reset it here.
        purdueLevel: purdue,
        cidrs: list,
        passiveOnly: passive,
        policy: draftToPolicy(policy, passive),
        deviceCount: zone?.deviceCount ?? 0,
      }),
    );
  return (
    <>
      <Dialog
        open
        onOpenChange={(o) => !o && onClose()}
        title={zone ? `Edit zone ${zone.name}` : 'New zone'}
        footer={
          <>
            <Button onClick={onClose}>Cancel</Button>
            <Button
              variant="primary"
              type="submit"
              form="zone-form"
              disabled={busy || !name.trim() || !!bad || !!policyError}
            >
              {busy && <Spinner />} {zone ? 'Save zone' : 'Create zone'}
            </Button>
          </>
        }
      >
        <form
          id="zone-form"
          className="flex flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            // Turning the protection off is the dangerous direction: confirm it.
            if (zone?.passiveOnly && !passive) setConfirmUnlock(true);
            else save();
          }}
        >
          <Field label="Name">
            {(id) => (
              <Input
                id={id}
                required
                autoFocus
                maxLength={60}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="ot-cell-3"
              />
            )}
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Kind">
              {(id) => (
                <Select
                  id={id}
                  value={kind}
                  onChange={(e) => {
                    const k = Number(e.target.value) as ZoneKind;
                    setKind(k);
                    if (k === ZoneKind.OT && !zone) setPassive(true);
                  }}
                >
                  <option value={ZoneKind.IT}>IT</option>
                  <option value={ZoneKind.OT}>OT</option>
                  <option value={ZoneKind.DMZ}>DMZ</option>
                  <option value={ZoneKind.GUEST}>Guest</option>
                </Select>
              )}
            </Field>
            <Field
              label="Purdue level"
              hint="0 process, 1 control, 2 supervision, 3 operations, 4 business, 5 enterprise"
            >
              {(id, d) => (
                <Select
                  id={id}
                  aria-describedby={d}
                  value={purdue}
                  onChange={(e) => setPurdue(Number(e.target.value))}
                >
                  <option value={-1}>Not applicable</option>
                  {[0, 1, 2, 3, 4, 5].map((l) => (
                    <option key={l} value={l}>
                      Level {l}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          </div>
          <Field
            label="CIDRs"
            hint="One per line, e.g. 192.168.10.0/24. The same range may exist in several zones. Declaring a range does not allow scanning it: see Active scanning below."
            error={bad ? `"${bad}" is not a CIDR` : undefined}
          >
            {(id, d) => (
              <textarea
                id={id}
                aria-describedby={d}
                aria-invalid={!!bad}
                rows={3}
                value={cidrs}
                onChange={(e) => setCidrs(e.target.value)}
                spellCheck={false}
                className="w-full rounded-md border border-border-strong bg-surface px-2.5 py-1.5 font-mono text-xs"
              />
            )}
          </Field>
          <div className="rounded-md border border-border bg-surface-2 p-3">
            <Switch
              checked={passive}
              onCheckedChange={setPassive}
              label="Passive-only (no active scanning, ever)"
            />
            <p className="mt-2 text-xs text-muted">{PASSIVE_EXPLANATION}</p>
          </div>
          <ZonePolicyFields
            value={policy}
            onChange={setPolicy}
            passiveOnly={passive}
            ot={kind === ZoneKind.OT}
          />
          {policyError && <InlineError message={policyError} />}
          {error && <InlineError message={error} />}
        </form>
      </Dialog>
      <ConfirmDialog
        open={confirmUnlock}
        onOpenChange={setConfirmUnlock}
        title={`Allow active scanning in ${zone?.name ?? 'this zone'}?`}
        description="This removes the passive-only protection. Operators will be able to launch nmap scans and SNMP walks against devices in this zone. Fragile controllers can fault when probed."
        confirmLabel="Remove protection"
        busy={busy}
        onConfirm={() => {
          setConfirmUnlock(false);
          save();
        }}
      />
    </>
  );
}

// ------------------------------------------------------------------------------ collectors

const HEALTH_LABEL: Record<HealthState, { label: string; tone: Tone }> = {
  healthy: { label: 'Healthy', tone: 'ok' },
  degraded: { label: 'Degraded', tone: 'warn' },
  stale: { label: 'Not reporting', tone: 'danger' },
  revoked: { label: 'Revoked', tone: 'neutral' },
};

function CollectorsTab({ canRevoke }: { canRevoke: boolean }) {
  const { siteId } = useSite();
  const collectors = useCollectors(siteId);
  const zones = useZones(siteId);
  const { revokeCollector } = useAdminMutations();
  const [target, setTarget] = useState<Collector | null>(null);
  const now = Date.now();
  // Problems first, revoked collectors last.
  const ORDER: Record<HealthState, number> = { stale: 0, degraded: 1, healthy: 2, revoked: 3 };
  const list = [...(collectors.data ?? [])].sort(
    (a, b) =>
      ORDER[collectorHealth(a, now).state] - ORDER[collectorHealth(b, now).state] ||
      a.name.localeCompare(b.name),
  );
  const health = new Map(list.map((c) => [c.id, collectorHealth(c, now)]));
  const active = list.filter((c) => !c.revoked);
  const healthy = active.filter((c) => health.get(c.id)?.state === 'healthy').length;
  const blind = blindZones(zones.data ?? [], list, now);
  const certSoon = active.filter((c) => health.get(c.id)?.certWarning);
  return (
    <div>
      <Heading title="Collectors">
        Collectors dial out to the server, push observations and report the health of their long-running parts
        (flow receiver, passive sensor, host agent) at each poll. A collector that has not polled for 15
        minutes is reported as not reporting.
      </Heading>
      {collectors.isLoading ? (
        <LoadingState />
      ) : collectors.isError ? (
        <ErrorState
          error={collectors.error}
          title={
            isCode(collectors.error, Code.PermissionDenied) ? 'Not allowed' : 'Could not load collectors'
          }
          onRetry={() => void collectors.refetch()}
        />
      ) : !list.length ? (
        <EmptyState title="No collector enrolled">
          Create an enrolment token, then run the enrol command on the collector host.
        </EmptyState>
      ) : (
        <>
          <section aria-label="Fleet health" className="mb-4 grid gap-2 sm:grid-cols-3">
            <div className="rounded-md border border-border bg-surface px-3 py-2">
              <p className="text-2xs text-muted">Healthy collectors</p>
              <p className={cn('text-xl font-semibold tabular-nums', healthy < active.length && 'text-warn')}>
                {healthy} <span className="text-sm font-normal text-muted">of {active.length} active</span>
              </p>
            </div>
            <div
              className={cn(
                'rounded-md border bg-surface px-3 py-2',
                blind.length ? 'border-danger/60' : 'border-border',
              )}
            >
              <p className="text-2xs text-muted">Zones with no healthy collector</p>
              {blind.length ? (
                <p className="text-sm">
                  <b className="font-semibold text-danger">
                    {blind.length} blind spot{blind.length === 1 ? '' : 's'}:
                  </b>{' '}
                  {blind.map((z) => z.name).join(', ')}. Nothing watches {blind.length === 1 ? 'it' : 'them'}:
                  the map there only shows what other zones saw.
                </p>
              ) : (
                <p className="text-sm">Every zone has a healthy collector.</p>
              )}
            </div>
            <div
              className={cn(
                'rounded-md border bg-surface px-3 py-2',
                certSoon.length ? 'border-warn' : 'border-border',
              )}
            >
              <p className="text-2xs text-muted">Certificates expiring within {CERT_WARN_DAYS} days</p>
              <p className="text-sm">
                {certSoon.length ? (
                  <b className="font-semibold text-warn">{certSoon.map((c) => c.name).join(', ')}</b>
                ) : (
                  'None'
                )}
              </p>
            </div>
          </section>
          <SimpleTable
            label="Collectors"
            head={[
              'Name',
              'Health',
              'Zone',
              'Components',
              'Certificate',
              'Last contact',
              'Version',
              <span key="a" className="sr-only">
                Actions
              </span>,
            ]}
          >
            {list.map((c) => {
              const h = health.get(c.id)!;
              const st = HEALTH_LABEL[h.state];
              return (
                <tr key={c.id} aria-label={`Collector ${c.name}`}>
                  <td>
                    <span className="font-medium">{c.name}</span>
                    <div className="text-muted">{c.modes.map(collectorModeLabel).join(', ') || '—'}</div>
                  </td>
                  <td>
                    <Badge tone={st.tone}>{st.label}</Badge>
                    {h.reasons.length > 0 && (
                      <ul className="mt-1 text-muted">
                        {h.reasons.map((r) => (
                          <li key={r}>{r}</li>
                        ))}
                      </ul>
                    )}
                  </td>
                  <td>
                    <ZoneBadge zone={zones.data?.find((z) => z.id === c.zoneId)} />
                  </td>
                  <td>
                    {c.components.length === 0 ? (
                      <span className="text-muted">none reported</span>
                    ) : (
                      <ul className="flex flex-col gap-1">
                        {c.components.map((p) => (
                          <li key={p.name}>
                            <span className="flex items-center gap-1">
                              {p.healthy ? (
                                <CircleCheck size={13} className="text-ok" aria-hidden />
                              ) : (
                                <CircleAlert size={13} className="text-danger" aria-hidden />
                              )}
                              <b className="font-medium">{p.name}</b>
                              <span className="text-muted">{p.healthy ? 'healthy' : 'unhealthy'}</span>
                            </span>
                            <span className="block text-muted">
                              {p.detail && <>{p.detail} · </>}
                              {/* The collector may not report when the component started. */}
                              {p.since && (
                                <>
                                  since <Time ms={tsToMs(p.since)} /> ·{' '}
                                </>
                              )}
                              {Number(p.observations).toLocaleString()} observations
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </td>
                  <td>
                    {h.certDays === undefined ? (
                      <span className="text-muted">unknown</span>
                    ) : (
                      <span
                        className={cn(
                          h.certWarning && 'font-semibold text-warn',
                          h.certDays < 0 && 'text-danger',
                        )}
                      >
                        {h.certDays < 0 ? 'expired ' : 'expires '}
                        {formatDateTime(tsToMs(c.certificateExpires)).slice(0, 10)}
                        <span className="block font-normal text-muted">
                          {h.certDays < 0 ? `${-h.certDays} days ago` : `in ${h.certDays} days`}
                        </span>
                      </span>
                    )}
                  </td>
                  <td>
                    <Time ms={tsToMs(c.lastSeen)} />
                  </td>
                  <td>
                    <Mono>{c.version || '—'}</Mono>
                    <div className="text-muted">{[c.os, c.arch].filter(Boolean).join(' / ')}</div>
                  </td>
                  <td className="text-right">
                    {canRevoke && !c.revoked && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="text-danger"
                        aria-label={`Revoke collector ${c.name}`}
                        onClick={() => {
                          revokeCollector.reset();
                          setTarget(c);
                        }}
                      >
                        Revoke
                      </Button>
                    )}
                  </td>
                </tr>
              );
            })}
          </SimpleTable>
        </>
      )}
      <ConfirmDialog
        open={!!target}
        onOpenChange={(o) => !o && setTarget(null)}
        title={`Revoke collector ${target?.name ?? ''}?`}
        description="Its certificate stops being accepted immediately and it can no longer push observations or receive jobs. This cannot be undone: the collector has to be enrolled again with a new token."
        confirmLabel="Revoke collector"
        busy={revokeCollector.isPending}
        error={revokeCollector.isError ? errorMessage(revokeCollector.error) : undefined}
        onConfirm={() => target && revokeCollector.mutate(target.id, { onSuccess: () => setTarget(null) })}
      />
    </div>
  );
}

// ------------------------------------------------------------------------------ enrolment

const ENROL_MODES: Array<{ mode: CollectorMode; label: string; hint: string }> = [
  { mode: CollectorMode.SCAN, label: 'scan', hint: 'active scanning with nmap' },
  { mode: CollectorMode.NETGEAR, label: 'netgear', hint: 'SNMP, LLDP and MAC tables of network equipment' },
  { mode: CollectorMode.IMPORT, label: 'import', hint: 'files and offline bundles' },
  { mode: CollectorMode.FLOW, label: 'flow', hint: 'NetFlow / sFlow / IPFIX receiver' },
  { mode: CollectorMode.SENSOR, label: 'sensor', hint: 'passive capture with Zeek' },
  { mode: CollectorMode.AGENT, label: 'agent', hint: 'inventory of the host it runs on' },
];

/**
 * Modes pre-ticked for a zone. A passive-only zone gets only passive modes: the server still
 * accepts scan or netgear there (every active job would be refused), so they stay an explicit
 * opt-in, with a warning.
 */
function defaultModes(zone?: Zone): ReadonlySet<CollectorMode> {
  return new Set(
    zone?.passiveOnly
      ? [CollectorMode.SENSOR, CollectorMode.FLOW, CollectorMode.IMPORT]
      : [CollectorMode.SCAN, CollectorMode.NETGEAR, CollectorMode.IMPORT],
  );
}

function EnrolmentTab() {
  const { params } = useUrlState();
  const { siteId } = useSite();
  const zones = useZones(siteId);
  const { createToken } = useAdminMutations();
  // Arriving from Coverage ("Enrol a collector" on a blind spot): the zone is preselected.
  const [zoneId, setZoneId] = useState(params.get('zone') ?? '');
  const [ttl, setTtl] = useState(3600);
  const [server, setServer] = useState(() => `https://${window.location.hostname}:8443`);
  const [name, setName] = useState('');
  // The modes ticked by hand; until then (and again after a zone change) the zone's default.
  const [picked, setPicked] = useState<ReadonlySet<CollectorMode> | null>(null);
  const zid = (zones.data?.some((z) => z.id === zoneId) ? zoneId : '') || zones.data?.[0]?.id || '';
  const zone = zones.data?.find((z) => z.id === zid);
  const modes = picked ?? defaultModes(zone);
  const setModes = setPicked;
  const token = createToken.data?.token;
  const modeList = ENROL_MODES.filter((m) => modes.has(m.mode))
    .map((m) => m.label)
    .join(',');
  const collectorName = name.trim() || `col-${zone?.name ?? 'zone'}`;
  const stateDir = '/var/lib/scanit-collector';
  const tokenFile = '/etc/scanit/enrol.token';
  const fingerprint = createToken.data?.caFingerprint || '<sha256>';
  // The token never appears in a command: it is pasted into a 0600 file through stdin.
  const saveToken = `install -m 0600 /dev/null ${tokenFile} && cat > ${tokenFile}`;
  const enrol = `scanit-collector enroll --server ${server} --ca-fingerprint ${fingerprint} --token-file ${tokenFile} --name ${collectorName} --modes ${modeList} --state-dir ${stateDir}`;
  const run = `rm -f ${tokenFile} && scanit-collector run --state-dir ${stateDir} --policy /etc/scanit/policy.json`;
  const activeMode = modes.has(CollectorMode.SCAN) || modes.has(CollectorMode.NETGEAR);
  return (
    <div className="max-w-3xl">
      <Heading title="Enrol a collector">
        A token is valid once and for a short time. It is shown only here: the server keeps a hash, never the
        token. The collector generates its own key and receives a certificate for the chosen zone, limited to
        the modes allowed below.
      </Heading>
      <form
        className="flex flex-col gap-3 rounded-lg border border-border bg-surface p-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (siteId && zid) createToken.mutate({ siteId, zoneId: zid, ttlSeconds: ttl, modes: [...modes] });
        }}
      >
        <div className="grid grid-cols-3 gap-3">
          <Field label="Zone">
            {(id) => (
              <Select
                id={id}
                value={zid}
                onChange={(e) => {
                  setZoneId(e.target.value);
                  setPicked(null);
                }}
                disabled={!zones.data?.length}
              >
                {zones.data?.map((z) => (
                  <option key={z.id} value={z.id}>
                    {z.name} ({zoneKindLabel(z.kind)})
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label="Valid for">
            {(id) => (
              <Select id={id} value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
                <option value={900}>15 minutes</option>
                <option value={3600}>1 hour</option>
                <option value={14400}>4 hours</option>
                <option value={86400}>24 hours (maximum)</option>
              </Select>
            )}
          </Field>
          <Field label="Collector name">
            {(id) => (
              <Input
                id={id}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={collectorName}
                spellCheck={false}
              />
            )}
          </Field>
        </div>
        <fieldset>
          <legend className="text-xs font-medium">Allowed modes</legend>
          <div className="mt-1 grid grid-cols-2 gap-x-4 gap-y-1">
            {ENROL_MODES.map((m) => (
              <label key={m.mode} className="flex items-baseline gap-2 text-sm">
                <input
                  type="checkbox"
                  className="accent-[var(--accent)]"
                  checked={modes.has(m.mode)}
                  onChange={(e) => {
                    const next = new Set(modes);
                    if (e.target.checked) next.add(m.mode);
                    else next.delete(m.mode);
                    setModes(next);
                  }}
                />
                <span>
                  <Mono>{m.label}</Mono> <span className="text-xs text-muted">{m.hint}</span>
                </span>
              </label>
            ))}
          </div>
          {modes.size === 0 && (
            <p role="alert" className="mt-2 text-xs text-warn">
              Choose at least one mode: the server issues no token without explicit modes.
            </p>
          )}
          {zone?.passiveOnly && activeMode && (
            <p className="mt-2 rounded bg-warn-soft px-2 py-1 text-xs text-warn">
              {zone.name} is passive-only: a collector enrolled there with scan or netgear will have every
              active job refused. Prefer sensor, flow or import.
            </p>
          )}
        </fieldset>
        <Field
          label="Collector API address"
          hint="Assumed from this page's address and the default collector port 8443: the server does not publish it. Check it is the address collectors reach (mutual-TLS listener, --collector-listen) before copying. Only used to build the command below."
        >
          {(id, d) => (
            <Input
              id={id}
              aria-describedby={d}
              value={server}
              onChange={(e) => setServer(e.target.value)}
              spellCheck={false}
              className="font-mono text-xs"
            />
          )}
        </Field>
        {createToken.isError && <InlineError message={errorMessage(createToken.error)} />}
        <div>
          <Button
            type="submit"
            variant="primary"
            disabled={createToken.isPending || !zid || modes.size === 0}
          >
            {createToken.isPending && <Spinner />} Create enrolment token
          </Button>
        </div>
      </form>
      {token && (
        <section
          aria-label="New enrolment token"
          className="mt-4 rounded-lg border border-accent bg-accent-soft p-4"
        >
          <h3 className="font-semibold">Token created. Copy it now, it will not be shown again.</h3>
          <p className="mt-0.5 text-xs text-muted">
            Expires {formatDateTime(tsToMs(createToken.data?.expiresAt))}. Leaving this page discards it.
          </p>
          <div className="mt-3 flex items-center gap-2">
            <code className="min-w-0 flex-1 rounded border border-border bg-surface px-2 py-1.5 font-mono text-xs break-all">
              {token}
            </code>
            <CopyButton value={token} label="Copy token" />
          </div>
          <h4 className="mt-4 text-sm font-semibold">How to enrol</h4>
          <ol className="mt-1 flex list-decimal flex-col gap-3 pl-5 text-sm">
            <li>
              On the collector host, create a file only root can read and paste the token into it (press
              Enter, then Ctrl-D). This keeps the token out of the process list and the shell history.
              <div className="mt-1 flex items-start gap-2">
                <pre className="min-w-0 flex-1 overflow-x-auto rounded border border-border bg-surface px-2 py-1.5 font-mono text-xs break-all whitespace-pre-wrap">
                  {saveToken}
                </pre>
                <CopyButton value={saveToken} label="Copy" />
              </div>
            </li>
            <li>
              Enrol. The CA fingerprint is what lets the collector trust this server and no other.
              {!createToken.data?.caFingerprint &&
                ' This server did not return it: replace <sha256> with the fingerprint printed by the server.'}
              <div className="mt-1 flex items-start gap-2">
                <pre className="min-w-0 flex-1 overflow-x-auto rounded border border-border bg-surface px-2 py-1.5 font-mono text-xs break-all whitespace-pre-wrap">
                  {enrol}
                </pre>
                <CopyButton value={enrol} label="Copy command" />
              </div>
            </li>
            <li>
              Delete the token file and start the collector:
              <div className="mt-1 flex items-start gap-2">
                <pre className="min-w-0 flex-1 overflow-x-auto rounded border border-border bg-surface px-2 py-1.5 font-mono text-xs break-all whitespace-pre-wrap">
                  {run}
                </pre>
                <CopyButton value={run} label="Copy" />
              </div>
            </li>
          </ol>
          <p className="mt-3 rounded bg-warn-soft px-2 py-1.5 text-xs text-warn">
            Without a local policy file (<Mono>--policy</Mono>) the collector runs no active scan at all,
            whatever the server asks: it only does passive collection and imports. The local policy is the
            collector's own safety check, independent of the zone settings here.
          </p>
          <Button size="sm" variant="ghost" className="mt-3" onClick={() => createToken.reset()}>
            Done, hide token
          </Button>
        </section>
      )}
    </div>
  );
}

// ------------------------------------------------------------------------------ jobs

const JOB_TONE: Record<number, Tone> = {
  [JobStatus.PENDING]: 'neutral',
  [JobStatus.RUNNING]: 'accent',
  [JobStatus.SUCCEEDED]: 'ok',
  [JobStatus.FAILED]: 'danger',
  [JobStatus.REJECTED]: 'warn',
};

function jobTargets(j: JobRecord): string {
  const s = j.job?.spec;
  return s?.case === 'nmapScan' || s?.case === 'snmpWalk' ? s.value.targets.join(', ') : '—';
}

function JobsTab({ canCreate }: { canCreate: boolean }) {
  const { siteId } = useSite();
  const zones = useZones(siteId);
  const jobs = useJobs(siteId);
  const collectors = useCollectors(siteId);
  const [open, setOpen] = useState(false);
  const names = new Map(collectors.data?.map((c) => [c.id, c.name]));
  return (
    <div>
      <Heading
        title="Jobs"
        action={
          canCreate ? (
            <Button size="sm" variant="primary" onClick={() => setOpen(true)}>
              <Plus size={14} aria-hidden /> New job
            </Button>
          ) : undefined
        }
      >
        Active collection is opt-in per subnet and rate limited. The server refuses any job that targets a
        passive-only zone, or a subnet that has not been opted in; the collector checks again before running.
        A new zone accepts no active job until an admin opts subnets in under Sites and zones, Edit, Active
        scanning.
      </Heading>
      {jobs.isLoading ? (
        <LoadingState />
      ) : jobs.isError ? (
        <ErrorState error={jobs.error} title="Could not load jobs" onRetry={() => void jobs.refetch()} />
      ) : !jobs.data?.length ? (
        <EmptyState title="No job yet">Launch an nmap scan or an SNMP walk from a collector.</EmptyState>
      ) : (
        <SimpleTable
          label="Jobs"
          head={['Job', 'Kind', 'Collector', 'Targets', 'Status', 'Created', 'Observations']}
        >
          {jobs.data.map((j) => (
            <tr key={j.job?.id}>
              <td>
                <Mono>{j.job?.id}</Mono>
              </td>
              <td>{jobKindLabel(j.job?.kind ?? 0)}</td>
              <td>{names.get(j.collectorId) ?? (j.collectorName || 'Unknown collector')}</td>
              <td>
                <Mono className="break-all">{jobTargets(j)}</Mono>
              </td>
              <td>
                <Badge tone={JOB_TONE[j.status] ?? 'neutral'}>{jobStatusLabel(j.status)}</Badge>
                {j.error && <div className="mt-1 max-w-xs text-xs break-words text-danger">{j.error}</div>}
              </td>
              <td>
                <Time ms={tsToMs(j.createdAt)} />
              </td>
              <td className="tabular-nums">{Number(j.observations).toLocaleString()}</td>
            </tr>
          ))}
        </SimpleTable>
      )}
      {open && (
        <JobDialog
          collectors={collectors.data?.filter((c) => !c.revoked) ?? []}
          zones={zones.data ?? []}
          onClose={() => setOpen(false)}
        />
      )}
    </div>
  );
}

function JobDialog({
  collectors,
  zones,
  onClose,
}: {
  collectors: Collector[];
  zones: Zone[];
  onClose: () => void;
}) {
  const { createJob } = useAdminMutations();
  const [chosen, setCollectorId] = useState('');
  // The list may still be loading when the dialog opens: fall back to the first collector.
  const collectorId = chosen || collectors[0]?.id || '';
  // The zone policy of the collector decides which intrusive probes may be requested at all.
  const jobZone = zones.find((z) => z.id === collectors.find((c) => c.id === collectorId)?.zoneId);
  const mayService = !!jobZone?.policy?.allowServiceDetection && !jobZone.passiveOnly;
  const mayOs = !!jobZone?.policy?.allowOsDetection && !jobZone.passiveOnly;
  const [kind, setKind] = useState<JobKind>(JobKind.NMAP_SCAN);
  const [targets, setTargets] = useState('');
  const [ports, setPorts] = useState('');
  const [service, setService] = useState(true);
  const [os, setOs] = useState(false);
  const [timing, setTiming] = useState(2);
  const [cred, setCred] = useState('');
  const list = targets
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  const safety = createJob.isError && isCode(createJob.error, Code.FailedPrecondition);
  const windowRefusal = safety && /maintenance window/.test(errorMessage(createJob.error));
  // Active jobs in a zone that requires a maintenance window wait for it (checked again by the server).
  const { siteId } = useSite();
  const win = useJobWindow(siteId, jobZone?.id);
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      title="New job"
      description="Active jobs send packets to the targets. Never aim them at fragile equipment."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            type="submit"
            form="job-form"
            disabled={createJob.isPending || !collectorId || !list.length || win.blocked}
          >
            {createJob.isPending && <Spinner />} Create job
          </Button>
        </>
      }
    >
      <form
        id="job-form"
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          const job =
            kind === JobKind.NMAP_SCAN
              ? create(JobSchema, {
                  kind,
                  spec: {
                    case: 'nmapScan',
                    value: create(NmapScanSpecSchema, {
                      targets: list,
                      ports,
                      serviceDetection: service && mayService,
                      osDetection: os && mayOs,
                      timing,
                    }),
                  },
                })
              : create(JobSchema, {
                  kind,
                  spec: {
                    case: 'snmpWalk',
                    value: create(SnmpWalkSpecSchema, { targets: list, credentialRef: cred.trim() }),
                  },
                });
          const what = `${kind === JobKind.NMAP_SCAN ? 'nmap scan' : 'SNMP walk'} of ${list.length} target${list.length === 1 ? '' : 's'}`;
          const on = collectors.find((c) => c.id === collectorId)?.name ?? collectorId;
          createJob.mutate(
            { collectorId, job },
            {
              onSuccess: () => {
                toast('Job created', `${what} on ${on}. The collector picks it up at its next poll.`);
                onClose();
              },
            },
          );
        }}
      >
        <div className="grid grid-cols-2 gap-3">
          <Field label="Collector">
            {(id) => (
              <Select id={id} value={collectorId} onChange={(e) => setCollectorId(e.target.value)}>
                {!collectors.length && <option value="">No collector available</option>}
                {collectors.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label="Kind">
            {(id) => (
              <Select id={id} value={kind} onChange={(e) => setKind(Number(e.target.value) as JobKind)}>
                <option value={JobKind.NMAP_SCAN}>nmap scan</option>
                <option value={JobKind.SNMP_WALK}>SNMP walk</option>
              </Select>
            )}
          </Field>
        </div>
        <Field label="Targets" hint="Addresses or CIDRs, separated by spaces or new lines.">
          {(id, d) => (
            <textarea
              id={id}
              aria-describedby={d}
              required
              rows={2}
              value={targets}
              onChange={(e) => setTargets(e.target.value)}
              spellCheck={false}
              placeholder="10.20.0.0/24"
              className="w-full rounded-md border border-border-strong bg-surface px-2.5 py-1.5 font-mono text-xs"
            />
          )}
        </Field>
        {kind === JobKind.NMAP_SCAN ? (
          <>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Ports" hint="nmap syntax; empty = top 1000">
                {(id, d) => (
                  <Input
                    id={id}
                    aria-describedby={d}
                    value={ports}
                    onChange={(e) => setPorts(e.target.value)}
                    placeholder="22,80,443,502"
                    className="font-mono text-xs"
                  />
                )}
              </Field>
              <Field label="Timing template" hint="0 slowest … 5 fastest; capped by the zone policy">
                {(id, d) => (
                  <Select
                    id={id}
                    aria-describedby={d}
                    value={timing}
                    onChange={(e) => setTiming(Number(e.target.value))}
                  >
                    {[0, 1, 2, 3, 4, 5].map((t) => (
                      <option key={t} value={t}>
                        T{t}
                        {t === 2 ? ' (polite)' : t === 3 ? ' (normal)' : ''}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
            </div>
            <div>
              <Switch
                checked={service && mayService}
                disabled={!mayService}
                onCheckedChange={setService}
                label="Service and version detection (-sV)"
              />
              {!mayService && (
                <p className="mt-1 ml-11 text-xs text-muted">
                  Not allowed by the policy of zone {jobZone?.name ?? 'this collector'}. An admin can allow it
                  in the zone settings.
                </p>
              )}
            </div>
            <div>
              <Switch
                checked={os && mayOs}
                disabled={!mayOs}
                onCheckedChange={setOs}
                label="OS detection (-O, more intrusive)"
              />
              {!mayOs && (
                <p className="mt-1 ml-11 text-xs text-muted">
                  Not allowed by the policy of zone {jobZone?.name ?? 'this collector'}. An admin can allow it
                  in the zone settings.
                </p>
              )}
            </div>
          </>
        ) : (
          <Field
            label="Credential name"
            hint="Name of a credential stored on the collector. The secret itself never passes through the server."
          >
            {(id, d) => (
              <Input
                id={id}
                aria-describedby={d}
                value={cred}
                onChange={(e) => setCred(e.target.value)}
                placeholder="snmp-ro"
                className="font-mono text-xs"
              />
            )}
          </Field>
        )}
        <div aria-live="polite">
          {jobZone && <JobWindowNotice zoneName={jobZone.name} verdict={win.verdict} />}
        </div>
        {createJob.isError &&
          (safety ? (
            <div role="alert" className="rounded-md border border-danger bg-danger-soft p-3 text-sm">
              <p className="flex items-center gap-1.5 font-semibold text-danger">
                <ShieldAlert size={15} aria-hidden /> Refused by the safety policy
              </p>
              <p className="mt-1 break-words">{errorMessage(createJob.error)}</p>
              <p className="mt-1 text-xs text-muted">
                {windowRefusal
                  ? 'Nothing was sent. Create the job while a maintenance window of the zone is open.'
                  : 'Nothing was sent. Change the targets. If this subnet really may be scanned, an admin has to opt it in in the zone settings (Active scanning).'}
              </p>
            </div>
          ) : (
            <InlineError message={errorMessage(createJob.error)} />
          ))}
      </form>
    </Dialog>
  );
}
