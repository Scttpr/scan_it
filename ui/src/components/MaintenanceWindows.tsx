/**
 * Maintenance windows for active jobs (docs/ot-safety.md#maintenance-windows): the admin section
 * under Sites and zones, and the window status shown in the job form. The server refuses an
 * active job outside an open window and the collector refuses it again; this is the explanation.
 */
import { create } from '@bufbuild/protobuf';
import { CalendarClock, Pencil, Plus, ShieldAlert, Trash2 } from 'lucide-react';
import { useState } from 'react';

import { useMaintenance, useMaintenanceMutations } from '@/api/queries';
import { SimpleTable, ZoneBadge } from '@/components/bits';
import {
  Badge,
  Button,
  ConfirmDialog,
  Dialog,
  EmptyState,
  ErrorState,
  errorMessage,
  Field,
  InlineError,
  Input,
  LoadingState,
  Select,
  Spinner,
} from '@/components/ui';
import type { MaintenanceWindow, Weekday, ZoneWindowState } from '@/gen/scanit/v1/maintenance_pb';
import { MaintenanceWindowSchema, WindowRequirement } from '@/gen/scanit/v1/maintenance_pb';
import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Zone } from '@/gen/scanit/v1/query_pb';
import { msToTs, tsToMs } from '@/lib/format';
import {
  describeSchedule,
  isValidTimeZone,
  localTimeZone,
  WEEKDAYS,
  windowStatus,
  windowVerdict,
} from '@/lib/maintenance';

const EXPLANATION =
  'In a zone that requires one, an active job (nmap scan, SNMP walk) is only created, handed to the collector and run while a maintenance window is open. The collector stops a job still running when the window closes. Times are shortened by a two-minute margin at both ends for clock differences. Passive collection (sensors, flow export, imports, agents) is never affected. The collector’s local policy file can restrict windows further, never widen them.';

/**
 * "Open now" or "Next window: …" for a zone, as a badge plus text. A window open now is shown
 * in a zone that needs none too; a passive-only zone says that it runs no active job anyway.
 */
export function WindowState({ state, zone }: { state: ZoneWindowState | undefined; zone?: Zone }) {
  const v = windowStatus(state, { passiveOnly: zone?.passiveOnly });
  if (!v.required && !v.open) return <span className="text-muted">Not required</span>;
  return (
    <span className="flex flex-col gap-0.5">
      <span className="flex flex-wrap items-center gap-x-1.5">
        {!v.required && <span className="text-muted">Not required ·</span>}
        <Badge tone={v.open ? 'ok' : 'neutral'}>{v.open ? 'Open now' : 'Closed'}</Badge>
        {v.note && <span className="text-xs text-muted">({v.note})</span>}
      </span>
      <span className="text-xs text-muted">{v.text}</span>
    </span>
  );
}

/** Window status in the job form; `blocked` is true when the server will refuse an active job. */
export function useJobWindow(siteId: string | undefined, zoneId: string | undefined) {
  const m = useMaintenance(siteId);
  const state = m.data?.zones.find((z) => z.zoneId === zoneId);
  const verdict = windowVerdict(state);
  return { loading: m.isLoading, verdict, blocked: verdict.kind === 'closed' };
}

export function JobWindowNotice({
  zoneName,
  verdict,
}: {
  zoneName: string;
  verdict: ReturnType<typeof windowVerdict>;
}) {
  if (verdict.kind === 'not-required') return null;
  if (verdict.kind === 'open')
    return (
      <p className="flex items-start gap-1.5 rounded-md bg-ok-soft px-2.5 py-1.5 text-sm">
        <CalendarClock size={14} aria-hidden className="mt-0.5 shrink-0" />
        <span>
          Zone {zoneName} requires a maintenance window for active jobs. {verdict.text} The collector stops
          the job when the window closes.
        </span>
      </p>
    );
  return (
    <div className="rounded-md border border-warn bg-warn-soft p-3 text-sm">
      <p className="flex items-center gap-1.5 font-semibold">
        <ShieldAlert size={15} aria-hidden /> Outside the maintenance window
      </p>
      <p className="mt-1">
        Zone {zoneName} only accepts active jobs while a maintenance window is open. {verdict.text}
      </p>
      <p className="mt-1 text-xs text-muted">
        Create the job during the window, or ask an admin to add one under Sites and zones, Maintenance
        windows.
      </p>
    </div>
  );
}

// ------------------------------------------------------------------------------ admin section

const REQUIREMENT_VALUE = (s: ZoneWindowState | undefined) =>
  !s || s.requirementIsDefault
    ? WindowRequirement.DEFAULT
    : s.requiresWindow
      ? WindowRequirement.REQUIRED
      : WindowRequirement.NOT_REQUIRED;

export function MaintenanceSection({
  siteId,
  zones,
  onSaved: setSaved,
}: {
  siteId: string;
  zones: Zone[];
  /** Announces a confirmation in the page's status region. */
  onSaved: (message: string) => void;
}) {
  const m = useMaintenance(siteId);
  const { upsert, remove, setRequirement } = useMaintenanceMutations();
  const [editing, setEditing] = useState<MaintenanceWindow | 'new' | null>(null);
  const [deleting, setDeleting] = useState<MaintenanceWindow | null>(null);
  const zoneName = (id: string) => zones.find((z) => z.id === id)?.name ?? id;
  const states = new Map(m.data?.zones.map((s) => [s.zoneId, s]));

  return (
    <section aria-labelledby="mw-heading" className="mt-8">
      <div className="mb-3 flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <h2 id="mw-heading" className="text-base font-semibold">
            Maintenance windows
          </h2>
          <p className="mt-0.5 max-w-3xl text-sm text-muted">{EXPLANATION}</p>
        </div>
        <Button
          size="sm"
          variant="primary"
          onClick={() => {
            upsert.reset();
            setEditing('new');
          }}
        >
          <Plus size={14} aria-hidden /> New window
        </Button>
      </div>
      {m.isLoading ? (
        <LoadingState />
      ) : m.isError ? (
        <ErrorState
          error={m.error}
          title="Could not load maintenance windows"
          onRetry={() => void m.refetch()}
        />
      ) : (
        <>
          <SimpleTable
            label="Window requirement per zone"
            head={['Zone', 'Active jobs need a window', 'Window']}
          >
            {zones.map((z) => {
              const s = states.get(z.id);
              return (
                <tr key={z.id}>
                  <td>
                    <ZoneBadge zone={z} />
                  </td>
                  <td>
                    <Select
                      aria-label={`Window requirement for zone ${z.name}`}
                      value={REQUIREMENT_VALUE(s)}
                      disabled={setRequirement.isPending}
                      className="min-w-[12rem]"
                      onChange={(e) =>
                        setRequirement.mutate(
                          { zoneId: z.id, requirement: Number(e.target.value) as WindowRequirement },
                          { onSuccess: () => setSaved(`Window requirement saved for zone ${z.name}.`) },
                        )
                      }
                    >
                      <option value={WindowRequirement.DEFAULT}>
                        Default ({z.kind === ZoneKind.OT ? 'required: OT zone' : 'not required'})
                      </option>
                      <option value={WindowRequirement.REQUIRED}>Required</option>
                      <option value={WindowRequirement.NOT_REQUIRED}>Not required</option>
                    </Select>
                  </td>
                  <td>
                    <WindowState state={s} zone={z} />
                  </td>
                </tr>
              );
            })}
          </SimpleTable>
          {setRequirement.isError && (
            <InlineError className="mt-2" message={errorMessage(setRequirement.error)} />
          )}
          <div className="mt-4">
            {!m.data?.windows.length ? (
              <EmptyState title="No maintenance window">
                Zones that require a window accept no active job until one is defined.
              </EmptyState>
            ) : (
              <SimpleTable
                label="Maintenance windows"
                head={[
                  'Applies to',
                  'Reason',
                  'Schedule',
                  'Created by',
                  <span key="a" className="sr-only">
                    Actions
                  </span>,
                ]}
              >
                {m.data.windows.map((w) => (
                  <tr key={w.id}>
                    <td>
                      {w.zoneId ? (
                        zoneName(w.zoneId)
                      ) : (
                        <span className="text-muted">All zones of the site</span>
                      )}
                    </td>
                    <td className="max-w-xs break-words">{w.label}</td>
                    <td>{describeSchedule(w)}</td>
                    <td>{w.createdBy}</td>
                    <td className="text-right whitespace-nowrap">
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label={`Edit window ${w.label}`}
                        onClick={() => {
                          upsert.reset();
                          setEditing(w);
                        }}
                      >
                        <Pencil size={13} aria-hidden /> Edit
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label={`Delete window ${w.label}`}
                        onClick={() => {
                          remove.reset();
                          setDeleting(w);
                        }}
                      >
                        <Trash2 size={13} aria-hidden /> Delete
                      </Button>
                    </td>
                  </tr>
                ))}
              </SimpleTable>
            )}
          </div>
        </>
      )}
      {editing && (
        <WindowDialog
          key={editing === 'new' ? 'new' : editing.id}
          window={editing === 'new' ? undefined : editing}
          siteId={siteId}
          zones={zones}
          busy={upsert.isPending}
          error={upsert.isError ? errorMessage(upsert.error) : undefined}
          onClose={() => setEditing(null)}
          onSave={(w) =>
            upsert.mutate(w, {
              onSuccess: () => {
                setSaved(`${editing === 'new' ? 'Window created' : 'Window saved'}: ${w.label}.`);
                setEditing(null);
              },
            })
          }
        />
      )}
      <ConfirmDialog
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        title="Delete maintenance window?"
        description={
          deleting
            ? `"${deleting.label}" will no longer allow active jobs. A job running in it is stopped by the collector at its next poll.`
            : ''
        }
        confirmLabel="Delete window"
        busy={remove.isPending}
        error={remove.isError ? errorMessage(remove.error) : undefined}
        onConfirm={() =>
          deleting &&
          remove.mutate(deleting.id, {
            onSuccess: () => {
              setSaved(`Window deleted: ${deleting.label}.`);
              setDeleting(null);
            },
          })
        }
      />
    </section>
  );
}

/** datetime-local value (browser time) of an instant. */
function toLocalInput(ms: number | undefined): string {
  if (ms === undefined) return '';
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function WindowDialog({
  window: initial,
  siteId,
  zones,
  busy,
  error,
  onClose,
  onSave,
}: {
  window?: MaintenanceWindow;
  siteId: string;
  zones: Zone[];
  busy: boolean;
  error?: string;
  onClose: () => void;
  onSave: (w: MaintenanceWindow) => void;
}) {
  const weekly0 = initial?.schedule.case === 'weekly' ? initial.schedule.value : undefined;
  const once0 = initial?.schedule.case === 'oneOff' ? initial.schedule.value : undefined;
  const [zoneId, setZoneId] = useState(
    initial?.zoneId ?? zones.find((z) => z.kind === ZoneKind.OT && !z.passiveOnly)?.id ?? '',
  );
  const [label, setLabel] = useState(initial?.label ?? '');
  const [type, setType] = useState<'weekly' | 'oneOff'>(once0 ? 'oneOff' : 'weekly');
  const [days, setDays] = useState<Weekday[]>(weekly0?.days ?? []);
  const [start, setStart] = useState(weekly0?.startTime ?? '02:00');
  const [hours, setHours] = useState(String(weekly0 ? Math.floor(weekly0.durationMinutes / 60) : 2));
  const [minutes, setMinutes] = useState(String(weekly0 ? weekly0.durationMinutes % 60 : 0));
  const [tz, setTz] = useState(weekly0?.timeZone ?? localTimeZone());
  const [from, setFrom] = useState(toLocalInput(tsToMs(once0?.startsAt)));
  const [until, setUntil] = useState(toLocalInput(tsToMs(once0?.endsAt)));
  const [problem, setProblem] = useState('');

  const duration = Number(hours) * 60 + Number(minutes);
  const check = (): string => {
    if (!label.trim()) return 'Give the reason for the window.';
    if (type === 'weekly') {
      if (!days.length) return 'Choose at least one day.';
      if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(start)) return 'Give the start time as HH:MM.';
      if (!Number.isInteger(duration) || duration < 1 || duration > 10080)
        return 'The duration must be between 1 minute and 7 days.';
      if (!isValidTimeZone(tz)) return `"${tz}" is not an IANA time zone (for example Europe/Paris or UTC).`;
    } else {
      const a = Date.parse(from);
      const b = Date.parse(until);
      if (!Number.isFinite(a) || !Number.isFinite(b)) return 'Give the start and the end.';
      if (b <= a) return 'The end must be after the start.';
      if (b - a > 31 * 86_400_000) return 'A one-off window may last at most 31 days.';
    }
    return '';
  };

  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={initial ? 'Edit maintenance window' : 'New maintenance window'}
      description="Active jobs may only run inside the window in zones that require one."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="mw-form" disabled={busy}>
            {busy && <Spinner />} {initial ? 'Save window' : 'Create window'}
          </Button>
        </>
      }
    >
      <form
        id="mw-form"
        noValidate
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          const p = check();
          setProblem(p);
          if (p) return;
          onSave(
            create(MaintenanceWindowSchema, {
              id: initial?.id ?? '',
              siteId,
              zoneId,
              label: label.trim(),
              schedule:
                type === 'weekly'
                  ? {
                      case: 'weekly',
                      value: { days, startTime: start, durationMinutes: duration, timeZone: tz.trim() },
                    }
                  : {
                      case: 'oneOff',
                      value: { startsAt: msToTs(Date.parse(from)), endsAt: msToTs(Date.parse(until)) },
                    },
            }),
          );
        }}
      >
        <Field label="Applies to">
          {(id) => (
            <Select id={id} value={zoneId} onChange={(e) => setZoneId(e.target.value)}>
              <option value="">All zones of the site</option>
              {zones.map((z) => (
                <option key={z.id} value={z.id}>
                  Zone {z.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label="Reason" hint="Who agreed to it and why, for the audit trail.">
          {(id, d) => (
            <Input
              id={id}
              aria-describedby={d}
              maxLength={128}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="Weekly OT maintenance, agreed with the automation team"
            />
          )}
        </Field>
        <Field label="Repeats">
          {(id) => (
            <Select id={id} value={type} onChange={(e) => setType(e.target.value as 'weekly' | 'oneOff')}>
              <option value="weekly">Every week</option>
              <option value="oneOff">Once</option>
            </Select>
          )}
        </Field>
        {type === 'weekly' ? (
          <>
            <fieldset className="flex flex-col gap-1">
              <legend className="text-xs font-medium">Days</legend>
              <div className="flex flex-wrap gap-x-3 gap-y-1">
                {WEEKDAYS.map((d) => (
                  <label key={d.day} className="flex items-center gap-1 text-sm">
                    <input
                      type="checkbox"
                      checked={days.includes(d.day)}
                      onChange={(e) =>
                        setDays(e.target.checked ? [...days, d.day] : days.filter((x) => x !== d.day))
                      }
                    />
                    <span aria-hidden>{d.short}</span>
                    <span className="sr-only">{d.long}</span>
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Field label="Start time" hint="Local time in the time zone below">
                {(id, d) => (
                  <Input
                    id={id}
                    aria-describedby={d}
                    type="time"
                    value={start}
                    onChange={(e) => setStart(e.target.value)}
                  />
                )}
              </Field>
              <Field label="Hours">
                {(id) => (
                  <Input
                    id={id}
                    type="number"
                    min={0}
                    max={168}
                    value={hours}
                    onChange={(e) => setHours(e.target.value)}
                  />
                )}
              </Field>
              <Field label="Minutes">
                {(id) => (
                  <Input
                    id={id}
                    type="number"
                    min={0}
                    max={59}
                    value={minutes}
                    onChange={(e) => setMinutes(e.target.value)}
                  />
                )}
              </Field>
            </div>
            <Field
              label="Time zone"
              hint="IANA name, for example Europe/Paris. The window follows its daylight-saving changes."
            >
              {(id, d) => (
                <Input
                  id={id}
                  aria-describedby={d}
                  value={tz}
                  onChange={(e) => setTz(e.target.value)}
                  spellCheck={false}
                  className="font-mono text-xs"
                />
              )}
            </Field>
          </>
        ) : (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Starts" hint={`Your time zone (${localTimeZone()})`}>
              {(id, d) => (
                <Input
                  id={id}
                  aria-describedby={d}
                  type="datetime-local"
                  value={from}
                  onChange={(e) => setFrom(e.target.value)}
                />
              )}
            </Field>
            <Field label="Ends" hint="At most 31 days after the start">
              {(id, d) => (
                <Input
                  id={id}
                  aria-describedby={d}
                  type="datetime-local"
                  value={until}
                  onChange={(e) => setUntil(e.target.value)}
                />
              )}
            </Field>
          </div>
        )}
        {(problem || error) && <InlineError message={problem || error!} />}
      </form>
    </Dialog>
  );
}
