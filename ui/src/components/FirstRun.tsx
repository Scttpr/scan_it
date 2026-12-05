/**
 * First-run guidance when there is nothing to draw yet: no site, a site without zones, or
 * zones with no collector reporting. Tells an admin exactly what to do next; tells other
 * roles who can do it.
 */
import { Check, CircleDot, Circle } from 'lucide-react';
import { Link } from 'react-router';

import type { User } from '@/api/backend';
import { cn } from '@/lib/cn';
import { useGlobalSearch } from '@/lib/url';

export interface FirstRunState {
  hasSite: boolean;
  zoneCount: number;
  /** Collectors enrolled and not revoked. */
  collectorCount: number;
}

interface Step {
  title: string;
  detail: string;
  to?: string;
  action?: string;
  done: boolean;
}

export function firstRunSteps(s: FirstRunState): Step[] {
  return [
    {
      title: 'Create a site',
      detail: 'A site is one plant, campus or building. Everything else belongs to a site.',
      to: '/admin?tab=zones',
      action: 'Create a site',
      done: s.hasSite,
    },
    {
      title: 'Create its zones',
      detail:
        'One zone per network segment, with its address ranges and kind (IT, OT, DMZ, guest). Mark OT cells passive-only so nothing ever scans them.',
      to: '/admin?tab=zones',
      action: 'Add zones',
      done: s.zoneCount > 0,
    },
    {
      title: 'Create an enrolment token',
      detail: 'A one-time token for the zone the collector will sit in. It is shown once and expires.',
      to: '/admin?tab=enrolment',
      action: 'Create a token',
      done: s.collectorCount > 0,
    },
    {
      title: 'Enrol a collector',
      detail:
        'Run the enrolment command shown with the token on a host inside the zone. The collector dials out to this server; its first observations appear here within minutes.',
      done: s.collectorCount > 0,
    },
  ];
}

export function FirstRun({ state, user }: { state: FirstRunState; user?: User }) {
  const global = useGlobalSearch();
  const steps = firstRunSteps(state);
  const current = steps.findIndex((s) => !s.done);
  const admin = user?.role === 'admin';
  const waiting = current < 0;
  return (
    <div className="flex h-full items-center justify-center overflow-auto p-6">
      <section aria-labelledby="first-run-title" className="w-full max-w-xl">
        <h2 id="first-run-title" className="text-base font-semibold">
          {waiting ? 'Waiting for the first observations' : 'Nothing to map yet'}
        </h2>
        <p className="mt-1 text-sm text-muted">
          {waiting
            ? 'A collector is enrolled but has not reported anything in this time window. Check that it runs (Admin, Collectors: last seen) or widen the time window.'
            : admin
              ? 'Four steps get the first devices on the map:'
              : 'An administrator needs to finish setting scanit up. What is left:'}
        </p>
        <ol className="mt-4 flex flex-col gap-2">
          {steps.map((s, i) => {
            const isCurrent = i === current;
            return (
              <li
                key={s.title}
                aria-current={isCurrent ? 'step' : undefined}
                className={cn(
                  'flex gap-3 rounded-md border p-3',
                  isCurrent ? 'border-accent bg-accent-soft' : 'border-border bg-surface',
                )}
              >
                <span className="mt-0.5 shrink-0" aria-hidden>
                  {s.done ? (
                    <Check size={16} className="text-ok" />
                  ) : isCurrent ? (
                    <CircleDot size={16} className="text-accent" />
                  ) : (
                    <Circle size={16} className="text-muted" />
                  )}
                </span>
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium">
                    {i + 1}. {s.title}
                    <span className="sr-only">{s.done ? ' (done)' : isCurrent ? ' (next step)' : ''}</span>
                  </p>
                  <p className="mt-0.5 text-xs text-muted">{s.detail}</p>
                  {isCurrent && admin && s.to && s.action && (
                    <Link
                      to={{
                        pathname: s.to.split('?')[0],
                        search: `${global ? `${global}&` : '?'}${s.to.split('?')[1] ?? ''}`,
                      }}
                      className="mt-2 inline-flex h-7 items-center rounded-md bg-accent px-2.5 text-sm font-medium text-accent-fg hover:opacity-90"
                    >
                      {s.action}
                    </Link>
                  )}
                </div>
              </li>
            );
          })}
        </ol>
      </section>
    </div>
  );
}
