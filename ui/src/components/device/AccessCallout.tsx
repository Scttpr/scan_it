/** Third-party / remote-access paths that reach the device, shown before anything else. */
import { ArrowRight, KeyRound } from 'lucide-react';
import { Fragment } from 'react';
import { Link } from 'react-router';

import { Time, ToolBadge } from '@/components/bits';
import { Badge } from '@/components/ui';
import { WRITES_HINT } from '@/lib/proto';
import { useGlobalSearch } from '@/lib/url';

import type { AccessChain } from './access';

export function AccessCallout({
  chains,
  name,
  onOpenDevice,
}: {
  chains: AccessChain[];
  name: (id: string) => string;
  onOpenDevice: (id: string) => void;
}) {
  const global = useGlobalSearch();
  if (!chains.length) return null;
  const hop =
    'rounded font-medium underline decoration-[color-mix(in_srgb,var(--edge-third-party)_45%,transparent)] underline-offset-2 hover:decoration-current';
  return (
    <section
      aria-label="Third-party access to this device"
      className="rounded-md border px-3 py-2"
      style={{
        borderColor: 'color-mix(in srgb, var(--edge-third-party) 45%, transparent)',
        background: 'color-mix(in srgb, var(--edge-third-party) 7%, var(--surface))',
      }}
    >
      <h3
        className="mb-1 flex items-center gap-1.5 text-2xs font-semibold tracking-wide uppercase"
        style={{ color: 'color-mix(in srgb, var(--edge-third-party) 80%, var(--fg))' }}
      >
        <KeyRound size={12} aria-hidden /> Third-party access
        <Link
          to={{ pathname: '/remote', search: global }}
          className="ml-auto font-normal tracking-normal normal-case underline underline-offset-2"
        >
          Remote access
        </Link>
      </h3>
      <ul className="flex flex-col gap-1.5">
        {chains.map((c) => (
          <li key={c.key} className="text-sm leading-6">
            <span>
              Reached by <b className="font-semibold">{c.organisation}</b>{' '}
              {c.entry ? (
                <span className="text-muted">directly: this device is the entry point</span>
              ) : c.via.length ? (
                <>
                  via{' '}
                  {c.via.map((id, i) => (
                    <Fragment key={id}>
                      {i > 0 && (
                        <ArrowRight size={12} className="mx-0.5 inline text-muted" aria-label="then" />
                      )}
                      <button type="button" className={hop} onClick={() => onOpenDevice(id)}>
                        {name(id)}
                      </button>
                    </Fragment>
                  ))}
                </>
              ) : null}
            </span>{' '}
            <span className="inline-flex flex-wrap items-center gap-1 align-middle">
              {c.tools.filter(Boolean).map((t) => (
                <ToolBadge key={t} tool={t} evidence={c.toolEvidence[t] ?? 0} />
              ))}
              {c.accounts.map((a) => (
                <Badge key={a}>account {a}</Badge>
              ))}
              {c.writesHere && (
                <Badge tone="danger" title={WRITES_HINT}>
                  <b aria-hidden>W</b> writes to this device
                </Badge>
              )}
              <span className="text-xs text-muted">
                last <Time ms={c.lastSeen} />
              </span>
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}
