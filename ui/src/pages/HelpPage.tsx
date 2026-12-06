/**
 * In-app help: the filter language (every key the server supports, with examples and role
 * limits), the display conventions, and the question each page answers. Generated from the
 * same key list as autocomplete, so the two cannot drift apart.
 */
import { CircleHelp } from 'lucide-react';
import { Link } from 'react-router';

import { useMe } from '@/api/queries';
import { HighlightedQuery } from '@/components/QueryBar';
import { NAV_GROUPS, visiblePages } from '@/components/shell/nav';
import { ShortcutList } from '@/components/shell/ShortcutsDialog';
import { Badge, Kbd, Mono } from '@/components/ui';
import { FILTER_KEYS } from '@/lib/filter/keys';
import { useGlobalSearch } from '@/lib/url';

const EXAMPLES: Record<string, string> = {
  zone: 'zone:ot,dmz',
  kind: 'kind:plc,hmi',
  vendor: 'vendor:siemens',
  model: 'model:"S7-1500*"',
  os: 'os:windows*',
  ip: 'ip:10.20.0.0/24',
  mac: 'mac:00:1b:1b*',
  name: 'name:plc-*',
  source: 'source:zeek',
  provisional: 'provisional:true',
  device: 'device:<device id>',
  seen: 'seen:>30d',
  speaks: 'speaks:s7comm',
  software: 'software:openssl',
  proto: 'proto:modbus,s7comm',
  port: 'port:502',
  class: 'class:third_party',
  external: 'external:true',
  country: '!country:fr',
  asn: 'asn:8075',
  domain: 'domain:*.example.com',
  endpoint: 'endpoint:<external endpoint id>',
  process: 'process:java',
  tool: 'tool:teamviewer',
  account: 'account:vendor-ops',
};

const CONVENTIONS: Array<[string, string]> = [
  ['modbus', 'Protocol decoded from the traffic (passive sensor, host agent).'],
  [
    'modbus?',
    'Protocol guessed from the port number only (flow export). The device may speak something else.',
  ],
  ['≈ 12 MB', 'Volume estimated from sampled packets (sFlow, sampled NetFlow), not counted exactly.'],
  [
    'seen ×12',
    'Host-agent sightings: the agent samples open connections and has no byte counters. Never shown as 0 B.',
  ],
  ['W', 'Writes to OT devices observed on that edge or path: values or state were changed, not only read.'],
  [
    'tool anydesk / anydesk?',
    'Remote-access tool established by an access log or the tool’s process / only hinted by a relay domain or a port.',
  ],
  ['Provisional', 'Only weak identifiers (address, host name) are known; another zone may reuse them.'],
  [
    'Seen from outside',
    'Only seen as the far end of a conversation; no collector in its zone has described it yet.',
  ],
  [
    'Hidden for your role',
    'The server withholds this from viewers (processes and domains of personal devices, remote-access accounts). It is not empty.',
  ],
  ['Dashed outline', 'Provisional, inferred (never observed directly) or seen-from-outside device.'],
];

export function HelpPage() {
  const role = useMe().data?.role;
  const global = useGlobalSearch();
  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <div className="mx-auto max-w-5xl p-4">
        <h1 className="flex items-center gap-2 text-base font-semibold">
          <CircleHelp size={16} aria-hidden /> Help
        </h1>

        <section aria-labelledby="h-pages" className="mt-4">
          <h2 id="h-pages" className="mb-1 text-sm font-semibold">
            Where to go for which question
          </h2>
          <p className="mb-3 max-w-3xl text-sm text-muted">
            The sidebar groups pages by what you want to do. To jump straight to a device, zone or address,
            press <Kbd>Ctrl K</Kbd> and type its name: you can show it on the map, see only what it depends on
            or who reaches it, or open its flows.
          </p>
          <div className="grid gap-4 md:grid-cols-3">
            {NAV_GROUPS.filter((g) => g.id !== 'more').map((g) => (
              <div key={g.id} className="rounded-lg border border-border bg-surface p-3">
                <h3 className="mb-2 text-2xs font-semibold tracking-wider text-muted uppercase">{g.label}</h3>
                <dl className="flex flex-col gap-2.5">
                  {visiblePages(role !== 'viewer')
                    .filter((p) => p.group === g.id)
                    .map((p) => (
                      <div key={p.to}>
                        <dt>
                          <Link
                            to={{ pathname: p.to, search: global }}
                            className="inline-flex items-center gap-1.5 font-medium underline decoration-border-strong underline-offset-2"
                          >
                            <p.icon size={14} aria-hidden className="text-muted" />
                            {p.label}
                          </Link>
                        </dt>
                        <dd className="text-sm text-muted">{p.question}</dd>
                      </div>
                    ))}
                </dl>
              </div>
            ))}
          </div>
        </section>

        <section aria-labelledby="h-keys" className="mt-6">
          <h2 id="h-keys" className="mb-2 text-sm font-semibold">
            Keyboard shortcuts
          </h2>
          <div className="max-w-4xl">
            <ShortcutList />
          </div>
        </section>

        <section aria-labelledby="h-filter" className="mt-6">
          <h2 id="h-filter" className="mb-1 text-sm font-semibold">
            Filter language
          </h2>
          <p className="mb-2 max-w-3xl text-sm text-muted">
            Terms are separated by spaces and must all match. A comma means “or” within a term (
            <Mono>kind:plc,hmi</Mono>). <Mono>!</Mono> or <Mono>-</Mono> in front negates a term. A trailing{' '}
            <Mono>*</Mono> matches a prefix, a leading one a suffix; quote values with spaces. A word without
            a key searches names, vendor, model, OS and identifiers. Device keys select devices; flow keys
            select conversations (the map then shows the devices taking part). The map overview accepts zone
            and flow keys; a device key draws the matching devices instead.
          </p>
          <table className="w-full text-left text-sm" aria-label="Filter keys">
            <thead className="text-xs text-muted">
              <tr>
                <th scope="col" className="py-1 pr-2 font-medium">
                  Key
                </th>
                <th scope="col" className="py-1 pr-2 font-medium">
                  Selects
                </th>
                <th scope="col" className="py-1 pr-2 font-medium">
                  Meaning
                </th>
                <th scope="col" className="py-1 font-medium">
                  Example
                </th>
              </tr>
            </thead>
            <tbody className="[&>tr]:border-t [&>tr]:border-border">
              {FILTER_KEYS.map((k) => (
                <tr key={k.key}>
                  <td className="py-1.5 pr-2 align-top">
                    <Mono>{k.key}:</Mono>
                  </td>
                  <td className="py-1.5 pr-2 align-top text-muted">
                    {k.scope === 'device' ? 'devices' : 'conversations'}
                  </td>
                  <td className="py-1.5 pr-2 align-top">
                    {k.hint}
                    {k.minRole && (
                      <Badge tone={role === 'viewer' ? 'warn' : 'neutral'} className="ml-1.5">
                        {role === 'viewer' ? 'not available to viewers' : 'operators and admins'}
                      </Badge>
                    )}
                  </td>
                  <td className="py-1.5 align-top font-mono text-xs whitespace-nowrap">
                    <HighlightedQuery text={EXAMPLES[k.key] ?? `${k.key}:…`} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        <section aria-labelledby="h-conv" className="mt-6">
          <h2 id="h-conv" className="mb-2 text-sm font-semibold">
            How to read what is shown
          </h2>
          <dl className="grid gap-x-4 gap-y-2 sm:grid-cols-[12rem_1fr]">
            {CONVENTIONS.map(([mark, what]) => (
              <div key={mark} className="contents">
                <dt className="font-mono text-sm">{mark}</dt>
                <dd className="text-sm text-muted">{what}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-3 max-w-3xl text-sm text-muted">
            Colours always come with a second cue (shape, dash, letter or label). The map legend (Legend
            button on the map) lists edge classes, node shapes and zone frames.
          </p>
          <p className="mt-2 max-w-3xl text-sm text-muted">
            On a site with more than 16 zones, the map folds zones that belong together into one node: by name
            pattern (office-b001 … office-b049), else by Purdue level or zone kind. The Groups button on the
            map picks the grouping and opens or folds each group; Enter on a selected group, or a click on its
            header, opens it in place. Devices without a zone are under “No zone”, and <Mono>zone:none</Mono>{' '}
            selects them in any list.
          </p>
        </section>
      </div>
    </div>
  );
}
