/**
 * Scan and privacy policy of a zone (admin only). Active scanning is opt-in per subnet;
 * a passive-only zone shows the scan settings disabled, with the reason.
 */
import { create } from '@bufbuild/protobuf';

import { Field, Input, Select, Switch } from '@/components/ui';
import { ZoneKind } from '@/gen/scanit/v1/model_pb';
import type { Zone, ZonePolicy } from '@/gen/scanit/v1/query_pb';
import { ZonePolicySchema } from '@/gen/scanit/v1/query_pb';

export interface PolicyDraft {
  allowed: string;
  denied: string;
  rate: string;
  timing: number;
  serviceDetection: boolean;
  osDetection: boolean;
  processArgs: boolean;
  usernames: boolean;
  snmpContact: boolean;
  domains: boolean;
  accessAccounts: boolean;
}

export function policyToDraft(p: ZonePolicy | undefined): PolicyDraft {
  return {
    allowed: p?.allowedCidrs.join('\n') ?? '',
    denied: p?.deniedCidrs.join('\n') ?? '',
    rate: p?.maxPacketsPerSecond ? String(p.maxPacketsPerSecond) : '',
    timing: p?.maxNmapTiming ?? 0,
    serviceDetection: p?.allowServiceDetection ?? false,
    osDetection: p?.allowOsDetection ?? false,
    processArgs: p?.collectProcessArgs ?? false,
    usernames: p?.collectUsernames ?? false,
    snmpContact: p?.collectSnmpContact ?? false,
    domains: p?.collectDomains ?? false,
    accessAccounts: p?.collectAccessAccounts ?? false,
  };
}

export const splitCidrs = (text: string): string[] =>
  text
    .split(/[\s,]+/)
    .map((c) => c.trim())
    .filter(Boolean);

const CIDR = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]+)(\/\d{1,3})?$/i;

/** First problem in the draft, or undefined. The server validates again. */
export function policyProblem(d: PolicyDraft): string | undefined {
  const bad = [...splitCidrs(d.allowed), ...splitCidrs(d.denied)].find((c) => !CIDR.test(c));
  if (bad) return `"${bad}" is not an address or CIDR`;
  if (d.rate !== '' && (!/^\d+$/.test(d.rate) || Number(d.rate) > 100_000))
    return 'Rate must be a whole number of packets per second (at most 100000)';
  return undefined;
}

/** Passive-only zones never keep opted-in subnets: the two would contradict each other. */
export function draftToPolicy(d: PolicyDraft, passiveOnly: boolean): ZonePolicy {
  return create(ZonePolicySchema, {
    allowedCidrs: passiveOnly ? [] : splitCidrs(d.allowed),
    deniedCidrs: splitCidrs(d.denied),
    maxPacketsPerSecond: Number(d.rate) || 0,
    maxNmapTiming: d.timing,
    // Intrusive probes are never left allowed on a passive-only zone.
    allowServiceDetection: !passiveOnly && d.serviceDetection,
    allowOsDetection: !passiveOnly && d.osDetection,
    collectProcessArgs: d.processArgs,
    collectUsernames: d.usernames,
    collectSnmpContact: d.snmpContact,
    collectDomains: d.domains,
    collectAccessAccounts: d.accessAccounts,
  });
}

/**
 * How risky the scan policy of a zone is, in the shared colour semantics:
 * green = passive-only (nothing is ever sent), grey = listening only because no subnet is
 * opted in, amber = active scanning allowed in an OT zone (a stray probe can disturb a
 * controller). Active scanning in IT, DMZ or guest zones is ordinary practice: grey.
 */
export interface ScanPosture {
  tone: 'ok' | 'warn' | 'neutral';
  label: string;
  hint: string;
}

export function scanPosture(zone: Pick<Zone, 'kind' | 'passiveOnly' | 'policy'>): ScanPosture {
  if (zone.passiveOnly)
    return {
      tone: 'ok',
      label: 'passive-only',
      hint: 'No active job can ever target this zone: devices are discovered only by listening.',
    };
  const cidrs = zone.policy?.allowedCidrs ?? [];
  if (!cidrs.length)
    return {
      tone: 'neutral',
      label: 'not opted in',
      hint: 'No subnet is opted in: every active job against this zone is refused.',
    };
  const probes = [
    zone.policy?.allowServiceDetection && 'version probes',
    zone.policy?.allowOsDetection && 'OS fingerprinting',
  ].filter(Boolean);
  const ot = zone.kind === ZoneKind.OT;
  return {
    tone: ot ? 'warn' : 'neutral',
    label: `opted in: ${cidrs.join(', ')}`,
    hint: `${ot ? 'Active scanning is allowed in an OT zone: fragile controllers may not tolerate probes. ' : ''}Active jobs may target ${cidrs.join(', ')}${probes.length ? `, with ${probes.join(' and ')}` : ''}.`,
  };
}

const AREA =
  'w-full rounded-md border border-border-strong bg-surface px-2.5 py-1.5 font-mono text-xs disabled:opacity-50';

export function ZonePolicyFields({
  value,
  onChange,
  passiveOnly,
  ot = false,
}: {
  value: PolicyDraft;
  onChange: (v: PolicyDraft) => void;
  passiveOnly: boolean;
  /** OT zone: opting subnets in is the riskier state and is shown in amber. */
  ot?: boolean;
}) {
  const set = <K extends keyof PolicyDraft>(k: K, v: PolicyDraft[K]) => onChange({ ...value, [k]: v });
  const nothingAllowed = !passiveOnly && splitCidrs(value.allowed).length === 0;
  // Shared semantics: green = passive-only (safe), grey = nothing opted in, amber = active
  // scanning allowed where it can disturb industrial devices.
  const noteTone = passiveOnly
    ? 'bg-ok-soft text-ok'
    : nothingAllowed
      ? 'bg-surface-2 text-muted'
      : ot
        ? 'bg-warn-soft text-warn'
        : 'bg-surface-2 text-fg';
  const probeHint = (on: boolean) =>
    on && !passiveOnly ? 'mt-1 ml-11 text-xs text-warn' : 'mt-1 ml-11 text-xs text-muted';
  return (
    <div className="flex flex-col gap-3">
      <fieldset
        className="flex flex-col gap-3 rounded-md border border-border p-3"
        disabled={passiveOnly}
        aria-describedby="scan-policy-note"
      >
        <legend className="px-1 text-xs font-semibold">Active scanning</legend>
        <p id="scan-policy-note" className={`rounded px-2 py-1 text-xs ${noteTone}`}>
          {passiveOnly
            ? 'Disabled: this zone is passive-only, so no active job can ever target it. Turn passive-only off above to edit these settings.'
            : nothingAllowed
              ? 'No subnet is opted in: every active job against this zone is refused. Add the subnets that may be scanned.'
              : `Only the subnets listed here may be the target of an nmap scan or SNMP walk. Everything else is refused.${ot ? ' This is an OT zone: probes can disturb controllers.' : ''}`}
        </p>
        <Field label="Subnets opted in to active scanning" hint="One per line. Empty = no active job at all.">
          {(id, d) => (
            <textarea
              id={id}
              aria-describedby={d}
              rows={2}
              spellCheck={false}
              className={AREA}
              value={passiveOnly ? '' : value.allowed}
              onChange={(e) => set('allowed', e.target.value)}
              placeholder="10.20.0.0/24"
            />
          )}
        </Field>
        <Field
          label="Subnets never scanned"
          hint="One per line. Always wins over the opted-in list (fragile equipment, safety systems)."
        >
          {(id, d) => (
            <textarea
              id={id}
              aria-describedby={d}
              rows={2}
              spellCheck={false}
              className={AREA}
              value={value.denied}
              onChange={(e) => set('denied', e.target.value)}
              placeholder="10.20.0.128/28"
            />
          )}
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Maximum rate (packets per second)" hint="Empty = the collector's default.">
            {(id, d) => (
              <Input
                id={id}
                aria-describedby={d}
                inputMode="numeric"
                value={value.rate}
                onChange={(e) => set('rate', e.target.value)}
                placeholder="200"
              />
            )}
          </Field>
          <Field label="Maximum nmap timing" hint="Jobs asking for a faster template are capped.">
            {(id, d) => (
              <Select
                id={id}
                aria-describedby={d}
                value={value.timing}
                onChange={(e) => set('timing', Number(e.target.value))}
              >
                <option value={0}>Default (T3)</option>
                {[1, 2, 3, 4, 5].map((t) => (
                  <option key={t} value={t}>
                    T{t}
                    {t === 2 ? ' (polite)' : t === 3 ? ' (normal)' : t === 5 ? ' (aggressive)' : ''}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        </div>
        <div>
          <Switch
            checked={!passiveOnly && value.serviceDetection}
            disabled={passiveOnly}
            onCheckedChange={(v) => set('serviceDetection', v)}
            label="Allow service version probing (-sV)"
          />
          <p className={probeHint(value.serviceDetection)}>
            Warning: version probes send unusual packets to every open port; fragile industrial devices may
            not tolerate them.
          </p>
        </div>
        <div>
          <Switch
            checked={!passiveOnly && value.osDetection}
            disabled={passiveOnly}
            onCheckedChange={(v) => set('osDetection', v)}
            label="Allow OS fingerprinting (-O)"
          />
          <p className={probeHint(value.osDetection)}>
            Warning: OS fingerprinting sends malformed and unusual packets; fragile industrial devices may not
            tolerate them.
          </p>
        </div>
      </fieldset>
      <fieldset className="flex flex-col gap-2.5 rounded-md border border-border p-3">
        <legend className="px-1 text-xs font-semibold">Privacy (all off by default)</legend>
        <div>
          <Switch
            checked={value.processArgs}
            onCheckedChange={(v) => set('processArgs', v)}
            label="Collect process command lines"
          />
          <p className="mt-1 ml-11 text-xs text-muted">
            On: host agents send the full command line of each process, which can contain passwords, file
            names and URLs.
          </p>
        </div>
        <div>
          <Switch
            checked={value.usernames}
            onCheckedChange={(v) => set('usernames', v)}
            label="Collect account names"
          />
          <p className="mt-1 ml-11 text-xs text-muted">
            On: host agents send the name of the account each process runs as, which identifies people.
          </p>
        </div>
        <div>
          <Switch
            checked={value.snmpContact}
            onCheckedChange={(v) => set('snmpContact', v)}
            label="Collect SNMP contact and location"
          />
          <p className="mt-1 ml-11 text-xs text-muted">
            On: the sysContact and sysLocation fields of network equipment are stored; they often hold a
            person's name, e-mail or phone number.
          </p>
        </div>
        <div>
          <Switch
            checked={value.domains}
            onCheckedChange={(v) => set('domains', v)}
            label="Collect visited domains"
          />
          <p className="mt-1 ml-11 text-xs text-muted">
            On: the names devices look up or connect to (DNS queries, TLS server names) are stored with their
            conversations. They show which sites and services people use. Off: conversations keep the address,
            organisation and country only. The collector must also allow it in its local policy.
          </p>
        </div>
        <div>
          <Switch
            checked={value.accessAccounts}
            onCheckedChange={(v) => set('accessAccounts', v)}
            label="Collect remote-access accounts"
          />
          <p className="mt-1 ml-11 text-xs text-muted">
            On: the account or vendor login named in VPN, firewall and remote-access logs is stored with each
            third-party session, so Remote access can say who connected. Accounts often name a person; they
            are shown to operators and admins only. Off: sessions keep the tool and the path, not the account.
          </p>
        </div>
      </fieldset>
    </div>
  );
}
