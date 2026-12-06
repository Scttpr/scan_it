/**
 * Quick filters of the Changes page, drawn like the facet row of Devices and Flows: an
 * "Unseen only" toggle, then severity (a minimum), kind (any of) and zone, then the active
 * terms as removable chips. Everything is written to the URL (`q`, `unseen`).
 */
import { ChevronDown, Sparkles, X } from 'lucide-react';

import { Menu, MenuCheckboxItem, MenuContent, MenuLabel, MenuTrigger } from '@/components/ui';
import type { Zone } from '@/gen/scanit/v1/query_pb';
import { cn } from '@/lib/cn';
import { formatAtLeast } from '@/lib/format';

import type { ChangeFilter, SeverityKey } from './feed';
import { isFiltered, KIND_CHOICES, toggleKind } from './feed';
import { SeverityIcon, SEVERITY_TEXT } from './SeverityMark';

const CHIP =
  'inline-flex h-7 items-center gap-1 rounded-full border px-2.5 text-xs font-medium whitespace-nowrap transition-colors';
const ON = 'border-accent bg-accent-soft text-fg';
const OFF = 'border-border-strong bg-surface text-fg hover:bg-surface-2';

const SEVERITY_CHOICES: ReadonlyArray<{ value: SeverityKey | null; label: string }> = [
  { value: null, label: 'Every severity' },
  { value: 'notice', label: 'Notice and above' },
  { value: 'warning', label: 'Warning and above' },
  { value: 'critical', label: 'Critical only' },
];

export interface FacetCounts {
  kinds: ReadonlyMap<string, number>;
  zones: ReadonlyMap<string, number>;
}

export function ChangeFilters({
  filter,
  onChange,
  unseenOnly,
  onUnseenOnly,
  onClear,
  unseenCount,
  unseenCapped,
  zones,
  counts,
  note,
}: {
  filter: ChangeFilter;
  onChange: (f: ChangeFilter) => void;
  unseenOnly: boolean;
  onUnseenOnly: (on: boolean) => void;
  /** Drops every filter and the unseen toggle in one URL change. */
  onClear: () => void;
  unseenCount?: number;
  /** The server stopped counting at its cap. */
  unseenCapped?: boolean;
  zones: readonly Zone[];
  counts: FacetCounts;
  /** Where facet counts come from. */
  note?: string;
}) {
  const sev = SEVERITY_CHOICES.find((s) => s.value === filter.severity) ?? SEVERITY_CHOICES[0]!;
  const zone = filter.zone
    ? zones.find((z) => z.id === filter.zone || z.name.toLowerCase() === filter.zone!.toLowerCase())
    : undefined;
  const kindLabels = filter.kinds.map((k) => KIND_CHOICES.find((c) => c.value === k)?.label ?? k);
  return (
    <div className="border-b border-border bg-surface px-3 py-2">
      <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Quick filters">
        <button
          type="button"
          aria-pressed={unseenOnly}
          onClick={() => onUnseenOnly(!unseenOnly)}
          className={cn(CHIP, unseenOnly ? ON : OFF)}
          title="Only what is new to you since you last marked the feed as seen"
        >
          <Sparkles size={12} className="text-accent" aria-hidden />
          Unseen only
          {unseenCount !== undefined && unseenCount > 0 && (
            <span className="text-muted tabular-nums">{formatAtLeast(unseenCount, unseenCapped)}</span>
          )}
        </button>

        <Menu>
          <MenuTrigger asChild>
            <button type="button" className={cn(CHIP, filter.severity ? ON : OFF)}>
              {filter.severity ? (
                <>
                  <span className={SEVERITY_TEXT[filter.severity]}>
                    <SeverityIcon severity={filter.severity} size={12} />
                  </span>
                  {sev.label}
                </>
              ) : (
                'Severity'
              )}
              <ChevronDown size={13} className="text-muted" aria-hidden />
            </button>
          </MenuTrigger>
          <MenuContent className="w-56">
            <MenuLabel>Minimum severity</MenuLabel>
            {SEVERITY_CHOICES.map((s) => (
              <MenuCheckboxItem
                key={s.label}
                checked={filter.severity === s.value}
                onCheckedChange={() => onChange({ ...filter, severity: s.value })}
              >
                {s.value ? (
                  <span className={SEVERITY_TEXT[s.value]}>
                    <SeverityIcon severity={s.value} size={13} />
                  </span>
                ) : (
                  <span className="w-[13px]" />
                )}
                {s.label}
              </MenuCheckboxItem>
            ))}
          </MenuContent>
        </Menu>

        <Menu>
          <MenuTrigger asChild>
            <button type="button" className={cn(CHIP, filter.kinds.length ? ON : OFF)}>
              {filter.kinds.length === 1 ? (
                <span className="flex min-w-0 items-baseline">
                  What:<span className="ml-1 max-w-36 truncate font-normal">{kindLabels[0]}</span>
                </span>
              ) : (
                'What'
              )}
              {filter.kinds.length > 1 && (
                <span className="rounded-full bg-accent px-1.5 text-2xs text-accent-fg tabular-nums">
                  {filter.kinds.length}
                </span>
              )}
              <ChevronDown size={13} className="text-muted" aria-hidden />
            </button>
          </MenuTrigger>
          <MenuContent className="w-72">
            <MenuLabel>What changed</MenuLabel>
            {KIND_CHOICES.map((k) => (
              <MenuCheckboxItem
                key={k.value}
                checked={filter.kinds.includes(k.value)}
                onCheckedChange={() => onChange(toggleKind(filter, k.value))}
                onSelect={(e) => e.preventDefault()}
                title={k.hint}
              >
                <span className="min-w-0 flex-1 truncate">{k.label}</span>
                {counts.kinds.has(k.value) && (
                  <span className="text-xs text-muted tabular-nums">{counts.kinds.get(k.value)}</span>
                )}
              </MenuCheckboxItem>
            ))}
            <p className="mt-1 border-t border-border px-2 pt-1.5 pb-1 text-2xs text-muted">
              Several = any of them.{note ? ` ${note}.` : ''}
            </p>
          </MenuContent>
        </Menu>

        <Menu>
          <MenuTrigger asChild>
            <button type="button" className={cn(CHIP, filter.zone ? ON : OFF)}>
              {filter.zone ? (
                <span className="flex min-w-0 items-baseline">
                  Zone:<span className="ml-1 max-w-36 truncate font-normal">{zone?.name ?? filter.zone}</span>
                </span>
              ) : (
                'Zone'
              )}
              <ChevronDown size={13} className="text-muted" aria-hidden />
            </button>
          </MenuTrigger>
          <MenuContent className="max-h-[min(24rem,70vh)] w-64 overflow-auto">
            <MenuLabel>Zone of the subject</MenuLabel>
            <MenuCheckboxItem
              checked={!filter.zone}
              onCheckedChange={() => onChange({ ...filter, zone: null })}
            >
              Every zone
            </MenuCheckboxItem>
            {zones.map((z) => (
              <MenuCheckboxItem
                key={z.id}
                checked={zone?.id === z.id}
                onCheckedChange={() => onChange({ ...filter, zone: zone?.id === z.id ? null : z.name })}
              >
                <span className="min-w-0 flex-1 truncate">{z.name}</span>
                {counts.zones.has(z.id) && (
                  <span className="text-xs text-muted tabular-nums">{counts.zones.get(z.id)}</span>
                )}
              </MenuCheckboxItem>
            ))}
          </MenuContent>
        </Menu>

        {filter.device && (
          <span className="inline-flex h-7 items-center gap-1 rounded-full border border-accent/40 bg-accent-soft pr-1 pl-2.5 text-xs">
            One device
            <button
              type="button"
              aria-label="Remove the device filter"
              className="rounded-full p-0.5 text-muted hover:bg-surface hover:text-fg"
              onClick={() => onChange({ ...filter, device: null })}
            >
              <X size={12} aria-hidden />
            </button>
          </span>
        )}
        {(isFiltered(filter) || unseenOnly) && (
          <button
            type="button"
            className="ml-1 text-xs font-medium text-accent hover:underline"
            onClick={onClear}
          >
            Clear filters
          </button>
        )}
      </div>
    </div>
  );
}
