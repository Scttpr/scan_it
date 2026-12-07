import { ChevronDown, ChevronRight, Layers } from 'lucide-react';
import { useId } from 'react';

import { Button, Popover, PopoverContent, PopoverTrigger, Select, Switch } from '@/components/ui';
import type { GroupBy, GroupDim } from '@/graph/zoneGroups';
import { AUTO_GROUP_MIN_ZONES, GROUP_BY } from '@/graph/zoneGroups';
import { plural } from '@/graph/nodeStyle';

export interface GroupRow {
  key: string;
  label: string;
  title: string;
  zones: number;
  devices: number;
  open: boolean;
}

export interface GroupControlProps {
  /** What the URL asks for (`grp=`, absent = auto). */
  groupBy: GroupBy;
  /** The dimension applied (auto resolves to one of the others). */
  dim: GroupDim;
  /** What "Automatic" picks for this site, whatever is applied now. */
  autoDim: GroupDim;
  /** How many groups each dimension makes on this site, shown with the choices. */
  groupCounts?: Partial<Record<GroupDim, number>>;
  /** Zones with devices in the view. */
  zoneCount: number;
  groups: readonly GroupRow[];
  onGroupBy: (by: GroupBy) => void;
  onToggle: (key: string) => void;
  onExpandAll: () => void;
  onCollapseAll: () => void;
  /** Same-kind end devices of a large open zone shown as one node (clusters). */
  clustering: boolean;
  onClustering: (on: boolean) => void;
  /** Devices without a zone: the "No zone" node, opened and closed from here too. */
  unzoned?: { count: number; open: boolean; onToggle: () => void };
}

const DIM_LABEL: Record<GroupDim, string> = {
  none: 'none',
  prefix: 'name pattern',
  purdue: 'Purdue level',
  kind: 'zone kind',
};

/**
 * "Groups" on the map toolbar: how zones are grouped, every group with its open / folded
 * state, expand and collapse all, and device clustering. A popover, so it fits a phone; the
 * list is the keyboard and screen-reader way to every group the canvas draws.
 */
export function GroupControl(p: GroupControlProps) {
  const selectId = useId();
  const listId = useId();
  const open = p.groups.filter((g) => g.open).length;
  const folded = p.groups.length - open;
  const units = p.zoneCount - p.groups.reduce((a, g) => a + (g.open ? 0 : g.zones - 1), 0);
  const summary =
    p.dim === 'none'
      ? `${plural(p.zoneCount, 'zone')}, not grouped`
      : `${plural(p.zoneCount, 'zone')} in ${plural(p.groups.length, 'group')} by ${DIM_LABEL[p.dim]} · ${units} on the map`;
  const state = !p.groups.length ? '' : folded ? `${folded} folded` : 'all open';
  const choice = (g: (typeof GROUP_BY)[number]) => {
    const n = p.groupCounts?.[g.key === 'auto' ? p.autoDim : g.key];
    const count = g.key !== 'none' && n !== undefined ? ` · ${plural(n, 'group')}` : '';
    return g.key === 'auto'
      ? `Automatic (${p.autoDim === 'none' ? 'no grouping' : DIM_LABEL[p.autoDim]}${p.autoDim === 'none' ? '' : count})`
      : `${g.label}${count}`;
  };
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant="ghost"
          title={`Zone groups: ${summary}`}
          aria-label={`Zone groups${state ? `, ${state}` : ''}`}
        >
          <Layers size={14} aria-hidden />
          {/* Icon only on narrow screens (the name above says it all); the words from xl. */}
          <span className="hidden xl:inline">
            Groups{state && <span className="text-muted"> · {state}</span>}
          </span>
        </Button>
      </PopoverTrigger>
      <PopoverContent
        align="end"
        aria-label="Zone groups"
        className="flex max-h-[min(34rem,80vh)] w-[22rem] max-w-[calc(100vw-2rem)] flex-col gap-3"
      >
        <div className="flex flex-col gap-1">
          <label htmlFor={selectId} className="text-xs font-medium">
            Group zones by
          </label>
          <Select id={selectId} value={p.groupBy} onChange={(e) => p.onGroupBy(e.target.value as GroupBy)}>
            {GROUP_BY.map((g) => (
              <option key={g.key} value={g.key}>
                {choice(g)}
              </option>
            ))}
          </Select>
          <p className="text-xs text-muted" aria-live="polite">
            {summary}.
            {p.groupBy === 'auto' &&
              (p.dim === 'none'
                ? ` Zones are grouped automatically above ${AUTO_GROUP_MIN_ZONES}.`
                : ' Chosen automatically for a site this size.')}
          </p>
        </div>

        {p.groups.length > 0 && (
          <div className="flex min-h-0 flex-col gap-1.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <h2 id={listId} className="mr-auto text-xs font-medium">
                Groups
              </h2>
              <Button size="sm" onClick={p.onExpandAll} disabled={open === p.groups.length}>
                Expand all
              </Button>
              <Button size="sm" onClick={p.onCollapseAll} disabled={open === 0}>
                Collapse all
              </Button>
            </div>
            <ul aria-labelledby={listId} className="-mx-1 min-h-0 overflow-auto">
              {p.groups.map((g) => (
                <li key={g.key}>
                  <button
                    type="button"
                    aria-expanded={g.open}
                    onClick={() => p.onToggle(g.key)}
                    title={g.title}
                    className="flex w-full items-center gap-2 rounded-md px-1 py-1 text-left hover:bg-surface-2"
                  >
                    {g.open ? (
                      <ChevronDown size={14} aria-hidden className="shrink-0" />
                    ) : (
                      <ChevronRight size={14} aria-hidden className="shrink-0" />
                    )}
                    <span className="min-w-0 flex-1 truncate font-medium">{g.label}</span>
                    <span className="shrink-0 text-xs text-muted tabular-nums">
                      {plural(g.zones, 'zone')} · {plural(g.devices, 'device')}
                    </span>
                    <span className="sr-only">, {g.open ? 'shown as zones' : 'folded into one node'}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}

        {p.unzoned && p.unzoned.count > 0 && (
          <div className="flex items-center gap-2 border-t border-border pt-2">
            <span className="min-w-0 flex-1 text-xs">
              <b className="font-medium">No zone</b>{' '}
              <span className="text-muted">
                {plural(p.unzoned.count, 'device')} unplaced or pending review
              </span>
            </span>
            <Button size="sm" aria-expanded={p.unzoned.open} onClick={p.unzoned.onToggle}>
              {p.unzoned.open ? 'Fold' : 'Show devices'}
            </Button>
          </div>
        )}

        <div className="border-t border-border pt-2">
          <Switch
            checked={p.clustering}
            onCheckedChange={p.onClustering}
            label="Group devices by kind in large zones"
          />
          <p className="mt-1 text-xs text-muted">
            In an open zone, many end devices of one kind (workstations, servers…) are one node until opened.
          </p>
        </div>
      </PopoverContent>
    </Popover>
  );
}
