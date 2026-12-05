import { useMemo, useState } from 'react';

import { DEVICE_PRESETS, deviceColumns } from '@/components/columns';
import type { Column, Sort } from '@/components/DataTable';
import { DataTable } from '@/components/DataTable';
import { Dialog } from '@/components/ui';
import type { DeviceSummary, Zone } from '@/gen/scanit/v1/query_pb';
import type { GNode } from '@/graph/model';
import { useUrlState } from '@/lib/url';

/** "Show as table" for a multi-selection on the map. */
export function SelectionTable({
  open,
  onOpenChange,
  nodes,
  zones,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  nodes: GNode[];
  zones: readonly Zone[];
}) {
  const { patch } = useUrlState();
  const [sort, setSort] = useState<Sort | null>({ id: 'last_seen', desc: true });
  const devices = useMemo(() => nodes.map((n) => n.device).filter((d): d is DeviceSummary => !!d), [nodes]);
  const columns = useMemo<Column<DeviceSummary>[]>(() => deviceColumns(zones), [zones]);
  const others = nodes.length - devices.length;
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Selected devices"
      description={
        others > 0
          ? `${others} external node${others > 1 ? 's' : ''} in the selection ${others > 1 ? 'are' : 'is'} not listed.`
          : undefined
      }
      wide
    >
      <div className="-mx-4 -my-3 flex h-[56vh] flex-col">
        <DataTable
          label="Selected devices"
          noun="device"
          rows={devices}
          columns={columns}
          rowKey={(d) => d.id}
          sort={sort}
          onSortChange={setSort}
          storageKey="selection"
          presets={DEVICE_PRESETS}
          exportName="selection"
          onRowClick={(d) => {
            onOpenChange(false);
            patch({ sel: `d:${d.id}` });
          }}
        />
      </div>
    </Dialog>
  );
}
