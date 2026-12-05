/** Identifiers of a device, with Split: move some of them to a new device (operator and admin). */
import { create } from '@bufbuild/protobuf';
import { useState } from 'react';

import { identifierKindLabel, identifierStrength } from '@/api/labels';
import { useIdentityMutations, useMe } from '@/api/queries';
import { SimpleTable, Time } from '@/components/bits';
import {
  Badge,
  Button,
  Dialog,
  EmptyState,
  errorMessage,
  Field,
  InlineError,
  Input,
  Mono,
  Spinner,
} from '@/components/ui';
import { IdentifierSchema } from '@/gen/scanit/v1/model_pb';
import type { Device } from '@/gen/scanit/v1/query_pb';
import { tsToMs } from '@/lib/format';

export function IdentifiersTab({
  device,
  onOpenDevice,
}: {
  device: Device;
  onOpenDevice: (id: string) => void;
}) {
  const me = useMe();
  const canSplit = me.data?.role === 'operator' || me.data?.role === 'admin';
  const { split } = useIdentityMutations();
  const [picked, setPicked] = useState<ReadonlySet<number>>(new Set());
  const [confirm, setConfirm] = useState(false);
  const [reason, setReason] = useState('');
  const ids = device.identifiers;
  const chosen = ids.filter((_, k) => picked.has(k));
  const tooMany = chosen.length >= ids.length;
  if (ids.length === 0) return <EmptyState title="No identifiers" />;
  const name = device.summary?.displayName || device.summary?.id || 'this device';
  return (
    <div>
      <SimpleTable
        label="Identifiers"
        head={[
          ...(canSplit
            ? [
                <span key="s" className="sr-only">
                  Select
                </span>,
              ]
            : []),
          'Kind',
          'Value',
          'Strength',
          'First seen',
          'Last seen',
        ]}
      >
        {ids.map((i, k) => (
          <tr key={k}>
            {canSplit && (
              <td>
                <input
                  type="checkbox"
                  aria-label={`Select ${identifierKindLabel(i.kind)} ${i.value}`}
                  checked={picked.has(k)}
                  onChange={(e) => {
                    const next = new Set(picked);
                    if (e.target.checked) next.add(k);
                    else next.delete(k);
                    setPicked(next);
                  }}
                  className="accent-[var(--accent)]"
                />
              </td>
            )}
            <td>{identifierKindLabel(i.kind)}</td>
            <td>
              <Mono className="break-all">{i.value}</Mono>
            </td>
            <td>
              <Badge
                tone={
                  identifierStrength(i.kind) === 'strong'
                    ? 'ok'
                    : identifierStrength(i.kind) === 'good'
                      ? 'accent'
                      : 'neutral'
                }
              >
                {identifierStrength(i.kind)}
              </Badge>
              {i.zoneId && <span className="ml-1 text-muted">zone-scoped</span>}
            </td>
            <td>
              <Time ms={tsToMs(i.firstSeen)} />
            </td>
            <td>
              <Time ms={tsToMs(i.lastSeen)} />
            </td>
          </tr>
        ))}
      </SimpleTable>
      {canSplit && (
        <div className="mt-3 rounded-md border border-border bg-surface-2 p-3">
          <p className="text-sm font-medium">Split</p>
          <p className="mt-0.5 text-xs text-muted">
            If two machines were merged into this record by mistake, select the identifiers that belong to the
            other machine and move them to a new device. At least one identifier must stay here.
          </p>
          <div className="mt-2 flex items-center gap-2">
            <Button
              size="sm"
              disabled={chosen.length === 0 || tooMany}
              onClick={() => {
                split.reset();
                setReason('');
                setConfirm(true);
              }}
            >
              Split {chosen.length || ''} selected into a new device…
            </Button>
            {tooMany && (
              <span className="text-xs text-warn">Leave at least one identifier on this device.</span>
            )}
          </div>
        </div>
      )}
      <Dialog
        open={confirm}
        onOpenChange={setConfirm}
        title={`Split ${chosen.length} identifier${chosen.length === 1 ? '' : 's'} off ${name}?`}
        description="A new device is created with these identifiers. Observations made under them are re-attributed to it. The split is recorded and can be undone by merging the two devices again."
        footer={
          <>
            <Button onClick={() => setConfirm(false)}>Cancel</Button>
            <Button
              variant="danger"
              disabled={split.isPending}
              onClick={() =>
                device.summary &&
                split.mutate(
                  {
                    deviceId: device.summary.id,
                    identifiers: chosen.map((i) =>
                      create(IdentifierSchema, { kind: i.kind, value: i.value }),
                    ),
                    reason: reason.trim(),
                  },
                  {
                    onSuccess: (res) => {
                      setConfirm(false);
                      setPicked(new Set());
                      if (res.created?.summary) onOpenDevice(res.created.summary.id);
                    },
                  },
                )
              }
            >
              {split.isPending && <Spinner />} Split into a new device
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-3">
          <ul className="flex flex-wrap gap-1">
            {chosen.map((i, k) => (
              <li key={k}>
                <Badge>
                  {identifierKindLabel(i.kind)} <Mono>{i.value}</Mono>
                </Badge>
              </li>
            ))}
          </ul>
          <Field label="Reason (kept in the audit log)">
            {(id) => (
              <Input id={id} value={reason} maxLength={200} onChange={(e) => setReason(e.target.value)} />
            )}
          </Field>
          {split.isError && <InlineError message={errorMessage(split.error)} />}
        </div>
      </Dialog>
    </div>
  );
}
