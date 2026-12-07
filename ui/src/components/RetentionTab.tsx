import { Code } from '@connectrpc/connect';

import { isCode } from '@/api/queries';
import { useRetention } from '@/api/retention';
import { SimpleTable, Time } from '@/components/bits';
import { CopyButton, EmptyState, ErrorState, LoadingState, Mono } from '@/components/ui';
import { tsToMs } from '@/lib/format';

const days = (n: number) => (n === 1 ? '1 day' : `${n.toLocaleString()} days`);

/** Read-only view of the retention periods and of what the hourly retention task last removed. */
export function RetentionTab() {
  const classes = useRetention();
  const list = classes.data ?? [];
  return (
    <div>
      <div className="mb-3">
        <h2 className="text-base font-semibold">Data retention</h2>
        <p className="mt-0.5 max-w-3xl text-sm text-muted">
          What scanit keeps, for how long, and what the hourly retention task removed on its last run. An
          administrator changes a period on the server with{' '}
          <Mono>scanit-server admin retention set CLASS PERIOD</Mono> (days, or weeks such as 8w), within the
          allowed range; the change is recorded in the audit log. Each row has the command with its current
          period, ready to copy and edit.
        </p>
      </div>
      {classes.isLoading ? (
        <LoadingState label="Loading retention periods…" />
      ) : classes.isError ? (
        <ErrorState
          error={classes.error}
          title={
            isCode(classes.error, Code.PermissionDenied) ? 'Not allowed' : 'Could not load retention periods'
          }
          onRetry={() => void classes.refetch()}
        />
      ) : !list.length ? (
        <EmptyState title="No retention class" />
      ) : (
        <SimpleTable label="Retention periods" head={['Data', 'Kept', 'Allowed', 'Last run', 'Removed']}>
          {list.map((c) => {
            const outOfRange = c.days < c.minDays || c.days > c.maxDays;
            const command = `scanit-server admin retention set ${c.name} ${c.days}`;
            return (
              <tr key={c.name} aria-label={`Retention of ${c.name}`}>
                <td>
                  <Mono>{c.name}</Mono>
                  <div className="text-muted">{c.prunes}</div>
                  <div className="mt-1 flex flex-wrap items-center gap-1.5">
                    <code className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-2xs break-all">
                      {command}
                    </code>
                    <CopyButton value={command} label="Copy" srLabel={`the command for ${c.name}`} />
                  </div>
                </td>
                <td className="whitespace-nowrap">
                  {days(c.days)}
                  {outOfRange && <div className="text-warn">Outside the allowed range</div>}
                </td>
                <td className="whitespace-nowrap">
                  {c.minDays.toLocaleString()}–{days(c.maxDays)}
                </td>
                <td className="whitespace-nowrap">
                  {c.lastRun ? <Time ms={tsToMs(c.lastRun)} /> : <span className="text-muted">Not yet</span>}
                </td>
                <td className="whitespace-nowrap">
                  {c.lastRun ? (
                    <>
                      {c.lastRemoved.toLocaleString()} rows
                      {c.lastPartitions > 0n && (
                        <div className="text-muted">
                          {c.lastPartitions.toLocaleString()} monthly partition
                          {c.lastPartitions === 1n ? '' : 's'}
                        </div>
                      )}
                    </>
                  ) : (
                    <span className="text-muted">—</span>
                  )}
                </td>
              </tr>
            );
          })}
        </SimpleTable>
      )}
    </div>
  );
}
