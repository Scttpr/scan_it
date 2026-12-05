import { Fragment } from 'react';

import { Dialog, Kbd } from '@/components/ui';

import { SHORTCUT_ROWS } from './shortcuts';

/** The list of shortcuts, grouped by section; also used on the help page. */
export function ShortcutList({ columns = 2 }: { columns?: 1 | 2 }) {
  const sections = [...new Set(SHORTCUT_ROWS.map((r) => r.section))];
  return (
    <div className={columns === 2 ? 'grid gap-x-8 gap-y-4 sm:grid-cols-2' : 'flex flex-col gap-4'}>
      {sections.map((s) => (
        <section key={s} aria-label={s}>
          <h3 className="mb-1.5 text-2xs font-semibold tracking-wider text-muted uppercase">{s}</h3>
          <dl className="flex flex-col">
            {SHORTCUT_ROWS.filter((r) => r.section === s).map((r) => (
              <div
                key={r.label}
                className="flex items-center gap-3 border-b border-border py-1.5 text-sm last:border-b-0"
              >
                <dt className="min-w-0 flex-1">{r.label}</dt>
                <dd className="flex shrink-0 items-center gap-1">
                  {r.keys.map((k, i) => (
                    <Fragment key={k}>
                      {i > 0 && r.keys[0] === 'g' && <span className="text-2xs text-muted">then</span>}
                      <Kbd>{k}</Kbd>
                    </Fragment>
                  ))}
                </dd>
              </div>
            ))}
          </dl>
        </section>
      ))}
    </div>
  );
}

export function ShortcutsDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Keyboard shortcuts"
      description="Single-key shortcuts are ignored while you type in a field."
      wide
    >
      <ShortcutList />
    </Dialog>
  );
}
