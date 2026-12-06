import { CalendarClock, ChevronDown } from 'lucide-react';
import { useState } from 'react';

import { Button, Field, InlineError, Input, Popover, PopoverContent, PopoverTrigger } from '@/components/ui';
import { formatDateTime } from '@/lib/format';
import type { WindowPreset } from '@/lib/time';
import { encodeWindow, PRESETS, toLocalInput, windowLabel } from '@/lib/time';
import { useTimeWindow, useUrlState } from '@/lib/url';

export function TimeWindowPicker() {
  const win = useTimeWindow();
  const { patch } = useUrlState();
  const [open, setOpen] = useState(false);
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [error, setError] = useState('');

  const apply = () => {
    const f = new Date(from).getTime();
    const t = new Date(to).getTime();
    if (!Number.isFinite(f) || !Number.isFinite(t)) return setError('Enter both dates.');
    if (f >= t) return setError('"From" must be before "To".');
    patch({ win: encodeWindow({ from: f, to: t }) });
    setOpen(false);
  };

  return (
    <Popover
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (o) {
          setFrom(toLocalInput(win.from));
          setTo(toLocalInput(win.to));
          setError('');
        }
      }}
    >
      <PopoverTrigger asChild>
        <Button aria-label={`Time window: ${windowLabel(win)}`}>
          <CalendarClock size={14} aria-hidden />
          <span className="hidden sm:inline">
            {win.preset === 'custom'
              ? `${formatDateTime(win.from)} → ${formatDateTime(win.to)}`
              : windowLabel(win)}
          </span>
          <ChevronDown size={14} className="text-muted" aria-hidden />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-72">
        <div role="radiogroup" aria-label="Time window presets" className="flex flex-col gap-1">
          {(Object.keys(PRESETS) as WindowPreset[]).map((p) => (
            <Button
              key={p}
              role="radio"
              aria-checked={win.preset === p}
              variant="ghost"
              className={win.preset === p ? 'justify-start bg-accent-soft' : 'justify-start'}
              onClick={() => {
                patch({ win: p === '24h' ? null : p });
                setOpen(false);
              }}
            >
              {PRESETS[p].label}
            </Button>
          ))}
        </div>
        <form
          className="mt-3 flex flex-col gap-2 border-t border-border pt-3"
          onSubmit={(e) => {
            e.preventDefault();
            apply();
          }}
        >
          <p className="text-xs font-semibold text-muted uppercase">Custom range</p>
          <Field label="From">
            {(id) => (
              <Input id={id} type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} />
            )}
          </Field>
          <Field label="To">
            {(id) => (
              <Input id={id} type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} />
            )}
          </Field>
          {error && <InlineError message={error} />}
          <Button type="submit" variant="primary">
            Apply range
          </Button>
        </form>
      </PopoverContent>
    </Popover>
  );
}
