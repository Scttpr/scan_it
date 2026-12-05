/**
 * First-visit orientation: three short tips. It is not modal, never takes focus and
 * remembers its dismissal (storage key `shell.tourDone`).
 *
 * On the map it docks as a compact pill in the map toolbar (an element with id
 * `map-tips-slot`), so it never covers the graph; the tip's text opens below the pill on
 * demand. Elsewhere (no slot) it is a small card in the corner of the window.
 */
import { ChevronDown, ChevronRight, Command, Layers, MousePointerClick, X } from 'lucide-react';
import type { ReactNode } from 'react';
import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';

import { Button, Kbd } from '@/components/ui';
import { cn } from '@/lib/cn';
import { loadJson, saveJson } from '@/lib/storage';

const KEY = 'shell.tourDone';
/** Where the map page docks the tips (see MapPage). */
export const TIPS_SLOT_ID = 'map-tips-slot';

const STEPS: Array<{ icon: ReactNode; title: string; body: ReactNode }> = [
  {
    icon: <Layers size={16} />,
    title: 'Choose what the map shows',
    body: 'Switch the lens at the top of the map: physical cabling, flows inside the site, or what crosses its boundary.',
  },
  {
    icon: <MousePointerClick size={16} />,
    title: 'Right-click a node to isolate it',
    body: 'See only what it depends on or who can reach it. Esc brings the whole map back.',
  },
  {
    icon: <Command size={16} />,
    title: 'Go anywhere from one box',
    body: (
      <>
        Press <Kbd>Ctrl K</Kbd> and type a device, address or zone to jump to it on the map, or run any
        action. <Kbd>?</Kbd> lists every shortcut.
      </>
    ),
  },
];

export function tourDone(): boolean {
  return loadJson<boolean>(KEY, false);
}

/** The slot element, once the page that hosts it has rendered it. */
function useSlot(): HTMLElement | null {
  const [slot, setSlot] = useState<HTMLElement | null>(() =>
    typeof document === 'undefined' ? null : document.getElementById(TIPS_SLOT_ID),
  );
  useEffect(() => {
    if (typeof document === 'undefined' || typeof MutationObserver === 'undefined') return;
    const find = () => setSlot(document.getElementById(TIPS_SLOT_ID));
    find();
    const mo = new MutationObserver(find);
    mo.observe(document.body, { childList: true, subtree: true });
    return () => mo.disconnect();
  }, []);
  return slot;
}

export function Orientation({ onClose }: { onClose: () => void }) {
  const [step, setStep] = useState(0);
  const [open, setOpen] = useState(false);
  const slot = useSlot();
  const s = STEPS[step]!;
  const close = () => {
    saveJson(KEY, true);
    onClose();
  };
  const last = step === STEPS.length - 1;

  const dots = (
    <div className="flex gap-1" aria-hidden>
      {STEPS.map((_, i) => (
        <span
          key={i}
          className={cn('h-1.5 rounded-full', i === step ? 'w-4 bg-accent' : 'w-1.5 bg-border-strong')}
        />
      ))}
    </div>
  );
  const nav = (
    <>
      {step > 0 && (
        <Button size="sm" variant="ghost" onClick={() => setStep(step - 1)}>
          Back
        </Button>
      )}
      <Button
        size="sm"
        variant={last ? 'primary' : 'default'}
        onClick={last ? close : () => setStep(step + 1)}
      >
        {last ? 'Got it' : 'Next'}
      </Button>
    </>
  );
  const dismiss = (
    <button
      type="button"
      onClick={close}
      aria-label="Dismiss tips"
      className="rounded p-1 text-muted hover:bg-surface-3 hover:text-fg"
    >
      <X size={14} aria-hidden />
    </button>
  );

  if (slot)
    return createPortal(
      <section aria-label="Getting started" aria-live="polite" className="relative">
        <div className="flex h-7 items-center gap-0.5 rounded-full border border-border bg-surface pr-0.5 pl-1 text-xs shadow-sm">
          <button
            type="button"
            aria-expanded={open}
            onClick={() => setOpen((o) => !o)}
            className="flex min-w-0 items-center gap-1.5 rounded-full py-0.5 pr-1.5 pl-1 hover:bg-surface-3"
            title={open ? 'Hide the tip' : s.title}
          >
            <span aria-hidden className="flex text-accent">
              {s.icon}
            </span>
            <span className="font-medium">Tips</span>
            <span className="text-2xs font-semibold text-muted tabular-nums">
              {step + 1}/{STEPS.length}
            </span>
            <span className="sr-only">: {s.title}</span>
            <ChevronDown
              size={13}
              aria-hidden
              className={cn('shrink-0 text-muted transition-transform', open && 'rotate-180')}
            />
          </button>
          {!last && (
            <button
              type="button"
              onClick={() => setStep(step + 1)}
              aria-label="Next tip"
              title="Next tip"
              className="rounded-full p-1 text-muted hover:bg-surface-3 hover:text-fg"
            >
              <ChevronRight size={14} aria-hidden />
            </button>
          )}
          {dismiss}
        </div>
        {open && (
          <div className="absolute top-full right-0 z-40 mt-2 w-80 rounded-lg border border-border bg-surface p-3 shadow-pop animate-in">
            <h2 className="text-sm font-semibold">{s.title}</h2>
            <p className="mt-1 text-sm text-muted">{s.body}</p>
            <div className="mt-3 flex items-center gap-2">
              {dots}
              <div className="flex-1" />
              {nav}
            </div>
          </div>
        )}
      </section>,
      slot,
    );

  return (
    <section
      aria-label="Getting started"
      aria-live="polite"
      className="pointer-events-auto fixed right-4 bottom-4 z-40 w-80 rounded-lg border border-border bg-surface p-3 shadow-pop animate-in"
    >
      <div className="flex items-start gap-2.5">
        <span
          aria-hidden
          className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-accent-soft text-accent"
        >
          {s.icon}
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-2xs font-semibold tracking-wider text-muted uppercase">
            Tip {step + 1} of {STEPS.length}
          </p>
          <h2 className="text-sm font-semibold">{s.title}</h2>
          <p className="mt-1 text-sm text-muted">{s.body}</p>
        </div>
        <span className="-mt-1 -mr-1">{dismiss}</span>
      </div>
      <div className="mt-3 flex items-center gap-2">
        {dots}
        <div className="flex-1" />
        {nav}
      </div>
    </section>
  );
}
