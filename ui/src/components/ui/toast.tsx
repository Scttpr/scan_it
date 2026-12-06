/**
 * Short confirmations after an action ("Merge undone"), announced politely to screen readers.
 * `toast()` can be called from anywhere; `<Toaster />` is mounted once by the app.
 */
import { Check, X } from 'lucide-react';
import { useEffect, useSyncExternalStore } from 'react';

type Toast = { id: number; title: string; detail?: string };

let toasts: Toast[] = [];
let next = 1;
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());

export function dismissToast(id: number) {
  toasts = toasts.filter((t) => t.id !== id);
  emit();
}

/** Shows a confirmation for a few seconds (the last three stay on screen). */
export function toast(title: string, detail?: string) {
  toasts = [...toasts.slice(-2), { id: next++, title, detail }];
  emit();
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

function Item({ t }: { t: Toast }) {
  useEffect(() => {
    const timer = setTimeout(() => dismissToast(t.id), 8000);
    return () => clearTimeout(timer);
  }, [t.id]);
  return (
    <li className="pointer-events-auto flex items-start gap-2 rounded-md border border-border bg-surface-2 px-3 py-2 text-sm shadow-lg">
      <Check size={14} className="mt-0.5 shrink-0 text-ok" aria-hidden />
      <div className="min-w-0 flex-1">
        <p className="font-medium">{t.title}</p>
        {t.detail && <p className="text-muted">{t.detail}</p>}
      </div>
      <button
        type="button"
        className="shrink-0 rounded p-0.5 text-muted hover:text-fg"
        aria-label="Dismiss"
        onClick={() => dismissToast(t.id)}
      >
        <X size={14} aria-hidden />
      </button>
    </li>
  );
}

export function Toaster() {
  const list = useSyncExternalStore(
    subscribe,
    () => toasts,
    () => toasts,
  );
  return (
    <div
      role="region"
      aria-label="Notifications"
      aria-live="polite"
      className="pointer-events-none fixed right-4 bottom-4 z-50 w-80 max-w-[calc(100vw-2rem)]"
    >
      <ul className="flex flex-col gap-2">
        {list.map((t) => (
          <Item key={t.id} t={t} />
        ))}
      </ul>
    </div>
  );
}
