import { X } from 'lucide-react';
import type { ReactNode } from 'react';
import { useEffect, useRef } from 'react';

import { IconButton } from '@/components/ui';

/** Non-modal slide-over on the right edge of its (relative) parent. Escape closes it. */
export function SidePanel({
  label,
  onClose,
  children,
  panelKey,
}: {
  label: string;
  onClose: () => void;
  children: ReactNode;
  panelKey: string;
}) {
  const ref = useRef<HTMLElement>(null);
  // What opened the panel (a table row, a map, a button): focus goes back there on close.
  const opener = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const prev = document.activeElement;
    if (prev instanceof HTMLElement && prev !== document.body && !ref.current?.contains(prev))
      opener.current = prev;
    // Move focus into the panel when it opens for a new subject, for keyboard and screen-reader users.
    ref.current?.focus({ preventScroll: true });
  }, [panelKey]);
  useEffect(() => {
    const panel = ref.current;
    return () => {
      // Closing removes the focused panel: without this, focus falls to the document (WCAG 2.4.3).
      const now = document.activeElement;
      const lost = !now || now === document.body || !!panel?.contains(now);
      if (lost && opener.current?.isConnected) opener.current.focus({ preventScroll: true });
    };
  }, []);
  return (
    <aside
      ref={ref}
      tabIndex={-1}
      aria-label={label}
      className="absolute top-0 right-0 bottom-0 z-30 flex w-[30rem] max-w-[92vw] flex-col border-l border-border bg-surface shadow-pop outline-none animate-slide"
      onKeyDown={(e) => {
        if (e.key === 'Escape' && !e.defaultPrevented) {
          e.stopPropagation();
          onClose();
        }
      }}
    >
      <div className="absolute top-2 right-2 z-10">
        <IconButton label="Close panel" size="sm" onClick={onClose}>
          <X size={16} aria-hidden />
        </IconButton>
      </div>
      {children}
    </aside>
  );
}

export function PanelHeader({
  title,
  subtitle,
  badges,
  actions,
  eyebrow,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  badges?: ReactNode;
  actions?: ReactNode;
  eyebrow?: string;
}) {
  return (
    <header className="shrink-0 border-b border-border px-4 pt-3 pb-3">
      {eyebrow && <p className="text-2xs font-semibold tracking-wide text-muted uppercase">{eyebrow}</p>}
      <h2
        className="mr-8 line-clamp-3 text-lg leading-snug font-semibold break-words"
        title={typeof title === 'string' && title.length > 80 ? title : undefined}
      >
        {title}
      </h2>
      {subtitle && <div className="mt-0.5 text-sm text-muted">{subtitle}</div>}
      {badges && <div className="mt-2 flex flex-wrap items-center gap-1.5">{badges}</div>}
      {actions && <div className="mt-3 flex flex-wrap gap-1.5">{actions}</div>}
    </header>
  );
}
