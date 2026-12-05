import { useEffect, useRef } from 'react';

import type { ShortcutCommand } from './shortcuts';
import { createShortcutMatcher, isEditableTarget } from './shortcuts';

/** The filter bar of the current page (QueryBar), if it has one. */
export function focusFilterBar(): boolean {
  const el = document.querySelector<HTMLInputElement>('main input[aria-label="Filter"]');
  if (!el) return false;
  el.focus();
  el.select();
  return true;
}

/**
 * Listens on `window`. Plain-key shortcuts are ignored in fields, with modifiers, and while a
 * modal dialog is open; Esc in a field of the page (not consumed by it) leaves the field.
 */
export function useGlobalShortcuts(run: (c: ShortcutCommand) => void) {
  const runRef = useRef(run);
  useEffect(() => {
    runRef.current = run;
  });
  useEffect(() => {
    const match = createShortcutMatcher();
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing) return;
      const target = e.target as HTMLElement | null;
      const inDialog = !!target?.closest?.('[role="dialog"][aria-modal="true"], [role="alertdialog"]');
      if (e.key === 'Escape') {
        if (!inDialog && isEditableTarget(target) && target?.closest('main')) target.blur();
        return;
      }
      const isPaletteKey = (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k';
      if (inDialog && !isPaletteKey) return;
      const cmd = match(
        {
          key: e.key,
          ctrlKey: e.ctrlKey,
          metaKey: e.metaKey,
          altKey: e.altKey,
          editable: isEditableTarget(target),
        },
        performance.now(),
      );
      if (!cmd) return;
      e.preventDefault();
      runRef.current(cmd);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
}
