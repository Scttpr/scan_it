import { useEffect, useRef } from 'react';

import { isEditableTarget } from '@/components/shell/shortcuts';

import type { TriageAction } from './logic';
import { triageAction } from './logic';

/**
 * Single-key triage of a review queue (J/K, M, S, Q, A, D, O). Ignored while typing in a
 * field, while a dialog is open, with modifiers, and right after `g` (the go-to chords of the
 * shell: `g m` must still go to the map).
 */
export function useTriage(enabled: boolean, run: (a: TriageAction) => boolean | void) {
  const runRef = useRef(run);
  useEffect(() => {
    runRef.current = run;
  });
  useEffect(() => {
    if (!enabled) return;
    let lastG = 0;
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing) return;
      const target = e.target as HTMLElement | null;
      if (isEditableTarget(target)) return;
      if (document.querySelector('[role="dialog"][aria-modal="true"], [role="alertdialog"]')) return;
      const now = performance.now();
      if (e.key === 'g' && !e.ctrlKey && !e.metaKey && !e.altKey) {
        lastG = now;
        return;
      }
      if (now - lastG < 1200) {
        lastG = 0;
        return;
      }
      const action = triageAction(e);
      if (!action) return;
      // Enter on a focused button or link keeps its own meaning.
      if (e.key === 'Enter' && target?.closest('button, a, [role="tab"]')) return;
      if (runRef.current(action) === false) return;
      e.preventDefault();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [enabled]);
}
