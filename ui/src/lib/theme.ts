import { useCallback, useEffect, useSyncExternalStore } from 'react';

import { loadJson, saveJson } from './storage';

export type ThemeChoice = 'system' | 'light' | 'dark';

const listeners = new Set<() => void>();
let choice: ThemeChoice = loadJson<ThemeChoice>('theme', 'system');

function apply(c: ThemeChoice): void {
  const root = document.documentElement;
  if (c === 'system') root.removeAttribute('data-theme');
  else root.setAttribute('data-theme', c);
}

export function initTheme(): void {
  if (choice !== 'light' && choice !== 'dark') choice = 'system';
  apply(choice);
}

function subscribe(cb: () => void): () => void {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

export function useTheme() {
  const current = useSyncExternalStore(subscribe, () => choice);
  const set = useCallback((c: ThemeChoice) => {
    choice = c;
    saveJson('theme', c);
    apply(c);
    listeners.forEach((l) => l());
  }, []);
  return { choice: current, setChoice: set };
}

/** Changes whenever the effective colours change (manual toggle or system switch). */
export function useThemeVersion(): number {
  const { choice: c } = useTheme();
  const system = useSyncExternalStore(
    (cb) => {
      const mq = window.matchMedia?.('(prefers-color-scheme: dark)');
      mq?.addEventListener('change', cb);
      return () => mq?.removeEventListener('change', cb);
    },
    () => (window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 1 : 0),
  );
  useEffect(() => undefined, [c, system]);
  return (c === 'system' ? 0 : c === 'light' ? 10 : 20) + system;
}

export function prefersReducedMotion(): boolean {
  return typeof window !== 'undefined' && !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
}
