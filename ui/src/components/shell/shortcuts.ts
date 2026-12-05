/**
 * Global keyboard shortcuts. The matcher is pure (key in, command out) so it can be tested
 * without a DOM; `useGlobalShortcuts` wires it to `window`.
 */
import { NAV_PAGES } from './nav';

export type ShortcutCommand =
  { type: 'go'; to: string } | { type: 'palette' } | { type: 'help' } | { type: 'filter' } | { type: 'rail' };

export interface KeyInput {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  /** The event target is a text field, select or editable region. */
  editable?: boolean;
}

/** How long the second key of a `g x` sequence may wait. */
export const SEQUENCE_MS = 1200;

/** Rows of the "?" overlay and the help page. */
export const SHORTCUT_ROWS: ReadonlyArray<{ keys: string[]; label: string; section: string }> = [
  { keys: ['Ctrl', 'K'], label: 'Search, go to or do anything', section: 'General' },
  { keys: ['?'], label: 'Show keyboard shortcuts', section: 'General' },
  { keys: ['/'], label: 'Focus the filter bar', section: 'General' },
  { keys: ['Esc'], label: 'Leave the current field, close a dialog', section: 'General' },
  { keys: ['['], label: 'Collapse or expand the sidebar', section: 'General' },
  ...NAV_PAGES.map((p) => ({ keys: ['g', p.key], label: `Go to ${p.label}`, section: 'Go to' })),
  { keys: ['↑', '↓'], label: 'Move through results', section: 'Search box' },
  { keys: ['↵'], label: 'Run the highlighted result', section: 'Search box' },
  { keys: ['→'], label: 'More actions for a device or zone', section: 'Search box' },
  { keys: ['←'], label: 'Back to all results', section: 'Search box' },
];

export function isEditableTarget(t: EventTarget | null): boolean {
  if (!t || typeof (t as HTMLElement).tagName !== 'string') return false;
  const el = t as HTMLElement;
  const tag = el.tagName;
  if (tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (tag === 'INPUT') {
    const type = (el as HTMLInputElement).type;
    return !['button', 'checkbox', 'radio', 'submit', 'reset', 'range', 'color', 'file'].includes(type);
  }
  return el.isContentEditable || el.getAttribute?.('contenteditable') === 'true';
}

/**
 * A stateful matcher: feed it key presses with their timestamp; it answers the command to
 * run, or null. Plain-key shortcuts never fire while typing in a field or with a modifier.
 */
export function createShortcutMatcher(pages: ReadonlyArray<{ to: string; key: string }> = NAV_PAGES) {
  let pendingG = -Infinity;
  return (e: KeyInput, now: number): ShortcutCommand | null => {
    const mod = !!(e.ctrlKey || e.metaKey);
    if (mod && !e.altKey && e.key.toLowerCase() === 'k') {
      pendingG = -Infinity;
      return { type: 'palette' };
    }
    if (mod || e.altKey || e.editable) {
      pendingG = -Infinity;
      return null;
    }
    if (now - pendingG <= SEQUENCE_MS) {
      pendingG = -Infinity;
      const page = pages.find((p) => p.key === e.key.toLowerCase());
      return page ? { type: 'go', to: page.to } : null;
    }
    pendingG = -Infinity;
    switch (e.key) {
      case 'g':
        pendingG = now;
        return null;
      case '?':
        return { type: 'help' };
      case '/':
        return { type: 'filter' };
      case '[':
        return { type: 'rail' };
      default:
        return null;
    }
  };
}
