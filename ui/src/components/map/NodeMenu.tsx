import {
  ArrowRightFromLine,
  ArrowRightToLine,
  ChevronsUpDown,
  Focus,
  PanelRightOpen,
  Route,
} from 'lucide-react';

import { Menu, MenuContent, MenuItem, MenuLabel, MenuSeparator, MenuTrigger } from '@/components/ui';
import type { FocusDir } from '@/graph/neighbourhood';

export interface NodeMenuState {
  id: string;
  label: string;
  x: number;
  y: number;
  /** Zone or cluster: offer to open it. */
  expandable: boolean;
  canIsolate: boolean;
}

/**
 * Right-click menu on a map node, positioned at the pointer (an invisible trigger is
 * placed there so the Radix menu handles focus, keyboard and dismissal).
 */
export function NodeMenu({
  state,
  onClose,
  onIsolate,
  onTrace,
  onDetails,
  onExpand,
}: {
  state: NodeMenuState | null;
  onClose: () => void;
  onIsolate: (id: string, dir: FocusDir) => void;
  onTrace: (id: string) => void;
  onDetails: (id: string) => void;
  onExpand: (id: string) => void;
}) {
  if (!state) return null;
  const { id } = state;
  return (
    <Menu open onOpenChange={(o) => !o && onClose()} modal={false}>
      <MenuTrigger asChild>
        <span
          aria-hidden
          className="pointer-events-none absolute h-px w-px"
          style={{ left: state.x, top: state.y }}
        />
      </MenuTrigger>
      <MenuContent align="start" className="min-w-60" aria-label={`Actions for ${state.label}`}>
        <MenuLabel>
          <span className="block max-w-56 truncate normal-case">{state.label}</span>
        </MenuLabel>
        {state.canIsolate && (
          <>
            <MenuItem onSelect={() => onIsolate(id, 'both')}>
              <Focus size={14} aria-hidden className="text-accent" /> Isolate
              <span className="ml-auto text-2xs text-muted">neighbourhood</span>
            </MenuItem>
            <MenuItem onSelect={() => onIsolate(id, 'in')}>
              <ArrowRightToLine size={14} aria-hidden className="text-accent" /> Who reaches this?
              <span className="ml-auto text-2xs text-muted">upstream</span>
            </MenuItem>
            <MenuItem onSelect={() => onIsolate(id, 'out')}>
              <ArrowRightFromLine size={14} aria-hidden className="text-accent" /> What does it depend on?
              <span className="ml-auto pl-2 text-2xs text-muted">downstream</span>
            </MenuItem>
          </>
        )}
        <MenuItem onSelect={() => onTrace(id)}>
          <Route size={14} aria-hidden className="text-accent" /> Trace path from here…
        </MenuItem>
        <MenuSeparator />
        {state.expandable && (
          <MenuItem onSelect={() => onExpand(id)}>
            <ChevronsUpDown size={14} aria-hidden /> Show its devices
          </MenuItem>
        )}
        <MenuItem onSelect={() => onDetails(id)}>
          <PanelRightOpen size={14} aria-hidden /> Open details
        </MenuItem>
      </MenuContent>
    </Menu>
  );
}
