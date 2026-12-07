import type { LucideIcon } from 'lucide-react';
import { Cable, ChevronDown, Factory, Globe, Handshake, LayoutGrid, Sparkles, Workflow } from 'lucide-react';
import { useRef } from 'react';

import { Button, Menu, MenuCheckboxItem, MenuContent, MenuTrigger } from '@/components/ui';
import type { LensKey } from '@/graph/lens';
import { LENSES } from '@/graph/lens';
import { cn } from '@/lib/cn';

export const LENS_ICON: Record<LensKey, { icon: LucideIcon; color: string }> = {
  overview: { icon: LayoutGrid, color: 'var(--accent)' },
  cabling: { icon: Cable, color: 'var(--edge-physical)' },
  talk: { icon: Workflow, color: 'var(--edge-internal)' },
  internet: { icon: Globe, color: 'var(--edge-internet)' },
  vendors: { icon: Handshake, color: 'var(--edge-third-party)' },
  ot: { icon: Factory, color: 'var(--zone-ot)' },
  new: { icon: Sparkles, color: 'var(--accent)' },
};

/**
 * Segmented control of question-named presets. A radio group: one lens at a time,
 * arrow keys move between lenses (roving tab index), the question is the tooltip. Below
 * md, a menu button naming the current lens takes its place.
 */
export function LensBar({
  value,
  onChange,
  disabled,
}: {
  value: LensKey;
  onChange: (key: LensKey) => void;
  disabled?: Partial<Record<LensKey, string>>;
}) {
  const current = LENSES.find((l) => l.key === value) ?? LENSES[0]!;
  const CurrentIcon = LENS_ICON[current.key].icon;
  return (
    <>
      {/* Narrow screens: one menu button, so the map keeps the room. */}
      <Menu>
        <MenuTrigger asChild>
          <Button size="sm" className="md:hidden" aria-label={`Lens: ${current.label}`}>
            <CurrentIcon size={14} aria-hidden style={{ color: LENS_ICON[current.key].color }} />
            {current.label}
            <ChevronDown size={14} aria-hidden />
          </Button>
        </MenuTrigger>
        <MenuContent aria-label="Lens" className="max-w-[calc(100vw-2rem)]">
          {LENSES.map((l) => {
            const { icon: Icon, color } = LENS_ICON[l.key];
            const off = disabled?.[l.key];
            return (
              <MenuCheckboxItem
                key={l.key}
                checked={l.key === value}
                disabled={!!off}
                title={off || l.question}
                onSelect={() => onChange(l.key)}
              >
                <Icon size={14} aria-hidden style={{ color }} />
                {l.label}
              </MenuCheckboxItem>
            );
          })}
        </MenuContent>
      </Menu>
      <LensRadios value={value} onChange={onChange} disabled={disabled} />
    </>
  );
}

function LensRadios({
  value,
  onChange,
  disabled,
}: {
  value: LensKey;
  onChange: (key: LensKey) => void;
  disabled?: Partial<Record<LensKey, string>>;
}) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const move = (from: number, delta: number) => {
    for (let k = 1; k <= LENSES.length; k++) {
      const i = (from + delta * k + LENSES.length * k) % LENSES.length;
      const l = LENSES[i]!;
      if (disabled?.[l.key]) continue;
      refs.current[i]?.focus();
      onChange(l.key);
      return;
    }
  };
  return (
    <div
      role="radiogroup"
      aria-label="Lens"
      className="hidden min-w-0 flex-wrap items-center gap-0.5 rounded-lg border border-border bg-surface-2 p-0.5 md:flex"
    >
      {LENSES.map((l, i) => {
        const { icon: Icon, color } = LENS_ICON[l.key];
        const active = l.key === value;
        const off = disabled?.[l.key];
        return (
          <button
            key={l.key}
            ref={(el) => {
              refs.current[i] = el;
            }}
            type="button"
            role="radio"
            aria-checked={active}
            aria-disabled={off ? true : undefined}
            tabIndex={active ? 0 : -1}
            title={off || l.question}
            onClick={() => !off && onChange(l.key)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
                e.preventDefault();
                move(i, 1);
              } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
                e.preventDefault();
                move(i, -1);
              }
            }}
            className={cn(
              'flex h-7 items-center gap-1.5 rounded-md px-2.5 text-sm whitespace-nowrap outline-none focus-visible:ring-2 focus-visible:ring-focus',
              active
                ? 'bg-surface font-medium text-fg shadow-[0_1px_2px_rgb(16_24_40/0.12),inset_0_0_0_1px_var(--border-strong)]'
                : 'text-muted hover:bg-surface-3 hover:text-fg',
              off && 'cursor-not-allowed opacity-45 hover:bg-transparent hover:text-muted',
            )}
          >
            <Icon size={14} aria-hidden style={{ color: active ? color : undefined }} />
            {l.label}
          </button>
        );
      })}
    </div>
  );
}
