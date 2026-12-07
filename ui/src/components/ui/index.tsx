/**
 * Owned UI primitives in the shadcn/ui style: thin, token-driven wrappers around
 * native elements and Radix primitives. Everything here renders API strings as text.
 */
import { Code, ConnectError } from '@connectrpc/connect';
import { AlertTriangle, Check, Copy, Inbox, Loader2, X } from 'lucide-react';
import {
  Dialog as RDialog,
  DropdownMenu as RMenu,
  Popover as RPopover,
  Switch as RSwitch,
  Tabs as RTabs,
  Tooltip as RTooltip,
} from 'radix-ui';
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from 'react';
import { forwardRef, useEffect, useId, useRef, useState } from 'react';

import { cn } from '@/lib/cn';

// ---------------------------------------------------------------------------- buttons

type ButtonVariant = 'default' | 'primary' | 'ghost' | 'danger';

const BTN_BASE =
  'inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md border text-sm font-medium whitespace-nowrap transition-colors disabled:opacity-50 disabled:pointer-events-none select-none';
const BTN_VARIANT: Record<ButtonVariant, string> = {
  default: 'border-border-strong bg-surface text-fg hover:bg-surface-2',
  primary: 'border-transparent bg-accent text-accent-fg hover:opacity-90',
  ghost: 'border-transparent bg-transparent text-fg hover:bg-surface-3',
  danger: 'border-transparent bg-danger text-surface hover:opacity-90',
};

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: 'sm' | 'md';
  pressed?: boolean;
  /** Icon-only: square, no horizontal padding. */
  square?: boolean;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = 'default', size = 'md', pressed, square, className, type = 'button', ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      aria-pressed={pressed}
      className={cn(
        BTN_BASE,
        pressed
          ? 'border-accent bg-accent-soft text-fg shadow-[inset_0_-2px_0_var(--accent)]'
          : BTN_VARIANT[variant],
        size === 'sm' ? (square ? 'h-7 w-7' : 'h-7 px-2') : square ? 'h-8 w-8' : 'h-8 px-3',
        className,
      )}
      {...rest}
    />
  );
});

export interface IconButtonProps extends Omit<ButtonProps, 'aria-label' | 'children'> {
  /** Required: icon-only buttons must have an accessible name. Also shown as tooltip. */
  label: string;
  children: ReactNode;
  tooltipSide?: 'top' | 'bottom' | 'left' | 'right';
}

export const IconButton = forwardRef<HTMLButtonElement, IconButtonProps>(function IconButton(
  { label, children, className, size = 'md', tooltipSide = 'bottom', ...rest },
  ref,
) {
  return (
    <Tooltip label={label} side={tooltipSide}>
      <Button
        ref={ref}
        aria-label={label}
        size={size}
        square
        className={className}
        {...rest}
        variant={rest.variant ?? 'ghost'}
      >
        {children}
      </Button>
    </Tooltip>
  );
});

// ---------------------------------------------------------------------------- inputs

const FIELD =
  'h-8 w-full rounded-md border border-border-strong bg-surface px-2.5 text-sm text-fg placeholder:text-muted disabled:opacity-50';

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input(
  { className, ...rest },
  ref,
) {
  return <input ref={ref} className={cn(FIELD, className)} {...rest} />;
});

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(function Select(
  { className, ...rest },
  ref,
) {
  return <select ref={ref} className={cn(FIELD, 'pr-7', className)} {...rest} />;
});

export function Field({
  label,
  hint,
  error,
  children,
}: {
  label: string;
  hint?: ReactNode;
  error?: string;
  children: (id: string, describedBy?: string) => ReactNode;
}) {
  const id = useId();
  const descId = `${id}-d`;
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-xs font-medium text-fg">
        {label}
      </label>
      {children(id, hint || error ? descId : undefined)}
      {(hint || error) && (
        <p id={descId} className={cn('text-xs', error ? 'text-danger' : 'text-muted')}>
          {error ?? hint}
        </p>
      )}
    </div>
  );
}

export function Switch({
  checked,
  onCheckedChange,
  label,
  disabled,
}: {
  checked: boolean;
  onCheckedChange: (v: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="flex items-center gap-2">
      <RSwitch.Root
        id={id}
        checked={checked}
        disabled={disabled}
        onCheckedChange={onCheckedChange}
        className="relative h-5 w-9 shrink-0 rounded-full border border-border-strong bg-surface-3 transition-colors data-[state=checked]:border-accent data-[state=checked]:bg-accent disabled:opacity-50"
      >
        <RSwitch.Thumb className="block h-3.5 w-3.5 translate-x-0.5 rounded-full bg-fg transition-transform data-[state=checked]:translate-x-[18px] data-[state=checked]:bg-accent-fg" />
      </RSwitch.Root>
      <label htmlFor={id} className="text-sm">
        {label}
      </label>
    </div>
  );
}

// ---------------------------------------------------------------------------- badges

export type Tone =
  | 'neutral'
  | 'accent'
  | 'ok'
  | 'warn'
  | 'danger'
  | 'it'
  | 'ot'
  | 'dmz'
  | 'guest'
  | 'internal'
  | 'internet'
  | 'third_party'
  | 'physical';

const TONE_COLOR: Record<Tone, string> = {
  neutral: 'var(--muted)',
  accent: 'var(--accent)',
  ok: 'var(--ok)',
  warn: 'var(--warn)',
  danger: 'var(--danger)',
  it: 'var(--zone-it)',
  ot: 'var(--zone-ot)',
  dmz: 'var(--zone-dmz)',
  guest: 'var(--zone-guest)',
  internal: 'var(--edge-internal)',
  internet: 'var(--edge-internet)',
  third_party: 'var(--edge-third-party)',
  physical: 'var(--edge-physical)',
};

/** Label with a tinted background. The text itself carries the meaning; colour is a secondary cue. */
export function Badge({
  tone = 'neutral',
  children,
  className,
  title,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
  title?: string;
}) {
  const c = TONE_COLOR[tone];
  return (
    <span
      title={title}
      className={cn(
        'inline-flex h-5 max-w-full items-center gap-1 rounded px-1.5 text-2xs font-medium whitespace-nowrap',
        className,
      )}
      style={{
        color: `color-mix(in srgb, ${c} 72%, var(--fg))`,
        background: `color-mix(in srgb, ${c} 14%, transparent)`,
        boxShadow: `inset 0 0 0 1px color-mix(in srgb, ${c} 32%, transparent)`,
      }}
    >
      {children}
    </span>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="rounded border border-border-strong bg-surface-2 px-1 font-mono text-2xs text-muted">
      {children}
    </kbd>
  );
}

// ---------------------------------------------------------------------------- overlays

export function TooltipProvider({ children }: { children: ReactNode }) {
  return (
    <RTooltip.Provider delayDuration={350} skipDelayDuration={150}>
      {children}
    </RTooltip.Provider>
  );
}

export function Tooltip({
  label,
  children,
  side = 'bottom',
}: {
  label: ReactNode;
  children: ReactNode;
  side?: 'top' | 'bottom' | 'left' | 'right';
}) {
  return (
    <RTooltip.Root>
      <RTooltip.Trigger asChild>{children}</RTooltip.Trigger>
      <RTooltip.Portal>
        <RTooltip.Content
          side={side}
          sideOffset={6}
          className="z-[70] max-w-xs rounded-md bg-fg px-2 py-1 text-xs text-bg shadow-pop animate-in"
        >
          {label}
        </RTooltip.Content>
      </RTooltip.Portal>
    </RTooltip.Root>
  );
}

/**
 * Dialogs here are opened from state, not from a Radix trigger, so Radix does not know where
 * focus came from: remember it when the dialog opens and give it back on close (WCAG 2.4.3).
 * Returns the `onCloseAutoFocus` handler for the dialog content.
 */
export function useReturnFocus(open: boolean) {
  const returnTo = useRef<HTMLElement | null>(null);
  const wasOpen = useRef(false);
  if (open && !wasOpen.current && typeof document !== 'undefined')
    returnTo.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  wasOpen.current = open;
  return (e: Event) => {
    const el = returnTo.current;
    if (el?.isConnected) {
      e.preventDefault();
      el.focus();
    }
  };
}

export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  wide,
  returnFocus,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
  /** Where focus goes on close, when what opened the dialog is gone (e.g. after a merge). */
  returnFocus?: () => HTMLElement | null | undefined;
}) {
  const giveBack = useReturnFocus(open);
  const onCloseAutoFocus = (e: Event) => {
    const el = returnFocus?.();
    if (!el?.isConnected) return giveBack(e);
    e.preventDefault();
    el.focus();
  };
  return (
    <RDialog.Root open={open} onOpenChange={onOpenChange}>
      <RDialog.Portal>
        <RDialog.Overlay className="fixed inset-0 z-50 bg-black/45 animate-in" />
        <RDialog.Content
          onCloseAutoFocus={onCloseAutoFocus}
          className={cn(
            'fixed top-[12vh] left-1/2 z-50 flex max-h-[78vh] w-[calc(100vw-2rem)] -translate-x-1/2 flex-col rounded-lg border border-border bg-surface shadow-pop animate-in',
            wide ? 'max-w-5xl' : 'max-w-lg',
          )}
          {...(description ? {} : { 'aria-describedby': undefined })}
        >
          <div className="flex items-start gap-3 border-b border-border px-4 py-3">
            <div className="min-w-0 flex-1">
              <RDialog.Title className="text-base font-semibold">{title}</RDialog.Title>
              {description && (
                <RDialog.Description className="mt-0.5 text-sm text-muted">{description}</RDialog.Description>
              )}
            </div>
            <RDialog.Close asChild>
              <Button variant="ghost" size="sm" square aria-label="Close dialog">
                <X size={16} aria-hidden />
              </Button>
            </RDialog.Close>
          </div>
          {children && <div className="min-h-0 flex-1 overflow-auto px-4 py-3">{children}</div>}
          {footer && <div className="flex justify-end gap-2 border-t border-border px-4 py-3">{footer}</div>}
        </RDialog.Content>
      </RDialog.Portal>
    </RDialog.Root>
  );
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel,
  onConfirm,
  busy,
  error,
  returnFocus,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: ReactNode;
  confirmLabel: string;
  onConfirm: () => void;
  busy?: boolean;
  error?: string;
  /** As for Dialog: where focus goes on close when what opened it is gone. */
  returnFocus?: () => HTMLElement | null | undefined;
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={title}
      description={description}
      returnFocus={returnFocus}
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="danger" onClick={onConfirm} disabled={busy}>
            {busy && <Spinner />}
            {confirmLabel}
          </Button>
        </>
      }
    >
      {error ? <InlineError message={error} /> : undefined}
    </Dialog>
  );
}

export const Popover = RPopover.Root;
export const PopoverTrigger = RPopover.Trigger;
export const PopoverAnchor = RPopover.Anchor;
export const PopoverClose = RPopover.Close;

export function PopoverContent({
  children,
  className,
  align = 'start',
  ...rest
}: RPopover.PopoverContentProps) {
  return (
    <RPopover.Portal>
      <RPopover.Content
        align={align}
        sideOffset={6}
        className={cn(
          'z-50 rounded-lg border border-border bg-surface p-3 text-sm shadow-pop animate-in',
          className,
        )}
        {...rest}
      >
        {children}
      </RPopover.Content>
    </RPopover.Portal>
  );
}

export const Menu = RMenu.Root;
export const MenuTrigger = RMenu.Trigger;

export function MenuContent({
  children,
  className,
  align = 'start',
  ...rest
}: RMenu.DropdownMenuContentProps) {
  return (
    <RMenu.Portal>
      <RMenu.Content
        align={align}
        sideOffset={6}
        className={cn(
          'z-50 min-w-44 rounded-lg border border-border bg-surface p-1 text-sm shadow-pop animate-in',
          className,
        )}
        {...rest}
      >
        {children}
      </RMenu.Content>
    </RMenu.Portal>
  );
}

const MENU_ITEM =
  'flex h-8 cursor-pointer items-center gap-2 rounded px-2 outline-none select-none data-[highlighted]:bg-surface-3 data-[disabled]:opacity-50';

export function MenuItem({ className, ...rest }: RMenu.DropdownMenuItemProps) {
  return <RMenu.Item className={cn(MENU_ITEM, className)} {...rest} />;
}

export function MenuCheckboxItem({ children, className, ...rest }: RMenu.DropdownMenuCheckboxItemProps) {
  return (
    <RMenu.CheckboxItem className={cn(MENU_ITEM, className)} {...rest}>
      <span className="flex w-4 justify-center" aria-hidden>
        <RMenu.ItemIndicator>
          <Check size={14} />
        </RMenu.ItemIndicator>
      </span>
      {children}
    </RMenu.CheckboxItem>
  );
}

export function MenuLabel({ children }: { children: ReactNode }) {
  return (
    <RMenu.Label className="px-2 py-1 text-2xs font-semibold tracking-wide text-muted uppercase">
      {children}
    </RMenu.Label>
  );
}

export function MenuSeparator() {
  return <RMenu.Separator className="my-1 h-px bg-border" />;
}

// ---------------------------------------------------------------------------- tabs

export const Tabs = RTabs.Root;

export function TabsList({ children, className, ...rest }: RTabs.TabsListProps) {
  return (
    <RTabs.List className={cn('flex flex-wrap gap-x-0.5 border-b border-border px-3', className)} {...rest}>
      {children}
    </RTabs.List>
  );
}

export function TabsTrigger({
  children,
  className,
  count,
  ...rest
}: RTabs.TabsTriggerProps & { count?: number }) {
  return (
    <RTabs.Trigger
      className={cn(
        '-mb-px flex h-8 shrink-0 items-center gap-1 border-b-2 border-transparent px-1.5 text-sm text-muted hover:text-fg data-[state=active]:border-accent data-[state=active]:font-medium data-[state=active]:text-fg',
        className,
      )}
      {...rest}
    >
      {children}
      {count !== undefined && count > 0 && (
        <span className="rounded bg-surface-3 px-1 text-2xs text-muted tabular-nums">{count}</span>
      )}
    </RTabs.Trigger>
  );
}

export const TabsContent = RTabs.Content;

// ---------------------------------------------------------------------------- states

export function Spinner({ size = 14 }: { size?: number }) {
  return <Loader2 size={size} className="spinner" aria-hidden />;
}

export function LoadingState({ label = 'Loading…', className }: { label?: string; className?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className={cn('flex h-full min-h-24 items-center justify-center gap-2 text-muted', className)}
    >
      <Spinner size={16} />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({
  title,
  children,
  icon,
  className,
}: {
  title: string;
  children?: ReactNode;
  icon?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'flex h-full min-h-24 flex-col items-center justify-center-safe gap-2 p-6 text-center',
        className,
      )}
    >
      <div className="text-muted" aria-hidden>
        {icon ?? <Inbox size={28} strokeWidth={1.5} />}
      </div>
      <p className="text-base font-medium">{title}</p>
      {children && <div className="max-w-md text-sm text-muted">{children}</div>}
    </div>
  );
}

/**
 * What to tell a person about a failed call. The server's own message is kept (it says what
 * was wrong with the request); transport failures, which carry only a browser string such as
 * "Failed to fetch", and permission refusals get a plain sentence.
 */
export function errorMessage(error: unknown): string {
  if (error instanceof ConnectError) {
    const raw = error.rawMessage;
    if (error.code === Code.Unavailable || (error.code === Code.Unknown && /fetch|network/i.test(raw)))
      return 'Cannot reach the server. Check the connection and try again.';
    if (error.code === Code.DeadlineExceeded) return 'The server took too long to answer. Try again.';
    if (error.code === Code.PermissionDenied)
      return `Your role does not allow this${raw && raw !== 'permission denied' ? `: ${raw}` : '.'}`;
    return raw;
  }
  if (error && typeof error === 'object' && 'rawMessage' in error && typeof error.rawMessage === 'string')
    return error.rawMessage;
  if (error instanceof Error) return error.message;
  return 'Unknown error';
}

export function ErrorState({
  error,
  title = 'Something went wrong',
  onRetry,
  retryLabel = 'Try again',
  className,
}: {
  error: unknown;
  title?: string;
  onRetry?: () => void;
  retryLabel?: string;
  className?: string;
}) {
  return (
    <div
      role="alert"
      className={cn(
        'flex h-full min-h-24 flex-col items-center justify-center-safe gap-2 p-6 text-center',
        className,
      )}
    >
      <AlertTriangle size={28} strokeWidth={1.5} className="text-danger" aria-hidden />
      <p className="text-base font-medium">{title}</p>
      <p className="max-w-md text-sm break-words text-muted">{errorMessage(error)}</p>
      {onRetry && (
        <Button size="sm" onClick={onRetry}>
          {retryLabel}
        </Button>
      )}
    </div>
  );
}

export function InlineError({ message, className }: { message: string; className?: string }) {
  return (
    <p
      role="alert"
      className={cn(
        'flex items-start gap-1.5 rounded-md bg-danger-soft px-2.5 py-1.5 text-sm text-danger',
        className,
      )}
    >
      <AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden />
      <span className="min-w-0 break-words">{message}</span>
    </p>
  );
}

export function Banner({
  tone,
  children,
  action,
  role = 'status',
  className,
}: {
  tone: 'warn' | 'info';
  children: ReactNode;
  action?: ReactNode;
  /** `alert` for a warning that appears with the content and must be heard at once. */
  role?: 'status' | 'alert';
  className?: string;
}) {
  return (
    <div
      role={role}
      className={cn(
        'flex items-center gap-2 border-b border-border px-3 py-1.5 text-sm',
        tone === 'warn' ? 'bg-warn-soft text-warn' : 'bg-accent-soft text-fg',
        className,
      )}
    >
      {tone === 'warn' && <AlertTriangle size={14} className="shrink-0" aria-hidden />}
      <div className="min-w-0 flex-1">{children}</div>
      {action}
    </div>
  );
}

// ---------------------------------------------------------------------------- misc

export function CopyButton({
  value,
  label = 'Copy',
  srLabel,
}: {
  value: string;
  label?: string;
  /** What is copied, said after the label to tell several copy buttons apart ("the command for x"). */
  srLabel?: string;
}) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return (
    <Button
      size="sm"
      aria-label={srLabel ? `${copied ? 'Copied' : label} ${srLabel}` : undefined}
      onClick={() => {
        void navigator.clipboard?.writeText(value).then(
          () => {
            setCopied(true);
            window.clearTimeout(timer.current);
            timer.current = window.setTimeout(() => setCopied(false), 1500);
          },
          () => setCopied(false),
        );
      }}
    >
      {copied ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />}
      <span aria-live="polite">{copied ? 'Copied' : label}</span>
    </Button>
  );
}

/** Monospace text for addresses and identifiers. */
export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn('font-mono text-xs', className)}>{children}</span>;
}
