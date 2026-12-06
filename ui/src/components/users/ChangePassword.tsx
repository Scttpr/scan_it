import { useQueryClient } from '@tanstack/react-query';
import { KeyRound } from 'lucide-react';
import { useRef, useState } from 'react';

import type { User } from '@/api/backend';
import { useApi } from '@/api/context';
import { forgetSession } from '@/api/queries';
import { MIN_PASSWORD_LENGTH, useChangeMyPassword } from '@/api/users';
import { useDocumentTitle } from '@/components/shell/RouteAnnouncer';
import { Button, Dialog, errorMessage, Field, InlineError, Input, Spinner } from '@/components/ui';

interface Problems {
  current?: string;
  next?: string;
  confirm?: string;
}

/** Client-side checks; the server applies the same policy and has the last word. */
export function passwordProblems(current: string, next: string, confirm: string): Problems {
  const p: Problems = {};
  if (!current) p.current = 'Enter your current password.';
  if (next.length < MIN_PASSWORD_LENGTH) p.next = `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
  else if (next === current) p.next = 'Choose a password different from the current one.';
  if (!p.next && confirm !== next) p.confirm = 'The two new passwords differ.';
  return p;
}

function ChangePasswordForm({
  currentLabel,
  submitLabel,
  onDone,
  footer,
}: {
  currentLabel: string;
  submitLabel: string;
  onDone: () => void;
  footer?: React.ReactNode;
}) {
  const change = useChangeMyPassword();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [problems, setProblems] = useState<Problems>({});
  const refs = {
    current: useRef<HTMLInputElement>(null),
    next: useRef<HTMLInputElement>(null),
    confirm: useRef<HTMLInputElement>(null),
  };
  return (
    <form
      className="flex flex-col gap-3"
      aria-label="Change password"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        const p = passwordProblems(current, next, confirm);
        setProblems(p);
        const first = (['current', 'next', 'confirm'] as const).find((k) => p[k]);
        if (first) {
          refs[first].current?.focus();
          return;
        }
        change.mutate(
          { currentPassword: current, newPassword: next },
          {
            onSuccess: () => {
              setCurrent('');
              setNext('');
              setConfirm('');
              onDone();
            },
          },
        );
      }}
    >
      <Field label={currentLabel} error={problems.current}>
        {(id, describedBy) => (
          <Input
            ref={refs.current}
            id={id}
            type="password"
            autoComplete="current-password"
            autoFocus
            aria-invalid={problems.current ? true : undefined}
            aria-describedby={describedBy}
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        )}
      </Field>
      <Field
        label="New password"
        hint={`At least ${MIN_PASSWORD_LENGTH} characters. A passphrase of several words is easy to remember.`}
        error={problems.next}
      >
        {(id, describedBy) => (
          <Input
            ref={refs.next}
            id={id}
            type="password"
            autoComplete="new-password"
            aria-invalid={problems.next ? true : undefined}
            aria-describedby={describedBy}
            value={next}
            onChange={(e) => setNext(e.target.value)}
          />
        )}
      </Field>
      <Field label="New password again" error={problems.confirm}>
        {(id, describedBy) => (
          <Input
            ref={refs.confirm}
            id={id}
            type="password"
            autoComplete="new-password"
            aria-invalid={problems.confirm ? true : undefined}
            aria-describedby={describedBy}
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
          />
        )}
      </Field>
      {/* Field errors are announced once, together, when the form is submitted. */}
      {(problems.current || problems.next || problems.confirm) && (
        <p role="alert" className="sr-only">
          {[problems.current, problems.next, problems.confirm].filter(Boolean).join(' ')}
        </p>
      )}
      {change.isError && <InlineError message={errorMessage(change.error)} />}
      <div className="flex flex-wrap justify-end gap-2">
        {footer}
        <Button type="submit" variant="primary" disabled={change.isPending}>
          {change.isPending && <Spinner />} {submitLabel}
        </Button>
      </div>
    </form>
  );
}

/** "Change password" from the account menu (local accounts). */
export function ChangePasswordDialog({
  open,
  onOpenChange,
  onChanged,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onChanged: () => void;
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Change your password"
      description="Your other sessions (other browsers and devices) are signed out; this one stays signed in."
    >
      {open && (
        <ChangePasswordForm
          currentLabel="Current password"
          submitLabel="Change password"
          onDone={() => {
            onOpenChange(false);
            onChanged();
          }}
          footer={
            <Button type="button" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
          }
        />
      )}
    </Dialog>
  );
}

/** Shown instead of the app after signing in with a one-time password. */
export function ForcedPasswordChange({ user }: { user: User }) {
  const { backend } = useApi();
  const qc = useQueryClient();
  useDocumentTitle('Choose a new password');
  return (
    <main className="flex h-full items-center justify-center p-4">
      <div className="flex w-full max-w-sm flex-col gap-4 rounded-lg border border-border bg-surface p-6 shadow-pop">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-md bg-fg text-bg" aria-hidden>
            <KeyRound size={19} />
          </div>
          <h1 className="text-lg leading-tight font-semibold">Choose a new password</h1>
        </div>
        <p className="text-sm text-muted">
          You signed in as <b className="font-medium text-fg">{user.subject}</b> with a one-time password
          given by an administrator. Choose your own password to continue: nobody else will know it.
        </p>
        <ChangePasswordForm
          currentLabel="One-time password"
          submitLabel="Save and continue"
          onDone={() => undefined}
          footer={
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                void backend.auth
                  .logout()
                  .catch(() => undefined)
                  .then(() => {
                    qc.setQueryData(['me'], null);
                    forgetSession(qc);
                  });
              }}
            >
              Sign out
            </Button>
          }
        />
      </div>
    </main>
  );
}
