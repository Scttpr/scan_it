import { Code } from '@connectrpc/connect';
import { CircleCheck, MoreHorizontal, Plus } from 'lucide-react';
import type { RefObject } from 'react';
import { useEffect, useRef, useState } from 'react';

import type { User } from '@/api/backend';
import { isCode } from '@/api/queries';
import { isWaiting, useUserMutations, useUsers } from '@/api/users';
import { SimpleTable, Time } from '@/components/bits';
import {
  Badge,
  Button,
  ConfirmDialog,
  CopyButton,
  Dialog,
  EmptyState,
  ErrorState,
  errorMessage,
  Field,
  InlineError,
  Input,
  LoadingState,
  Menu,
  MenuContent,
  MenuItem,
  MenuSeparator,
  MenuTrigger,
  Mono,
  Select,
  Spinner,
} from '@/components/ui';
import type { UserAccount } from '@/gen/scanit/v1/users_pb';
import { UserKind } from '@/gen/scanit/v1/users_pb';
import { cn } from '@/lib/cn';
import { tsToMs } from '@/lib/format';

/** What each role may do (docs/ARCHITECTURE.md). */
export const ROLE_HELP: Record<string, string> = {
  viewer: 'Reads the map, devices, flows and changes.',
  operator: 'Also runs scan jobs, merges and reviews device identities, and triages changes.',
  admin: 'Also manages sites, zones, collectors, enrolment and users.',
};
const ROLES = ['viewer', 'operator', 'admin'] as const;

type Action = 'role' | 'reset' | 'revoke' | 'disable' | 'enable' | 'delete' | 'approve' | 'reject';

const nameOf = (u: UserAccount) => u.displayName || u.subject.replace(/^[a-z]+:/, '');

/** The identity provider of an account, as a host name (the issuer URL is long). */
const providerOf = (u: UserAccount) => {
  try {
    return new URL(u.issuer).host || u.issuer;
  } catch {
    return u.issuer;
  }
};

/** What the page says about single sign-on, by who gives its accounts their role. */
function SsoIntro({ roleSource }: { roleSource: string }) {
  if (roleSource === 'app')
    return (
      <>
        A <b className="font-medium text-fg">single sign-on</b> account signs in through your identity
        provider, but{' '}
        <b className="font-medium text-fg">roles for single sign-on accounts are managed here</b>: a first
        sign-in waits for an admin to approve it with a role, and the provider never changes it. Disabling an
        account keeps its owner out at once. Deleting a single sign-on account does not ban its owner: their
        next sign-in asks for approval again, so reject or disable it instead.
      </>
    );
  if (roleSource === 'claim')
    return (
      <>
        A <b className="font-medium text-fg">single sign-on</b> account signs in through your identity
        provider: its role comes from your identity provider at each sign-in. Disabling an account keeps its
        owner out at once, single sign-on included. Deleting a single sign-on account does not ban its owner:
        their next sign-in creates it again, so disable it instead.
      </>
    );
  return (
    <>Disabling an account keeps its owner out at once. Single sign-on is not configured on this server.</>
  );
}

/**
 * The Users tab's label, with the number of single sign-on requests waiting for approval. Only
 * when roles are managed here: in claim mode role-less accounts cannot be approved, so no count.
 */
export function UsersTabLabel() {
  const users = useUsers();
  const n = users.data?.roleSource === 'app' ? (users.data?.users ?? []).filter(isWaiting).length : 0;
  return (
    <>
      Users{' '}
      {n > 0 && (
        <Badge tone="warn" className="ml-0.5 tabular-nums">
          {n} <span className="sr-only">waiting for approval</span>
        </Badge>
      )}
    </>
  );
}

export function UsersTab({ me }: { me: User }) {
  const users = useUsers();
  const m = useUserMutations();
  const [creating, setCreating] = useState(false);
  const [action, setAction] = useState<{ kind: Action; user: UserAccount } | null>(null);
  const [secret, setSecret] = useState<{ subject: string; password: string; created: boolean } | null>(null);
  const [saved, setSaved] = useState('');
  const triggers = useRef(new Map<string, HTMLButtonElement>());
  // The row acted on, kept after its dialog closes: focus goes back to its actions button.
  const lastRow = useRef('');
  const newButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!saved) return;
    const t = setTimeout(() => setSaved(''), 8000);
    return () => clearTimeout(t);
  }, [saved]);

  const all = users.data?.users ?? [];
  const roleSource = users.data?.roleSource ?? '';
  const appRoles = roleSource === 'app';
  const waiting = all.filter(isWaiting);
  const list = all.filter((u) => !isWaiting(u));
  const activeAdmins = list.filter((u) => u.role === 'admin' && !u.disabled).length;
  const open = (kind: Action, user: UserAccount) => {
    for (const mut of [m.update, m.resetPassword, m.revokeSessions, m.remove]) mut.reset();
    lastRow.current = user.id;
    setAction({ kind, user });
  };
  const close = () => setAction(null);
  // A deleted row has no button left: the New local user button takes the focus.
  const returnFocus = () => triggers.current.get(lastRow.current) ?? newButton.current;
  const target = action?.user;

  return (
    <div>
      {/* Always mounted so screen readers announce the confirmation when it appears. */}
      <p role="status" className={cn('text-sm', saved && 'mb-3 rounded-md bg-ok-soft px-2.5 py-1.5')}>
        {saved && <CircleCheck size={14} aria-hidden className="mr-1 inline align-[-2px]" />}
        {saved}
      </p>
      <div className="mb-3 flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1 basis-72">
          <h2 className="text-base font-semibold">Users</h2>
          <p className="mt-0.5 max-w-3xl text-sm text-muted">
            A <b className="font-medium text-fg">local</b> account has a scanit password.{' '}
            <SsoIntro roleSource={roleSource} /> Every change here is recorded in the audit log.
          </p>
        </div>
        <Button ref={newButton} size="sm" variant="primary" onClick={() => setCreating(true)}>
          <Plus size={14} aria-hidden /> New local user
        </Button>
      </div>
      {users.isLoading ? (
        <LoadingState label="Loading users…" />
      ) : users.isError ? (
        <ErrorState
          error={users.error}
          title={isCode(users.error, Code.PermissionDenied) ? 'Not allowed' : 'Could not load users'}
          onRetry={() => void users.refetch()}
        />
      ) : (
        (appRoles || waiting.length > 0) && (
          <PendingSection
            waiting={waiting}
            canApprove={appRoles}
            onApprove={(u) => open('approve', u)}
            onReject={(u) => open('reject', u)}
            onSaved={setSaved}
            buttons={triggers}
          />
        )
      )}
      {users.isLoading || users.isError ? null : !list.length ? (
        <EmptyState title="No user">Create the first local account.</EmptyState>
      ) : (
        <SimpleTable
          label="Users"
          head={[
            'User',
            'Kind',
            'Role',
            'Status',
            'Last sign-in',
            'Sessions',
            <span key="a" className="sr-only">
              Actions
            </span>,
          ]}
        >
          {list.map((u) => {
            const self = u.subject === me.subject;
            const local = u.kind !== UserKind.OIDC;
            const lastAdmin = u.role === 'admin' && !u.disabled && activeAdmins <= 1;
            return (
              <tr key={u.id} aria-label={`User ${u.subject}`}>
                <td>
                  <span className="font-medium">{nameOf(u)}</span>
                  {self && (
                    <Badge tone="accent" className="ml-1">
                      you
                    </Badge>
                  )}
                  <div className="text-muted">
                    <Mono>{u.subject}</Mono>
                  </div>
                  {u.email && <div className="text-muted">{u.email}</div>}
                </td>
                <td>{local ? 'Local' : 'Single sign-on'}</td>
                <td>
                  {u.role ? (
                    <Badge tone={u.role === 'admin' ? 'accent' : 'neutral'}>{u.role}</Badge>
                  ) : (
                    <span className="text-muted">none</span>
                  )}
                </td>
                <td>
                  {u.pending && u.disabled ? (
                    <Badge tone="danger" title="Request rejected: the account is kept, disabled">
                      rejected
                    </Badge>
                  ) : u.disabled ? (
                    <Badge tone="danger">disabled</Badge>
                  ) : u.mustChangePassword ? (
                    <Badge tone="warn">must change password</Badge>
                  ) : (
                    <Badge tone="ok">active</Badge>
                  )}
                </td>
                <td>
                  <Time ms={tsToMs(u.lastLogin)} />
                  {!u.lastLogin && <span className="sr-only">never</span>}
                </td>
                <td className="tabular-nums">{u.activeSessions}</td>
                <td className="text-right">
                  <Menu>
                    <MenuTrigger asChild>
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label={`Actions for ${u.subject}`}
                        ref={(el) => {
                          if (el) triggers.current.set(u.id, el);
                          else triggers.current.delete(u.id);
                        }}
                      >
                        <MoreHorizontal size={16} aria-hidden />
                      </Button>
                    </MenuTrigger>
                    <MenuContent align="end">
                      {(local || (appRoles && !u.pending)) && (
                        <MenuItem disabled={self} onSelect={() => open('role', u)}>
                          Change role…
                        </MenuItem>
                      )}
                      {local && (
                        <MenuItem disabled={self} onSelect={() => open('reset', u)}>
                          Reset password…
                        </MenuItem>
                      )}
                      {/* An account without a role never has a session. */}
                      {u.role && (
                        <MenuItem disabled={u.activeSessions === 0} onSelect={() => open('revoke', u)}>
                          Sign out everywhere…
                        </MenuItem>
                      )}
                      <MenuSeparator />
                      {u.disabled ? (
                        <MenuItem onSelect={() => open('enable', u)}>Enable</MenuItem>
                      ) : (
                        <MenuItem disabled={self || lastAdmin} onSelect={() => open('disable', u)}>
                          Disable…
                        </MenuItem>
                      )}
                      <MenuItem
                        disabled={self || lastAdmin}
                        className="text-danger"
                        onSelect={() => open('delete', u)}
                      >
                        Delete…
                      </MenuItem>
                    </MenuContent>
                  </Menu>
                </td>
              </tr>
            );
          })}
        </SimpleTable>
      )}
      <p className="mt-2 text-xs text-muted">
        Your own role, account and password are changed elsewhere: another admin changes your role, and you
        change your password from your account menu. The last active admin can be neither demoted, disabled
        nor deleted. Changing a role ends the account&apos;s sessions.
      </p>

      <ApproveDialog
        user={action?.kind === 'approve' ? target : undefined}
        onClose={close}
        returnFocus={returnFocus}
        onSaved={(u, role) => setSaved(`${u.subject} is approved as ${role}. They can sign in now.`)}
      />
      <ConfirmDialog
        open={action?.kind === 'reject'}
        onOpenChange={(o) => !o && close()}
        returnFocus={returnFocus}
        title={`Reject the request of ${target?.subject ?? ''}?`}
        description={`The account is kept and disabled: ${target ? nameOf(target) : ''} cannot sign in, and signing in again does not ask again. To change your mind later, enable the account (the request comes back here) or delete it (their next sign-in asks again).`}
        confirmLabel="Reject request"
        busy={m.update.isPending}
        error={action?.kind === 'reject' && m.update.isError ? errorMessage(m.update.error) : undefined}
        onConfirm={() =>
          target &&
          m.update.mutate(
            { id: target.id, disabled: true },
            {
              onSuccess: () => {
                close();
                setSaved(`The request of ${target.subject} is rejected: the account is kept, disabled.`);
              },
            },
          )
        }
      />

      <CreateUserDialog
        open={creating}
        onOpenChange={setCreating}
        onCreated={(subject, password) => {
          setCreating(false);
          setSecret({ subject, password, created: true });
          setSaved(`Account ${subject} created.`);
        }}
      />
      <OneTimePasswordDialog secret={secret} onClose={() => setSecret(null)} />
      <RoleDialog
        user={action?.kind === 'role' ? target : undefined}
        lastAdmin={!!target && target.role === 'admin' && activeAdmins <= 1}
        onClose={close}
        returnFocus={returnFocus}
        onSaved={(u, role) => setSaved(`${u.subject} is now ${role}. Their sessions were ended.`)}
      />
      <ConfirmDialog
        open={action?.kind === 'reset'}
        onOpenChange={(o) => !o && close()}
        returnFocus={returnFocus}
        title={`Reset the password of ${target?.subject ?? ''}?`}
        description="Their current password stops working and their sessions end. You get a one-time password to give them; at their next sign-in they must choose their own."
        confirmLabel="Reset password"
        busy={m.resetPassword.isPending}
        error={m.resetPassword.isError ? errorMessage(m.resetPassword.error) : undefined}
        onConfirm={() =>
          target &&
          m.resetPassword.mutate(target.id, {
            onSuccess: (res) => {
              const subject = target.subject;
              close();
              setSecret({ subject, password: res.oneTimePassword, created: false });
              setSaved(`Password of ${subject} reset.`);
            },
          })
        }
      />
      <ConfirmDialog
        open={action?.kind === 'revoke'}
        onOpenChange={(o) => !o && close()}
        returnFocus={returnFocus}
        title={`Sign ${target?.subject ?? ''} out everywhere?`}
        description="Every session of this account ends now, in every browser, and its remembered browsers are forgotten. The account stays usable: its owner can sign in again."
        confirmLabel="Sign out everywhere"
        busy={m.revokeSessions.isPending}
        error={m.revokeSessions.isError ? errorMessage(m.revokeSessions.error) : undefined}
        onConfirm={() =>
          target &&
          m.revokeSessions.mutate(target.id, {
            onSuccess: (res) => {
              close();
              setSaved(`${res.sessionsEnded} session(s) of ${target.subject} ended.`);
            },
          })
        }
      />
      <ConfirmDialog
        open={action?.kind === 'disable'}
        onOpenChange={(o) => !o && close()}
        returnFocus={returnFocus}
        title={`Disable ${target?.subject ?? ''}?`}
        description={
          target?.kind === UserKind.OIDC
            ? 'Their sessions end now and they can no longer sign in, even when the identity provider lets them through. Enable the account to let them back in.'
            : 'Their sessions end now and they can no longer sign in. The account and its history are kept: enable it to let them back in.'
        }
        confirmLabel="Disable account"
        busy={m.update.isPending}
        error={action?.kind === 'disable' && m.update.isError ? errorMessage(m.update.error) : undefined}
        onConfirm={() =>
          target &&
          m.update.mutate(
            { id: target.id, disabled: true },
            {
              onSuccess: () => {
                close();
                setSaved(`${target.subject} is disabled.`);
              },
            },
          )
        }
      />
      <Dialog
        open={action?.kind === 'enable'}
        onOpenChange={(o) => !o && close()}
        returnFocus={returnFocus}
        title={`Enable ${target?.subject ?? ''}?`}
        description={
          target?.pending
            ? 'Their request goes back to Waiting for approval. They still have no role and cannot sign in until you approve it.'
            : 'They can sign in again with their current password or through single sign-on.'
        }
        footer={
          <>
            <Button onClick={close}>Cancel</Button>
            <Button
              variant="primary"
              disabled={m.update.isPending}
              onClick={() =>
                target &&
                m.update.mutate(
                  { id: target.id, disabled: false },
                  {
                    onSuccess: () => {
                      close();
                      setSaved(`${target.subject} is enabled.`);
                    },
                  },
                )
              }
            >
              {m.update.isPending && <Spinner />} Enable account
            </Button>
          </>
        }
      >
        {action?.kind === 'enable' && m.update.isError && (
          <InlineError message={errorMessage(m.update.error)} />
        )}
      </Dialog>
      <ConfirmDialog
        open={action?.kind === 'delete'}
        onOpenChange={(o) => !o && close()}
        returnFocus={returnFocus}
        title={`Delete ${target?.subject ?? ''}?`}
        description={
          target?.kind !== UserKind.OIDC
            ? 'The account, its sessions and its saved state are removed; the audit log keeps its name. This cannot be undone.'
            : appRoles
              ? 'The account, its sessions, its role and its saved state are removed; the audit log keeps its name. Deleting does not ban this person: their next sign-in creates the account again, waiting for approval. Disable it instead to keep its owner out.'
              : 'The account, its sessions and its saved state are removed; the audit log keeps its name. Deleting does not ban this person: a single sign-on account is created again at its next sign-in. Disable it instead to keep its owner out.'
        }
        confirmLabel="Delete account"
        busy={m.remove.isPending}
        error={m.remove.isError ? errorMessage(m.remove.error) : undefined}
        onConfirm={() =>
          target &&
          m.remove.mutate(target.id, {
            onSuccess: () => {
              close();
              setSaved(`${target.subject} is deleted.`);
            },
          })
        }
      />
    </div>
  );
}

/**
 * Single sign-on accounts without a role. With roles managed here they wait for approval; in
 * claim mode they are left over from app mode or withdrawn by the provider, and can only be
 * rejected. A card per request (not a table), so the actions stay in reach at 375px; several can
 * be rejected at once.
 */
function PendingSection({
  waiting,
  canApprove,
  onApprove,
  onReject,
  onSaved,
  buttons,
}: {
  waiting: UserAccount[];
  /** Roles are managed here; otherwise only rejecting applies. */
  canApprove: boolean;
  onApprove: (u: UserAccount) => void;
  onReject: (u: UserAccount) => void;
  onSaved: (message: string) => void;
  /** Where focus goes back after a dialog: the first button of the request, keyed by account. */
  buttons: RefObject<Map<string, HTMLButtonElement>>;
}) {
  const { update } = useUserMutations();
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [bulk, setBulk] = useState(false);
  const [bulkError, setBulkError] = useState('');
  const [busy, setBusy] = useState(false);
  const bulkButton = useRef<HTMLButtonElement>(null);
  // Forget picks of requests that are gone (approved, rejected elsewhere).
  const ids = new Set(waiting.map((u) => u.id));
  const chosen = waiting.filter((u) => picked.has(u.id));
  if ([...picked].some((id) => !ids.has(id))) setPicked(new Set(chosen.map((u) => u.id)));
  const allPicked = waiting.length > 0 && chosen.length === waiting.length;
  const title = canApprove ? 'Waiting for approval' : 'Without a role';
  const toggle = (id: string, on: boolean) => {
    const next = new Set(picked);
    if (on) next.add(id);
    else next.delete(id);
    setPicked(next);
  };
  const rejectMany = async () => {
    setBusy(true);
    setBulkError('');
    let done = 0;
    for (const u of chosen) {
      try {
        await update.mutateAsync({ id: u.id, disabled: true });
        done++;
      } catch (err) {
        setBulkError(`${done} of ${chosen.length} rejected; ${u.subject}: ${errorMessage(err)}`);
        setBusy(false);
        return;
      }
    }
    setBusy(false);
    setBulk(false);
    setPicked(new Set());
    onSaved(`${done} request(s) rejected: the accounts are kept, disabled.`);
  };
  return (
    <section aria-labelledby="pending-approval" className="mb-5">
      <h3 id="pending-approval" className="mb-1 flex items-center gap-2 text-sm font-semibold">
        {title} <Badge tone={waiting.length && canApprove ? 'warn' : 'neutral'}>{waiting.length}</Badge>
      </h3>
      {!waiting.length ? (
        <p className="text-sm text-muted">
          No request. A person who signs in with single sign-on for the first time appears here, with no
          access until you approve them.
        </p>
      ) : (
        <>
          <p className="mb-2 max-w-3xl text-sm text-muted">
            {canApprove
              ? 'These people signed in through your identity provider and have no access yet. Approve each with a role, or reject the request.'
              : 'These single sign-on accounts have no role: they asked while roles were managed here, or your identity provider no longer gives them one. Each gets a role at their next sign-in if a rule maps them to it; meanwhile they can reach nothing. You can reject them.'}
          </p>
          <div className="mb-2 flex flex-wrap items-center gap-x-4 gap-y-2 rounded-md border border-border bg-surface px-3 py-2">
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                className="accent-[var(--accent)]"
                checked={allPicked}
                onChange={(e) => setPicked(new Set(e.target.checked ? waiting.map((u) => u.id) : []))}
              />
              Select all ({waiting.length})
            </label>
            <Button
              ref={bulkButton}
              size="sm"
              disabled={!chosen.length}
              onClick={() => {
                setBulkError('');
                setBulk(true);
              }}
            >
              Reject selected ({chosen.length})…
            </Button>
          </div>
          <ul aria-label={title} className="flex flex-col gap-2">
            {waiting.map((u) => (
              <li
                key={u.id}
                aria-label={`Request of ${u.subject}`}
                className="flex flex-col gap-2 rounded-md border border-border bg-surface px-3 py-2 sm:flex-row sm:items-start"
              >
                <label className="flex min-w-0 flex-1 items-start gap-2.5 text-sm">
                  <input
                    type="checkbox"
                    className="mt-1 accent-[var(--accent)]"
                    aria-label={`Select the request of ${u.subject}`}
                    checked={picked.has(u.id)}
                    onChange={(e) => toggle(u.id, e.target.checked)}
                  />
                  <span className="min-w-0">
                    <span className="font-medium">{nameOf(u)}</span>
                    <span className="block text-muted">
                      <Mono>{u.subject}</Mono>
                    </span>
                    {u.email && <span className="block break-all text-muted">{u.email}</span>}
                    <span className="block text-xs break-all text-muted">
                      through {providerOf(u)} · asked <Time ms={tsToMs(u.createdAt)} />
                    </span>
                  </span>
                </label>
                <div className="flex flex-wrap gap-1.5 pl-6 sm:pl-0">
                  {canApprove && (
                    <Button
                      size="sm"
                      variant="primary"
                      aria-label={`Approve ${u.subject}`}
                      ref={(el) => {
                        if (el) buttons.current.set(u.id, el);
                        else buttons.current.delete(u.id);
                      }}
                      onClick={() => onApprove(u)}
                    >
                      Approve…
                    </Button>
                  )}
                  <Button
                    size="sm"
                    aria-label={`Reject ${u.subject}`}
                    ref={(el) => {
                      if (canApprove) return;
                      if (el) buttons.current.set(u.id, el);
                      else buttons.current.delete(u.id);
                    }}
                    onClick={() => onReject(u)}
                  >
                    Reject…
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
      <ConfirmDialog
        open={bulk}
        onOpenChange={(o) => !o && !busy && setBulk(false)}
        returnFocus={() => bulkButton.current}
        title={`Reject ${chosen.length} request(s)?`}
        description={`The accounts are kept and disabled: these people cannot sign in, and signing in again does not ask again. To change your mind later, enable an account (its request comes back here) or delete it (their next sign-in asks again). ${chosen
          .slice(0, 5)
          .map((u) => u.subject)
          .join(', ')}${chosen.length > 5 ? ` and ${chosen.length - 5} more` : ''}.`}
        confirmLabel={`Reject ${chosen.length} request(s)`}
        busy={busy}
        error={bulkError || undefined}
        onConfirm={() => void rejectMany()}
      />
    </section>
  );
}

/** The explicit confirmation before anyone becomes admin (approval or role change). */
function AdminConfirm({
  name,
  checked,
  onChange,
  className,
}: {
  name: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  className?: string;
}) {
  return (
    <label className={cn('flex items-start gap-2 rounded-md bg-warn-soft px-2.5 py-2 text-sm', className)}>
      <input
        type="checkbox"
        className="mt-0.5 accent-[var(--accent)]"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span>I give {name} full administration of scanit, including users, enrolment and collectors.</span>
    </label>
  );
}

/** Approval gives a role; admin needs an explicit confirmation. */
function ApproveDialog({
  user,
  onClose,
  onSaved,
  returnFocus,
}: {
  user: UserAccount | undefined;
  onClose: () => void;
  onSaved: (u: UserAccount, role: string) => void;
  returnFocus: () => HTMLElement | null | undefined;
}) {
  const { update } = useUserMutations();
  const [role, setRole] = useState('viewer');
  const [adminOk, setAdminOk] = useState(false);
  const [shown, setShown] = useState<string | undefined>(undefined);
  if (user && shown !== user.id) {
    setShown(user.id);
    setRole('viewer');
    setAdminOk(false);
    update.reset();
  }
  const blocked = role === 'admin' && !adminOk;
  return (
    <Dialog
      open={!!user}
      onOpenChange={(o) => !o && onClose()}
      returnFocus={returnFocus}
      title={`Approve ${user?.subject ?? ''}`}
      description={`${user ? nameOf(user) : ''} gets this role at their next sign-in. The identity provider never changes it; you can change it here later.`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            disabled={!user || blocked || update.isPending}
            onClick={() =>
              user &&
              update.mutate(
                { id: user.id, role },
                {
                  onSuccess: () => {
                    onClose();
                    onSaved(user, role);
                  },
                },
              )
            }
          >
            {update.isPending && <Spinner />} Approve as {role}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <Field label="Role" hint={ROLE_HELP[role]}>
          {(id, describedBy) => (
            <RoleSelect
              id={id}
              describedBy={describedBy}
              value={role}
              onChange={(r) => {
                setRole(r);
                setAdminOk(false);
              }}
            />
          )}
        </Field>
        {role === 'admin' && (
          <AdminConfirm name={user ? nameOf(user) : 'this person'} checked={adminOk} onChange={setAdminOk} />
        )}
        {update.isError && <InlineError message={errorMessage(update.error)} />}
      </div>
    </Dialog>
  );
}

function RoleSelect({
  id,
  describedBy,
  value,
  onChange,
}: {
  id: string;
  describedBy?: string;
  value: string;
  onChange: (r: string) => void;
}) {
  return (
    <Select id={id} aria-describedby={describedBy} value={value} onChange={(e) => onChange(e.target.value)}>
      {ROLES.map((r) => (
        <option key={r} value={r}>
          {r}
        </option>
      ))}
    </Select>
  );
}

function CreateUserDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: (subject: string, password: string) => void;
}) {
  const { create } = useUserMutations();
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('viewer');
  useEffect(() => {
    if (open) {
      setUsername('');
      setDisplayName('');
      setEmail('');
      setRole('viewer');
      create.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="New local user"
      description="scanit makes a one-time password, shown once, for you to hand over. The new user must choose their own password at the first sign-in."
    >
      <form
        className="flex flex-col gap-3"
        aria-label="New local user"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate(
            { username: username.trim(), displayName, email, role },
            { onSuccess: (res) => onCreated(res.user?.subject ?? username, res.oneTimePassword) },
          );
        }}
      >
        <Field label="User name" hint="Letters, digits, '.', '_', '-' or '@'; used to sign in.">
          {(id, describedBy) => (
            <Input
              id={id}
              required
              autoFocus
              autoComplete="off"
              spellCheck={false}
              maxLength={64}
              pattern="[A-Za-z0-9._@\-]+"
              aria-describedby={describedBy}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          )}
        </Field>
        <Field label="Display name (optional)">
          {(id) => (
            <Input
              id={id}
              maxLength={200}
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
            />
          )}
        </Field>
        <Field label="E-mail (optional)">
          {(id) => (
            <Input
              id={id}
              type="email"
              autoComplete="off"
              maxLength={320}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          )}
        </Field>
        <Field label="Role" hint={ROLE_HELP[role]}>
          {(id, describedBy) => (
            <RoleSelect id={id} describedBy={describedBy} value={role} onChange={setRole} />
          )}
        </Field>
        {create.isError && <InlineError message={errorMessage(create.error)} />}
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={create.isPending}>
            {create.isPending && <Spinner />} Create user
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function RoleDialog({
  user,
  lastAdmin,
  onClose,
  onSaved,
  returnFocus,
}: {
  user: UserAccount | undefined;
  lastAdmin: boolean;
  onClose: () => void;
  onSaved: (u: UserAccount, role: string) => void;
  returnFocus: () => HTMLElement | null | undefined;
}) {
  const { update } = useUserMutations();
  const [role, setRole] = useState(user?.role ?? 'viewer');
  const [adminOk, setAdminOk] = useState(false);
  const [shown, setShown] = useState<string | undefined>(undefined);
  if (user && shown !== user.id) {
    setShown(user.id);
    setRole(user.role);
    setAdminOk(false);
    update.reset();
  }
  const demotesLastAdmin = lastAdmin && role !== 'admin';
  const promotes = !!user && role === 'admin' && user.role !== 'admin';
  return (
    <Dialog
      open={!!user}
      onOpenChange={(o) => !o && onClose()}
      returnFocus={returnFocus}
      title={`Change the role of ${user?.subject ?? ''}`}
      description="The new role applies at once: the account's sessions end and its owner signs in again."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            disabled={
              !user || role === user.role || demotesLastAdmin || (promotes && !adminOk) || update.isPending
            }
            onClick={() =>
              user &&
              update.mutate(
                { id: user.id, role },
                {
                  onSuccess: () => {
                    onClose();
                    onSaved(user, role);
                  },
                },
              )
            }
          >
            {update.isPending && <Spinner />} Change role
          </Button>
        </>
      }
    >
      <Field label="Role" hint={ROLE_HELP[role]}>
        {(id, describedBy) => (
          <RoleSelect
            id={id}
            describedBy={describedBy}
            value={role}
            onChange={(r) => {
              setRole(r);
              setAdminOk(false);
            }}
          />
        )}
      </Field>
      {promotes && (
        <AdminConfirm className="mt-3" name={nameOf(user)} checked={adminOk} onChange={setAdminOk} />
      )}
      {demotesLastAdmin && (
        <p role="alert" className="mt-2 text-sm text-warn">
          This is the last active admin: make another account admin first.
        </p>
      )}
      {update.isError && <InlineError className="mt-2" message={errorMessage(update.error)} />}
    </Dialog>
  );
}

function OneTimePasswordDialog({
  secret,
  onClose,
}: {
  secret: { subject: string; password: string; created: boolean } | null;
  onClose: () => void;
}) {
  return (
    <Dialog
      open={!!secret}
      onOpenChange={(o) => !o && onClose()}
      title={
        secret?.created ? `Account ${secret.subject} created` : `New one-time password for ${secret?.subject}`
      }
      description="This password is shown only now: scanit keeps a hash, never the password. Give it to its owner by a safe channel (in person or by phone, not in the same message as the user name). They must choose their own password at the next sign-in."
      footer={
        <Button variant="primary" onClick={onClose}>
          Done
        </Button>
      }
    >
      {secret && (
        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="sr-only">One-time password:</span>
            <code className="rounded-md border border-border bg-surface-2 px-3 py-2 font-mono text-xl tracking-wider break-all select-all">
              {secret.password}
            </code>
            <CopyButton value={secret.password} label="Copy password" />
          </div>
          <p className="text-sm font-medium">
            Copy it now: it cannot be shown again once this dialog is closed.
          </p>
        </div>
      )}
    </Dialog>
  );
}
