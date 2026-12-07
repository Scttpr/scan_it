import { useQueryClient } from '@tanstack/react-query';
import { LogIn, Network } from 'lucide-react';
import { useEffect, useState } from 'react';

import { useApi } from '@/api/context';
import { useAuthConfig } from '@/api/users';
import { useDocumentTitle } from '@/components/shell/RouteAnnouncer';
import { Button, Field, InlineError, Input, Spinner } from '@/components/ui';

/**
 * Messages for the fixed codes the server puts in `?sso_error=` after a failed single sign-on.
 * Nothing from the URL is ever shown as text.
 */
export function ssoErrorMessage(code: string, provider: string): string {
  switch (code) {
    case 'denied':
      return `Your ${provider} account is not given any role in scanit. Ask an administrator to add you to a group that grants one.`;
    case 'disabled':
      return 'Your scanit account is disabled. Ask an administrator to enable it.';
    case 'refused':
      return `The sign-in was cancelled or refused at ${provider}.`;
    case 'flow':
      return 'The sign-in took too long or was started in another tab. Try again.';
    case 'unavailable':
      return `${provider} cannot be reached at the moment. Try again later.`;
    case 'busy':
      return 'Too many sign-in attempts from your network. Wait a minute and try again.';
    default:
      return 'Single sign-on failed. Try again; if it keeps failing, tell an administrator (the details are in the server log).';
  }
}

/** The `?sso_error=` code of the address, if any. */
function readSsoError(): string {
  return new URLSearchParams(window.location.search).get('sso_error') ?? '';
}

/** Removes `?sso_error=` from the address bar, so a reload or a shared link does not repeat it. */
function dropSsoErrorParam() {
  const params = new URLSearchParams(window.location.search);
  if (!params.has('sso_error')) return;
  params.delete('sso_error');
  const q = params.toString();
  window.history.replaceState(window.history.state, '', window.location.pathname + (q ? `?${q}` : ''));
}

/** `signedOut`: a session of this tab ended (expired, the URL still names the page; or signed out, at /). */
export function LoginPage({ signedOut = false }: { signedOut?: boolean }) {
  const { backend } = useApi();
  const qc = useQueryClient();
  const config = useAuthConfig();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const [error, setError] = useState('');
  // Shown until the next attempt, password or single sign-on (it is about the previous one).
  const [ssoCode, setSsoCode] = useState(readSsoError);
  useEffect(dropSsoErrorParam, []);
  useDocumentTitle('Sign in');
  const sso = config.data?.sso && backend.auth.startSso ? config.data : undefined;
  const provider = sso?.ssoName || 'the identity provider';
  const adminsOnly = config.data?.localLogin === 'admins';

  return (
    <main className="flex h-full items-center justify-center p-4">
      <div className="flex w-full max-w-sm flex-col gap-4 rounded-lg border border-border bg-surface p-6 shadow-pop">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-md bg-fg text-bg" aria-hidden>
            <Network size={19} />
          </div>
          <div>
            <h1 className="text-lg leading-tight font-semibold">scanit</h1>
            <p className="text-xs text-muted">IT / OT infrastructure map</p>
          </div>
        </div>
        {signedOut && (
          <p role="status" className="rounded-md bg-accent-soft px-2.5 py-1.5 text-sm">
            You are signed out.
            {/* A deliberate sign-out goes home; only an expired session keeps the page in the URL. */}
            {window.location.pathname !== '/' && ' Sign in again to return to the page you were on.'}
          </p>
        )}
        {ssoCode && <InlineError message={ssoErrorMessage(ssoCode, provider)} />}
        {sso && (
          <>
            <Button
              type="button"
              variant="primary"
              disabled={leaving}
              onClick={() => {
                setLeaving(true);
                setError('');
                setSsoCode('');
                // Come back to the page in the address bar (an expired session keeps it there).
                backend.auth.startSso!(window.location.pathname + window.location.search)
                  .then(() => qc.invalidateQueries({ queryKey: ['me'] }))
                  .catch((err: unknown) => {
                    setError(err instanceof Error ? err.message : 'Single sign-on failed');
                    setLeaving(false);
                  });
              }}
            >
              {leaving ? <Spinner /> : <LogIn size={15} aria-hidden />} Sign in with {sso.ssoName}
            </Button>
            <div className="flex items-center gap-2 text-xs text-muted" aria-hidden>
              <span className="h-px flex-1 bg-border" />
              or with a scanit password
              <span className="h-px flex-1 bg-border" />
            </div>
          </>
        )}
        <form
          aria-label={sso ? 'Sign in with a scanit password' : 'Sign in'}
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            setBusy(true);
            setError('');
            setSsoCode('');
            backend.auth
              .login(username, password)
              .then(() => qc.invalidateQueries({ queryKey: ['me'] }))
              .catch((err: unknown) => setError(err instanceof Error ? err.message : 'Sign-in failed'))
              .finally(() => {
                setBusy(false);
                setPassword('');
              });
          }}
        >
          {adminsOnly && (
            <p className="text-xs text-muted">
              Password sign-in is reserved to administrators for emergency access. Everyone else signs in with{' '}
              {provider}.
            </p>
          )}
          <Field label="Username">
            {(id) => (
              <Input
                id={id}
                name="username"
                autoComplete="username"
                autoFocus={!sso}
                required
                aria-invalid={error ? true : undefined}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            )}
          </Field>
          <Field label="Password">
            {(id) => (
              <Input
                id={id}
                name="password"
                type="password"
                autoComplete="current-password"
                required
                aria-invalid={error ? true : undefined}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            )}
          </Field>
          {error && <InlineError message={error} />}
          <Button type="submit" variant={sso ? 'default' : 'primary'} disabled={busy}>
            {busy && <Spinner />} Sign in
          </Button>
        </form>
        {backend.mock && (
          <p className="rounded-md bg-warn-soft px-2.5 py-1.5 text-xs text-warn">
            Demo build with mock data. Sign in as <b>admin</b>, <b>operator</b> or <b>viewer</b> with the
            password <b>demo</b>
            {sso && <>, or with {sso.ssoName} (signs you in as a single sign-on operator)</>}.
          </p>
        )}
      </div>
    </main>
  );
}
