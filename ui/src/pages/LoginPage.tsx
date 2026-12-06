import { useQueryClient } from '@tanstack/react-query';
import { Network } from 'lucide-react';
import { useState } from 'react';

import { useApi } from '@/api/context';
import { useDocumentTitle } from '@/components/shell/RouteAnnouncer';
import { Button, Field, InlineError, Input, Spinner } from '@/components/ui';

/** `signedOut`: a session of this tab ended (expired, the URL still names the page; or signed out, at /). */
export function LoginPage({ signedOut = false }: { signedOut?: boolean }) {
  const { backend } = useApi();
  const qc = useQueryClient();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useDocumentTitle('Sign in');

  return (
    <main className="flex h-full items-center justify-center p-4">
      <form
        aria-label="Sign in"
        className="flex w-full max-w-sm flex-col gap-4 rounded-lg border border-border bg-surface p-6 shadow-pop"
        onSubmit={(e) => {
          e.preventDefault();
          setBusy(true);
          setError('');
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
        <Field label="Username">
          {(id) => (
            <Input
              id={id}
              name="username"
              autoComplete="username"
              autoFocus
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
        <Button type="submit" variant="primary" disabled={busy}>
          {busy && <Spinner />} Sign in
        </Button>
        {backend.mock && (
          <p className="rounded-md bg-warn-soft px-2.5 py-1.5 text-xs text-warn">
            Demo build with mock data. Sign in as <b>admin</b>, <b>operator</b> or <b>viewer</b> with the
            password <b>demo</b>.
          </p>
        )}
      </form>
    </main>
  );
}
