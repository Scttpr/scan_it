/**
 * F-45: nothing fetched under one identity may be shown (or even sit in the cache) once
 * another identity is known. The cache must already be empty at the moment `me` changes, not
 * one render later, otherwise the next user's pages mount on the previous user's data.
 */
import type { QueryClient } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import type { User } from '@/api/backend';
import { createQueryClient } from '@/api/queries';
import { App } from '@/App';
import { mockBackend } from '@/test/render';

const SECRET = 'siemens-rs-042';

function cacheText(client: QueryClient) {
  return JSON.stringify(
    client
      .getQueryCache()
      .getAll()
      .filter((q) => q.queryKey[0] !== 'me')
      .map((q) => q.state.data),
    (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v),
  );
}

/** Records what the rest of the cache held each time the `me` query received new data. */
function watchMe(client: QueryClient) {
  const seen: { me: User | null | undefined; cache: string }[] = [];
  client.getQueryCache().subscribe((e) => {
    if (e.type === 'updated' && e.query.queryKey[0] === 'me' && e.action.type === 'success')
      seen.push({ me: e.query.state.data as User | null, cache: cacheText(client) });
  });
  return seen;
}

async function operatorOnRemote() {
  const backend = mockBackend('operator');
  const client = createQueryClient();
  window.history.pushState({}, '', '/remote?site=site-lyon&q=vendor:siemens');
  render(<App backend={backend} client={client} />);
  expect(
    await screen.findByRole('list', { name: 'Third-party access paths' }, { timeout: 10000 }),
  ).toHaveTextContent(SECRET);
  expect(cacheText(client)).toContain(SECRET);
  return { backend, client };
}

describe('F-45: the cache follows the signed-in subject', () => {
  it('is empty when `me` reports another user, before that user sees anything', async () => {
    const { backend, client } = await operatorOnRemote();
    const seen = watchMe(client);
    // The operator's session ended and a viewer signed in from another tab: no call failed here,
    // the next /auth/me simply answers with someone else.
    await backend.auth.login('viewer', 'demo');
    await client.invalidateQueries({ queryKey: ['me'] });
    await waitFor(() => expect(seen.some((s) => s.me?.role === 'viewer')).toBe(true));
    const atSwitch = seen.find((s) => s.me?.role === 'viewer')!;
    expect(atSwitch.cache).not.toContain(SECRET);
    await screen.findAllByText('shown to operators and admins', {}, { timeout: 10000 });
    expect(document.body.textContent).not.toContain(SECRET);
    expect(cacheText(client)).not.toContain(SECRET);
  }, 30000);

  it('is empty when `me` reports the session gone', async () => {
    const { backend, client } = await operatorOnRemote();
    const seen = watchMe(client);
    await backend.auth.logout();
    await client.invalidateQueries({ queryKey: ['me'] });
    await screen.findByLabelText('Username', {}, { timeout: 8000 });
    const atExpiry = seen.find((s) => s.me === null)!;
    expect(atExpiry.cache).not.toContain(SECRET);
    expect(cacheText(client)).not.toContain(SECRET);
  }, 30000);
});
