import { describe, expect, it, vi } from 'vitest';

import { createHttpAuth, CSRF_HEADER, csrfInterceptor } from './backend';

function fakeFetch(status: number, body?: unknown) {
  return vi.fn(
    async (_input: RequestInfo | URL, _init?: RequestInit) =>
      new Response(body === undefined ? null : JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
      }),
  );
}

describe('http auth', () => {
  it('reads the session with credentials and maps 401 to "signed out"', async () => {
    const ok = fakeFetch(200, { subject: 'alice', email: 'a@example.org', role: 'operator' });
    await expect(createHttpAuth('https://api.test', ok as typeof fetch).me()).resolves.toEqual({
      subject: 'alice',
      email: 'a@example.org',
      role: 'operator',
    });
    expect(ok.mock.calls[0]![0]).toBe('https://api.test/auth/me');
    expect(ok.mock.calls[0]![1]).toMatchObject({ credentials: 'include' });
    await expect(createHttpAuth('', fakeFetch(401) as typeof fetch).me()).resolves.toBeNull();
  });

  it('falls back to the least privileged role for unknown values', async () => {
    const f = fakeFetch(200, { subject: 'x', role: 'superuser' });
    expect((await createHttpAuth('', f as typeof fetch).me())!.role).toBe('viewer');
  });

  it('sends the CSRF header and the cookie on login and logout', async () => {
    const f = fakeFetch(204);
    const auth = createHttpAuth('', f as typeof fetch);
    await auth.login('alice', 's3cret');
    await auth.logout();
    for (const call of f.mock.calls) {
      expect(call[1]).toMatchObject({ method: 'POST', credentials: 'include' });
      expect((call[1]!.headers as Record<string, string>)[CSRF_HEADER]).toBe('1');
    }
    expect(JSON.parse(f.mock.calls[0]![1]!.body as string)).toEqual({
      username: 'alice',
      password: 's3cret',
    });
  });

  it('reports bad credentials without leaking details', async () => {
    await expect(createHttpAuth('', fakeFetch(401) as typeof fetch).login('a', 'b')).rejects.toThrow(
      'Invalid username or password',
    );
  });

  it('tells how long to wait when sign-in is slowed down', async () => {
    const f = vi.fn(
      async () =>
        new Response(JSON.stringify({ error: 'too many attempts, try again later' }), {
          status: 429,
          headers: { 'Content-Type': 'application/json', 'Retry-After': '31' },
        }),
    );
    await expect(createHttpAuth('', f as typeof fetch).login('a', 'b')).rejects.toThrow(
      'Too many attempts. Try again in 31 s.',
    );
    // Without the header, the server's own words.
    await expect(
      createHttpAuth(
        '',
        fakeFetch(429, { error: 'too many attempts, try again later' }) as typeof fetch,
      ).login('a', 'b'),
    ).rejects.toThrow('Too many attempts, try again later.');
  });

  it('does not report a refused request (403) as a wrong password', async () => {
    const f = fakeFetch(403, { error: 'missing X-Scanit-Csrf header' });
    const err = createHttpAuth('', f as typeof fetch).login('a', 'b');
    await expect(err).rejects.toThrow(
      'The server refused the sign-in request (missing X-Scanit-Csrf header).',
    );
    await expect(createHttpAuth('', fakeFetch(500) as typeof fetch).login('a', 'b')).rejects.toThrow(
      'Sign-in failed (HTTP 500)',
    );
  });

  it('never persists credentials in web storage', async () => {
    const auth = createHttpAuth('', fakeFetch(204) as typeof fetch);
    await auth.login('alice', 's3cret');
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });
});

describe('csrf interceptor', () => {
  it('adds the header to every RPC', async () => {
    const header = new Headers();
    const next = vi.fn(async (req: unknown) => req);
    await csrfInterceptor(next as never)({ header } as never);
    expect(header.get(CSRF_HEADER)).toBe('1');
    expect(next).toHaveBeenCalledOnce();
  });
});
