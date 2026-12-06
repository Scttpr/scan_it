/**
 * Backend selection. The real backend talks Connect RPC to `VITE_SCANIT_API` (default:
 * same origin) with the session cookie; the mock is an in-browser implementation that is
 * only reachable when the build was made with VITE_SCANIT_MOCK=1.
 */
import type { Interceptor, Transport } from '@connectrpc/connect';
import { createConnectTransport } from '@connectrpc/connect-web';

export interface User {
  subject: string;
  email: string;
  role: 'viewer' | 'operator' | 'admin';
}

export interface AuthApi {
  /** Resolves to null when there is no session. */
  me(): Promise<User | null>;
  login(username: string, password: string): Promise<void>;
  logout(): Promise<void>;
}

export interface Backend {
  mock: boolean;
  transport: Transport;
  auth: AuthApi;
}

export const CSRF_HEADER = 'X-Scanit-Csrf';

export function apiBase(): string {
  const raw = (import.meta.env.VITE_SCANIT_API as string | undefined) ?? '';
  return raw.replace(/\/+$/, '');
}

function normaliseRole(role: unknown): User['role'] {
  return role === 'admin' || role === 'operator' ? role : 'viewer';
}

/** The `error` field of a JSON error body, or '' when there is none. */
async function serverMessage(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { error?: unknown };
    return typeof body.error === 'string' ? body.error.trim() : '';
  } catch {
    return '';
  }
}

const sentence = (s: string) => s.charAt(0).toUpperCase() + s.slice(1).replace(/\.?$/, '.');

export function createHttpAuth(base: string, fetchImpl: typeof fetch = (...a) => fetch(...a)): AuthApi {
  return {
    async me() {
      const res = await fetchImpl(`${base}/auth/me`, {
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });
      if (res.status === 401) return null;
      if (!res.ok) throw new Error(`Server answered ${res.status} to /auth/me`);
      const body = (await res.json()) as Record<string, unknown>;
      return {
        subject: typeof body.subject === 'string' ? body.subject : '',
        email: typeof body.email === 'string' ? body.email : '',
        role: normaliseRole(body.role),
      };
    },
    async login(username, password) {
      const res = await fetchImpl(`${base}/auth/login`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json', [CSRF_HEADER]: '1' },
        body: JSON.stringify({ username, password }),
      });
      if (res.ok) return;
      if (res.status === 401) throw new Error('Invalid username or password');
      const said = await serverMessage(res);
      if (res.status === 429) {
        // The server slows down repeated failures; even the right password waits it out.
        const wait = Number(res.headers.get('Retry-After'));
        throw new Error(
          Number.isFinite(wait) && wait > 0
            ? `Too many attempts. Try again in ${Math.ceil(wait)} s.`
            : sentence(said || 'too many attempts, try again later'),
        );
      }
      // 403 is a refused request (cross-origin, missing CSRF header), not a wrong password.
      if (res.status === 403)
        throw new Error(
          `The server refused the sign-in request${said ? ` (${said})` : ''}. Reload the page and try again.`,
        );
      throw new Error(
        said ? `Sign-in failed (HTTP ${res.status}): ${said}` : `Sign-in failed (HTTP ${res.status})`,
      );
    },
    async logout() {
      const res = await fetchImpl(`${base}/auth/logout`, {
        method: 'POST',
        credentials: 'include',
        headers: { [CSRF_HEADER]: '1' },
      });
      if (!res.ok && res.status !== 401) throw new Error(`Sign-out failed (HTTP ${res.status})`);
    },
  };
}

/** Every Connect call is a POST, so every call carries the CSRF header. */
export const csrfInterceptor: Interceptor = (next) => (req) => {
  req.header.set(CSRF_HEADER, '1');
  return next(req);
};

export function createHttpBackend(): Backend {
  const base = apiBase();
  return {
    mock: false,
    transport: createConnectTransport({
      baseUrl: base || window.location.origin,
      interceptors: [csrfInterceptor],
      fetch: (input, init) => fetch(input, { ...init, credentials: 'include' }),
    }),
    auth: createHttpAuth(base),
  };
}

export async function loadBackend(): Promise<Backend> {
  if (import.meta.env.VITE_SCANIT_MOCK === '1') {
    const { createMockBackend } = await import('@/mock');
    return createMockBackend();
  }
  return createHttpBackend();
}
