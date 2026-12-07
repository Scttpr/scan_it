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
  /** `local` (name and password kept by scanit) or `oidc` (single sign-on). Absent means local. */
  kind?: 'local' | 'oidc';
  displayName?: string;
  /** Signed in with a one-time password: the app shows nothing but the password change. */
  mustChangePassword?: boolean;
}

/** What the sign-in page offers (`GET /auth/config`). */
export interface AuthConfig {
  /** Single sign-on is configured; `ssoName` is the provider's name for the button. */
  sso: boolean;
  ssoName: string;
  /** `admins`: password sign-in is reserved to local admins (break-glass). */
  localLogin: 'all' | 'admins';
  /**
   * This browser's single sign-on waits for an administrator's approval (roles managed in
   * scanit): the names the identity provider gave, for display only. There is no session.
   */
  ssoPending?: { name: string; displayName: string };
}

export interface LogoutResult {
  /** Where to end the session at the identity provider (single sign-on), if anywhere. */
  endSessionUrl?: string;
}

export interface AuthApi {
  /** Resolves to null when there is no session. */
  me(): Promise<User | null>;
  login(username: string, password: string): Promise<void>;
  logout(): Promise<LogoutResult | void>;
  /** Absent: no sign-in options beyond the password. */
  config?(): Promise<AuthConfig>;
  /** Leaves for the identity provider; `returnTo` is the app path to come back to. */
  startSso?(returnTo: string): Promise<void>;
}

const NO_SSO: AuthConfig = { sso: false, ssoName: '', localLogin: 'all' };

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

export function createHttpAuth(
  base: string,
  fetchImpl: typeof fetch = (...a) => fetch(...a),
): Required<AuthApi> {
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
        kind: body.kind === 'oidc' ? 'oidc' : 'local',
        displayName: typeof body.display_name === 'string' ? body.display_name : '',
        mustChangePassword: body.must_change_password === true,
      };
    },
    async config() {
      const res = await fetchImpl(`${base}/auth/config`, {
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });
      // An older server has no /auth/config: password sign-in only.
      if (!res.ok) return NO_SSO;
      const body = (await res.json()) as Record<string, unknown>;
      const out: AuthConfig = {
        sso: body.sso === true,
        ssoName: typeof body.sso_name === 'string' && body.sso_name ? body.sso_name : 'single sign-on',
        localLogin: body.local_login === 'admins' ? 'admins' : 'all',
      };
      const p = body.sso_pending as Record<string, unknown> | null | undefined;
      if (p && typeof p === 'object' && typeof p.name === 'string' && p.name)
        out.ssoPending = {
          name: p.name,
          displayName: typeof p.display_name === 'string' ? p.display_name : '',
        };
      return out;
    },
    async startSso(returnTo) {
      // A full-page navigation: the server redirects to the identity provider.
      window.location.assign(`${base}/auth/oidc/start?return=${encodeURIComponent(returnTo)}`);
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
      if (res.status !== 200) return {};
      try {
        const body = (await res.json()) as { end_session_url?: unknown };
        const url = typeof body.end_session_url === 'string' ? body.end_session_url : '';
        // Only ever an https address given by our own server.
        return /^https:\/\//i.test(url) ? { endSessionUrl: url } : {};
      } catch {
        return {};
      }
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
