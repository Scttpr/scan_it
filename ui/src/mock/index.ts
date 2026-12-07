/** Entry point of the mock backend. Loaded only when VITE_SCANIT_MOCK=1 (dynamic import). */
import type { Backend, User } from '@/api/backend';

import { createMockServer } from './server';

const SESSION_KEY = 'scanit.mock.role';
const ROLES = ['admin', 'operator', 'viewer'];
/** The demo single sign-on signs in as this operator account. */
const SSO_SESSION = 'sso';
const SSO_USER: User = {
  subject: 'oidc:dana',
  email: 'dana@example.com',
  role: 'operator',
  kind: 'oidc',
  displayName: 'Dana Ops',
};

function readSession(): string | null {
  try {
    const r = window.sessionStorage.getItem(SESSION_KEY);
    return r && (ROLES.includes(r) || r === SSO_SESSION) ? r : null;
  } catch {
    return null;
  }
}

let memorySession: string | null = null;

function remember(session: string | null) {
  memorySession = session;
  try {
    // A role name, not a credential: lets the demo survive a page reload.
    if (session) window.sessionStorage.setItem(SESSION_KEY, session);
    else window.sessionStorage.removeItem(SESSION_KEY);
  } catch {
    // ignore
  }
}

export function createMockBackend(): Backend {
  const session = () => memorySession ?? readSession();
  const getRole = () => (session() === SSO_SESSION ? SSO_USER.role : session());
  const getSubject = () => (session() === SSO_SESSION ? SSO_USER.subject : session());
  const server = createMockServer(getRole, Date.now(), getSubject);
  // The demo shows the "waiting for approval" page when opened at /?sso_pending=1, as after a
  // first single sign-on on a server whose roles are managed in scanit.
  let demoPending = new URLSearchParams(window.location.search).get('sso_pending') === '1';
  const user = (): User | null => {
    const s = session();
    if (s === SSO_SESSION) return SSO_USER;
    return s
      ? {
          subject: s,
          email: `${s}@demo.scanit.local`,
          role: s as User['role'],
          kind: 'local',
          displayName: '',
        }
      : null;
  };
  return {
    mock: true,
    transport: server.transport,
    auth: {
      async me() {
        return user();
      },
      async login(username, password) {
        await new Promise((r) => setTimeout(r, 250));
        if (!ROLES.includes(username) || password !== 'demo') throw new Error('Invalid username or password');
        remember(username);
      },
      async logout() {
        remember(null);
        demoPending = false;
      },
      async config() {
        return {
          sso: true,
          ssoName: 'Demo SSO',
          localLogin: 'all',
          ...(demoPending && { ssoPending: { name: 'erin@example.com', displayName: 'Erin New' } }),
        };
      },
      async startSso() {
        // No identity provider in the demo: signed in at once as a single sign-on operator.
        await new Promise((r) => setTimeout(r, 250));
        demoPending = false;
        remember(SSO_SESSION);
      },
    },
  };
}
