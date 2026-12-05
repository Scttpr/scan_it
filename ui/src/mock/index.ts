/** Entry point of the mock backend. Loaded only when VITE_SCANIT_MOCK=1 (dynamic import). */
import type { Backend, User } from '@/api/backend';

import { createMockServer } from './server';

const SESSION_KEY = 'scanit.mock.role';
const ROLES = ['admin', 'operator', 'viewer'];

function readRole(): string | null {
  try {
    const r = window.sessionStorage.getItem(SESSION_KEY);
    return r && ROLES.includes(r) ? r : null;
  } catch {
    return null;
  }
}

let memoryRole: string | null = null;

export function createMockBackend(): Backend {
  const getRole = () => memoryRole ?? readRole();
  const server = createMockServer(getRole);
  const user = (): User | null => {
    const role = getRole();
    return role ? { subject: role, email: `${role}@demo.scanit.local`, role: role as User['role'] } : null;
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
        memoryRole = username;
        try {
          // A role name, not a credential: lets the demo survive a page reload.
          window.sessionStorage.setItem(SESSION_KEY, username);
        } catch {
          // ignore
        }
      },
      async logout() {
        memoryRole = null;
        try {
          window.sessionStorage.removeItem(SESSION_KEY);
        } catch {
          // ignore
        }
      },
    },
  };
}
