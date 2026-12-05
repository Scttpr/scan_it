import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render } from '@testing-library/react';
import type { ReactElement } from 'react';
import { MemoryRouter, useLocation } from 'react-router';

import type { Backend, User } from '@/api/backend';
import { ApiProvider } from '@/api/context';
import { TooltipProvider } from '@/components/ui';
import { createMockServer } from '@/mock/server';

export const TEST_NOW = Date.UTC(2026, 11, 4, 12, 0, 0);

export function mockBackend(role: User['role'] | null = 'admin'): Backend {
  let current = role;
  const server = createMockServer(() => current, TEST_NOW);
  return {
    mock: true,
    transport: server.transport,
    auth: {
      me: async () => (current ? { subject: current, email: '', role: current } : null),
      login: async (u, p) => {
        if (p !== 'demo') throw new Error('Invalid username or password');
        current = u as User['role'];
      },
      logout: async () => {
        current = null;
      },
    },
  };
}

let lastLocation = '';
function LocationProbe() {
  const l = useLocation();
  lastLocation = l.pathname + l.search;
  return null;
}
export const currentLocation = () => lastLocation;

export function renderApp(ui: ReactElement, opts: { route?: string; backend?: Backend } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <ApiProvider backend={opts.backend ?? mockBackend()}>
        <TooltipProvider>
          <MemoryRouter initialEntries={[opts.route ?? '/']}>
            <LocationProbe />
            {ui}
          </MemoryRouter>
        </TooltipProvider>
      </ApiProvider>
    </QueryClientProvider>,
  );
}
