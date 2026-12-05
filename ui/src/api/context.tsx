import type { Client } from '@connectrpc/connect';
import { createClient } from '@connectrpc/connect';
import type { ReactNode } from 'react';
import { createContext, useContext, useMemo } from 'react';

import { AdminService, QueryService } from '@/gen/scanit/v1/query_pb';

import type { Backend } from './backend';

interface Api {
  backend: Backend;
  query: Client<typeof QueryService>;
  admin: Client<typeof AdminService>;
}

const ApiContext = createContext<Api | null>(null);

export function ApiProvider({ backend, children }: { backend: Backend; children: ReactNode }) {
  const value = useMemo<Api>(
    () => ({
      backend,
      query: createClient(QueryService, backend.transport),
      admin: createClient(AdminService, backend.transport),
    }),
    [backend],
  );
  return <ApiContext.Provider value={value}>{children}</ApiContext.Provider>;
}

export function useApi(): Api {
  const api = useContext(ApiContext);
  if (!api) throw new Error('ApiProvider is missing');
  return api;
}
