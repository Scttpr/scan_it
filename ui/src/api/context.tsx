import type { Client } from '@connectrpc/connect';
import { createClient } from '@connectrpc/connect';
import type { ReactNode } from 'react';
import { createContext, useContext, useMemo } from 'react';

import { ChangeService } from '@/gen/scanit/v1/changes_pb';
import { MaintenanceService } from '@/gen/scanit/v1/maintenance_pb';
import { RetentionService } from '@/gen/scanit/v1/retention_pb';
import { AdminService, QueryService } from '@/gen/scanit/v1/query_pb';
import { UserService } from '@/gen/scanit/v1/users_pb';

import type { Backend } from './backend';

interface Api {
  backend: Backend;
  query: Client<typeof QueryService>;
  admin: Client<typeof AdminService>;
  /** The change feed (`scanit.v1.ChangeService`): same transport, session and CSRF header. */
  changes: Client<typeof ChangeService>;
  /** User administration (admin) and the caller's own password (`scanit.v1.UserService`). */
  users: Client<typeof UserService>;
  /** Maintenance windows for active jobs (`scanit.v1.MaintenanceService`). */
  maintenance: Client<typeof MaintenanceService>;
  /** Retention periods, read-only (`scanit.v1.RetentionService`, admin). */
  retention: Client<typeof RetentionService>;
}

const ApiContext = createContext<Api | null>(null);

export function ApiProvider({ backend, children }: { backend: Backend; children: ReactNode }) {
  const value = useMemo<Api>(
    () => ({
      backend,
      query: createClient(QueryService, backend.transport),
      admin: createClient(AdminService, backend.transport),
      changes: createClient(ChangeService, backend.transport),
      users: createClient(UserService, backend.transport),
      maintenance: createClient(MaintenanceService, backend.transport),
      retention: createClient(RetentionService, backend.transport),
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
