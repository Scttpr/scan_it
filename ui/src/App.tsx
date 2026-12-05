import type { QueryClient } from '@tanstack/react-query';
import { QueryClientProvider, useQueryClient } from '@tanstack/react-query';
import { lazy, useEffect, useMemo, useRef } from 'react';
import { createBrowserRouter, Navigate, RouterProvider, useLocation } from 'react-router';

import type { Backend } from '@/api/backend';
import { ApiProvider } from '@/api/context';
import { createQueryClient, useMe } from '@/api/queries';
import { AppShell } from '@/components/AppShell';
import { ErrorState, LoadingState, TooltipProvider } from '@/components/ui';
import { LoginPage } from '@/pages/LoginPage';

// Pages are split into their own chunks; the login screen stays in the entry chunk.
const HomePage = lazy(() => import('@/pages/HomePage').then((m) => ({ default: m.HomePage })));
const MapPage = lazy(() => import('@/pages/MapPage').then((m) => ({ default: m.MapPage })));
const DevicesPage = lazy(() => import('@/pages/DevicesPage').then((m) => ({ default: m.DevicesPage })));
const DevicePage = lazy(() => import('@/pages/DevicePage').then((m) => ({ default: m.DevicePage })));
const FlowsPage = lazy(() => import('@/pages/FlowsPage').then((m) => ({ default: m.FlowsPage })));
const ReviewPage = lazy(() => import('@/pages/ReviewPage').then((m) => ({ default: m.ReviewPage })));
const AdminPage = lazy(() => import('@/pages/AdminPage').then((m) => ({ default: m.AdminPage })));
const RemoteAccessPage = lazy(() =>
  import('@/pages/RemoteAccessPage').then((m) => ({ default: m.RemoteAccessPage })),
);
const CoveragePage = lazy(() => import('@/pages/CoveragePage').then((m) => ({ default: m.CoveragePage })));
const ChangesPage = lazy(() => import('@/pages/ChangesPage').then((m) => ({ default: m.ChangesPage })));
const HelpPage = lazy(() => import('@/pages/HelpPage').then((m) => ({ default: m.HelpPage })));

function NotFound() {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-2">
      <p className="text-lg font-semibold">Page not found</p>
      <a href="/" className="text-accent underline">
        Go to the home page
      </a>
    </div>
  );
}

/** Keeps the global parameters (site, time window) when redirecting. */
function ToHome() {
  const { search } = useLocation();
  return <Navigate to={{ pathname: '/', search }} replace />;
}

function Root() {
  const me = useMe();
  const user = me.data;
  // Nothing fetched under one identity or role may be shown under another: when the signed-in
  // user changes (sign-out, expired session, another account), drop every cached response.
  const qc = useQueryClient();
  const identity = user ? `${user.subject}|${user.role}` : '';
  const last = useRef(identity);
  useEffect(() => {
    const previous = last.current;
    if (previous === identity) return;
    last.current = identity;
    // The first sign-in of the tab has nothing to forget (and must not cancel the first fetches).
    if (!previous) return;
    // Reset, not remove: active queries refetch under the new identity instead of hanging.
    void qc.resetQueries({ predicate: (q) => q.queryKey[0] !== 'me' });
  }, [identity, qc]);
  const router = useMemo(
    () =>
      user
        ? createBrowserRouter([
            {
              element: <AppShell user={user} />,
              children: [
                { path: '/', element: <HomePage user={user} /> },
                { path: '/home', element: <ToHome /> },
                { path: '/login', element: <ToHome /> },
                { path: '/map', element: <MapPage /> },
                { path: '/devices', element: <DevicesPage /> },
                { path: '/devices/:id', element: <DevicePage /> },
                { path: '/flows', element: <FlowsPage key="flows" mode="flows" /> },
                { path: '/external', element: <FlowsPage key="external" mode="external" /> },
                { path: '/remote', element: <RemoteAccessPage user={user} /> },
                { path: '/coverage', element: <CoveragePage /> },
                { path: '/help', element: <HelpPage /> },
                { path: '/changes', element: <ChangesPage /> },
                { path: '/review', element: <ReviewPage user={user} /> },
                { path: '/admin', element: <AdminPage user={user} /> },
                { path: '*', element: <NotFound /> },
              ],
            },
          ])
        : null,
    // Rebuild only when the identity or role changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [user?.subject, user?.role],
  );
  if (me.isLoading) return <LoadingState label="Checking your session…" />;
  if (me.isError)
    return <ErrorState error={me.error} title="Cannot reach the server" onRetry={() => void me.refetch()} />;
  // Signed out: the URL is left untouched so the user lands back on the same view after signing in.
  if (!user || !router) return <LoginPage />;
  return <RouterProvider router={router} />;
}

/** `client` lets tests inspect the cache; the app creates its own. */
export function App({ backend, client }: { backend: Backend; client?: QueryClient }) {
  const queryClient = useMemo(() => client ?? createQueryClient(), [client]);
  return (
    <QueryClientProvider client={queryClient}>
      <ApiProvider backend={backend}>
        <TooltipProvider>
          <Root />
        </TooltipProvider>
      </ApiProvider>
    </QueryClientProvider>
  );
}
