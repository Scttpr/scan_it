import type { QueryClient } from '@tanstack/react-query';
import { QueryClientProvider } from '@tanstack/react-query';
import { lazy, useMemo, useState } from 'react';
import {
  createBrowserRouter,
  Link,
  Navigate,
  RouterProvider,
  useLocation,
  useRouteError,
} from 'react-router';

import type { Backend } from '@/api/backend';
import { ApiProvider } from '@/api/context';
import { createQueryClient, useMe } from '@/api/queries';
import { AppShell } from '@/components/AppShell';
import { ErrorState, LoadingState, TooltipProvider } from '@/components/ui';
import { ForcedPasswordChange } from '@/components/users/ChangePassword';
import { Toaster } from '@/components/ui/toast';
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
  const { search } = useLocation();
  return (
    <div className="flex h-full flex-col items-center justify-center gap-2">
      <h1 className="text-lg font-semibold">Page not found</h1>
      <Link to={{ pathname: '/', search }} className="text-accent underline">
        Go to the home page
      </Link>
    </div>
  );
}

/**
 * One page failing to render (a bug, or a chunk that cannot be fetched after an upgrade) must not
 * blank the app: the shell and its navigation stay, and moving to another page clears the error.
 */
function RouteError() {
  const error = useRouteError();
  const chunk =
    error instanceof TypeError && /dynamically imported module|Importing a module/i.test(error.message);
  return (
    <ErrorState
      error={chunk ? new Error('The app was updated. Reload the page to get the new version.') : error}
      title="This page failed to load"
      onRetry={() => window.location.reload()}
      retryLabel="Reload the page"
    />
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
  // Tells the login page that a session of this tab ended (expired or signed out).
  const [wasSignedIn, setWasSignedIn] = useState(false);
  if (user && !wasSignedIn) setWasSignedIn(true);
  const router = useMemo(
    () =>
      user
        ? createBrowserRouter([
            {
              element: <AppShell user={user} />,
              children: [
                {
                  errorElement: <RouteError />,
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
              ],
            },
          ])
        : null,
    // Rebuild only when the identity or role changes; useMe has emptied the cache by then (F-45),
    // so every page of the new router mounts on fresh queries.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [user?.subject, user?.role],
  );
  if (me.isLoading)
    return (
      <main className="h-full">
        <LoadingState label="Checking your session…" />
      </main>
    );
  // Only when there is no answer at all: a failed background re-check keeps the signed-in app.
  if (me.isError && user === undefined)
    return (
      <main className="h-full">
        <ErrorState error={me.error} title="Cannot reach the server" onRetry={() => void me.refetch()} />
      </main>
    );
  // Signed out: the URL is left untouched so the user lands back on the same view after signing in.
  if (!user || !router) return <LoginPage signedOut={wasSignedIn} />;
  // A one-time password: nothing but choosing a new one (the server refuses every other call).
  if (user.mustChangePassword) return <ForcedPasswordChange user={user} />;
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
          <Toaster />
        </TooltipProvider>
      </ApiProvider>
    </QueryClientProvider>
  );
}
