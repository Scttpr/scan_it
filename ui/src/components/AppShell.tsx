import { useQueryClient } from '@tanstack/react-query';
import {
  Building2,
  ChevronDown,
  ChevronRight,
  Keyboard,
  KeyRound,
  LogOut,
  Search,
  UserRound,
} from 'lucide-react';
import { Suspense, useCallback, useState } from 'react';
import { Outlet, useLocation, useNavigate } from 'react-router';

import type { User } from '@/api/backend';
import { useChangeCounts } from '@/api/changes';
import { useApi } from '@/api/context';
import { forgetSession, useMergeCandidates, useQuarantine } from '@/api/queries';
import { badgeCounts } from '@/components/changes/feed';
import { CommandPalette } from '@/components/CommandPalette';
import { groupLabel, pageFor } from '@/components/shell/nav';
import { Orientation, tourDone } from '@/components/shell/Orientation';
import type { LocalCommand } from '@/components/shell/paletteModel';
import { Rail } from '@/components/shell/Rail';
import { RouteAnnouncer } from '@/components/shell/RouteAnnouncer';
import type { ShortcutCommand } from '@/components/shell/shortcuts';
import { ShortcutsDialog } from '@/components/shell/ShortcutsDialog';
import { focusFilterBar, useGlobalShortcuts } from '@/components/shell/useGlobalShortcuts';
import { TimeWindowPicker } from '@/components/TimeWindowPicker';
import { toast } from '@/components/ui/toast';
import { ChangePasswordDialog } from '@/components/users/ChangePassword';
import {
  Badge,
  Button,
  ErrorState,
  IconButton,
  Kbd,
  LoadingState,
  Menu,
  MenuCheckboxItem,
  MenuContent,
  MenuItem,
  MenuLabel,
  MenuSeparator,
  MenuTrigger,
} from '@/components/ui';
import { useSite } from '@/lib/site';
import { loadJson, removeKey, saveJson } from '@/lib/storage';
import type { ThemeChoice } from '@/lib/theme';
import { useTheme } from '@/lib/theme';
import { useGlobalSearch, useUrlState } from '@/lib/url';

const RAIL_KEY = 'shell.railCollapsed';

/** "local:alice" and "oidc:alice" read as "alice": the provider prefix is not a name. */
const accountName = (subject: string) => subject.replace(/^[a-z][a-z0-9_-]*:/i, '');
const THEMES: Array<[ThemeChoice, string]> = [
  ['system', 'System'],
  ['light', 'Light'],
  ['dark', 'Dark'],
];

/**
 * Site picker drawn as page context ("Plant Lyon ▾"). The native select is laid over the
 * visible name (transparent), so it keeps native keyboard and screen-reader behaviour while
 * the control is as wide as the current name rather than the longest one.
 */
function SitePicker() {
  const { site, sites } = useSite();
  const { patch } = useUrlState();
  const name = site?.name ?? (sites.isLoading ? 'Loading sites…' : 'No site');
  return (
    <div className="relative flex h-8 min-w-0 items-center gap-1.5 rounded-md px-2 hover:bg-surface-3 has-[select:focus-visible]:ring-2 has-[select:focus-visible]:ring-focus">
      <Building2 size={15} className="shrink-0 text-muted" aria-hidden />
      <span aria-hidden className="max-w-24 truncate text-sm font-semibold sm:max-w-56">
        {name}
      </span>
      <ChevronDown size={14} className="shrink-0 text-muted" aria-hidden />
      <label htmlFor="site-switcher" className="sr-only">
        Site
      </label>
      <select
        id="site-switcher"
        className="absolute inset-0 h-full w-full cursor-pointer appearance-none opacity-0 disabled:cursor-default"
        value={site?.id ?? ''}
        disabled={!sites.data?.length}
        onChange={(e) => patch({ site: e.target.value, sel: null, focus: null, path: null, x: null })}
      >
        {!sites.data?.length && <option value="">{name}</option>}
        {sites.data?.map((s) => (
          <option key={s.id} value={s.id}>
            {s.name}
          </option>
        ))}
      </select>
    </div>
  );
}

export function AppShell({ user }: { user: User }) {
  const { backend } = useApi();
  const qc = useQueryClient();
  const { site, sites } = useSite();
  const { choice, setChoice } = useTheme();
  const location = useLocation();
  const navigate = useNavigate();
  const global = useGlobalSearch();
  const [palette, setPalette] = useState(false);
  const [shortcuts, setShortcuts] = useState(false);
  const [changePassword, setChangePassword] = useState(false);
  const [collapsed, setCollapsed] = useState(() =>
    loadJson<boolean>(RAIL_KEY, typeof window !== 'undefined' && window.innerWidth < 1280),
  );
  const [tour, setTour] = useState(() => !tourDone());
  // Identity review is an operator / admin task.
  const canReview = user.role !== 'viewer';
  const review = useMergeCandidates(site?.id, canReview);
  const quarantined = useQuarantine(site?.id, canReview);
  const toReview = (review.data?.total ?? 0) + (quarantined.data?.total ?? 0);
  const changeCounts = useChangeCounts(site?.id);
  const page = pageFor(location.pathname);
  const detail = page && location.pathname !== page.to;

  const toggleRail = useCallback(() => {
    setCollapsed((c) => {
      saveJson(RAIL_KEY, !c);
      return !c;
    });
  }, []);

  useGlobalShortcuts((c: ShortcutCommand) => {
    if (c.type === 'palette') setPalette((o) => !o);
    else if (c.type === 'help') setShortcuts(true);
    else if (c.type === 'rail') toggleRail();
    else if (c.type === 'filter') {
      if (!focusFilterBar()) setPalette(true);
    } else if (c.type === 'go') {
      if (c.to === '/review' && !canReview) return;
      void navigate({ pathname: c.to, search: global });
    }
  });

  const showTour = () => {
    setTour(true);
    // The tips are about the map.
    if (location.pathname !== '/map') void navigate({ pathname: '/map', search: global });
  };

  const onCommand = (c: LocalCommand) => {
    if (c.type === 'rail') toggleRail();
    else if (c.type === 'shortcuts') setShortcuts(true);
    else if (c.type === 'tour') showTour();
  };

  return (
    <div className="flex h-full">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:rounded focus:bg-surface focus:px-3 focus:py-2"
      >
        Skip to content
      </a>
      <Rail
        collapsed={collapsed}
        onToggle={toggleRail}
        canReview={canReview}
        toReview={toReview}
        changes={changeCounts.data ? badgeCounts(changeCounts.data) : undefined}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-12 shrink-0 items-center gap-2 border-b border-border bg-surface px-2 sm:gap-3 sm:px-3">
          <div className="flex min-w-0 shrink items-center gap-1">
            <SitePicker />
            {page && (
              <nav aria-label="You are here" className="hidden min-w-0 items-center gap-1 text-sm md:flex">
                <ChevronRight size={14} className="shrink-0 text-border-strong" aria-hidden />
                {page.group !== 'more' && (
                  <>
                    <span className="text-muted">{groupLabel(page.group)}</span>
                    <ChevronRight size={14} className="shrink-0 text-border-strong" aria-hidden />
                  </>
                )}
                <span className="truncate font-medium" aria-current={detail ? undefined : 'page'}>
                  {page.label}
                </span>
                {detail && (
                  <>
                    <ChevronRight size={14} className="shrink-0 text-border-strong" aria-hidden />
                    <span className="truncate text-muted" aria-current="page">
                      Detail
                    </span>
                  </>
                )}
              </nav>
            )}
          </div>
          {/* Phone width: the search shrinks to its icon so the header never scrolls sideways. */}
          <div className="flex min-w-8 flex-1 justify-end sm:justify-center">
            <button
              type="button"
              onClick={() => setPalette(true)}
              aria-label="Search (Ctrl+K)"
              aria-keyshortcuts="Control+K"
              className="flex h-8 w-8 items-center justify-center gap-2 rounded-md border border-border bg-surface-2 text-sm text-muted transition-colors hover:border-border-strong hover:text-fg sm:w-full sm:max-w-md sm:justify-start sm:px-2.5"
            >
              <Search size={14} aria-hidden />
              <span className="hidden flex-1 truncate text-left sm:inline">
                Search or jump to a device, zone, page…
              </span>
              <span className="hidden sm:contents">
                <Kbd>Ctrl K</Kbd>
              </span>
            </button>
          </div>
          <div className="flex shrink-0 items-center gap-1 sm:gap-1.5">
            {backend.mock && (
              <span className="hidden md:contents">
                <Badge tone="warn" title="Demo data served by the in-browser mock transport">
                  demo data
                </Badge>
              </span>
            )}
            <TimeWindowPicker />
            <span className="hidden sm:contents">
              <IconButton label="Keyboard shortcuts (?)" variant="ghost" onClick={() => setShortcuts(true)}>
                <Keyboard size={15} aria-hidden />
              </IconButton>
            </span>
            <Menu>
              <MenuTrigger asChild>
                <Button variant="ghost" aria-label={`Account: ${user.subject}`} className="px-2">
                  <span
                    aria-hidden
                    className="flex h-6 w-6 items-center justify-center rounded-full bg-surface-3 text-xs font-semibold uppercase"
                  >
                    {accountName(user.subject).slice(0, 1) || <UserRound size={13} />}
                  </span>
                  <ChevronDown size={14} className="text-muted" aria-hidden />
                </Button>
              </MenuTrigger>
              <MenuContent align="end">
                <MenuLabel>Signed in as</MenuLabel>
                <div className="px-2 pb-1">
                  {user.displayName && <div className="font-medium">{user.displayName}</div>}
                  <div className={user.displayName ? 'text-xs text-muted' : 'font-medium'}>
                    {user.subject}
                  </div>
                  {user.email && <div className="text-xs text-muted">{user.email}</div>}
                  <div className="mt-1">
                    <Badge tone="accent">{user.role}</Badge>
                  </div>
                </div>
                <MenuSeparator />
                <MenuLabel>Theme</MenuLabel>
                {THEMES.map(([value, label]) => (
                  <MenuCheckboxItem key={value} checked={choice === value} onSelect={() => setChoice(value)}>
                    {label}
                  </MenuCheckboxItem>
                ))}
                <MenuSeparator />
                <MenuItem onSelect={showTour}>Show orientation tips</MenuItem>
                {user.kind !== 'oidc' && (
                  <MenuItem onSelect={() => setChangePassword(true)}>
                    <KeyRound size={14} aria-hidden /> Change password
                  </MenuItem>
                )}
                <MenuItem
                  onSelect={() => {
                    void backend.auth
                      .logout()
                      .catch(() => undefined)
                      .then((result) => {
                        // A deliberate sign-out keeps no return path: the next person to sign in
                        // on this browser starts from home, not from the previous user's page.
                        void navigate('/', { replace: true });
                        // Show the login page at once and drop everything fetched under the old session.
                        qc.setQueryData(['me'], null);
                        forgetSession(qc);
                        // Query history is per session: forget it (saved queries stay, per user).
                        removeKey(`queryHistory.${user.subject}`);
                        removeKey('queryHistory');
                        removeKey('savedQueries');
                        // Single sign-on: end the session at the identity provider too.
                        if (result?.endSessionUrl) window.location.assign(result.endSessionUrl);
                      });
                  }}
                >
                  <LogOut size={14} aria-hidden /> Sign out
                </MenuItem>
              </MenuContent>
            </Menu>
          </div>
        </header>
        <main id="main" tabIndex={-1} className="flex min-h-0 flex-1 flex-col outline-none">
          {sites.isLoading ? (
            <LoadingState label="Loading sites…" />
          ) : sites.isError ? (
            <ErrorState
              error={sites.error}
              title="Could not load sites"
              onRetry={() => void sites.refetch()}
            />
          ) : (
            <Suspense fallback={<LoadingState />}>
              <Outlet />
            </Suspense>
          )}
        </main>
      </div>
      <CommandPalette
        open={palette}
        onOpenChange={setPalette}
        canReview={canReview}
        railCollapsed={collapsed}
        onCommand={onCommand}
      />
      <ShortcutsDialog open={shortcuts} onOpenChange={setShortcuts} />
      <ChangePasswordDialog
        open={changePassword}
        onOpenChange={setChangePassword}
        onChanged={() => toast('Password changed', 'Your other sessions are signed out.')}
      />
      <RouteAnnouncer />
      {tour && location.pathname === '/map' && <Orientation onClose={() => setTour(false)} />}
    </div>
  );
}
