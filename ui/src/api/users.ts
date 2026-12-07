/** Hooks for the sign-in options, user administration and the caller's own password. */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import type { UpdateUserRequest } from '@/gen/scanit/v1/users_pb';

import type { AuthConfig } from './backend';
import { useApi } from './context';

const PASSWORD_ONLY: AuthConfig = { sso: false, ssoName: '', localLogin: 'all' };

/** What the sign-in page offers. A backend without `config` (or a failure) means password only. */
export function useAuthConfig() {
  const { backend } = useApi();
  return useQuery({
    queryKey: ['authConfig'],
    queryFn: async () => (backend.auth.config ? backend.auth.config() : PASSWORD_ONLY),
    staleTime: 5 * 60_000,
    retry: false,
  });
}

/** Password policy, the same as the server's (auth.MinPasswordLength). */
export const MIN_PASSWORD_LENGTH = 12;

/**
 * Every account, and who gives single sign-on accounts their role: `app` (admins, on the Users
 * page), `claim` (the identity provider, at each sign-in) or '' (single sign-on is off).
 */
export function useUsers(enabled = true) {
  const { users } = useApi();
  return useQuery({
    queryKey: ['users'],
    queryFn: async () => {
      const res = await users.listUsers({});
      return { users: res.users, roleSource: res.oidcRoleSource };
    },
    staleTime: 15_000,
    enabled,
  });
}

/** Single sign-on accounts waiting for approval (not the rejected ones: those are disabled). */
export const isWaiting = (u: { pending: boolean; disabled: boolean }) => u.pending && !u.disabled;

export function useUserMutations() {
  const { users } = useApi();
  const qc = useQueryClient();
  const refresh = () => qc.invalidateQueries({ queryKey: ['users'] });
  return {
    create: useMutation({
      mutationFn: (p: { username: string; displayName: string; email: string; role: string }) =>
        users.createUser(p),
      onSuccess: refresh,
    }),
    update: useMutation({
      mutationFn: (p: Pick<UpdateUserRequest, 'id' | 'role' | 'disabled' | 'displayName' | 'email'>) =>
        users.updateUser(p),
      onSuccess: refresh,
    }),
    resetPassword: useMutation({
      mutationFn: (id: string) => users.resetPassword({ id }),
      onSuccess: refresh,
    }),
    revokeSessions: useMutation({
      mutationFn: (id: string) => users.revokeUserSessions({ id }),
      onSuccess: refresh,
    }),
    remove: useMutation({
      mutationFn: (id: string) => users.deleteUser({ id }),
      onSuccess: refresh,
    }),
  };
}

export function useChangeMyPassword() {
  const { users } = useApi();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (p: { currentPassword: string; newPassword: string }) => users.changeMyPassword(p),
    // A pending one-time password is cleared: /auth/me says so.
    onSuccess: () => qc.invalidateQueries({ queryKey: ['me'] }),
  });
}
