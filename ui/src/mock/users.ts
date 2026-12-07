/** In-browser UserService for the demo build and tests, with the server's safety rules. */
import { create } from '@bufbuild/protobuf';
import type { ServiceImpl } from '@connectrpc/connect';
import { Code, ConnectError } from '@connectrpc/connect';

import type { MessageInitShape } from '@bufbuild/protobuf';

import type { UserAccount, UserService } from '@/gen/scanit/v1/users_pb';
import { UserAccountSchema, UserKind } from '@/gen/scanit/v1/users_pb';
import { msToTs } from '@/lib/format';

const ROLES = ['viewer', 'operator', 'admin'];
const ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';

function oneTimePassword(): string {
  const bytes = new Uint8Array(20);
  crypto.getRandomValues(bytes);
  let out = '';
  bytes.forEach((b, i) => {
    if (i > 0 && i % 5 === 0) out += '-';
    out += ALPHABET[b % ALPHABET.length];
  });
  return out;
}

const fail = (msg: string, code: Code) => new ConnectError(msg, code);

/**
 * `getSubject` is the signed-in account (null: signed out), `getRole` its role. The demo accounts
 * are named after their role, like the mock sign-in.
 */
export function createUserService(
  getSubject: () => string | null,
  getRole: () => string | null,
  now: number,
  oidcRoleSource: 'app' | 'claim' = 'app',
): ServiceImpl<typeof UserService> {
  const appRoles = oidcRoleSource === 'app';
  const HOUR = 3_600_000;
  let seq = 0;
  const user = (
    p: MessageInitShape<typeof UserAccountSchema> & { subject: string; role: string },
  ): UserAccount =>
    create(UserAccountSchema, {
      id: `user-${++seq}`,
      kind: UserKind.LOCAL,
      createdAt: msToTs(now - 90 * 24 * HOUR),
      ...p,
    });
  const users: UserAccount[] = [
    user({
      subject: 'admin',
      role: 'admin',
      displayName: 'Demo admin',
      lastLogin: msToTs(now - HOUR),
      activeSessions: 1,
    }),
    user({ subject: 'operator', role: 'operator', lastLogin: msToTs(now - 26 * HOUR), activeSessions: 1 }),
    user({ subject: 'viewer', role: 'viewer', lastLogin: msToTs(now - 5 * 24 * HOUR) }),
    user({
      subject: 'oidc:dana',
      role: 'operator',
      kind: UserKind.OIDC,
      displayName: 'Dana Ops',
      email: 'dana@example.com',
      issuer: 'https://idp.example.com',
      lastLogin: msToTs(now - 3 * HOUR),
      activeSessions: 2,
    }),
    user({
      subject: 'local:former',
      role: 'viewer',
      disabled: true,
      lastLogin: msToTs(now - 60 * 24 * HOUR),
    }),
  ];
  // A first single sign-on, waiting for an admin (no role, no session); in claim mode, a request
  // left over from app mode.
  users.push(
    user({
      subject: 'oidc:erin',
      role: '',
      pending: true,
      kind: UserKind.OIDC,
      displayName: 'Erin New',
      email: 'erin@example.com',
      issuer: 'https://idp.example.com',
      createdAt: msToTs(now - 2 * HOUR),
      lastLogin: msToTs(now - 2 * HOUR),
    }),
  );

  const admin = () => {
    if (!getSubject()) throw fail('sign in first', Code.Unauthenticated);
    if (getRole() !== 'admin') throw fail('your role does not allow this', Code.PermissionDenied);
  };
  const find = (id: string) => {
    const u = users.find((x) => x.id === id);
    if (!u) throw fail('user not found', Code.NotFound);
    return u;
  };
  const isSelf = (u: UserAccount) => u.subject === getSubject();
  const lastAdmin = (u: UserAccount) =>
    u.role === 'admin' && !u.disabled && !users.some((x) => x !== u && x.role === 'admin' && !x.disabled);
  const pre = (msg: string) => fail(msg, Code.FailedPrecondition);
  const copy = (u: UserAccount) => create(UserAccountSchema, u);

  return {
    async listUsers() {
      admin();
      return { users: users.map(copy), oidcRoleSource };
    },
    async createUser(req) {
      admin();
      const name = req.username.trim().toLowerCase();
      if (!/^[a-z0-9._@-]{1,64}$/.test(name))
        throw fail(
          "user name must be 1 to 64 characters of letters, digits, '.', '_', '-' or '@'",
          Code.InvalidArgument,
        );
      if (!ROLES.includes(req.role))
        throw fail('role must be viewer, operator or admin', Code.InvalidArgument);
      const subject = `local:${name}`;
      if (users.some((u) => u.subject === subject))
        throw fail('an account with this name already exists', Code.AlreadyExists);
      const u = user({
        subject,
        role: req.role,
        displayName: req.displayName.trim(),
        email: req.email.trim(),
        mustChangePassword: true,
        createdAt: msToTs(Date.now()),
      });
      users.push(u);
      return { user: copy(u), oneTimePassword: oneTimePassword() };
    },
    async updateUser(req) {
      admin();
      const u = find(req.id);
      const oidc = u.kind === UserKind.OIDC;
      if (oidc && (req.displayName !== undefined || req.email !== undefined))
        throw pre('the name and e-mail of a single sign-on account come from the identity provider');
      if (oidc && req.role !== undefined && !appRoles)
        throw pre('the role of a single sign-on account comes from the identity provider at each sign-in');
      if (req.role !== undefined && !ROLES.includes(req.role))
        throw fail('role must be viewer, operator or admin', Code.InvalidArgument);
      if (u.pending && u.disabled && req.role !== undefined)
        throw pre('this request was rejected: enable the account first, then approve it');
      const roleChange = req.role !== undefined && req.role !== u.role;
      const disable = req.disabled === true && !u.disabled;
      if (isSelf(u) && roleChange) throw pre('you cannot change your own role: ask another admin');
      if (isSelf(u) && disable) throw pre('you cannot disable your own account');
      if ((disable || (roleChange && req.role !== 'admin')) && lastAdmin(u))
        throw pre('this is the last active admin: make another account admin first');
      if (roleChange) {
        u.role = req.role!;
        u.pending = false; // a role approves a waiting account
      }
      if (req.displayName !== undefined) u.displayName = req.displayName.trim();
      if (req.email !== undefined) u.email = req.email.trim();
      if (req.disabled !== undefined) u.disabled = req.disabled;
      if (roleChange || disable) u.activeSessions = 0;
      return { user: copy(u) };
    },
    async resetPassword(req) {
      admin();
      const u = find(req.id);
      if (u.kind === UserKind.OIDC) throw pre('a single sign-on account has no scanit password');
      if (isSelf(u)) throw pre('use Change password for your own account');
      u.mustChangePassword = true;
      u.activeSessions = 0;
      return { oneTimePassword: oneTimePassword() };
    },
    async revokeUserSessions(req) {
      admin();
      const u = find(req.id);
      const n = u.activeSessions;
      u.activeSessions = 0;
      return { sessionsEnded: n };
    },
    async deleteUser(req) {
      admin();
      const u = find(req.id);
      if (isSelf(u)) throw pre('you cannot delete your own account');
      if (lastAdmin(u)) throw pre('this is the last active admin: make another account admin first');
      users.splice(users.indexOf(u), 1);
      return {};
    },
    async changeMyPassword(req) {
      const subject = getSubject();
      if (!subject) throw fail('sign in first', Code.Unauthenticated);
      if (subject.startsWith('oidc:'))
        throw pre('a single sign-on account changes its password at the identity provider');
      // The demo accounts' password is "demo".
      if (req.currentPassword !== 'demo') throw fail('the current password is wrong', Code.InvalidArgument);
      if (req.newPassword.length < 12)
        throw fail('the new password must be 12 to 1024 characters', Code.InvalidArgument);
      const me = users.find((u) => u.subject === subject);
      if (me) me.mustChangePassword = false;
      return {};
    },
  };
}
