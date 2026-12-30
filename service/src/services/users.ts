import { randomUUID } from 'crypto';
import { CONFIG } from '../config.js';
import { hashSecret, sha256Hex, verifySecret } from '../utils/hash.js';
import { inviteCodeDigest } from './invites.js';
import type { AssignmentDocument, FederatedIdentity, InviteDocument, UserDocument } from '../models/index.js';
import type { Logger } from '../utils/logger.js';
import { ConditionFailed, type Store, type Transaction } from '../db/index.js';
import { countFailedPassword } from './lockout.js';
import { ownActEntry } from './own-act.js';
import { activeSessionsOf, endSessionsInBatches, SessionsCutShort, signedInWith } from './person-sessions.js';
import { createRecorder, ensureUserPrincipal, mintPrincipalId, principalRow, realmOf, selfContext, withRecordTransaction, type Act, type ActContext, type RecordConfig } from '../record/index.js';

const EMAIL_RE = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;

/** A user/registration failure with an HTTP status + machine code (mapped by the route). */
export class UserServiceError extends Error {
  constructor(message: string, public readonly status: number, public readonly code: string) {
    super(message);
    this.name = new.target.name;
  }
}

export interface UserServiceDependencies {
  /** The table (ADR-0023). Injectable so tests drive the service over a table of their own. */
  store: Store;
  now?: () => Date;
  logger?: Logger;
  /** maestro's record (ADR-0022). The container always wires it; optional only for unit tests. */
  record?: RecordConfig;
}

export interface RegisterUserInput {
  email: string;
  password: string;
  inviteCode?: string;   // required when AUTH_REGISTRATION_MODE is 'invite' (RQ-0013)
}

export interface RegisteredUser {
  id: string;     // the stable subject id (token `sub`)
  email: string;
  /** The person's maestro principal id (ADR-0022) — the `prn` claim their tokens will carry. */
  principalId?: string;
}

/** A name is short and human: 1 to 80 characters once trimmed, with at least one letter in it. */
export const NAME_MAX_LENGTH = 80;

/**
 * The name a person may keep (maestro ADR-0062 §2): trimmed, 1 to 80 characters (code points, not UTF-16
 * units), at least one letter, and no control, format, private-use, unassigned or surrogate character —
 * which is what a newline, a NUL, a bidi override or a zero-width space is. Throws `UserServiceError` (400).
 */
export function parseName(raw: unknown): string {
  const invalid = () => new UserServiceError(
    `name is 1 to ${NAME_MAX_LENGTH} characters with at least one letter, and no control or invisible character`, 400, 'invalid_name'
  );
  if (typeof raw !== 'string') throw invalid();
  const name = raw.trim();
  const length = [...name].length;
  if (length === 0 || length > NAME_MAX_LENGTH || !/\p{L}/u.test(name) || /\p{C}/u.test(name)) throw invalid();
  return name;
}

export const normalizeEmail = (email: string): string => email.trim().toLowerCase();

/** Validate a password against the configured policy. Throws `UserServiceError` (400) on failure. */
export function assertPasswordPolicy(password: string): void {
  const min = CONFIG.auth.password.minLength;
  if (typeof password !== 'string' || password.length < min) {
    throw new UserServiceError(`Password must be at least ${min} characters`, 400, 'weak_password');
  }
}

/**
 * Confirm the deployment permits local-credential (email/password) registration + login (RQ-0002).
 * Gated by AUTH_LOCAL_IDP_ENABLED (ADR-0018 — formerly the per-tenant `oauth.idp.provider: local`).
 */
export function assertLocalIdpEnabled(): void {
  if (!CONFIG.auth.localIdpEnabled) {
    throw new UserServiceError('Local password login is not enabled', 400, 'local_idp_disabled');
  }
}

/** A person's ways of signing in, as they see them. */
export interface SignInWays {
  /** Whether they hold a password. */
  password: boolean;
  identities: Array<{ id: string; provider: FederatedIdentity['provider']; email: string | null }>;
}

/**
 * What names a linked identity to its person: derived from the account and the identity, so it says
 * nothing of the provider's subject and names nothing on anybody else's account.
 */
export const identityIdOf = (userId: string, identity: Pick<FederatedIdentity, 'provider' | 'subject'>): string =>
  sha256Hex(`identity:${userId}:${identity.provider}:${identity.subject}`).slice(0, 32);

export const signInWaysOf = (user: UserDocument): SignInWays => ({
  password: Boolean(user.passwordHash),
  identities: (user.identities ?? []).map((i) => ({ id: identityIdOf(user._id, i), provider: i.provider, email: i.email ?? null }))
});

export type UserService = ReturnType<typeof createUserService>;

export function createUserService(deps: UserServiceDependencies) {
  const nowFn = deps.now ?? (() => new Date());
  const { store } = deps;

  /**
   * The invite a presented code names, if it can still be redeemed (ADR-0013). Every failure mode —
   * unknown code, expired, revoked, exhausted, wrong email binding — yields the same generic
   * `invalid_invite`, so codes cannot be probed for *why* they failed. The use itself is claimed in the
   * registration's transaction (`store.invites.redeem`): a single conditional decrement, so two
   * registrations racing the last use cannot both pass, and a registration refused later in that
   * transaction never took the use at all.
   */
  async function redeemableInvite(email: string, code: string, now: Date): Promise<InviteDocument> {
    const invalid = () => new UserServiceError('Invalid or expired invite code', 403, 'invalid_invite');
    const invite = await store.invites.getByDigest(inviteCodeDigest(code));
    if (!invite || invite.revokedAt || invite.expiresAt.getTime() <= now.getTime() || invite.usesRemaining <= 0) throw invalid();
    if (invite.email && invite.email !== email) throw invalid();
    return invite;
  }

  async function registerUser(input: RegisterUserInput): Promise<RegisteredUser> {
    const email = normalizeEmail(input.email ?? '');
    if (!EMAIL_RE.test(email)) {
      throw new UserServiceError('A valid email is required', 400, 'invalid_email');
    }
    assertPasswordPolicy(input.password);
    assertLocalIdpEnabled();

    // Registration policy gate (RQ-0013). Default `open` preserves pre-policy behaviour exactly.
    const policy = CONFIG.auth.registrationMode;
    if (policy === 'closed') {
      throw new UserServiceError('Registration is closed', 403, 'registration_closed');
    }
    if (policy === 'invite' && !input.inviteCode) {
      throw new UserServiceError('An invite code is required to register', 403, 'invite_required');
    }

    // Abuse guard on the public endpoint: cap registrations per minute. Ordered before redemption so a
    // throttled burst cannot burn invite uses.
    const windowStart = new Date(nowFn().getTime() - 60 * 1000);
    const recent = await store.users.countCreatedSince(windowStart);
    if (recent >= CONFIG.auth.password.registrationsPerMinute) {
      throw new UserServiceError('Too many registrations, retry shortly', 429, 'slow_down');
    }

    // Resolve the invite before the duplicate-email lookup: on an invite deployment, only a valid code
    // holder may learn whether an email is taken (the RQ-0002 enumeration surface stops being public).
    const now = nowFn();
    const invite = policy === 'invite'
      ? await redeemableInvite(email, input.inviteCode!, now)
      : null;

    const existing = await store.users.getByEmail(email);
    if (existing) {
      throw new UserServiceError('An account with this email already exists', 409, 'email_taken');
    }

    const id = randomUUID();
    const record = deps.record;
    const principalId = record ? mintPrincipalId('human') : undefined;
    const user: UserDocument = {
      _id: id,
      email,
      passwordHash: hashSecret(input.password),
      status: 'active',
      identities: [],
      failedAttempts: 0,
      // An email-bound invite vouches its address (ADR-0013): the operator sent the code there,
      // the same trust signal ADR-0012 accepts from Google's `email_verified`.
      emailVerified: Boolean(invite?.email),
      passwordUpdatedAt: now,
      createdAt: now,
      updatedAt: now,
      ...(principalId ? { principalId } : {})
    };
    // An invite entitles the redeemer to its application (ADR-0019): the assignment that grants access +
    // the app-scoped roles. Without it a fresh account can obtain no token (global gate).
    const assignment: AssignmentDocument | null = invite ? {
      userId: id,
      applicationId: invite.applicationId,
      roles: invite.roles ?? [],
      status: 'active',
      createdBy: `invite:${invite._id}`,
      createdAt: now,
      updatedAt: now
    } : null;

    // The person's maestro principal (ADR-0022): registered on maestro's record in the same transaction
    // as the account, by themselves, in the `self` seat. An invite's roles are seats on its application,
    // granted to the new principal in the same breath and chained to the registration by causation.
    const acts: Act[] = [];
    if (record && principalId) {
      acts.push({ type: 'PrincipalRegistered', subject: principalId, body: { kind: 'human', source: 'local', realm: realmOf(record.workspaceId) } });
      for (const role of assignment?.roles ?? []) {
        acts.push({ type: 'SeatOccupancyChanged', subject: principalId, body: { seat: role, application: assignment!.applicationId, change: 'granted', oversight_level: 'O0' } });
      }
    }
    try {
      await withRecordTransaction(store, async (tx: Transaction) => {
        if (invite) store.invites.redeem(tx, invite._id, now);
        store.users.put(tx, user);
        if (assignment) store.assignments.put(tx, assignment);
        if (record && principalId) {
          store.principals.register(tx, principalRow(principalId, 'human', 'active', 'user', id, now));
          const recorder = createRecorder({ store, config: record, ...selfContext({ id: principalId, kind: 'human' }), logger: deps.logger, now: () => now.toISOString() });
          await recorder.emit(tx, acts);
        }
      }, deps.logger);
    } catch (err) {
      // The transaction is all or nothing: a taken email or a spent invite leaves no account and no
      // burnt use behind. The answers are the ones the reads above would have given a moment earlier.
      if (err instanceof ConditionFailed && err.label === 'email') throw new UserServiceError('An account with this email already exists', 409, 'email_taken');
      if (err instanceof ConditionFailed && err.label === 'invite') throw new UserServiceError('Invalid or expired invite code', 403, 'invalid_invite');
      throw err;
    }

    if (invite) {
      // Redemptions join the append-only trail (RQ-0013 AC); never let a logging failure undo a signup.
      try {
        await store.audit.create({
          at: now,
          action: 'invite.redeem',
          method: 'POST',
          path: '/v1/register',
          targetType: 'invite',
          targetId: invite._id,
          status: 201,
          meta: { userId: id, email, applicationId: invite.applicationId, roles: invite.roles ?? [] }
        });
      } catch (err) {
        deps.logger?.error?.({ err, inviteId: invite._id }, 'failed to audit invite redemption');
      }
    }

    deps.logger?.info?.({ userId: id, principalId, invited: Boolean(invite) }, 'registered local user');
    return { id, email, ...(principalId ? { principalId } : {}) };
  }

  /**
   * Set the person's own name (maestro ADR-0062 §2): an act on a user, recorded as `PrincipalProfileChanged`
   * (the field, never the value) in the same transaction, by the person in the `self` seat. A name already
   * kept is not an act and records nothing. `ctx` is the person's own context; without the record wired
   * it is not needed. Returns the name as kept.
   */
  async function setName(ctx: ActContext | undefined, userId: string, name: unknown): Promise<string> {
    const kept = parseName(name);
    const user = await store.users.get(userId);
    if (!user) throw new UserServiceError('User not found', 404, 'user_not_found');
    if (kept === user.name) return kept;
    const at = nowFn();
    const record = deps.record;
    const principal = record ? await ensureUserPrincipal(store, user) : null;
    await withRecordTransaction(store, async (tx: Transaction) => {
      store.users.updateIn(tx, user._id, { name: kept, updatedAt: at });
      if (record && principal) {
        const recorder = createRecorder({ store, config: record, ...(ctx ?? selfContext(principal)), logger: deps.logger, now: () => at.toISOString() });
        await recorder.emit(tx, [{ type: 'PrincipalProfileChanged', subject: principal.id, body: { field: 'name' } }]);
      }
    }, deps.logger);
    return kept;
  }

  const changedSince = () => new UserServiceError('Your account changed while this was being done; try again', 409, 'user_changed');

  /**
   * The person's own change of password, with the one they hold. Their other sign-ins keep running. A
   * wrong current password changes nothing and counts toward the lockout as a failed sign-in does. The
   * audit entry and, with the record wired, `PrincipalProfileChanged` (which part, never a value) are
   * written with the new password or not at all. `ctx` and `subject` are the person's own.
   */
  async function changePassword(ctx: ActContext | undefined, userId: string, input: { current: unknown; next: unknown }, subject: string): Promise<void> {
    const user = await store.users.get(userId);
    if (!user || user.status === 'disabled') throw new UserServiceError('User not found', 404, 'user_not_found');
    const held = user.passwordHash;
    if (!held) {
      throw new UserServiceError('You hold no password to change. A set-password link is how a first password is set.', 409, 'no_password');
    }
    const { current, next } = input;
    if (typeof current !== 'string' || !current || typeof next !== 'string') {
      throw new UserServiceError('current and next are your current password and the new one', 400, 'invalid_request');
    }
    // Before the current password is looked at, so that a refused new one says nothing about it.
    assertPasswordPolicy(next);
    const at = nowFn();
    if (user.lockedUntil && user.lockedUntil.getTime() > at.getTime()) {
      throw new UserServiceError('Account is temporarily locked', 403, 'account_locked');
    }
    if (!verifySecret(current, held)) {
      await countFailedPassword(store, user, at, deps.logger);
      throw new UserServiceError('The current password is not right', 400, 'wrong_password');
    }

    const passwordHash = hashSecret(next);
    const record = deps.record;
    const act = ctx ?? (record ? selfContext(await ensureUserPrincipal(store, user)) : undefined);
    try {
      await withRecordTransaction(store, async (tx: Transaction) => {
        store.users.changePasswordIn(tx, user._id, held, { passwordHash, passwordUpdatedAt: at, failedAttempts: 0, lockedUntil: null, updatedAt: at });
        store.audit.put(tx, ownActEntry({
          at, action: 'user.password_changed', method: 'PUT', path: '/v1/me/password', userId: user._id, subject, principal: act?.actor.principal
        }));
        if (record && act) {
          const recorder = createRecorder({ store, config: record, ...act, logger: deps.logger, now: () => at.toISOString() });
          await recorder.emit(tx, [{ type: 'PrincipalProfileChanged', subject: act.actor.principal, body: { field: 'password' } }]);
        }
      }, deps.logger);
    } catch (err) {
      if (err instanceof ConditionFailed && err.label === 'user') throw changedSince();
      throw err;
    }
    deps.logger?.info?.({ userId: user._id }, 'a person changed their own password');
  }

  /**
   * The person removes a Google identity linked to them, as the admin plane's unlink does, while another
   * way of signing in remains: a second identity, or a password where the deployment takes passwords.
   * Every sign-in made with it ends with it, on every client, so that linking it again brings none back.
   * That is recorded as ending sign-ins is: the count and the clients on the audit entry, and with the
   * record wired one `SessionsRevoked` for each client. Answers the ways that are left.
   *
   * The removal is written in the transaction of the last batch of sessions, so up to a batch of them it
   * is all or nothing; a write that fails after an earlier batch leaves the identity linked, to try again.
   */
  async function removeIdentity(ctx: ActContext | undefined, userId: string, identityId: string, subject: string): Promise<SignInWays> {
    const user = await store.users.get(userId);
    const identity = user?.identities.find((i) => identityIdOf(user._id, i) === identityId);
    if (!user || user.status === 'disabled' || !identity) {
      throw new UserServiceError('No linked identity of yours has this id', 404, 'not_found');
    }
    const remaining = user.identities.filter((i) => i !== identity);
    if (remaining.length === 0 && !(user.passwordHash && CONFIG.auth.localIdpEnabled)) {
      throw new UserServiceError('This is your only way of signing in, so it cannot be removed', 409, 'only_way');
    }
    const record = deps.record;
    const act = ctx ?? (record ? selfContext(await ensureUserPrincipal(store, user)) : undefined);
    const at = nowFn();
    const theirs = signedInWith(await activeSessionsOf(store, user, at, CONFIG.oauth.refreshTokenTtlSec), identity.subject);

    // With `cutShortOf`, only what ended is written: the identity is still linked.
    const write = async (tx: Transaction, ended: number, cutShortOf?: number) => {
      const whole = cutShortOf === undefined;
      const perClient = new Map<string, number>();
      for (const { clientId } of theirs.slice(0, ended)) if (clientId) perClient.set(clientId, (perClient.get(clientId) ?? 0) + 1);
      if (whole) store.users.removeIdentityIn(tx, user, identity, at, { passwordRemains: remaining.length === 0 });
      store.audit.put(tx, ownActEntry({
        at, action: whole ? 'user.identity_removed' : 'sign_in.end', method: 'DELETE',
        path: `/v1/me/identities/${identity.provider}/${identityId}`, userId: user._id, subject, principal: act?.actor.principal,
        meta: {
          provider: identity.provider, identity: identityId, sessions: ended, clients: [...perClient.keys()],
          ...(whole ? {} : { cutShort: true, of: cutShortOf })
        }
      }));
      if (!record || !act) return;
      const principal = act.actor.principal;
      const acts: Act[] = [...perClient].map(([client, sessions]) => ({ type: 'SessionsRevoked', subject: principal, body: { scope: 'client', client, sessions } }));
      if (whole) acts.push({ type: 'PrincipalProfileChanged', subject: principal, body: { field: 'google_identity' } });
      const recorder = createRecorder({ store, config: record, ...act, logger: deps.logger, now: () => at.toISOString() });
      await recorder.emit(tx, acts);
    };

    const transact = <T>(fn: (tx: Transaction) => Promise<T>): Promise<T> => withRecordTransaction(store, fn, deps.logger);
    try {
      if (theirs.length === 0) await transact((tx) => write(tx, 0));
      else {
        await endSessionsInBatches({
          store, transact, logger: deps.logger, act: 'remove_identity', sessions: theirs.map((t) => t.session), at, record: write, context: { userId: user._id }
        });
      }
    } catch (err) {
      if (err instanceof SessionsCutShort) {
        throw new UserServiceError(
          `Ended ${err.ended} of ${err.of} sign-ins made with this identity before a write failed; it is still linked. Call again.`,
          500, 'sessions_partially_ended'
        );
      }
      if (err instanceof ConditionFailed) throw changedSince();
      throw err;
    }
    deps.logger?.info?.({ userId, sessions: theirs.length }, 'a person removed a linked identity of their own');
    return signInWaysOf({ ...user, identities: remaining });
  }

  return { registerUser, setName, changePassword, removeIdentity };
}
