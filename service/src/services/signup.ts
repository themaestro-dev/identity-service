/**
 * The first sign-in that is the sign-up (maestro ADR-0101 §2–§5, US-0577; a pass, §6, US-0578). Asked when
 * somebody comes back from Google to an application that has a sign-up policy.
 *
 * A person with no access to the application gets the account (or uses the one they have in the realm), the
 * policy's role and the place in one transaction, or nothing at all. A refused person leaves nothing
 * behind: nothing about them is written or logged, only one more on the count of that day and reason.
 *
 * Two people cannot take one last place: every sign-up of an application advances one counter, on the
 * condition that it has not moved since it was read, before the places are counted. The second fails that
 * condition, is run again from its reads, and counts the first. A change of the policy advances it too.
 */
import { randomUUID } from 'crypto';
import { uuidv7 } from '@fps4/maestro-spine';
import { CONFIG } from '../config.js';
import { ConditionFailed, TransactionConflict, type Store, type Transaction } from '../db/index.js';
import type { ApplicationDocument, FederatedIdentity, OAuthClientDocument, SignupPolicy, UserDocument } from '../models/index.js';
import {
  createRecorder, ensureUserPrincipal, mintPrincipalId, principalRow, realmOf, selfContext, withRecordTransaction,
  type Act, type RecordConfig
} from '../record/index.js';
import type { Logger } from '../utils/logger.js';
import { dateIn, MESSAGE_OF, weekStart, type Refusal } from './signup-rules.js';

export const signupGuard = (applicationId: string): string => `signup-guard#${applicationId}`;
export const weekCounter = (applicationId: string, monday: string): string => `signup-week#${applicationId}#${monday}`;
export const refusalCounter = (applicationId: string, date: string, reason: Refusal): string => `signup-refused#${applicationId}#${date}#${reason}`;

/** Everyone with access to the application, however they came: what a policy's places in all are held to. */
export async function countWithAccess(store: Store, applicationId: string): Promise<number> {
  return (await store.assignments.listByApplicationConsistently(applicationId)).filter((a) => a.status === 'active').length;
}

/** A role a sign-up may hand out: one of the catalogue's, and never one that operates the realm. */
export function mayBeSignedUpTo(application: Pick<ApplicationDocument, 'roles'>, role: string): boolean {
  return (application.roles ?? []).some((r) => r.key === role) && !CONFIG.admin.operatorRoles.includes(role);
}

export interface SignupIdentity {
  subject: string;
  email: string;
  emailVerified: boolean;
}

export type Arrival =
  /** The sign-in goes on as for anybody: they are in, or the token exchange refuses them as it would have. */
  | { outcome: 'proceed' }
  /** Somebody new to the realm whom this sign-in may not make. Nothing is written or counted. */
  | { outcome: 'closed' }
  /** Turned away by a limit or the pause, with the operator's sentence where one is written. */
  | { outcome: 'refused'; reason: Refusal; message?: string }
  /** Other sign-ins kept moving what this one read, until it stopped trying. Nothing is written or counted. */
  | { outcome: 'try_again' };

/** How often a sign-up is decided again when another request moved what it read. */
const ATTEMPTS = 3;

export interface ArrivalInput {
  applicationId: string;
  client: OAuthClientDocument;
  identity: SignupIdentity;
  /** SHA-256 of the pass the login began with, where it began with one. */
  passHash?: string;
}

/** Where the account this identity would sign in as was found, if anywhere. */
type Found = { user: UserDocument; how: 'linked' | 'named' | 'email' };

class Refused extends Error {
  constructor(readonly reason: Refusal, readonly policy: SignupPolicy) {
    super(reason);
  }
}

export interface SignupDependencies {
  store: Store;
  record?: RecordConfig;
  logger?: Logger;
  now?: () => Date;
  /** The realm's; `CONFIG.signup.timeZone` when absent. */
  timeZone?: string;
}

export function createSignupService(deps: SignupDependencies) {
  const { store } = deps;
  const nowFn = deps.now ?? (() => new Date());
  const zone = () => deps.timeZone ?? CONFIG.signup.timeZone;

  /** The same order as a federated login resolves a person in (server.ts), reading only. */
  async function findAccount(identity: SignupIdentity, email: string): Promise<Found | null> {
    const linked = await store.users.getByIdentity('google', identity.subject);
    if (linked) return { user: linked, how: 'linked' };
    // Only a verified address says whose account this is.
    if (!identity.emailVerified) return null;
    const named = await store.users.getByNamedGoogleEmail(email);
    if (named) return { user: named, how: 'named' };
    const byEmail = await store.users.getByEmail(email);
    return byEmail ? { user: byEmail, how: 'email' } : null;
  }

  /** The application and its policy, where this client of it signs new people up. An assistant's never does. */
  async function opening(applicationId: string, client: OAuthClientDocument) {
    const application = await store.applications.get(applicationId);
    const policy = application?.signupPolicy;
    if (!application || !policy || policy.clientId !== client._id || (client.resources?.length ?? 0) > 0) return null;
    if (!mayBeSignedUpTo(application, policy.role)) {
      deps.logger?.warn?.({ applicationId, role: policy.role }, 'sign-up: the policy\'s role is not one a sign-up may give; nobody is signed up');
      return null;
    }
    return { application, policy };
  }

  /** A pass of this application that has not run out, else nothing: any other is as none. */
  async function validPass(passHash: string | undefined, applicationId: string, at: Date): Promise<boolean> {
    if (!passHash) return false;
    const pass = await store.signupPasses.get(passHash);
    return Boolean(pass && pass.applicationId === applicationId && pass.expiresAt.getTime() > at.getTime());
  }

  /** What stands in the way, if anything, and this week's count as it was read. A pass gets past the week only. */
  async function limits(applicationId: string, policy: SignupPolicy, hasPass: boolean, at: Date) {
    const week = weekCounter(applicationId, weekStart(at, zone()));
    const signups = await store.counters.read(week);
    const refusal: Refusal | undefined = policy.paused ? 'paused'
      : await countWithAccess(store, applicationId) >= policy.total ? 'full'
        : !hasPass && signups >= policy.perWeek ? 'week_full'
          : undefined;
    return { refusal, week, signups };
  }

  async function signUp(input: ArrivalInput, email: string, found: Found | null): Promise<void> {
    const { applicationId, client, identity } = input;
    const at = nowFn();
    const linked: FederatedIdentity = { provider: 'google', subject: identity.subject, email, emailVerified: true, linkedAt: at };
    const record = deps.record;
    // The account's principal is minted before the transaction (registry.ts), and only for one getting in.
    const known = found && record ? await ensureUserPrincipal(store, found.user) : null;
    const userId = found?.user._id ?? randomUUID();
    const principalId = known?.id ?? (record ? mintPrincipalId('human') : undefined);

    await withRecordTransaction(store, async (tx: Transaction) => {
      // The guard first: whatever is read after it is still true if the transaction commits.
      store.counters.advance(tx, signupGuard(applicationId), await store.counters.read(signupGuard(applicationId)), 1);
      const open = await opening(applicationId, client);
      if (!open) throw new ConditionFailed('signup_policy');
      const { policy } = open;
      const hasPass = await validPass(input.passHash, applicationId, at);
      const { refusal, week, signups } = await limits(applicationId, policy, hasPass, at);
      if (refusal) throw new Refused(refusal, policy);

      const acts: Act[] = [];
      if (!found) {
        store.users.put(tx, {
          _id: userId, email, emailVerified: true, status: 'active', failedAttempts: 0, identities: [linked],
          lastLoginAt: at, createdAt: at, updatedAt: at, ...(principalId ? { principalId } : {})
        });
        if (record && principalId) {
          store.principals.register(tx, principalRow(principalId, 'human', 'active', 'user', userId, at));
          acts.push({ type: 'PrincipalRegistered', subject: principalId, body: { kind: 'human', source: 'google', realm: realmOf(record.workspaceId) } });
        }
      } else if (found.how === 'email') {
        store.users.addIdentity(tx, found.user, linked, at);
      } else if (found.how === 'named') {
        store.users.joinNamed(tx, found.user, linked, at);
      } else {
        store.users.checkNotDisabled(tx, userId);
      }

      store.assignments.create(tx, {
        userId, applicationId, roles: [policy.role], status: 'active', createdBy: 'signup', createdAt: at, updatedAt: at
      });
      // A pass takes a place in all, not one of the week's.
      if (hasPass) store.signupPasses.spend(tx, input.passHash!);
      else store.counters.advance(tx, week, signups, 1);
      store.audit.put(tx, {
        _id: uuidv7(), at, principalSubject: userId, action: 'signup', method: 'GET', path: '/oauth2/callback',
        targetType: 'user', targetId: userId, status: 200,
        meta: { ...(principalId ? { principal: principalId } : {}), application: applicationId, role: policy.role, pass: hasPass }
      });
      if (record && principalId) {
        acts.push({ type: 'SeatOccupancyChanged', subject: principalId, body: { seat: policy.role, application: applicationId, change: 'granted', oversight_level: 'O0' } });
        const recorder = createRecorder({ store, config: record, ...selfContext({ id: principalId, kind: 'human' }), logger: deps.logger, now: () => at.toISOString() });
        await recorder.emit(tx, acts);
      }
    }, deps.logger);
    deps.logger?.info?.({ userId, applicationId }, 'signed up');
  }

  async function decide(input: ArrivalInput): Promise<Arrival> {
    const email = input.identity.email.trim().toLowerCase();
    const found = await findAccount(input.identity, email);
    // As they would be answered without a policy: in already, suspended, or disabled or locked, which no policy lets in.
    const asBefore: Arrival = found ? { outcome: 'proceed' } : { outcome: 'closed' };
    if (found) {
      const { user } = found;
      if (user.status === 'disabled' || (user.lockedUntil && user.lockedUntil.getTime() > nowFn().getTime())) return asBefore;
      if (await store.assignments.get(user._id, input.applicationId)) return asBefore;
    }
    const open = await opening(input.applicationId, input.client);
    // Only an address Google verified signs up: an account made on another's address would later be joined by them.
    if (!open || !input.identity.emailVerified) return asBefore;

    // Looked at before anything is written for them, and again inside the transaction.
    const at = nowFn();
    const { refusal } = await limits(input.applicationId, open.policy, await validPass(input.passHash, input.applicationId, at), at);
    if (refusal) throw new Refused(refusal, open.policy);
    await signUp(input, email, found);
    return { outcome: 'proceed' };
  }

  async function arrive(input: ArrivalInput): Promise<Arrival> {
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await decide(input);
      } catch (err) {
        if (err instanceof Refused) {
          await store.counters.add(refusalCounter(input.applicationId, dateIn(nowFn(), zone()), err.reason));
          // No address, name or id of the person: a refused one leaves nothing behind.
          deps.logger?.info?.({ applicationId: input.applicationId, reason: err.reason }, 'sign-up refused');
          return { outcome: 'refused', reason: err.reason, message: err.policy.messages?.[MESSAGE_OF[err.reason]] };
        }
        if (!(err instanceof ConditionFailed || err instanceof TransactionConflict)) throw err;
        // Another request moved what this one read (the same person twice, a pass spent): decide again.
        if (attempt < ATTEMPTS) continue;
        deps.logger?.warn?.(
          { applicationId: input.applicationId, attempts: ATTEMPTS, conflict: err.message },
          'sign-up not completed: other sign-ins kept moving what it read; the person is sent back to try again'
        );
        return { outcome: 'try_again' };
      }
    }
  }

  return { arrive };
}
