/**
 * An application's sign-up policy (maestro ADR-0101 §1, §9, US-0577): read with what it has counted, and
 * written with its audit entry in one transaction. Who may call it is the caller's to say: the routes and
 * the MCP tools allow the realm's operator only, and the seed writes first values only.
 */
import type { ApplicationDocument, SignupPolicy } from '../models/index.js';
import { ConditionFailed, type Store, type Transaction } from '../db/index.js';
import { isBodyToken, withRecordTransaction } from '../record/index.js';
import type { Logger } from '../utils/logger.js';
import { CONFIG } from '../config.js';
import { AdminServiceError } from './admin.js';
import { countWithAccess, mayBeSignedUpTo, refusalCounter, signupGuard, weekCounter } from './signup.js';
import { daysAfter, parseSignupPolicy, REFUSALS, SignupPolicyRefused, weekStart, type Refusal } from './signup-rules.js';

/** Who wrote, and by which door, as the audit entry names them. */
export interface PolicyWriter {
  subject?: string;
  clientId?: string;
  /** The maestro principal behind the writer, where there is one. */
  prn?: string;
  method: string;
  path: string;
}

export interface SignupPolicyStatus {
  policy: SignupPolicy | null;
  /** The realm's, in which a week and a day begin. */
  timeZone: string;
  /** This week: the Monday it began, and the people who signed themselves up in it. */
  week: { from: string; signups: number };
  /** Everyone with access to the application, however they came. */
  members: number;
  /** People turned away this week, by reason. */
  refusals: Record<Refusal, number>;
}

export function createSignupPolicyService(deps: { store: Store; logger?: Logger; now?: () => Date; timeZone?: string }) {
  const { store } = deps;
  const nowFn = deps.now ?? (() => new Date());

  async function application(applicationId: string): Promise<ApplicationDocument> {
    const found = await store.applications.get(applicationId);
    if (!found) throw new AdminServiceError('Application not found', 404, 'application_not_found');
    return found;
  }

  /** The policy as it would be kept, or a `SignupPolicyRefused` naming the field. */
  async function check(of: ApplicationDocument, raw: unknown): Promise<SignupPolicy> {
    const policy = parseSignupPolicy(raw);
    if (!mayBeSignedUpTo(of, policy.role) || !isBodyToken(policy.role)) {
      throw new SignupPolicyRefused('policy.role', 'must be a role of the application\'s catalogue, and not one that operates the realm');
    }
    const client = await store.clients.get(policy.clientId);
    if (!client || client.applicationId !== of._id) throw new SignupPolicyRefused('policy.clientId', 'must be a client of this application');
    if ((client.resources?.length ?? 0) > 0) throw new SignupPolicyRefused('policy.clientId', 'is an assistant\'s client, which never signs anyone up');
    if (!client.grantTypes.includes('authorization_code')) throw new SignupPolicyRefused('policy.clientId', 'must allow the authorization_code grant, by which a person signs in with Google');
    return policy;
  }

  /** The policy and its audit entry, which names who, before and after. It holds from the next sign-in. */
  async function write(applicationId: string, raw: unknown, by: PolicyWriter, onlyIfAbsent: boolean): Promise<SignupPolicy | null> {
    const saved = await withRecordTransaction(store, async (tx: Transaction) => {
      // A sign-up advances this too, so one that read the old policy is decided again.
      store.counters.advance(tx, signupGuard(applicationId), await store.counters.read(signupGuard(applicationId)), 1);
      const of = await application(applicationId);
      if (onlyIfAbsent && of.signupPolicy) throw new ConditionFailed('signup_policy_there');
      const policy = await check(of, raw);
      const at = nowFn();
      store.applications.setSignupPolicy(tx, applicationId, policy, at, { onlyIfAbsent });
      store.audit.put(tx, {
        at,
        principalSubject: by.subject,
        principalClientId: by.clientId,
        action: 'application.setSignupPolicy',
        method: by.method,
        path: by.path,
        targetType: 'application',
        targetId: applicationId,
        status: 200,
        meta: { ...(by.prn ? { principal: by.prn } : {}), before: of.signupPolicy ?? null, after: policy }
      });
      return policy;
    }, deps.logger).catch((err) => {
      if (onlyIfAbsent && err instanceof ConditionFailed && err.label === 'signup_policy_there') return null;
      throw err;
    });
    if (saved) deps.logger?.info?.({ applicationId, paused: saved.paused }, 'set sign-up policy');
    return saved;
  }

  return {
    async status(applicationId: string): Promise<SignupPolicyStatus> {
      const of = await application(applicationId);
      const timeZone = deps.timeZone ?? CONFIG.signup.timeZone;
      const from = weekStart(nowFn(), timeZone);
      const days = Array.from({ length: 7 }, (_, i) => daysAfter(from, i));
      const refused = await Promise.all(REFUSALS.map(async (reason) => {
        const counts = await Promise.all(days.map((day) => store.counters.read(refusalCounter(applicationId, day, reason))));
        return [reason, counts.reduce((sum, n) => sum + n, 0)] as const;
      }));
      return {
        policy: of.signupPolicy ?? null,
        timeZone,
        week: { from, signups: await store.counters.read(weekCounter(applicationId, from)) },
        members: await countWithAccess(store, applicationId),
        refusals: Object.fromEntries(refused) as Record<Refusal, number>
      };
    },

    /** Replace the policy, whole. */
    async set(applicationId: string, raw: unknown, by: PolicyWriter): Promise<SignupPolicy> {
      return (await write(applicationId, raw, by, false))!;
    },

    /** The seed's: first values where the application has none; a policy that is there is left as it is. */
    async setIfAbsent(applicationId: string, raw: unknown, by: PolicyWriter): Promise<boolean> {
      if ((await application(applicationId)).signupPolicy) return false;
      return (await write(applicationId, raw, by, true)) !== null;
    }
  };
}

export type SignupPolicyService = ReturnType<typeof createSignupPolicyService>;
