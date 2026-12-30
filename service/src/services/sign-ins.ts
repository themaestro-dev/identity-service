/**
 * A person's own sign-ins (maestro ADR-0088 §4 — US-0414): their active sessions on every client of the
 * realm that is not a connector client, listed and ended with their own token. A connector's sign-ins are
 * their *connections* (`connections.ts`, US-0403, the same test of a connector client), so the two lists
 * never show one sign-in twice.
 *
 * A sign-in is named by `sessionHandle` of its session — what its user tokens carry as `sid` — so the one a
 * call was made from is known. Only the person's own sessions are searched, so another person's id, a
 * connector's and an ended one are all the same "not yours". Ending revokes the session: a refresh checks
 * it, so none succeeds after; an access token already issued is not recalled. The act leaves one audit
 * entry, the person's own, and with the record wired one `SessionsRevoked` (`scope` `client`) in the `self`
 * seat for each client whose sign-ins ended, written in the transaction of the last batch.
 */
import { CONFIG } from '../config.js';
import type { Store, Transaction } from '../db/index.js';
import type { ApplicationDocument, OAuthClientDocument, SessionDocument, UserDocument } from '../models/index.js';
import { createRecorder, ensureUserPrincipal, selfContext, withRecordTransaction, type RecordConfig } from '../record/index.js';
import { sessionHandle } from '../utils/hash.js';
import type { Logger } from '../utils/logger.js';
import { isConnectorClient } from './connections.js';
import { ownActEntry } from './own-act.js';
import { activeSessionsOf, endSessionsInBatches, SessionsCutShort } from './person-sessions.js';
import { UserServiceError } from './users.js';

/** A sign-in as its person sees it. */
export interface SignIn {
  id: string;
  /** The application's name, or null where the client's application is gone. */
  application: string | null;
  /** The client's name. */
  client: string;
  /** When it began, ISO 8601. */
  since: string;
  /** When it was last refreshed, or when it began where it never was. */
  lastRefreshed: string;
  /** Whether it is the one the call's token came from. */
  current: boolean;
}

export interface EndSignInsResult {
  ended: number;
  accessTokenLifetimeMinutes: number;
  message: string;
}

export interface SignInsServiceDependencies {
  store: Store;
  now?: () => Date;
  logger?: Logger;
  record?: RecordConfig;
  /** The deployment's token lifetimes, in seconds. Default: `CONFIG.oauth`. */
  lifetimes?: { accessTokenTtlSec: number; refreshTokenTtlSec: number };
}

/** The person and what their token says: its `sub`, and the sign-in it came from. */
export interface SignInsCaller {
  user: UserDocument;
  subject: string;
  sid?: string;
}

interface Listed {
  session: SessionDocument;
  client: OAuthClientDocument;
  lastIssuedAt?: Date;
}

export function createSignInsService(deps: SignInsServiceDependencies) {
  const { store } = deps;
  const nowFn = deps.now ?? (() => new Date());
  const lifetimes = () => deps.lifetimes ?? CONFIG.oauth;
  const transact = <T>(fn: (tx: Transaction) => Promise<T>): Promise<T> => withRecordTransaction(store, fn, deps.logger);

  /** The person's active sessions on a client that is there and is not a connector client. */
  async function signInsOf(user: UserDocument, at: Date): Promise<Listed[]> {
    const sessions = await activeSessionsOf(store, user, at, lifetimes().refreshTokenTtlSec);
    const ids = [...new Set(sessions.flatMap((s) => (s.clientId ? [s.clientId] : [])))];
    const clients = new Map((await Promise.all(ids.map((id) => store.clients.get(id))))
      .flatMap((c) => (c && !isConnectorClient(c) ? [[c._id, c] as const] : [])));
    return sessions.flatMap(({ session, clientId, lastIssuedAt }) => {
      const client = clientId ? clients.get(clientId) : undefined;
      return client ? [{ session, client, lastIssuedAt }] : [];
    });
  }

  async function listSignIns(who: SignInsCaller): Promise<SignIn[]> {
    const at = nowFn();
    const listed = await signInsOf(who.user, at);
    const ids = [...new Set(listed.flatMap((l) => (l.client.applicationId ? [l.client.applicationId] : [])))];
    const applications = new Map((await Promise.all(ids.map((id) => store.applications.get(id))))
      .flatMap((a: ApplicationDocument | null) => (a ? [[a._id, a.name] as const] : [])));
    return listed
      .map(({ session, client, lastIssuedAt }) => {
        const id = sessionHandle(session._id);
        const since = session.createdAt ?? session.updatedAt ?? at;
        return {
          id,
          application: (client.applicationId && applications.get(client.applicationId)) || null,
          client: client.name,
          since: since.toISOString(),
          lastRefreshed: (lastIssuedAt ?? since).toISOString(),
          current: id === who.sid
        };
      })
      .sort((a, b) => a.since.localeCompare(b.since) || a.id.localeCompare(b.id));
  }

  /** Revoke these sign-ins of the person's, with the one audit entry and the events of the act. */
  async function end(who: SignInsCaller, targets: Listed[], at: Date, act: { action: string; method: string; path: string }): Promise<EndSignInsResult> {
    const { user } = who;
    const principal = deps.record ? await ensureUserPrincipal(store, user) : null;
    const ctx = principal ? selfContext(principal) : null;
    const recorder = deps.record && ctx
      ? createRecorder({ store, config: deps.record, actor: ctx.actor, correlation_id: ctx.correlation_id, logger: deps.logger, now: () => nowFn().toISOString() })
      : null;
    const entry = (ended: number) => ownActEntry({
      at, ...act, userId: user._id, subject: who.subject, principal: principal?.id,
      meta: { sessions: ended, clients: [...new Set(targets.slice(0, ended).map((t) => t.client._id))] }
    });

    const record = async (tx: Transaction, ended: number, cutShortOf?: number) => {
      const e = entry(ended);
      store.audit.put(tx, cutShortOf === undefined ? e : { ...e, meta: { ...e.meta, cutShort: true, of: cutShortOf } });
      if (!recorder || !principal) return;
      const perClient = new Map<string, number>();
      for (const t of targets.slice(0, ended)) perClient.set(t.client._id, (perClient.get(t.client._id) ?? 0) + 1);
      await recorder.emit(tx, [...perClient].map(([client, sessions]) => (
        { type: 'SessionsRevoked' as const, subject: principal.id, body: { scope: 'client', client, sessions } }
      )));
    };

    if (targets.length === 0) {
      await store.audit.create(entry(0));
    } else {
      try {
        await endSessionsInBatches({
          store, transact, logger: deps.logger, act: act.action, sessions: targets.map((t) => t.session), at, record, context: { userId: user._id }
        });
      } catch (err) {
        if (err instanceof SessionsCutShort) {
          throw new UserServiceError(
            `Ended ${err.ended} of ${err.of} sign-ins before a write failed: the act was cut short (recorded for the ${err.ended} ended). Call again to end the rest.`,
            500, 'sessions_partially_ended'
          );
        }
        throw err;
      }
      deps.logger?.info?.({ userId: user._id, sessions: targets.length }, 'a person ended sign-ins of their own');
    }

    const ended = targets.length;
    const accessTokenLifetimeMinutes = Math.ceil(lifetimes().accessTokenTtlSec / 60);
    const what = ended === 0
      ? 'No other sign-in was found; nothing was ended.'
      : `Ended ${ended} sign-in${ended === 1 ? '' : 's'}: no refresh on ${ended === 1 ? 'it' : 'them'} works again.`;
    return {
      ended,
      accessTokenLifetimeMinutes,
      message: `${what} A token already issued is not recalled: it lasts at most its remaining lifetime, never more than ${accessTokenLifetimeMinutes} minutes.`
    };
  }

  /** End one of the person's listed sign-ins, the current one included. */
  async function endSignIn(who: SignInsCaller, id: string): Promise<EndSignInsResult> {
    const at = nowFn();
    const target = (await signInsOf(who.user, at)).find((l) => sessionHandle(l.session._id) === id);
    if (!target) throw new UserServiceError('No sign-in of yours has this id', 404, 'not_found');
    return end(who, [target], at, { action: 'sign_in.end', method: 'DELETE', path: `/v1/me/sign-ins/${id}` });
  }

  /** End every listed sign-in but the one the token came from. */
  async function endOtherSignIns(who: SignInsCaller): Promise<EndSignInsResult> {
    // A token that names no sign-in would leave none out: nothing is ended.
    if (!who.sid) {
      throw new UserServiceError('Your token does not say which sign-in it came from; refresh it and try again', 409, 'no_current_sign_in');
    }
    const at = nowFn();
    const others = (await signInsOf(who.user, at)).filter((l) => sessionHandle(l.session._id) !== who.sid);
    return end(who, others, at, { action: 'sign_in.end_others', method: 'POST', path: '/v1/me/sign-ins/end-others' });
  }

  return { listSignIns, endSignIn, endOtherSignIns };
}

export type SignInsService = ReturnType<typeof createSignInsService>;
