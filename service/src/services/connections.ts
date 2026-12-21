/**
 * A person's own connections (maestro ADR-0087 §4 — US-0403): the sign-ins of their own assistants on the
 * connector clients of one application, seen and ended with the access token that application's sign-in gave
 * them. It is the person's own act, so no product holds a right to end anyone else's, and an administrator's
 * `revoke_sessions` (US-0382) is untouched.
 *
 * Whose, and which application: the token names the person (`sub`) and the client it was issued to (`azp`);
 * the client's application is the one asked about, and the token's `aud` must be that application's audience
 * (its credential's override, else its own) — a token issued for anything else is refused. A *connector
 * client* of an application is a public client of it that is bound to a resource (`resources`): the clients an
 * assistant signs in at. Never another person's sign-in, never a client of another application, never a
 * confidential client or a plain web one.
 *
 * Ending ends every active sign-in of the person on that client, as `revoke_sessions` does (the same finding
 * and batches: `person-sessions.ts`): a refresh checks its session, so no refresh on it succeeds after; an
 * access token already issued is not recalled and lasts until it expires. The act leaves one audit entry —
 * the person's own, with the client — and, with the record wired, one `SessionsRevoked` event in the `self`
 * seat, written in the transaction of the last batch.
 */
import type { JWTPayload } from 'jose';
import { CONFIG } from '../config.js';
import type { Store, Transaction } from '../db/index.js';
import type { ApplicationDocument, OAuthClientDocument, UserDocument } from '../models/index.js';
import {
  createRecorder,
  ensureUserPrincipal,
  selfContext,
  withRecordTransaction,
  type RecordConfig
} from '../record/index.js';
import type { Logger } from '../utils/logger.js';
import { activeSessionsOf, endSessionsInBatches, SessionsCutShort } from './person-sessions.js';

/** A refusal with its HTTP status and machine code; the route maps it. */
export class ConnectionError extends Error {
  constructor(message: string, public readonly status: number, public readonly code: string) {
    super(message);
    this.name = 'ConnectionError';
  }
}

/** A person's connection as the API shows it: a connector client they hold an active sign-in on. */
export interface Connection {
  clientId: string;
  /** The client's name, as the person sees it. */
  name: string;
  /** When the earliest of their active sign-ins on it began, ISO 8601. */
  since: string;
}

export interface EndConnectionResult {
  clientId: string;
  /** How many sign-ins ended; 0 when there was none, and then nothing was ended. */
  ended: number;
  /** An access token already issued is not recalled; this is how long one can still be good, at most. */
  accessTokenLifetimeMinutes: number;
  message: string;
}

export interface ConnectionsServiceDependencies {
  store: Store;
  now?: () => Date;
  logger?: Logger;
  /** maestro's record (ADR-0022). Without it the act is audited but no event is written. */
  record?: RecordConfig;
  /** The deployment's token lifetimes, in seconds. Default: `CONFIG.oauth`. */
  lifetimes?: { accessTokenTtlSec: number; refreshTokenTtlSec: number };
}

/** Who a verified token names, and the application it is for. */
export interface ConnectionsCaller {
  user: UserDocument;
  application: ApplicationDocument;
  /** The client the token was issued to. */
  client: OAuthClientDocument;
  subject: string;
}

const fail = (status: number, code: string, message: string): ConnectionError => new ConnectionError(message, status, code);

/** A public client bound to a resource: the kind an assistant signs in at (maestro ADR-0086 §5.1). */
export const isConnectorClient = (client: Pick<OAuthClientDocument, 'isConfidential' | 'resources'>): boolean =>
  !client.isConfidential && (client.resources?.length ?? 0) > 0;

export function createConnectionsService(deps: ConnectionsServiceDependencies) {
  const { store } = deps;
  const nowFn = deps.now ?? (() => new Date());
  const lifetimes = () => deps.lifetimes ?? CONFIG.oauth;
  const transact = <T>(fn: (tx: Transaction) => Promise<T>): Promise<T> => withRecordTransaction(store, fn, deps.logger);

  /**
   * The person and the application a verified token is for, or a refusal. A machine token (a workload's or
   * an agent's: `cid`, or a principal that is not a human) names no person; a token that names no client, or
   * whose `aud` is not its client's application's audience, is not an application's sign-in.
   */
  async function identify(claims: JWTPayload): Promise<ConnectionsCaller> {
    if (typeof claims.cid === 'string' || (claims.principal_kind !== undefined && claims.principal_kind !== 'human') || typeof claims.sub !== 'string') {
      throw fail(403, 'forbidden', "A workload's or an agent's token names no person; this route is a person's own");
    }
    if (typeof claims.azp !== 'string' || !claims.azp) throw fail(403, 'forbidden', 'The token names no client it was issued to');
    const aud = Array.isArray(claims.aud) ? (claims.aud.length === 1 ? claims.aud[0] : undefined) : claims.aud;
    const client = await store.clients.get(claims.azp);
    const application = client?.applicationId ? await store.applications.get(client.applicationId) : null;
    const audience = client ? client.audience ?? application?.audience : undefined;
    if (!client || !application || !audience || aud !== audience) {
      throw fail(403, 'forbidden', "The token is not an application's sign-in: its audience is not its client's application's");
    }
    const user = await store.users.getBySubject(claims.sub);
    if (!user || user.status === 'disabled') throw fail(403, 'forbidden', 'The token names no active user of this realm');
    return { user, application, client, subject: claims.sub };
  }

  const connectorClients = async (application: ApplicationDocument) =>
    (await store.clients.list(application._id)).filter(isConnectorClient);

  /** The connector clients of the token's application on which the person holds an active sign-in. */
  async function listConnections(who: ConnectionsCaller): Promise<Connection[]> {
    const at = nowFn();
    const clients = new Map((await connectorClients(who.application)).map((c) => [c._id, c]));
    if (clients.size === 0) return [];
    const began = new Map<string, Date>();
    for (const { session, clientId } of await activeSessionsOf(store, who.user, at, lifetimes().refreshTokenTtlSec)) {
      if (!clientId || !clients.has(clientId)) continue;
      const when = session.createdAt ?? session.updatedAt ?? at;
      const earlier = began.get(clientId);
      if (!earlier || when < earlier) began.set(clientId, when);
    }
    return [...began]
      .map(([clientId, when]) => ({ clientId, name: clients.get(clientId)!.name, since: when.toISOString() }))
      .sort((a, b) => a.since.localeCompare(b.since) || a.clientId.localeCompare(b.clientId));
  }

  /** End every active sign-in of the person on one connector client of the token's application. */
  async function endConnection(who: ConnectionsCaller, clientId: string): Promise<EndConnectionResult> {
    if (typeof clientId !== 'string' || !clientId.trim()) throw fail(400, 'invalid_request', 'A client id is required');
    // A client of another application, one that is not a connector client, or none at all: the same answer.
    const target = (await connectorClients(who.application)).find((c) => c._id === clientId);
    if (!target) throw fail(404, 'not_found', `No connector client '${clientId}' in this application`);

    const at = nowFn();
    const { user } = who;
    const accessTokenLifetimeMinutes = Math.ceil(lifetimes().accessTokenTtlSec / 60);
    const active = (await activeSessionsOf(store, user, at, lifetimes().refreshTokenTtlSec, clientId)).map((p) => p.session);

    const principal = deps.record ? await ensureUserPrincipal(store, user) : null;
    const ctx = principal ? selfContext(principal) : null;
    const recorder = deps.record && ctx
      ? createRecorder({ store, config: deps.record, actor: ctx.actor, correlation_id: ctx.correlation_id, logger: deps.logger, now: () => nowFn().toISOString() })
      : null;
    // The audit entry is the person's own: their subject, no client credential, and the client they ended.
    const entry = (ended: number) => ({
      at,
      principalSubject: who.subject,
      action: 'connection.end',
      method: 'DELETE',
      path: `/v1/me/connections/${clientId}`,
      targetType: 'user',
      targetId: user._id,
      status: 200,
      meta: {
        ...(principal ? { principal: principal.id } : {}),
        person: principal?.id ?? user.principalId ?? user._id,
        application: who.application._id,
        client: clientId,
        sessions: ended,
        own: true
      }
    });
    const result = (ended: number): EndConnectionResult => ({
      clientId,
      ended,
      accessTokenLifetimeMinutes,
      message: `${ended === 0 ? 'No active sign-in found; nothing was ended.' : `Ended ${ended} sign-in${ended === 1 ? '' : 's'}: no refresh on ${ended === 1 ? 'it' : 'them'} works again.`} A token already issued is not recalled: each stays good until it expires, at most ${accessTokenLifetimeMinutes} minutes.`
    });

    if (active.length === 0) {
      await store.audit.create(entry(0));
      deps.logger?.info?.({ clientId }, 'a person found no sign-in of theirs to end');
      return result(0);
    }

    const record = async (tx: Transaction, ended: number, cutShortOf?: number) => {
      const e = entry(ended);
      store.audit.put(tx, cutShortOf === undefined ? e : { ...e, meta: { ...e.meta, cutShort: true, of: cutShortOf } });
      if (recorder && principal) {
        await recorder.emit(tx, [{ type: 'SessionsRevoked', subject: principal.id, body: { scope: 'client', client: clientId, sessions: ended } }]);
      }
    };
    try {
      await endSessionsInBatches({
        store, transact, logger: deps.logger, act: 'end_connection', sessions: active, at, record, context: { clientId }
      });
    } catch (err) {
      if (err instanceof SessionsCutShort) {
        throw fail(500, 'sessions_partially_ended',
          `Ended ${err.ended} of ${err.of} sign-ins before a write failed: the act was cut short (recorded for the ${err.ended} ended). Call again to end the rest.`);
      }
      throw err;
    }
    deps.logger?.info?.({ clientId, sessions: active.length }, 'a person ended their own connection');
    return result(active.length);
  }

  return { identify, listConnections, endConnection };
}

export type ConnectionsService = ReturnType<typeof createConnectionsService>;
