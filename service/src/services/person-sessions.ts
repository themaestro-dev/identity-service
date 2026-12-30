/**
 * A person's sign-ins, found and ended: the part `revoke_sessions` (an administrator, US-0382), a person
 * ending their own assistant's connection (US-0403) and a person ending their other sign-ins (US-0414)
 * share, so all find the same sessions and end them the same way. What differs — who is allowed, the audit entry, the event — stays with each caller.
 */
import type { SessionDocument, UserDocument } from '../models/index.js';
import type { Store, Transaction } from '../db/index.js';
import type { Logger } from '../utils/logger.js';

/** An active session of a person, with the client it was made on (null for a legacy session that names none). */
export interface PersonSession {
  session: SessionDocument;
  clientId: string | null;
  /** When the latest refresh token of it was issued inside the window; absent where there is none. */
  lastIssuedAt?: Date;
  /** The Google subject its chain notes it was signed in with, where the session's own subject is not that. */
  identity?: string;
}

/**
 * The sessions a person has that are active now, on one client or on all. `sub` is the user's id, or a linked
 * identity's provider subject, so every subject the person signs in with is searched, through the sessions'
 * own index; and — for sessions made before they carried a client — through the refresh tokens issued inside
 * the refresh lifetime (`store.tokens.sessionsOfPersonSince`, whose cost and removal its own comment states).
 */
export async function activeSessionsOf(
  store: Store,
  user: UserDocument,
  at: Date,
  refreshTokenTtlSec: number,
  clientId?: string
): Promise<PersonSession[]> {
  const subjects = [...new Set([user._id, ...user.identities.map((i) => i.subject)])];
  const found = new Map<string, PersonSession>();
  for (const subject of subjects) {
    for (const session of await store.sessions.listByPerson(subject, clientId)) {
      found.set(session._id, { session, clientId: session.clientId ?? null });
    }
  }
  const since = new Date(at.getTime() - refreshTokenTtlSec * 1000);
  for (const row of await store.tokens.sessionsOfPersonSince(since, subjects, clientId)) {
    const known = found.get(row.sessionId);
    if (known) {
      known.lastIssuedAt = row.lastIssuedAt;
      known.identity = row.identity;
      continue;
    }
    const session = await store.sessions.get(row.sessionId);
    if (session) found.set(session._id, { session, clientId: session.clientId ?? row.clientId, lastIssuedAt: row.lastIssuedAt, identity: row.identity });
  }
  return [...found.values()].filter(({ session }) => session.status === 'active' && session.expiresAt.getTime() > at.getTime());
}

/**
 * The sessions signed in with one linked Google identity: those whose own subject is it, and those whose
 * chain notes it (an application that asks for the account id as subject). Asked while it is still linked,
 * since an unlinked subject is no longer one of the person's.
 */
export const signedInWith = (sessions: PersonSession[], subject: string): PersonSession[] =>
  sessions.filter((s) => s.session.contactId === subject || s.identity === subject);

/** A batch failed after earlier ones ended their sessions: how many had ended, of how many. */
export class SessionsCutShort extends Error {
  constructor(public readonly ended: number, public readonly of: number, public readonly causedBy: unknown) {
    super(`ended ${ended} of ${of} sessions before a write failed`);
    this.name = 'SessionsCutShort';
  }
}

/**
 * End sessions in batches under the transaction ceiling. The last batch carries `record` — the caller's audit
 * entry and event — so a call that ends sessions leaves exactly one of each. A batch that fails after earlier
 * ones ended theirs is recorded for what had ended by then (`record` is called with how many, and of how
 * many), and `SessionsCutShort` is thrown, so an ended session is never without its entry and its event.
 * A failure of the first batch ends nothing and throws its own error.
 */
export async function endSessionsInBatches(args: {
  store: Store;
  transact: <T>(fn: (tx: Transaction) => Promise<T>) => Promise<T>;
  logger?: Logger;
  /** What the log calls the act, e.g. `revoke_sessions`. */
  act: string;
  sessions: SessionDocument[];
  at: Date;
  record: (tx: Transaction, ended: number, cutShortOf?: number) => Promise<void>;
  context?: Record<string, unknown>;
}): Promise<void> {
  const { store, transact, logger, act, sessions, at, record, context } = args;
  const BATCH = 50;
  let endedSoFar = 0;
  for (let i = 0; i < sessions.length; i += BATCH) {
    const batch = sessions.slice(i, i + BATCH);
    const last = i + BATCH >= sessions.length;
    try {
      await transact(async (tx) => {
        for (const session of batch) store.sessions.endIn(tx, session._id, at);
        if (last) await record(tx, sessions.length);
      });
    } catch (err) {
      if (endedSoFar === 0) throw err; // nothing was ended, so nothing is owed a record
      logger?.error?.({ err, ...context, ended: endedSoFar, of: sessions.length }, `${act} was cut short`);
      try {
        await transact((tx) => record(tx, endedSoFar, sessions.length));
      } catch (recordErr) {
        logger?.error?.({ err: recordErr, ...context, ended: endedSoFar }, `${act} was cut short and its record could not be written`);
      }
      throw new SessionsCutShort(endedSoFar, sessions.length, err);
    }
    endedSoFar += batch.length;
  }
}
