/**
 * Issued tokens: `realm#oauth_token` / `<jti or refresh id>`. A refresh token is found by the hash of its
 * value through `gsi1` (`realm#oauth_token#refresh` / `<hash>`), then re-read from the table so a
 * revocation a moment ago is seen. `gsi2` orders tokens by issue time per type
 * (`realm#oauth_token#<type>` / `<issuedAt>`): the rate limit's and the console's counts. The table's
 * TTL removes a token a day after it expired, so the console's day of issuance stays countable.
 */
import type { OAuthTokenDocument } from '../models/index.js';
import { epochSeconds, toAttributes } from './codec.js';
import { realm, realmPartition, type Key } from './keys.js';
import { count, getItem, putItem, queryAll, updateItem, type Db } from './ops.js';

const KIND = 'oauth_token';
export const tokenKey = (id: string): Key => realm(KIND, id);
const byType = (type: OAuthTokenDocument['type']): string => `${realmPartition(KIND)}#${type}`;
const REFRESH_BY_HASH = `${realmPartition(KIND)}#refresh`;
const RETAIN_MS = 24 * 60 * 60 * 1000;

export function tokens(db: Db) {
  return {
    get: (id: string) => getItem<OAuthTokenDocument>(db, tokenKey(id)),

    async create(doc: OAuthTokenDocument): Promise<void> {
      await putItem(db, {
        ...tokenKey(doc._id),
        kind: KIND,
        ...(doc.type === 'refresh' && doc.hashedToken ? { gsi1pk: REFRESH_BY_HASH, gsi1sk: doc.hashedToken } : {}),
        gsi2pk: byType(doc.type),
        gsi2sk: doc.issuedAt.toISOString(),
        expires_at: epochSeconds(new Date(doc.expiresAt.getTime() + RETAIN_MS)),
        ...(toAttributes(doc) as object)
      }, { condition: 'attribute_not_exists(#pk)', names: { '#pk': 'pk' }, label: 'token' });
    },

    /** The refresh token behind a presented value's hash, as it is now. */
    async getRefreshByHash(hashedToken: string): Promise<OAuthTokenDocument | null> {
      const [found] = await queryAll<OAuthTokenDocument>(db, {
        index: 'gsi1', keyCondition: '#pk = :pk AND #sk = :hash', limit: 1,
        values: { ':pk': REFRESH_BY_HASH, ':hash': hashedToken }
      });
      return found ? getItem<OAuthTokenDocument>(db, tokenKey(found._id)) : null;
    },

    /**
     * The sessions refresh tokens issued since a moment belong to, for a person's subjects and optionally
     * one client, each with when the latest of those was issued (its last refresh, or its sign-in) and, where
     * the chain notes one (`identity`), the Google subject it was signed in with: a query of the refresh partition of `gsi2` (every refresh token issued in the window, the
     * filter applied after the read). It finds an OAuth session made before sessions carried their client,
     * which `sessions.listByPerson` cannot. COST: it reads every refresh token the deployment issued inside
     * the window (not only the person's), on every call. REMOVAL: no session without a `clientId` can still be
     * valid once the refresh lifetime (`OAUTH_REFRESH_TOKEN_TTL_SEC`, 30 days by default) has passed since the
     * release that began recording it was deployed; after that date this finds nothing the index does not,
     * and it and its call in `services/admin.ts` can go (tracked in the US-0382 pull request, "Follow-up").
     */
    async sessionsOfPersonSince(since: Date, subjects: string[], clientId?: string): Promise<Array<{ sessionId: string; clientId: string; lastIssuedAt: Date; identity?: string }>> {
      if (subjects.length === 0) return [];
      const values: Record<string, unknown> = { ':pk': byType('refresh'), ':since': since.toISOString() };
      subjects.forEach((s, i) => { values[`:s${i}`] = s; });
      if (clientId) values[':client'] = clientId;
      const rows = await queryAll<OAuthTokenDocument>(db, {
        index: 'gsi2', keyCondition: '#pk = :pk AND #sk >= :since',
        filter: `#subject IN (${subjects.map((_, i) => `:s${i}`).join(', ')})${clientId ? ' AND #clientId = :client' : ''}`,
        names: { '#subject': 'subject', ...(clientId ? { '#clientId': 'clientId' } : {}) }, values
      });
      // The index is in order of issue, so a session's last row is its latest.
      const seen = new Map<string, { clientId: string; lastIssuedAt: Date; identity?: string }>();
      for (const row of rows) {
        if (row.sessionId) seen.set(row.sessionId, { clientId: row.clientId, lastIssuedAt: row.issuedAt, identity: row.identity ?? seen.get(row.sessionId)?.identity });
      }
      return [...seen].map(([sessionId, latest]) => ({ sessionId, ...latest }));
    },

    setStatus: (id: string, status: OAuthTokenDocument['status']) => updateItem<OAuthTokenDocument>(db, tokenKey(id), { set: { status } }),

    /** Tokens of a type issued since a moment — the rate limit and the console's hour/day. */
    countIssuedSince: (type: OAuthTokenDocument['type'], since: Date) => count(db, {
      index: 'gsi2', keyCondition: '#pk = :pk AND #sk >= :since',
      values: { ':pk': byType(type), ':since': since.toISOString() }
    }),

    countActiveRefresh: () => count(db, {
      index: 'gsi2', keyCondition: '#pk = :pk', filter: '#status = :active',
      names: { '#status': 'status' }, values: { ':pk': byType('refresh'), ':active': 'active' }
    })
  };
}
