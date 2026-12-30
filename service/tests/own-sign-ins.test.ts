/**
 * US-0414 (maestro ADR-0088 §4): a person sees where they are signed in and ends one sign-in, or every one
 * but this, with their own token — `GET /v1/me/sign-ins`, `DELETE /v1/me/sign-ins/:id` and
 * `POST /v1/me/sign-ins/end-others`. The real OAuth server signs them in, at web clients of two applications
 * and at a connector client; the routes are called over HTTP and through the SDK. The names are made up.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { createHash, generateKeyPairSync, createPublicKey, createPrivateKey } from 'crypto';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';
import { SignJWT, decodeJwt } from 'jose';

const { privateKey: privatePem, publicKey: publicPem } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const jwk = createPublicKey(publicPem).export({ format: 'jwk' }) as Record<string, string>;

vi.mock('../src/utils/key-store.js', () => ({
  getActiveKeyPair: vi.fn(async () => ({ kid: 'test-kid', privateKeyPem: privatePem, publicKeyPem: publicPem })),
  listPublicKeys: vi.fn(async () => [{ kid: 'test-kid', kty: 'RSA', alg: 'RS256', use: 'sig', n: jwk.n, e: jwk.e }])
}));

import { CONFIG } from '../src/config.js';
import type { Store } from '../src/db/index.js';
import { createOAuthServer } from '../src/oauth/server.js';
import { createAdminService } from '../src/services/admin.js';
import type { GoogleIdp } from '../src/oauth/google.js';
import { createMeRouter } from '../src/routes/me-routes.js';
import { verifyOwnToken } from '../src/core/own-token.js';
import type { RecordConfig } from '../src/record/index.js';
import { hashSecret, sessionHandle, sha256Hex } from '../src/utils/hash.js';
import { ComponentAuthClient } from '../../sdk/src/index.js';
import { fixtures } from './helpers/fixtures.js';
import { testStore, type TestStore } from './helpers/store.js';

const PASSWORD = 'a-long-password-1';
const VERIFIER = 'test-code-verifier-0123456789-abcdefghijklmnop';
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const REDIRECT = 'https://app.example.test/callback';
const RESOURCE = 'https://api.example.test/mcp';
const RECORD: RecordConfig = { workspaceId: 'ws-identity-test', consequenceClass: 'c1' };

const googleIdp: GoogleIdp = {
  buildAuthorizationUrl: ({ state }) => `https://accounts.google.test/auth?state=${state}`,
  exchangeCode: async () => ({ idToken: 'stub' }),
  verifyIdToken: async () => ({ email: 'learner@example.test', sub: 'google-subject-0001', emailVerified: true })
};

let db: TestStore;
let store: Store;
let oauth: ReturnType<typeof createOAuthServer>;
let http: Server;
let base: string;
const config = CONFIG as any;
let savedGoogle: any;

async function serve(rateLimit = { perIpPerMinute: 10_000, globalPerMinute: 10_000, perPersonPerMinute: 10_000 }) {
  if (http) await new Promise<void>((resolve) => http.close(() => resolve()));
  const app = express();
  app.use(express.json());
  app.use('/v1/me', createMeRouter({ store, verifyToken: verifyOwnToken, record: RECORD, rateLimit }));
  await new Promise<void>((resolve) => { http = app.listen(0, '127.0.0.1', () => resolve()); });
  base = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
}

beforeEach(async () => {
  db = await testStore(RECORD.workspaceId);
  store = db.store;
  savedGoogle = { ...CONFIG.google };
  Object.assign(config.google, { federatedClients: ['ops-google'] });
  oauth = createOAuthServer({ store, googleIdp, record: RECORD, logger: { info: () => {}, warn: () => {}, error: () => {} } as any });

  await fixtures.application(store, { _id: 'app-ops', name: 'Ops', audience: 'ops-ws', resources: [RESOURCE] });
  await fixtures.application(store, { _id: 'app-lessons', name: 'Lessons', audience: 'lessons-ws' });
  const client = (id: string, name: string, applicationId: string, extra: Record<string, unknown> = {}) => fixtures.client(store, {
    _id: id, name, applicationId, redirectUris: [REDIRECT], grantTypes: ['authorization_code', 'password'], ...extra
  });
  await client('ops-web', 'Console', 'app-ops');
  await client('ops-google', 'Console with Google', 'app-ops', { grantTypes: ['authorization_code'] });
  await client('lessons-web', 'Lessons on the web', 'app-lessons');
  await client('ops-connector', 'Claude', 'app-ops', { grantTypes: ['authorization_code'], resources: [RESOURCE] });
  for (const [id, email] of [['account-1', 'learner@example.test'], ['account-2', 'other@example.test']]) {
    await fixtures.user(store, { _id: id, email, emailVerified: true, passwordHash: hashSecret(PASSWORD) });
    for (const applicationId of ['app-ops', 'app-lessons']) await fixtures.assignment(store, { userId: id, applicationId });
  }
  await serve();
});

afterEach(async () => {
  vi.restoreAllMocks();
  await new Promise<void>((resolve) => http.close(() => resolve()));
  http = undefined as any;
  Object.assign(config.google, savedGoogle);
  await db.drop();
});

interface SignedIn { clientId: string; accessToken: string; refreshToken: string; id: string }

const signedIn = (clientId: string, t: { accessToken: string; refreshToken: string }): SignedIn =>
  ({ clientId, accessToken: t.accessToken, refreshToken: t.refreshToken, id: decodeJwt(t.accessToken).sid as string });

const signIn = async (clientId: string, email = 'learner@example.test') =>
  signedIn(clientId, await oauth.issuePasswordToken({ clientId, username: email, password: PASSWORD }));

const exchange = async (clientId: string, redirectTo: string, resource?: string) => signedIn(clientId, await oauth.issueAuthorizationCodeToken({
  code: new URL(redirectTo).searchParams.get('code') as string, codeVerifier: VERIFIER, clientId, redirectUri: REDIRECT, resource
}));

/** An assistant's sign-in, at the connector client, through the sign-in form. */
async function connect() {
  const started = await oauth.startAuthorization({ clientId: 'ops-connector', redirectUri: REDIRECT, codeChallenge: CHALLENGE, resource: RESOURCE });
  if (started.mode !== 'login') throw new Error('expected the form');
  const back = await oauth.completeLocalLogin({ loginToken: started.loginToken, email: 'learner@example.test', password: PASSWORD });
  return exchange('ops-connector', back.redirectTo, RESOURCE);
}

async function withGoogle() {
  const started = await oauth.startAuthorization({ clientId: 'ops-google', redirectUri: REDIRECT, codeChallenge: CHALLENGE });
  if (started.mode !== 'redirect') throw new Error('expected the Google leg');
  const back = await oauth.handleGoogleCallback({ code: 'g', state: new URL(started.redirectTo).searchParams.get('state')! });
  return exchange('ops-google', back.redirectTo);
}

const refreshes = async (s: SignedIn) => {
  try {
    const next = await oauth.refreshUserToken({ clientId: s.clientId, refreshToken: s.refreshToken });
    Object.assign(s, { accessToken: next.accessToken, refreshToken: next.refreshToken });
    return true;
  } catch (err: any) {
    expect(err.error).toBe('invalid_grant');
    return false;
  }
};

const sign = (claims: Record<string, unknown>, exp: string | number = '5m') =>
  new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: 'test-kid', typ: 'JWT' })
    .setIssuer(CONFIG.auth.jwtIssuer)
    .setAudience('ops-ws')
    .setIssuedAt()
    .setExpirationTime(exp)
    .sign(createPrivateKey(privatePem));

const call = (method: string, path: string, token?: string) =>
  fetch(`${base}/v1/me${path}`, { method, headers: token ? { authorization: `Bearer ${token}` } : {} });
const list = async (s: SignedIn) => (await (await call('GET', '/sign-ins', s.accessToken)).json()).sign_ins as any[];
const end = (s: SignedIn, id: string) => call('DELETE', `/sign-ins/${encodeURIComponent(id)}`, s.accessToken);
const endOthers = (token?: string) => call('POST', '/sign-ins/end-others', token);

const audit = async () => (await store.audit.latest(100)).filter((e) => e.action.startsWith('sign_in.'));
const events = async () => (await store.outbox.list()).filter((e: any) => e.type === 'SessionsRevoked') as any[];
const principal = async () => (await store.users.get('account-1'))!.principalId;

describe('every user token names its sign-in', () => {
  it('in sid: the same through every refresh, different for every sign-in, and never the session\'s own key', async () => {
    const one = await signIn('ops-web');
    const two = await signIn('ops-web');
    const first = one.id;
    expect(first).not.toBe(two.id);
    expect(await refreshes(one)).toBe(true);
    expect(decodeJwt(one.accessToken).sid).toBe(first);
    const stored = await store.tokens.getRefreshByHash(sha256Hex(one.refreshToken));
    expect(first).toBe(sessionHandle(stored!.sessionId!));
    expect(first).not.toBe(stored!.sessionId);
    expect(await store.sessions.get(first)).toBeNull();
  });
});

describe('AC-1: a person lists their sign-ins', () => {
  it('holds each active sign-in on a client that is not a connector\'s, with names and times, this one marked', async () => {
    const before = Date.now();
    const here = await signIn('ops-web');
    const lessons = await signIn('lessons-web');
    const google = await withGoogle();
    const assistant = await connect();
    await signIn('ops-web', 'other@example.test');

    const res = await call('GET', '/sign-ins', here.accessToken);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const { sign_ins } = await res.json();
    expect(sign_ins.map((s: any) => [s.id, s.application, s.client, s.current])).toEqual([
      [here.id, 'Ops', 'Console', true],
      [lessons.id, 'Lessons', 'Lessons on the web', false],
      [google.id, 'Ops', 'Console with Google', false]
    ]);
    expect(sign_ins.map((s: any) => s.id)).not.toContain(assistant.id);
    for (const s of sign_ins) {
      expect(Object.keys(s).sort()).toEqual(['application', 'client', 'current', 'id', 'last_refreshed', 'since']);
      expect(Date.parse(s.since)).toBeGreaterThanOrEqual(before - 1000);
      expect(s.last_refreshed).toBe(s.since);
    }
    // The Google sign-in's token, whose sub is Google's, lists the same three, with itself marked.
    expect((await list(google)).filter((s) => s.current).map((s) => s.id)).toEqual([google.id]);
    expect(await list(google)).toHaveLength(3);
  });

  it('says when each was last refreshed', async () => {
    const here = await signIn('ops-web');
    const [before] = await list(here);
    await new Promise((resolve) => setTimeout(resolve, 20));
    await refreshes(here);
    const [after] = await list(here);
    expect(after.since).toBe(before.since);
    expect(Date.parse(after.last_refreshed)).toBeGreaterThan(Date.parse(before.last_refreshed));
  });

  it('leaves out an ended and an expired sign-in, and finds one made before sessions named their client', async () => {
    const here = await signIn('ops-web');
    const gone = await signIn('lessons-web');
    await oauth.revokeUserToken({ token: gone.refreshToken });
    await fixtures.session(store, { _id: 'expired', contactId: 'account-1', clientId: 'ops-web', expiresAt: new Date(Date.now() - 1000) });
    await fixtures.session(store, { _id: 'older', contactId: 'account-1' });
    await fixtures.token(store, { _id: 'older-refresh', clientId: 'lessons-web', type: 'refresh', subject: 'account-1', sessionId: 'older', hashedToken: 'h' });
    expect((await list(here)).map((s) => s.id).sort()).toEqual([here.id, sessionHandle('older')].sort());
  });
});

describe('AC-2: a person ends one of their sign-ins', () => {
  it('revokes it, says a token already issued lasts at most its remaining lifetime, and records it in the self seat', async () => {
    const here = await signIn('ops-web');
    const there = await signIn('lessons-web');

    const res = await end(here, there.id);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = await res.json();
    expect(body).toEqual({ ended: 1, access_token_lifetime_minutes: Math.ceil(CONFIG.oauth.accessTokenTtlSec / 60), message: expect.any(String) });
    expect(body.message).toMatch(/at most its remaining lifetime/);

    expect(await refreshes(there)).toBe(false);
    expect(await refreshes(here)).toBe(true);
    expect((await list(here)).map((s) => s.id)).toEqual([here.id]);

    const prn = await principal();
    expect(await audit()).toEqual([expect.objectContaining({
      action: 'sign_in.end', method: 'DELETE', path: `/v1/me/sign-ins/${there.id}`, targetType: 'user', targetId: 'account-1',
      principalSubject: 'account-1',
      meta: { seat: 'self', own: true, sessions: 1, clients: ['lessons-web'], person: prn, principal: prn }
    })]);
    expect(await events()).toEqual([expect.objectContaining({
      subject_id: prn, acting: prn, accountable: prn, seat: 'self', body: { scope: 'client', client: 'lessons-web', sessions: 1 }
    })]);
  });

  it('can end the one the token came from', async () => {
    const here = await signIn('ops-web');
    expect((await end(here, here.id)).status).toBe(200);
    expect(await refreshes(here)).toBe(false);
  });
});

describe('AC-3: a person ends every sign-in but this one', () => {
  it('revokes every listed one but the token\'s, says how many, and leaves connectors and others signed in', async () => {
    const here = await signIn('ops-web');
    const ended = [await signIn('ops-web'), await signIn('lessons-web'), await signIn('lessons-web'), await withGoogle()];
    const assistant = await connect();
    const other = await signIn('ops-web', 'other@example.test');

    const res = await endOthers(here.accessToken);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ ended: 4 });
    for (const s of ended) expect(await refreshes(s)).toBe(false);
    for (const s of [here, assistant, other]) expect(await refreshes(s)).toBe(true);
    expect((await list(here)).map((s) => [s.id, s.current])).toEqual([[here.id, true]]);

    const [entry, ...rest] = await audit();
    expect(rest).toEqual([]);
    expect(entry).toMatchObject({ action: 'sign_in.end_others', method: 'POST', path: '/v1/me/sign-ins/end-others', meta: { seat: 'self', sessions: 4 } });
    expect((await events()).map((e) => e.body).sort((a, b) => a.client.localeCompare(b.client))).toEqual([
      { scope: 'client', client: 'lessons-web', sessions: 2 },
      { scope: 'client', client: 'ops-google', sessions: 1 },
      { scope: 'client', client: 'ops-web', sessions: 1 }
    ]);
    expect((await events()).every((e) => e.seat === 'self')).toBe(true);
  });

  it('answers 0 where there is no other, and leaves that in the audit', async () => {
    const here = await signIn('ops-web');
    expect(await (await endOthers(here.accessToken)).json()).toMatchObject({ ended: 0 });
    expect(await refreshes(here)).toBe(true);
    expect(await audit()).toEqual([expect.objectContaining({ action: 'sign_in.end_others', meta: expect.objectContaining({ sessions: 0 }) })]);
    expect(await events()).toEqual([]);
  });

  it('ends nothing for a token that names no sign-in', async () => {
    const here = await signIn('ops-web');
    const res = await endOthers(await sign({ sub: 'account-1' }));
    expect(res.status).toBe(409);
    expect((await res.json()).error).toBe('no_current_sign_in');
    expect(await refreshes(here)).toBe(true);
    expect(await audit()).toEqual([]);
  });

  it('records what ended when a write fails part way, and says to call again', async () => {
    const here = await signIn('ops-web');
    for (let i = 0; i < 60; i += 1) await fixtures.session(store, { _id: `s-${i}`, contactId: 'account-1', clientId: 'lessons-web' });
    const commit = store.commit.bind(store);
    let calls = 0;
    vi.spyOn(store, 'commit').mockImplementation(async (tx) => {
      calls += 1;
      if (calls === 2) throw new Error('the table is gone');
      return commit(tx);
    });
    const res = await endOthers(here.accessToken);
    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe('sessions_partially_ended');
    expect(await audit()).toEqual([expect.objectContaining({ meta: expect.objectContaining({ sessions: 50, cutShort: true, of: 60 }) })]);
    expect((await events()).map((e) => e.body)).toEqual([{ scope: 'client', client: 'lessons-web', sessions: 50 }]);
  });
});

describe('AC-4: what is refused ends nothing', () => {
  it('is not one of the person\'s listed sign-ins: another\'s, a connector\'s, an ended one, a session\'s key, none', async () => {
    const here = await signIn('ops-web');
    const gone = await signIn('lessons-web');
    await oauth.revokeUserToken({ token: gone.refreshToken });
    const assistant = await connect();
    const other = await signIn('ops-web', 'other@example.test');
    const key = (await store.tokens.getRefreshByHash(sha256Hex(here.refreshToken)))!.sessionId!;

    for (const id of [other.id, assistant.id, gone.id, key, 'nothing']) {
      const res = await end(here, id);
      expect(res.status, id).toBe(404);
      expect((await res.json()).error).toBe('not_found');
    }
    for (const s of [here, assistant, other]) expect(await refreshes(s)).toBe(true);
    expect(await audit()).toEqual([]);
    expect(await events()).toEqual([]);
  });

  it('comes with no token, a machine\'s, an expired one or a disabled person\'s', async () => {
    const here = await signIn('ops-web');
    const there = await signIn('lessons-web');
    const refused: Array<[string | undefined, number]> = [
      [undefined, 401],
      [await sign({ cid: 'svc', sub: 'account-1', sid: here.id }), 403],
      [await sign({ sub: 'account-1', sid: here.id }, Math.floor(Date.now() / 1000) - 60), 401]
    ];
    for (const [token, status] of refused) {
      expect((await call('GET', '/sign-ins', token)).status).toBe(status);
      expect((await call('DELETE', `/sign-ins/${there.id}`, token)).status).toBe(status);
      expect((await endOthers(token)).status).toBe(status);
    }
    expect(await refreshes(there)).toBe(true);
    await store.users.update('account-1', { status: 'disabled' });
    expect((await endOthers(here.accessToken)).status).toBe(403);
    expect(await audit()).toEqual([]);
  });

  it('is counted per person: a call over the limit reads and ends nothing', async () => {
    const here = await signIn('ops-web');
    const there = await signIn('lessons-web');
    await serve({ perIpPerMinute: 100, globalPerMinute: 100, perPersonPerMinute: 1 });
    await list(here);
    expect((await endOthers(here.accessToken)).status).toBe(429);
    expect(await refreshes(there)).toBe(true);
    // The name is not one of the counted routes.
    expect((await call('GET', '', here.accessToken)).status).toBe(200);
  });
});

describe('with the account-subject setting on', () => {
  beforeEach(async () => {
    const admin = createAdminService({ store });
    for (const applicationId of ['app-ops', 'app-lessons']) await admin.setApplicationAccountSubject(applicationId, true);
  });

  it('reads the ways, lists, ends one and ends every other with a Google sign-in\'s token, whose sub is the account id', async () => {
    const google = await withGoogle();
    expect(decodeJwt(google.accessToken).sub).toBe('account-1');
    const here = await signIn('ops-web');
    const there = await signIn('lessons-web');
    const assistant = await connect();

    expect(await (await call('GET', '/sign-in', google.accessToken)).json()).toMatchObject({
      password: true, identities: [{ provider: 'google', email: 'learner@example.test' }]
    });
    expect((await list(google)).map((s) => [s.id, s.current])).toEqual([[google.id, true], [here.id, false], [there.id, false]]);
    expect((await end(google, there.id)).status).toBe(200);
    expect(await refreshes(there)).toBe(false);
    expect(await (await endOthers(google.accessToken)).json()).toMatchObject({ ended: 1 });
    expect(await refreshes(here)).toBe(false);
    for (const s of [google, assistant]) expect(await refreshes(s)).toBe(true);
    expect((await list(google)).map((s) => s.id)).toEqual([google.id]);
  });

  it('changes the password and removes the identity with a Google sign-in\'s token, which that ends', async () => {
    const google = await withGoogle();
    const here = await signIn('ops-web');
    const changed = await fetch(`${base}/v1/me/password`, {
      method: 'PUT',
      headers: { authorization: `Bearer ${google.accessToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ current: PASSWORD, next: 'another-long-password-2' })
    });
    expect(changed.status).toBe(204);
    const [{ id }] = (await (await call('GET', '/sign-in', google.accessToken)).json()).identities;
    expect((await call('DELETE', `/identities/google/${id}`, google.accessToken)).status).toBe(200);
    expect(await refreshes(google)).toBe(false);
    expect(await refreshes(here)).toBe(true);
    expect((await list(here)).map((s) => s.id)).toEqual([here.id]);
  });
});

describe('AC-5: the SDK', () => {
  it('lists, ends one and ends the others', async () => {
    const here = await signIn('ops-web');
    const there = await signIn('lessons-web');
    await signIn('lessons-web');
    const client = new ComponentAuthClient({ baseUrl: base });

    const listed = await client.listSignIns(here.accessToken);
    expect(listed[0]).toEqual({ id: here.id, application: 'Ops', client: 'Console', since: expect.any(String), lastRefreshed: expect.any(String), current: true });
    await expect(client.endSignIn(here.accessToken, there.id)).resolves.toMatchObject({ ended: 1 });
    await expect(client.endSignIn(here.accessToken, there.id)).rejects.toMatchObject({ status: 404, details: { error: 'not_found' } });
    await expect(client.endOtherSignIns(here.accessToken)).resolves.toMatchObject({ ended: 1, accessTokenLifetimeMinutes: expect.any(Number) });
    expect(await client.listSignIns(here.accessToken)).toHaveLength(1);
  });
});
