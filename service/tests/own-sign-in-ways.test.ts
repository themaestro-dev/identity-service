/**
 * US-0413 (maestro ADR-0088 §4): a person sees their ways of signing in, changes their own password and
 * removes a linked Google identity, with their own token — `GET /v1/me/sign-in`, `PUT /v1/me/password` and
 * `DELETE /v1/me/identities/google/:id`. The real OAuth server with a stub Google signs them in; the routes
 * are called over HTTP and through the SDK. The names and addresses are made up.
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
import type { GoogleIdp } from '../src/oauth/google.js';
import { createAdminService } from '../src/services/admin.js';
import { createMeRouter } from '../src/routes/me-routes.js';
import { verifyOwnToken } from '../src/core/own-token.js';
import type { RecordConfig } from '../src/record/index.js';
import { hashSecret, verifySecret } from '../src/utils/hash.js';
import { ComponentAuthClient } from '../../sdk/src/index.js';
import { fixtures } from './helpers/fixtures.js';
import { testStore, type TestStore } from './helpers/store.js';

const PASSWORD = 'a-long-password-1';
const NEXT = 'another-long-password-2';
const VERIFIER = 'test-code-verifier-0123456789-abcdefghijklmnop';
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const REDIRECT = 'https://app.example.test/callback';
const RESOURCE = 'https://api.example.test/mcp';
const RECORD: RecordConfig = { workspaceId: 'ws-identity-test', consequenceClass: 'c1' };

/** The Google person the stub asserts; a test changes it before a sign-in. */
let google = { email: 'learner@example.test', sub: 'google-subject-0001', emailVerified: true };
const googleIdp: GoogleIdp = {
  buildAuthorizationUrl: ({ state }) => `https://accounts.google.test/auth?state=${state}`,
  exchangeCode: async () => ({ idToken: 'stub' }),
  verifyIdToken: async () => google
};

let db: TestStore;
let store: Store;
let oauth: ReturnType<typeof createOAuthServer>;
let http: Server;
let base: string;
const config = CONFIG as any;
let saved: { google: any; localIdp: boolean };

async function serve(rateLimit = { perIpPerMinute: 10_000, globalPerMinute: 10_000, perPersonPerMinute: 10_000 }) {
  if (http) await new Promise<void>((resolve) => http.close(() => resolve()));
  const app = express();
  app.use(express.json());
  app.use('/v1/me', createMeRouter({ store, verifyToken: verifyOwnToken, record: RECORD, rateLimit }));
  await new Promise<void>((resolve) => { http = app.listen(0, '127.0.0.1', () => resolve()); });
  base = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
}

/** An account, assigned to both applications; it holds `PASSWORD` unless `password: false`. */
async function account(id: string, email: string, { password = true, identities = [] as Array<{ subject: string; email: string }> } = {}) {
  await fixtures.user(store, {
    _id: id, email, emailVerified: true,
    ...(password ? { passwordHash: hashSecret(PASSWORD) } : {}),
    identities: identities.map((i) => ({ provider: 'google' as const, emailVerified: true, linkedAt: new Date(), ...i }))
  });
  for (const applicationId of ['app', 'other']) await fixtures.assignment(store, { userId: id, applicationId });
}

beforeEach(async () => {
  db = await testStore(RECORD.workspaceId);
  store = db.store;
  saved = { google: { ...CONFIG.google }, localIdp: CONFIG.auth.localIdpEnabled };
  Object.assign(config.google, { federatedClients: ['app-google', 'app-connector'] });
  google = { email: 'learner@example.test', sub: 'google-subject-0001', emailVerified: true };
  oauth = createOAuthServer({ store, googleIdp, record: RECORD, logger: { info: () => {}, warn: () => {}, error: () => {} } as any });
  for (const id of ['app', 'other']) {
    await fixtures.application(store, { _id: id, name: id, audience: `${id}-ws`, ...(id === 'app' ? { resources: [RESOURCE] } : {}) });
    await fixtures.client(store, { _id: `${id}-web`, applicationId: id, redirectUris: [REDIRECT], grantTypes: ['authorization_code', 'password'] });
  }
  await fixtures.client(store, { _id: 'app-google', applicationId: 'app', redirectUris: [REDIRECT], grantTypes: ['authorization_code'] });
  await fixtures.client(store, { _id: 'app-connector', applicationId: 'app', redirectUris: [REDIRECT], grantTypes: ['authorization_code'], resources: [RESOURCE] });
  await serve();
});

afterEach(async () => {
  await new Promise<void>((resolve) => http.close(() => resolve()));
  http = undefined as any;
  Object.assign(config.google, saved.google);
  config.auth.localIdpEnabled = saved.localIdp;
  await db.drop();
});

const withPassword = (password = PASSWORD, email = 'learner@example.test', clientId = 'app-web') =>
  oauth.issuePasswordToken({ clientId, username: email, password });

async function withGoogle(clientId = 'app-google', resource?: string) {
  const started = await oauth.startAuthorization({ clientId, redirectUri: REDIRECT, codeChallenge: CHALLENGE, resource });
  if (started.mode !== 'redirect') throw new Error('expected the Google leg');
  const back = await oauth.handleGoogleCallback({ code: 'g', state: new URL(started.redirectTo).searchParams.get('state')! });
  return oauth.issueAuthorizationCodeToken({
    code: new URL(back.redirectTo).searchParams.get('code') as string, codeVerifier: VERIFIER, clientId, redirectUri: REDIRECT, resource
  });
}

const refresh = (clientId: string, token: { refreshToken: string }) => oauth.refreshUserToken({ clientId, refreshToken: token.refreshToken });

const sign = (claims: Record<string, unknown>, exp: string | number = '5m') =>
  new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: 'test-kid', typ: 'JWT' })
    .setIssuer(CONFIG.auth.jwtIssuer)
    .setAudience('app-ws')
    .setIssuedAt()
    .setExpirationTime(exp)
    .sign(createPrivateKey(privatePem));

const call = (method: string, path: string, token?: string, body?: unknown) => fetch(`${base}/v1/me${path}`, {
  method,
  headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
  ...(body !== undefined ? { body: JSON.stringify(body) } : {})
});
const ways = (token: string) => call('GET', '/sign-in', token).then((r) => r.json());
const change = (token: string, current: unknown, next: unknown) => call('PUT', '/password', token, { current, next });
const remove = (token: string, id: string) => call('DELETE', `/identities/google/${id}`, token);

const audit = async () => (await store.audit.latest(50)).filter((e) => e.action.startsWith('user.'));
const changes = async () => (await store.outbox.list()).filter((e: any) => e.type === 'PrincipalProfileChanged') as any[];
const user = async (id = 'account-1') => (await store.users.get(id))!;

const TWO = [{ subject: 'google-subject-0001', email: 'learner@example.test' }, { subject: 'google-subject-0002', email: 'work@mail.test' }];

describe('AC-1: a person reads their ways of signing in', () => {
  it('says whether they hold a password and lists each identity by provider and address, never its subject, never another\'s', async () => {
    await account('account-1', 'learner@example.test', { identities: TWO });
    await account('account-2', 'other@example.test', { identities: [{ subject: 'google-subject-0003', email: 'third@mail.test' }] });

    const res = await call('GET', '/sign-in', (await withPassword()).accessToken);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const text = await res.text();
    expect(JSON.parse(text)).toEqual({
      password: true,
      identities: [
        { id: expect.any(String), provider: 'google', email: 'learner@example.test' },
        { id: expect.any(String), provider: 'google', email: 'work@mail.test' }
      ]
    });
    expect(text).not.toMatch(/google-subject|third@mail|account-1/);
  });

  it('answers a token of any application, and a Google sign-in whose sub is the provider\'s', async () => {
    await account('account-1', 'learner@example.test', { password: false });
    const viaGoogle = await withGoogle();
    expect(await ways(viaGoogle.accessToken)).toMatchObject({ password: false, identities: [{ email: 'learner@example.test' }] });
    await account('account-2', 'other@example.test');
    const otherApp = await withPassword(PASSWORD, 'other@example.test', 'other-web');
    expect(await ways(otherApp.accessToken)).toEqual({ password: true, identities: [] });
  });

  it('refuses no token, a machine\'s, an expired one and a disabled person\'s, on all three routes', async () => {
    await account('account-1', 'learner@example.test', { identities: TWO });
    await account('account-off', 'off@example.test', { identities: [{ subject: 'google-subject-0009', email: 'off@example.test' }] });
    await store.users.update('account-off', { status: 'disabled' });
    const id = (await ways((await withPassword()).accessToken)).identities[0].id;
    const refused: Array<[string | undefined, number]> = [
      [undefined, 401],
      [await sign({ cid: 'svc', sub: 'svc' }), 403],
      [await sign({ sub: 'account-1' }, Math.floor(Date.now() / 1000) - 60), 401],
      [await sign({ sub: 'account-off' }), 403],
      [await sign({ sub: 'nobody' }), 403]
    ];
    for (const [token, status] of refused) {
      expect((await call('GET', '/sign-in', token)).status).toBe(status);
      expect((await call('PUT', '/password', token, { current: PASSWORD, next: NEXT })).status).toBe(status);
      expect((await call('DELETE', `/identities/google/${id}`, token)).status).toBe(status);
    }
    expect(verifySecret(PASSWORD, (await user()).passwordHash!)).toBe(true);
    expect((await user()).identities).toHaveLength(2);
    expect(await audit()).toEqual([]);
  });
});

describe('AC-2: a person changes their own password with the current one', () => {
  it('stores the new one, ends the old one and no sign-in, and records it in the self seat', async () => {
    await account('account-1', 'learner@example.test');
    const here = await withPassword();
    const elsewhere = await withPassword(PASSWORD, 'learner@example.test', 'other-web');

    const res = await change(here.accessToken, PASSWORD, NEXT);
    expect(res.status).toBe(204);
    expect(res.headers.get('cache-control')).toBe('no-store');

    await expect(withPassword(PASSWORD)).rejects.toMatchObject({ error: 'invalid_grant' });
    await expect(withPassword(NEXT)).resolves.toBeDefined();
    await expect(refresh('app-web', here)).resolves.toBeDefined();
    await expect(refresh('other-web', elsewhere)).resolves.toBeDefined();

    const after = await user();
    const [entry] = await audit();
    expect(entry).toMatchObject({
      action: 'user.password_changed', method: 'PUT', path: '/v1/me/password', targetType: 'user', targetId: 'account-1',
      principalSubject: 'account-1', meta: { seat: 'self', own: true, person: after.principalId, principal: after.principalId }
    });
    expect(entry.principalClientId).toBeUndefined();
    expect(await changes()).toEqual([expect.objectContaining({
      subject_id: after.principalId, acting: after.principalId, accountable: after.principalId, seat: 'self', body: { field: 'password' }
    })]);
    expect(JSON.stringify([await audit(), await changes()])).not.toMatch(/long-password|learner@/);
  });

  it('changes nothing with a wrong current password, counts it as a failed sign-in does, and says only that', async () => {
    await account('account-1', 'learner@example.test');
    const token = (await withPassword()).accessToken;
    const hash = (await user()).passwordHash;
    for (let i = 1; i < CONFIG.auth.password.maxFailedAttempts; i += 1) {
      const res = await change(token, 'not-the-password-1', NEXT);
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: 'wrong_password', error_description: 'The current password is not right' });
      expect((await user()).failedAttempts).toBe(i);
    }
    // One wrong sign-in more, and the two kinds of failure together lock the account.
    await expect(withPassword('not-the-password-1')).rejects.toMatchObject({ error: 'invalid_grant' });
    expect((await user()).lockedUntil!.getTime()).toBeGreaterThan(Date.now());
    await expect(withPassword()).rejects.toMatchObject({ error: 'invalid_grant' });
    const locked = await change(token, PASSWORD, NEXT);
    expect(locked.status).toBe(403);
    expect((await locked.json()).error).toBe('account_locked');
    expect((await user()).passwordHash).toBe(hash);
    expect(await audit()).toEqual([]);
    expect(await changes()).toEqual([]);
  });

  it('refuses a new password against the realm\'s rules, and a body that is not the two, without looking at the current one', async () => {
    await account('account-1', 'learner@example.test');
    const token = (await withPassword()).accessToken;
    const weak = await change(token, 'not-the-password-1', 'short');
    expect(weak.status).toBe(400);
    expect((await weak.json()).error).toBe('weak_password');
    for (const [current, next] of [[undefined, NEXT], ['', NEXT], [PASSWORD, undefined], [PASSWORD, 42]]) {
      expect((await change(token, current, next)).status).toBe(400);
    }
    expect((await call('PUT', '/password', token, [PASSWORD, NEXT])).status).toBe(400);
    expect((await user()).failedAttempts).toBe(0);
    expect(verifySecret(PASSWORD, (await user()).passwordHash!)).toBe(true);
  });

  it('is counted per person: guessing over the limit is refused before the password is looked at', async () => {
    await account('account-1', 'learner@example.test');
    const token = (await withPassword()).accessToken;
    await serve({ perIpPerMinute: 100, globalPerMinute: 100, perPersonPerMinute: 2 });
    await change(token, 'not-the-password-1', NEXT);
    await change(token, 'not-the-password-1', NEXT);
    const over = await change(token, 'not-the-password-1', NEXT);
    expect(over.status).toBe(429);
    expect((await user()).failedAttempts).toBe(2);
  });
});

describe('AC-3: a person who holds no password', () => {
  it('is refused, told that a set-password link is how a first one is set', async () => {
    await account('account-1', 'learner@example.test', { password: false });
    const res = await change((await withGoogle()).accessToken, 'anything-at-all-1', NEXT);
    expect(res.status).toBe(409);
    const body = await res.json();
    expect(body.error).toBe('no_password');
    expect(body.error_description).toMatch(/set-password link/);
    expect((await user()).passwordHash).toBeUndefined();
    expect(await audit()).toEqual([]);
  });
});

describe('AC-4: a person removes a linked Google identity', () => {
  it('unlinks it while a password remains: Google no longer finds them by it, and the act is recorded in the self seat', async () => {
    // An identity under another address than the account's own, as a named address leaves it.
    await account('account-1', 'learner@example.test', { identities: [{ subject: 'google-subject-0002', email: 'work@mail.test' }] });
    const token = (await withPassword()).accessToken;
    const [{ id }] = (await ways(token)).identities;

    const res = await remove(token, id);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ password: true, identities: [] });
    expect(await store.users.getByIdentity('google', 'google-subject-0002')).toBeNull();
    expect((await user()).identities).toEqual([]);

    google = { email: 'work@mail.test', sub: 'google-subject-0002', emailVerified: true };
    await expect(withGoogle()).rejects.toBeDefined();
    expect((await store.users.getByIdentity('google', 'google-subject-0002'))?._id).not.toBe('account-1');

    const after = await user();
    expect(await audit()).toEqual([expect.objectContaining({
      action: 'user.identity_removed', method: 'DELETE', path: `/v1/me/identities/google/${id}`, targetId: 'account-1',
      meta: { seat: 'self', own: true, provider: 'google', identity: id, sessions: 0, clients: [], person: after.principalId, principal: after.principalId }
    })]);
    expect(await changes()).toEqual([expect.objectContaining({ subject_id: after.principalId, seat: 'self', body: { field: 'google_identity' } })]);
    expect(JSON.stringify([await audit(), await changes()])).not.toMatch(/google-subject|@/);
  });

  // What the admin plane's unlink does too: a verified address that is the account's own joins it again
  // (ADR-0012). The removal holds only for an identity under another address.
  it('does not stop a later verified Google sign-in under the account\'s own address from linking again', async () => {
    await account('account-1', 'learner@example.test', { identities: [TWO[0]] });
    const token = (await withPassword()).accessToken;
    await remove(token, (await ways(token)).identities[0].id);
    await withGoogle();
    expect((await store.users.getByIdentity('google', 'google-subject-0001'))?._id).toBe('account-1');
  });

  it('removes one of two identities without a password, and then refuses the last', async () => {
    await account('account-1', 'learner@example.test', { password: false, identities: TWO });
    const token = (await withGoogle()).accessToken;
    const [first, second] = (await ways(token)).identities;
    expect((await remove(token, second.id)).status).toBe(200);

    const last = await remove(token, first.id);
    expect(last.status).toBe(409);
    expect(await last.json()).toEqual({ error: 'only_way', error_description: 'This is your only way of signing in, so it cannot be removed' });
    expect((await user()).identities).toHaveLength(1);
    expect(await store.users.getByIdentity('google', 'google-subject-0001')).not.toBeNull();
    expect(await audit()).toHaveLength(1);
    expect(await changes()).toHaveLength(1);
  });

  it('does not count a password as another way where the deployment takes none', async () => {
    await account('account-1', 'learner@example.test', { identities: [TWO[0]] });
    const token = (await withPassword()).accessToken;
    config.auth.localIdpEnabled = false;
    const res = await remove(token, (await ways(token)).identities[0].id);
    expect(res.status).toBe(409);
    expect((await res.json()).error).toBe('only_way');
    expect((await user()).identities).toHaveLength(1);
  });

  it('leaves one way in when two removals are made at once', async () => {
    await account('account-1', 'learner@example.test', { password: false, identities: TWO });
    const token = (await withGoogle()).accessToken;
    const answers = await Promise.all((await ways(token)).identities.map((i: { id: string }) => remove(token, i.id)));
    expect(answers.filter((r) => r.status === 200)).toHaveLength(1);
    expect((await user()).identities).toHaveLength(1);
    expect(await audit()).toHaveLength(1);
  });

  it('ends the sign-ins made with the removed identity at their next refresh, and no other', async () => {
    await account('account-1', 'learner@example.test', { identities: [TWO[0]] });
    const viaGoogle = await withGoogle();
    const viaPassword = await withPassword();
    await remove(viaPassword.accessToken, (await ways(viaPassword.accessToken)).identities[0].id);
    await expect(oauth.refreshUserToken({ clientId: 'app-google', refreshToken: viaGoogle.refreshToken })).rejects.toMatchObject({ error: 'invalid_grant' });
    await expect(refresh('app-web', viaPassword)).resolves.toBeDefined();
  });

  const settings = [
    ['the application\'s sub is Google\'s', 'off'],
    ['the application asks for the account id', 'on'],
    ['the sign-in began before the application asked', 'switched']
  ] as const;

  it.each(settings)('ends every sign-in made with it, so that linking it again brings none back (%s)', async (_name, setting) => {
    await account('account-1', 'learner@example.test', { identities: [TWO[0]] });
    const admin = createAdminService({ store });
    if (setting === 'on') await admin.setApplicationAccountSubject('app', true);
    const here = await withPassword();
    const elsewhere = await withPassword(PASSWORD, 'learner@example.test', 'other-web');
    const lost = await withGoogle();
    const assistant = await withGoogle('app-connector', RESOURCE);
    if (setting === 'switched') {
      await admin.setApplicationAccountSubject('app', true);
      Object.assign(lost, await oauth.refreshUserToken({ clientId: 'app-google', refreshToken: lost.refreshToken }));
    }
    const signIns = async (token: string) => (await (await call('GET', '/sign-ins', token)).json()).sign_ins as Array<{ id: string }>;
    const lostId = decodeJwt(lost.accessToken).sid;
    expect((await signIns(here.accessToken)).map((s) => s.id)).toContain(lostId);

    expect((await remove(here.accessToken, (await ways(here.accessToken)).identities[0].id)).status).toBe(200);
    expect((await signIns(here.accessToken)).map((s) => s.id)).not.toContain(lostId);
    expect(await signIns(here.accessToken)).toHaveLength(2);

    // The same Google identity, linked again by a sign-in under the account's own address.
    const again = await withGoogle();
    expect((await store.users.getByIdentity('google', 'google-subject-0001'))?._id).toBe('account-1');
    for (const [clientId, ended] of [['app-google', lost], ['app-connector', assistant]] as const) {
      await expect(oauth.refreshUserToken({ clientId, refreshToken: ended.refreshToken })).rejects.toMatchObject({ error: 'invalid_grant' });
    }
    expect((await signIns(here.accessToken)).map((s) => s.id)).not.toContain(lostId);
    expect((await signIns(here.accessToken)).map((s) => s.id)).toContain(decodeJwt(again.accessToken).sid);
    await expect(refresh('app-web', here)).resolves.toBeDefined();
    await expect(refresh('other-web', elsewhere)).resolves.toBeDefined();

    const prn = (await user()).principalId;
    const [entry] = await audit();
    expect(entry).toMatchObject({ action: 'user.identity_removed', meta: { seat: 'self', own: true, sessions: 2 } });
    expect([...(entry.meta!.clients as string[])].sort()).toEqual(['app-connector', 'app-google']);
    const revoked = (await store.outbox.list()).filter((e: any) => e.type === 'SessionsRevoked') as any[];
    expect(revoked.map((e) => [e.subject_id, e.seat, e.body.scope, e.body.client, e.body.sessions]).sort((a, b) => a[3].localeCompare(b[3]))).toEqual([
      [prn, 'self', 'client', 'app-connector', 1],
      [prn, 'self', 'client', 'app-google', 1]
    ]);
  });

  it('ends no sign-in where the removal is refused', async () => {
    await account('account-1', 'learner@example.test', { password: false, identities: [TWO[0]] });
    const token = await withGoogle();
    expect((await remove(token.accessToken, (await ways(token.accessToken)).identities[0].id)).status).toBe(409);
    await expect(oauth.refreshUserToken({ clientId: 'app-google', refreshToken: token.refreshToken })).resolves.toBeDefined();
  });

  it('keeps the identity linked when a write fails part way through its sign-ins, and records what ended', async () => {
    await account('account-1', 'learner@example.test', { identities: [TWO[0]] });
    for (let i = 0; i < 60; i += 1) await fixtures.session(store, { _id: `s-${i}`, contactId: 'google-subject-0001', clientId: 'app-google' });
    const token = (await withPassword()).accessToken;
    const [{ id }] = (await ways(token)).identities;
    const commit = store.commit.bind(store);
    let calls = 0;
    const broken = vi.spyOn(store, 'commit').mockImplementation(async (tx) => {
      calls += 1;
      if (calls === 2) throw new Error('the table is gone');
      return commit(tx);
    });
    const res = await remove(token, id);
    broken.mockRestore();
    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe('sessions_partially_ended');
    expect((await user()).identities).toHaveLength(1);
    expect(await audit()).toEqual([]);
    const entries = (await store.audit.latest(50)).filter((e) => e.action === 'sign_in.end');
    expect(entries).toEqual([expect.objectContaining({ meta: expect.objectContaining({ sessions: 50, cutShort: true, of: 60 }) })]);
    expect(await changes()).toEqual([]);

    expect((await remove(token, id)).status).toBe(200);
    expect((await user()).identities).toEqual([]);
    expect((await audit()).map((e) => e.meta!.sessions)).toEqual([10]);
  });

  it('knows no id of another person\'s identity, nor a subject', async () => {
    await account('account-1', 'learner@example.test', { identities: TWO });
    await account('account-2', 'other@example.test', { identities: [{ subject: 'google-subject-0003', email: 'third@mail.test' }] });
    const mine = (await withPassword()).accessToken;
    const theirs = (await ways((await withPassword(PASSWORD, 'other@example.test')).accessToken)).identities[0].id;
    for (const id of [theirs, 'google-subject-0001', 'google-subject-0003', 'nothing']) {
      expect((await remove(mine, id)).status).toBe(404);
    }
    expect((await user()).identities).toHaveLength(2);
    expect((await user('account-2')).identities).toHaveLength(1);
    expect(await audit()).toEqual([]);
  });

  it('writes the same as the admin plane\'s unlink', async () => {
    await account('account-1', 'learner@example.test', { identities: TWO });
    await account('account-2', 'other@example.test', {
      identities: [{ subject: 'google-subject-0003', email: 'third@mail.test' }, { subject: 'google-subject-0004', email: 'fourth@mail.test' }]
    });
    const token = (await withPassword()).accessToken;
    await remove(token, (await ways(token)).identities[1].id);
    await createAdminService({ store }).unlinkUserIdentity('other@example.test', { provider: 'google', subject: 'google-subject-0004' });
    for (const [id, gone, kept] of [['account-1', 'google-subject-0002', 'google-subject-0001'], ['account-2', 'google-subject-0004', 'google-subject-0003']]) {
      expect((await user(id)).identities.map((i) => i.subject)).toEqual([kept]);
      expect(await store.users.getByIdentity('google', gone)).toBeNull();
    }
  });
});

describe('AC-5: the SDK', () => {
  it('reads the ways, changes the password and removes an identity, and carries a refusal\'s code', async () => {
    await account('account-1', 'learner@example.test', { identities: [TWO[0]] });
    const client = new ComponentAuthClient({ baseUrl: base });
    const token = (await withPassword()).accessToken;

    const before = await client.getSignInWays(token);
    expect(before).toEqual({ password: true, identities: [{ id: expect.any(String), provider: 'google', email: 'learner@example.test' }] });
    await expect(client.changePassword(token, { current: 'not-the-password-1', next: NEXT }))
      .rejects.toMatchObject({ status: 400, details: { error: 'wrong_password' } });
    await expect(client.changePassword(token, { current: PASSWORD, next: NEXT })).resolves.toBeUndefined();
    await expect(client.removeGoogleIdentity(token, before.identities[0].id)).resolves.toEqual({ password: true, identities: [] });
  });
});
