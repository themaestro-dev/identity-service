/**
 * US-0575 (maestro ADR-0101 §7): an application that asks for the account id as subject gets one `sub` for
 * a person, whether they sign in with Google or a password; and an operator may name a person's Google
 * address beforehand. The OAuth server, the person's own routes and the management plane over a table of
 * the test's own, with a stub Google. The names and addresses are made up.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { createHash, generateKeyPairSync, createPublicKey, createPrivateKey } from 'crypto';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';
import { SignJWT, jwtVerify, decodeJwt, importSPKI } from 'jose';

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

// The process's store (the routes' and the MCP tools') is the test's own table.
const holder = vi.hoisted(() => ({ store: undefined as any }));
vi.mock('../src/db/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/db/index.js')>();
  const store = new Proxy({}, { get: (_target, key) => holder.store[key] });
  return { ...actual, getStore: () => store };
});

import { CONFIG } from '../src/config.js';
import type { Store } from '../src/db/index.js';
import { createOAuthServer } from '../src/oauth/server.js';
import type { GoogleIdp } from '../src/oauth/google.js';
import { createAdminService } from '../src/services/admin.js';
import { createUserService } from '../src/services/users.js';
import { createMeRouter } from '../src/routes/me-routes.js';
import { createConnectionRouter } from '../src/routes/connection-routes.js';
import adminRoutes from '../src/routes/admin-routes.js';
import { handleRpc } from '../src/mcp/handler.js';
import { parseSeedConfig } from '../src/services/seed-config.js';
import { buildSeed } from '../scripts/dump-seed.js';
import { runSeed } from '../scripts/seed.js';
import { hashSecret } from '../src/utils/hash.js';
import { fixtures } from './helpers/fixtures.js';
import { testStore, type TestStore } from './helpers/store.js';

const PASSWORD = 'a-long-password-1';
const VERIFIER = 'test-code-verifier-0123456789-abcdefghijklmnop';
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const REDIRECT = 'https://app.example.test/callback';
const RESOURCE = 'https://api.example.test/mcp';

/** The Google person the stub asserts; a test changes it before a sign-in. */
let google = { email: 'learner@example.test', sub: 'google-1', emailVerified: true };
const googleIdp: GoogleIdp = {
  buildAuthorizationUrl: ({ state }) => `https://accounts.google.test/auth?state=${state}`,
  exchangeCode: async () => ({ idToken: 'stub' }),
  verifyIdToken: async () => google
};

let db: TestStore;
let store: Store;
let server: ReturnType<typeof createOAuthServer>;
const config = CONFIG as any;
let saved: { google: any; registration: any };

beforeEach(async () => {
  db = await testStore();
  store = db.store;
  holder.store = db.store;
  saved = { google: { ...CONFIG.google }, registration: CONFIG.auth.registrationMode };
  Object.assign(config.google, { federatedClients: ['app-web-google', 'app-connector', 'other-web-google'] });
  google = { email: 'learner@example.test', sub: 'google-1', emailVerified: true };
  server = createOAuthServer({ store, googleIdp, logger: { info: () => {}, warn: () => {}, error: () => {} } as any });

  // Two applications: `app` asks for the account id as subject, `other` does not.
  for (const [id, accountSubject] of [['app', true], ['other', false]] as const) {
    await fixtures.application(store, { _id: id, name: id, audience: `${id}-ws`, resources: [RESOURCE], ...(accountSubject ? { accountSubject } : {}) });
    const client = (suffix: string, rest: Record<string, unknown>) => fixtures.client(store, {
      _id: `${id}-${suffix}`, applicationId: id, redirectUris: [REDIRECT], ...rest
    });
    await client('web-google', { grantTypes: ['authorization_code'] });
    await client('web-local', { grantTypes: ['authorization_code', 'password'] });
  }
  await fixtures.client(store, {
    _id: 'app-connector', applicationId: 'app', grantTypes: ['authorization_code'], redirectUris: [REDIRECT], resources: [RESOURCE]
  });
});

afterEach(async () => {
  Object.assign(config.google, saved.google);
  config.auth.registrationMode = saved.registration;
  await db.drop();
});

/** An account with a password, assigned to both applications. */
async function account(id: string, email: string, more: Record<string, unknown> = {}) {
  await fixtures.user(store, { _id: id, email, passwordHash: hashSecret(PASSWORD), emailVerified: true, ...more });
  for (const applicationId of ['app', 'other']) await fixtures.assignment(store, { userId: id, applicationId });
}

async function exchange(clientId: string, redirectTo: string, resource?: string) {
  return server.issueAuthorizationCodeToken({
    code: new URL(redirectTo).searchParams.get('code') as string,
    codeVerifier: VERIFIER, clientId, redirectUri: REDIRECT, resource
  });
}

/** Sign in through Google on a client, as far as the tokens. */
async function withGoogle(clientId: string, resource?: string) {
  const started = await server.startAuthorization({ clientId, redirectUri: REDIRECT, codeChallenge: CHALLENGE, resource });
  if (started.mode !== 'redirect') throw new Error('expected the Google leg');
  const back = await server.handleGoogleCallback({ code: 'g', state: new URL(started.redirectTo).searchParams.get('state')! });
  return exchange(clientId, back.redirectTo, resource);
}

/** Sign in through the service's own form on a client. */
async function withForm(clientId: string, email = 'learner@example.test') {
  const started = await server.startAuthorization({ clientId, redirectUri: REDIRECT, codeChallenge: CHALLENGE });
  if (started.mode !== 'login') throw new Error('expected the form');
  const back = await server.completeLocalLogin({ loginToken: started.loginToken, email, password: PASSWORD });
  return exchange(clientId, back.redirectTo);
}

const sub = (token: { accessToken: string }) => decodeJwt(token.accessToken).sub;
const refresh = (clientId: string, token: { refreshToken: string }) => server.refreshUserToken({ clientId, refreshToken: token.refreshToken });

describe('AC-1: one subject in an application that asks for the account id', () => {
  it('gives a password and a linked Google identity the same sub, on every client and every refresh', async () => {
    await account('account-1', 'learner@example.test');
    const signIns = [
      ['app-web-local', await server.issuePasswordToken({ clientId: 'app-web-local', username: 'learner@example.test', password: PASSWORD })],
      ['app-web-local', await withForm('app-web-local')],
      ['app-web-google', await withGoogle('app-web-google')],
      ['app-connector', await withGoogle('app-connector', RESOURCE)]
    ] as const;
    // The Google identity is linked to the account by now.
    expect((await store.users.getByIdentity('google', 'google-1'))?._id).toBe('account-1');
    for (const [clientId, token] of signIns) {
      expect(sub(token)).toBe('account-1');
      const once = await refresh(clientId, token);
      const twice = await refresh(clientId, once);
      expect([sub(once), sub(twice)]).toEqual(['account-1', 'account-1']);
    }
  });

  it('gives the account id at the next refresh of a Google chain that began before the application asked', async () => {
    await account('account-1', 'learner@example.test');
    const before = await withGoogle('other-web-google');
    expect(sub(before)).toBe('google-1');
    await createAdminService({ store }).setApplicationAccountSubject('other', true);
    const after = await refresh('other-web-google', before);
    expect(sub(after)).toBe('account-1');
    expect(sub(await refresh('other-web-google', after))).toBe('account-1');
  });

  it.each(['chain begun with the account id', 'chain begun before the application asked'])(
    'ends a Google sign-in once its identity is unlinked (%s)', async (kind) => {
      await account('account-1', 'learner@example.test');
      const early = kind === 'chain begun before the application asked';
      const admin = createAdminService({ store });
      if (early) await admin.setApplicationAccountSubject('app', false);
      let token = await withGoogle('app-web-google');
      if (early) {
        await admin.setApplicationAccountSubject('app', true);
        token = await refresh('app-web-google', token);
      }
      await admin.unlinkUserIdentity('learner@example.test', { provider: 'google', subject: 'google-1' });
      await expect(refresh('app-web-google', token)).rejects.toMatchObject({ error: 'invalid_grant' });
    });

  it('leaves a password chain alone when an identity is unlinked', async () => {
    await account('account-1', 'learner@example.test');
    await withGoogle('app-web-google');
    const token = await withForm('app-web-local');
    await createAdminService({ store }).unlinkUserIdentity('learner@example.test', { provider: 'google', subject: 'google-1' });
    expect(sub(await refresh('app-web-local', token))).toBe('account-1');
  });
});

describe('AC-2: an application that does not ask is as before', () => {
  it('has Google\'s subject for Google and the account id for a password, at sign-in and at refresh', async () => {
    await account('account-1', 'learner@example.test');
    const fromGoogle = await withGoogle('other-web-google');
    const fromForm = await withForm('other-web-local');
    expect([sub(fromGoogle), sub(fromForm)]).toEqual(['google-1', 'account-1']);
    expect(sub(await refresh('other-web-google', fromGoogle))).toBe('google-1');
    expect(sub(await refresh('other-web-local', fromForm))).toBe('account-1');
  });
});

describe('AC-3: a Google address named on an account', () => {
  const name = () => createAdminService({ store }).nameGoogleEmail({ email: 'learner@example.test', googleEmail: 'Their.Name@Mail.test ' });

  it.each(['open', 'invite'])('joins the first verified sign-in to that account, and makes no second one (%s registration)', async (mode) => {
    config.auth.registrationMode = mode;
    await account('account-1', 'learner@example.test');
    expect(await name()).toEqual({ email: 'learner@example.test', googleEmail: 'their.name@mail.test' });
    google = { email: 'their.name@mail.test', sub: 'google-2', emailVerified: true };

    expect(sub(await withGoogle('app-web-google'))).toBe('account-1');

    expect(await store.users.count()).toBe(1);
    const joined = (await store.users.get('account-1'))!;
    expect(joined.identities).toMatchObject([{ provider: 'google', subject: 'google-2', email: 'their.name@mail.test', emailVerified: true }]);
    expect(joined.namedGoogleEmail).toBeUndefined();
    expect(await store.users.getByNamedGoogleEmail('their.name@mail.test')).toBeNull();
    // And the next time it is simply their identity.
    expect(sub(await withGoogle('app-web-google'))).toBe('account-1');
  });

  it.each(['open', 'invite'])('refuses an address Google has not verified, and joins nothing (%s registration)', async (mode) => {
    config.auth.registrationMode = mode;
    await account('account-1', 'learner@example.test');
    await name();
    google = { email: 'their.name@mail.test', sub: 'google-2', emailVerified: false };
    await expect(withGoogle('app-web-google')).rejects.toMatchObject({ error: 'access_denied' });
    expect(await store.users.count()).toBe(1);
    expect((await store.users.get('account-1'))!.identities).toEqual([]);
    expect(await store.users.getByNamedGoogleEmail('their.name@mail.test')).toMatchObject({ _id: 'account-1' });
  });

  it('gives a disabled account nothing', async () => {
    await account('account-1', 'learner@example.test', { status: 'disabled' });
    await name();
    google = { email: 'their.name@mail.test', sub: 'google-2', emailVerified: true };
    await expect(withGoogle('app-web-google')).rejects.toMatchObject({ error: 'invalid_grant' });
    expect(await store.users.getByIdentity('google', 'google-2')).toBeNull();
  });

  it('joins nothing once the name is taken back: an invited realm then knows nobody by that address', async () => {
    config.auth.registrationMode = 'invite';
    await account('account-1', 'learner@example.test');
    await name();
    await createAdminService({ store }).takeBackGoogleEmail({ email: 'learner@example.test' });
    google = { email: 'their.name@mail.test', sub: 'google-2', emailVerified: true };
    const started = await server.startAuthorization({ clientId: 'app-web-google', redirectUri: REDIRECT, codeChallenge: CHALLENGE });
    const back = await server.handleGoogleCallback({ code: 'g', state: new URL((started as any).redirectTo).searchParams.get('state')! });
    expect(new URL(back.redirectTo).searchParams.get('error')).toBe('access_denied');
  });
});

describe('AC-4: what cannot be named, and who did it', () => {
  const caller = { subject: 'operator-subject', prn: 'prn-h-operator', method: 'POST', path: '/admin/v1/users/name-google-email' };

  beforeEach(async () => {
    await account('account-1', 'learner@example.test');
    await account('account-2', 'second@example.test', {
      identities: [{ provider: 'google', subject: 'g-second', email: 'second@mail.test', emailVerified: true, linkedAt: new Date(0) }]
    });
    await account('account-3', 'third@example.test');
  });

  it.each([
    ['another account\'s own address', 'second@example.test', 'email_taken', /address of another account/],
    ['the account\'s own address', 'learner@example.test', 'email_taken', /this account's own address/],
    ['an identity linked to another person', 'second@mail.test', 'identity_linked', /linked to another person/],
    ['an address named on another account', 'named@mail.test', 'google_email_named', /named on another account/],
    ['no address at all', 'not-an-address', 'invalid_email', /must be a valid address/]
  ])('refuses %s, with the reason', async (_what, googleEmail, code, reason) => {
    const admin = createAdminService({ store });
    await admin.nameGoogleEmail({ email: 'third@example.test', googleEmail: 'named@mail.test' });
    await expect(admin.nameGoogleEmail({ email: 'learner@example.test', googleEmail }, caller))
      .rejects.toMatchObject({ code, message: expect.stringMatching(reason) });
    expect((await store.users.get('account-1'))!.namedGoogleEmail).toBeUndefined();
  });

  it('holds one name an account, and takes an identical naming as done', async () => {
    const admin = createAdminService({ store });
    await admin.nameGoogleEmail({ email: 'learner@example.test', googleEmail: 'named@mail.test' }, caller);
    await admin.nameGoogleEmail({ email: 'learner@example.test', googleEmail: 'named@mail.test' }, caller);
    await expect(admin.nameGoogleEmail({ email: 'learner@example.test', googleEmail: 'else@mail.test' }, caller))
      .rejects.toMatchObject({ code: 'google_email_already_named' });
    expect((await store.audit.latest(10)).filter((e) => e.action === 'user.googleEmail.name')).toHaveLength(1);
  });

  it('audits naming and taking back with who did it', async () => {
    const admin = createAdminService({ store });
    await admin.nameGoogleEmail({ email: 'learner@example.test', googleEmail: 'named@mail.test' }, caller);
    await admin.takeBackGoogleEmail({ email: 'learner@example.test' }, caller);
    await expect(admin.takeBackGoogleEmail({ email: 'learner@example.test' }, caller)).rejects.toMatchObject({ code: 'google_email_not_named' });
    const entries = (await store.audit.latest(10)).reverse();
    expect(entries.map((e) => e.action)).toEqual(['user.googleEmail.name', 'user.googleEmail.takeBack']);
    for (const entry of entries) {
      expect(entry).toMatchObject({
        principalSubject: 'operator-subject', targetType: 'user', targetId: 'account-1',
        meta: { principal: 'prn-h-operator', email: 'learner@example.test', googleEmail: 'named@mail.test' }
      });
    }
  });

  it('makes no new account with a named address, and frees it when the account goes', async () => {
    const admin = createAdminService({ store });
    await admin.nameGoogleEmail({ email: 'learner@example.test', googleEmail: 'named@mail.test' });
    await expect(admin.createUser({ email: 'named@mail.test', password: PASSWORD })).rejects.toMatchObject({ code: 'email_taken' });
    await expect(createUserService({ store }).registerUser({ email: 'named@mail.test', password: PASSWORD })).rejects.toMatchObject({ code: 'email_taken' });

    await admin.deleteUser('learner@example.test');
    expect(await admin.createUser({ email: 'named@mail.test', password: PASSWORD })).toMatchObject({ email: 'named@mail.test' });
  });
});

describe('AC-5: a Google sign-in to such an application is found to be that person', () => {
  let app: Server;
  let base: string;

  beforeEach(async () => {
    const express_ = express();
    express_.use(express.json());
    const verifyToken = async (token: string) => (await jwtVerify(token, await importSPKI(publicPem, 'RS256'))).payload;
    express_.use('/v1/me/connections', createConnectionRouter({ store, verifyToken }));
    express_.use('/v1/me', createMeRouter({ store, verifyToken }));
    await new Promise<void>((resolve) => { app = express_.listen(0, '127.0.0.1', () => resolve()); });
    base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`;
    await account('account-1', 'learner@example.test');
  });
  afterEach(() => { app.close(); });

  const call = async (method: string, path: string, token: { accessToken: string }, body?: unknown) => {
    const res = await fetch(`${base}${path}`, {
      method, headers: { authorization: `Bearer ${token.accessToken}`, 'content-type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {})
    });
    return { status: res.status, body: await res.json() as any };
  };

  it('on their own routes, with their connections ended and every session ended by the operator', async () => {
    const web = await withGoogle('app-web-google');
    const connector = await withGoogle('app-connector', RESOURCE);
    const form = await withForm('app-web-local');

    expect(await call('GET', '/v1/me', web)).toMatchObject({ status: 200, body: { email: 'learner@example.test' } });
    expect((await call('PUT', '/v1/me/preferences/app', web, { pinned: 1 })).status).toBe(200);
    expect((await call('GET', '/v1/me/preferences/app', form)).body).toEqual({ pinned: 1 });
    expect((await call('GET', '/v1/me/connections', web)).body.connections).toMatchObject([{ client_id: 'app-connector' }]);
    expect((await call('DELETE', '/v1/me/connections/app-connector', web)).body).toMatchObject({ ended: 1 });
    await expect(refresh('app-connector', connector)).rejects.toMatchObject({ error: 'invalid_grant' });

    const ended = await createAdminService({ store }).revokeSessions({ email: 'learner@example.test' });
    expect(ended.ended).toBe(2);
    await expect(refresh('app-web-google', web)).rejects.toMatchObject({ error: 'invalid_grant' });
    await expect(refresh('app-web-local', form)).rejects.toMatchObject({ error: 'invalid_grant' });
  });
});

describe('the setting and the names: the admin API, the MCP server and the seed', () => {
  let app: Server;
  let base: string;
  let token: string;

  beforeEach(async () => {
    const express_ = express();
    express_.use(express.json());
    express_.use('/admin/v1', adminRoutes);
    await new Promise<void>((resolve) => { app = express_.listen(0, '127.0.0.1', () => resolve()); });
    base = `http://127.0.0.1:${(app.address() as AddressInfo).port}/admin/v1`;
    token = await new SignJWT({ cid: 'machine-admin', scope: 'admin' })
      .setProtectedHeader({ alg: 'RS256', kid: 'test-kid', typ: 'JWT' })
      .setIssuer(CONFIG.auth.jwtIssuer).setAudience('admin').setIssuedAt().setExpirationTime('5m')
      .sign(createPrivateKey(privatePem));
    await account('account-1', 'learner@example.test');
  });
  afterEach(() => { app.close(); });

  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, {
      method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {})
    });
    return { status: res.status, body: await res.json() as any };
  };

  it('sets and shows the setting over the admin API', async () => {
    expect((await call('GET', '/applications/other')).body.accountSubject).toBeUndefined();
    expect(await call('PUT', '/applications/other/account-subject', { accountSubject: true })).toMatchObject({ status: 200, body: { accountSubject: true } });
    expect((await call('GET', '/applications/other')).body.accountSubject).toBe(true);
    expect((await call('PUT', '/applications/other/account-subject', { accountSubject: 'yes' })).status).toBe(400);
    expect((await call('PUT', '/applications/none/account-subject', { accountSubject: true })).status).toBe(404);
    expect((await call('POST', '/applications', { id: 'third', name: 'Third', accountSubject: true })).status).toBe(201);
    expect((await store.applications.get('third'))!.accountSubject).toBe(true);
  });

  it('names and takes back over the admin API, refusing with the reason', async () => {
    expect(await call('POST', '/users/name-google-email', { email: 'learner@example.test', googleEmail: 'named@mail.test' }))
      .toMatchObject({ status: 200, body: { googleEmail: 'named@mail.test' } });
    expect((await call('GET', '/users')).body.users[0].namedGoogleEmail).toBe('named@mail.test');
    expect(await call('POST', '/users/name-google-email', { email: 'learner@example.test', googleEmail: 'learner@example.test' }))
      .toMatchObject({ status: 409, body: { error: 'email_taken' } });
    expect(await call('POST', '/users/take-back-google-email', { email: 'learner@example.test' }))
      .toMatchObject({ status: 200, body: { takenBack: true } });
    expect((await store.audit.latest(10)).filter((e) => e.action.startsWith('user.googleEmail.')).map((e) => e.principalClientId))
      .toEqual(['machine-admin', 'machine-admin']);
  });

  it('names and takes back over the MCP server, each audited once with who did it', async () => {
    const principal = { clientId: 'mcp-operator', scopes: ['admin:users'], kind: 'machine' as const };
    const tool = (name: string, args: unknown) => handleRpc({ id: 1, method: 'tools/call', params: { name, arguments: args } }, principal);
    expect((await tool('name_google_email', { email: 'learner@example.test', googleEmail: 'named@mail.test' }) as any).result.isError).toBeUndefined();
    expect((await store.users.get('account-1'))!.namedGoogleEmail).toBe('named@mail.test');
    expect((await tool('take_back_google_email', { email: 'learner@example.test' }) as any).result.isError).toBeUndefined();
    const entries = (await store.audit.latest(10)).reverse();
    expect(entries.map((e) => [e.action, e.principalClientId])).toEqual([
      ['user.googleEmail.name', 'mcp-operator'], ['user.googleEmail.takeBack', 'mcp-operator']
    ]);
    const refused = await handleRpc(
      { id: 2, method: 'tools/call', params: { name: 'name_google_email', arguments: { email: 'learner@example.test', googleEmail: 'x@mail.test' } } },
      { ...principal, scopes: ['admin:clients'] }
    ) as any;
    expect(refused.result.isError).toBe(true);
  });

  it('is read from the seed, kept by a run that does not mention it, and written by a dump', async () => {
    const seed = (accountSubject?: unknown) => parseSeedConfig({
      applications: [{ id: 'seeded', name: 'Seeded', ...(accountSubject === undefined ? {} : { accountSubject }) }],
      users: []
    });
    expect(() => seed('yes')).toThrow(/accountSubject must be true or false/);

    const run = (accountSubject?: boolean) => runSeed({
      config: seed(accountSubject), store, operatorEmail: 'learner@example.test',
      record: { workspaceId: 'ws-identity-test', consequenceClass: 'c1' }
    });
    const held = async () => (await store.applications.get('seeded'))!.accountSubject;
    await run(true);
    expect(await held()).toBe(true);
    await run();
    expect(await held()).toBe(true);
    await run(false);
    expect(await held()).toBe(false);

    const dumped = (accountSubject: boolean) => buildSeed([{ _id: 'seeded', name: 'Seeded', accountSubject }], [], [], [], { includeUsers: false }).applications[0];
    expect(dumped(true).accountSubject).toBe(true);
    expect(dumped(false)).not.toHaveProperty('accountSubject');
  });
});
