/**
 * US-0578 (maestro ADR-0101 §6): an application vouches for an invited person with a pass that works once.
 * The real pass, OAuth, admin, principal and approval routes over a table of the test's own, with a stub
 * Google and the service's own client-credentials grant. Every name and address is made up.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { generateKeyPairSync, createPublicKey, createPrivateKey } from 'crypto';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';
import { SignJWT } from 'jose';

const { privateKey: privatePem, publicKey: publicPem } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const jwk = createPublicKey(publicPem).export({ format: 'jwk' }) as Record<string, string>;

vi.mock('../src/utils/key-store.js', () => ({
  getActiveKeyPair: vi.fn(async () => ({ kid: 'test-kid', privateKeyPem: privatePem, publicKeyPem: publicPem })),
  listPublicKeys: vi.fn(async () => [{ kid: 'test-kid', kty: 'RSA', alg: 'RS256', use: 'sig', n: jwk.n, e: jwk.e }]),
  rotateSigningKey: vi.fn()
}));

const google = vi.hoisted(() => ({
  person: { email: 'invited@mail.test', sub: 'google-invited', emailVerified: true },
  queue: [] as Array<{ email: string; sub: string; emailVerified: boolean }>
}));
vi.mock('../src/oauth/google.js', () => ({
  createGoogleIdp: () => ({
    buildAuthorizationUrl: ({ state, nonce }: { state: string; nonce: string }) => `https://accounts.google.test/auth?state=${state}&nonce=${nonce}`,
    exchangeCode: async () => ({ idToken: 'stub' }),
    verifyIdToken: async () => google.queue.shift() ?? google.person
  })
}));

const holder = vi.hoisted(() => {
  process.env.GOOGLE_CLIENT_ID = 'stub-client';
  process.env.GOOGLE_CLIENT_SECRET = 'stub-secret';
  process.env.GOOGLE_REDIRECT_URI = 'https://id.example.test/oauth2/callback';
  process.env.AUTH_AUTHORIZE_REQUESTS_PER_MINUTE = '1000';
  process.env.AUTH_REGISTRATION_MODE = 'invite';
  process.env.MAESTRO_WORKSPACE_ID = 'ws-identity-test';
  process.env.GOOGLE_AND_PASSWORD_CLIENTS = 'shop-web';
  return { store: undefined as any };
});
vi.mock('../src/db/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/db/index.js')>();
  const store = new Proxy({}, { get: (_target, key) => holder.store[key] });
  return { ...actual, getStore: () => store };
});

import { CONFIG } from '../src/config.js';
import type { Store } from '../src/db/index.js';
import oauthRoutes from '../src/routes/oauth-routes.js';
import adminRoutes from '../src/routes/admin-routes.js';
import { createSignupPassRouter } from '../src/routes/signup-pass-routes.js';
import { createPrincipalRouter } from '../src/routes/principal-routes.js';
import { createApprovalRouter } from '../src/routes/approval-routes.js';
import { verifyOwnToken } from '../src/core/own-token.js';
import { handleRpc } from '../src/mcp/handler.js';
import { createAdminService } from '../src/services/admin.js';
import { parseSeedConfig } from '../src/services/seed-config.js';
import { CORS_FORBIDDEN, corsErrorHandler } from '../src/utils/cors.js';
import { weekStart } from '../src/services/signup-rules.js';
import { weekCounter } from '../src/services/signup.js';
import { hashSecret, sha256Hex } from '../src/utils/hash.js';
import logger from '../src/utils/logger.js';
import { fixtures } from './helpers/fixtures.js';
import { answered, browser, everyItem, policy, seedRealm, setPolicy } from './helpers/signup-realm.js';
import { testStore, type TestStore } from './helpers/store.js';

const SECRET = 'a-long-client-secret-1';

let db: TestStore;
let store: Store;
let server: Server;
let base: string;
let clock = new Date();
const { authorize, signIn, token } = browser(() => base);

beforeAll(async () => {
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(express.json());
  app.use('/oauth2', oauthRoutes);
  app.use('/admin/v1', adminRoutes);
  const proxy = new Proxy({}, { get: (_t, key) => holder.store[key] }) as Store;
  const record = { workspaceId: 'ws-identity-test', consequenceClass: 'c1' };
  app.use('/v1/signup-passes', createSignupPassRouter({ store: proxy, verifyToken: verifyOwnToken, now: () => clock }));
  app.use('/v1/approvals', createApprovalRouter({ store: proxy, verifyToken: verifyOwnToken, record }));
  app.use('/principals', createPrincipalRouter({ store: proxy, verifyToken: verifyOwnToken }));
  await new Promise<void>((done) => { server = app.listen(0, '127.0.0.1', () => done()); });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => { server.close(); });

beforeEach(async () => {
  db = await testStore();
  store = db.store;
  holder.store = db.store;
  clock = new Date();
  google.person = { email: 'invited@mail.test', sub: 'google-invited', emailVerified: true };
  google.queue = [];
  await seedRealm(store);
  for (const [id, applicationId, scopes] of [['shop-passes', 'shop', ['signup:passes']], ['plain-passes', 'plain', ['signup:passes']], ['shop-runtime', 'shop', ['telemetry:write']]] as const) {
    await fixtures.client(store, {
      _id: id, applicationId, grantTypes: ['client_credentials'], scopes: [...scopes], isConfidential: true, secretHash: hashSecret(SECRET)
    });
  }
});

afterEach(async () => { await db.drop(); });

/** The token the service's own grant gives a credential. */
async function machine(clientId: string): Promise<string> {
  const res = await fetch(`${base}/oauth2/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: SECRET }).toString()
  });
  expect(res.status).toBe(200);
  return (await res.json() as any).access_token;
}

const call = (method: string, path: string, who: string | undefined, body?: unknown) => fetch(`${base}${path}`, {
  method, headers: { ...(who ? { authorization: `Bearer ${who}` } : {}), 'content-type': 'application/json' },
  ...(body !== undefined ? { body: JSON.stringify(body) } : {})
});

async function makePass(clientId = 'shop-passes', body?: unknown): Promise<string> {
  const res = await call('POST', '/v1/signup-passes', await machine(clientId), body);
  expect(res.status).toBe(201);
  return (await res.json() as any).pass;
}

const week = () => store.counters.read(weekCounter('shop', weekStart(new Date(), CONFIG.signup.timeZone)));
const kept = (pass: string) => store.signupPasses.get(sha256Hex(pass));
const arrived = async (res: Response) => { expect(res.status).toBe(302); expect(answered(res).get('code')).toBeTruthy(); return res.headers.get('location')!; };
const turnedAway = async (res: Response, reason: string) => {
  expect(res.status).toBe(403);
  const html = await res.text();
  expect(html).toContain(`error_description=signup_${reason}`);
  return html;
};

describe('AC-1: a pass for the credential\'s own application', () => {
  it('is shown once, kept only as a hash, and lasts 30 minutes when nothing shorter is asked', async () => {
    const res = await call('POST', '/v1/signup-passes', await machine('shop-passes'));
    expect(res.status).toBe(201);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const made = await res.json() as any;
    expect(made).toEqual({ pass: expect.any(String), expiresIn: 1800, expiresAt: new Date(clock.getTime() + 1_800_000).toISOString() });
    expect(made.pass).toHaveLength(43);
    expect(await kept(made.pass)).toMatchObject({ applicationId: 'shop' });
    expect(JSON.stringify(await everyItem(store))).not.toContain(made.pass);
  });

  it.each([[600, 600], [1800, 1800], [86_400, 1800]])('asked for %i seconds lasts %i', async (asked, given) => {
    const res = await call('POST', '/v1/signup-passes', await machine('shop-passes'), { expiresIn: asked });
    expect((await res.json() as any).expiresIn).toBe(given);
  });

  it.each([
    ['a person', { email: 'invited@mail.test' }],
    ['another application', { applicationId: 'plain' }],
    ['no time at all', { expiresIn: 0 }],
    ['a time that is no number', { expiresIn: 'soon' }]
  ])('refuses a request that names %s', async (_what, body) => {
    const res = await call('POST', '/v1/signup-passes', await machine('shop-passes'), body);
    expect(res.status).toBe(400);
    expect((await everyItem(store)).filter((i) => i.kind === 'signup_pass')).toEqual([]);
  });

  it('refuses no token, a person\'s token, and a credential without the scope or without it still', async () => {
    expect((await call('POST', '/v1/signup-passes', undefined)).status).toBe(401);
    const person = await new SignJWT({ sub: 'u1', roles: [CONFIG.admin.operatorRoles[0]] })
      .setProtectedHeader({ alg: 'RS256', kid: 'test-kid' }).setIssuer(CONFIG.auth.jwtIssuer).setExpirationTime('5m').sign(createPrivateKey(privatePem));
    expect((await call('POST', '/v1/signup-passes', person)).status).toBe(403);
    expect((await call('POST', '/v1/signup-passes', await machine('shop-runtime'))).status).toBe(403);
    const minted = await machine('shop-passes');
    await store.clients.update('shop-passes', { scopes: [] });
    expect((await call('POST', '/v1/signup-passes', minted)).status).toBe(403);
  });
});

describe('AC-2: a pass gets in when the week is full', () => {
  it('counts the person in all and not in the week, and is spent', async () => {
    await setPolicy(store, policy({ perWeek: 0 }));
    const pass = await makePass();
    const location = await arrived(await signIn('shop-web', { signup_pass: pass }));
    expect((await token('shop-web', location)).status).toBe(200);
    expect(await week()).toBe(0);
    expect(await store.assignments.listByApplicationConsistently('shop')).toHaveLength(1);
    expect(await kept(pass)).toBeNull();
    const [signup] = (await store.audit.latest(20)).filter((e) => e.action === 'signup');
    expect(signup.meta).toMatchObject({ application: 'shop', pass: true });

    google.person = { email: 'second@mail.test', sub: 'google-second', emailVerified: true };
    await turnedAway(await signIn('shop-web', { signup_pass: pass }), 'week_full');
  });

  it('gets one of two people in who hold the same pass at the same moment', async () => {
    await setPolicy(store, policy({ perWeek: 0 }));
    const pass = await makePass();
    google.queue = [google.person, { email: 'second@mail.test', sub: 'google-second', emailVerified: true }];
    const both = await Promise.all([signIn('shop-web', { signup_pass: pass }), signIn('shop-web', { signup_pass: pass })]);
    expect(both.map((r) => r.status).sort()).toEqual([302, 403]);
    expect(await store.users.count()).toBe(1);
    expect(await kept(pass)).toBeNull();
  });

  it('travels with the login of a sign-in page that offers Google and a password', async () => {
    await setPolicy(store, policy({ perWeek: 0 }));
    const pass = await makePass();
    // The page's Google button finishes the login this request started, the pass with it.
    const page = await authorize('shop-web', { signup_pass: pass });
    expect(page.status).toBe(200);
    expect(await page.text()).not.toContain(pass);
    await arrived(await signIn('shop-web', { signup_pass: pass }));
    expect(await kept(pass)).toBeNull();
  });

  it('takes no week\'s place when the week has one', async () => {
    await setPolicy(store, policy());
    await arrived(await signIn('shop-web', { signup_pass: await makePass() }));
    expect(await week()).toBe(0);
  });
});

describe('AC-3: a pass gets nobody past the total or a pause', () => {
  it.each([['paused', { paused: true }, 'paused'], ['full', { total: 0 }, 'full']] as const)('%s: the same page as anybody, and the pass is not spent', async (_what, over, reason) => {
    await setPolicy(store, policy(over));
    const pass = await makePass();
    const plain = await turnedAway(await signIn('shop-web'), reason);
    const held = await turnedAway(await signIn('shop-web', { signup_pass: pass }), reason);
    expect(held).toBe(plain);
    expect(await kept(pass)).not.toBeNull();
    expect(await store.users.count()).toBe(0);
  });
});

describe('AC-4: a pass that is no pass', () => {
  beforeEach(() => setPolicy(store, policy({ perWeek: 0 })));

  it.each([
    ['one nobody made', async () => 'not-a-pass'],
    ['one for another application', () => makePass('plain-passes')],
    ['one that has run out', async () => { clock = new Date(Date.now() - 1_900_000); return makePass(); }]
  ])('is treated as none: %s', async (_what, make) => {
    await turnedAway(await signIn('shop-web', { signup_pass: await make() }), 'week_full');
    expect(await store.users.count()).toBe(0);
  });

  it('is not spent by somebody who has access', async () => {
    await fixtures.user(store, { _id: 'there', email: 'invited@mail.test' });
    await fixtures.assignment(store, { userId: 'there', applicationId: 'shop' });
    const pass = await makePass();
    await arrived(await signIn('shop-web', { signup_pass: pass }));
    expect(await kept(pass)).not.toBeNull();
  });

  it('signs nobody up at a client the policy does not name', async () => {
    const pass = await makePass();
    expect(answered(await signIn('shop-other', { signup_pass: pass })).get('error')).toBe('access_denied');
    expect(await kept(pass)).not.toBeNull();
  });
});

describe('AC-5: the credential makes passes and nothing else', () => {
  it.each([
    ['GET', '/admin/v1/users'],
    ['POST', '/admin/v1/users'],
    ['GET', '/admin/v1/applications'],
    ['GET', '/admin/v1/applications/shop/signup-policy'],
    ['PUT', '/admin/v1/applications/shop/signup-policy'],
    ['GET', '/admin/v1/clients'],
    ['GET', '/principals/prn-h-abc/email'],
    ['POST', '/v1/approvals']
  ])('is refused %s %s', async (method, path) => {
    const res = await call(method, path, await machine('shop-passes'), method === 'GET' ? undefined : {});
    expect(res.status).toBe(403);
  });

  it('cannot ask its grant for more than it holds', async () => {
    const res = await fetch(`${base}/oauth2/token`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'client_credentials', client_id: 'shop-passes', client_secret: SECRET, scope: 'admin' }).toString()
    });
    expect(res.status).toBe(400);
  });
});

describe('AC-5: the scope stands alone wherever scopes are set', () => {
  const input = (scopes: string[]) => ({ applicationId: 'shop', id: 'mixed', name: 'Mixed', grantTypes: ['client_credentials'], scopes });
  const MIXED = [['signup:passes', 'admin'], ['telemetry:write', 'signup:passes'], ['signup:passes admin']];

  it.each(MIXED)('the admin API refuses %s with %s', async (...scopes) => {
    await expect(createAdminService({ store }).createClient(input(scopes))).rejects.toMatchObject({
      status: 400, message: expect.stringContaining('signup:passes stands alone')
    });
    expect(await store.clients.get('mixed')).toBeNull();
  });

  it('the MCP tool refuses it, naming the scope, and takes it alone', async () => {
    await fixtures.user(store, { _id: 'op-1', email: 'operator@example.test' });
    const rpc = async (scopes: string[]) => {
      const res = await handleRpc({ id: 1, method: 'tools/call', params: { name: 'create_client', arguments: input(scopes) } }, { kind: 'operator', subject: 'op-1', scopes: ['admin'] });
      return res!.result as { isError?: boolean; content: Array<{ text: string }> };
    };
    const refused = await rpc(['signup:passes', 'admin']);
    expect(refused.isError).toBe(true);
    expect(refused.content[0].text).toContain('signup:passes');
    expect(await store.clients.get('mixed')).toBeNull();
    expect((await rpc(['signup:passes'])).isError).toBeUndefined();
    expect((await store.clients.get('mixed'))!.scopes).toEqual(['signup:passes']);
  });

  it('the seed refuses the file', () => {
    const file = (scopes: string[]) => ({ applications: [{ id: 'shop', name: 'The Shop', credentials: [{ id: 'mixed', grantTypes: ['client_credentials'], scopes }] }] });
    expect(() => parseSeedConfig(file(['signup:passes', 'admin']))).toThrow(/signup:passes stands alone.*admin/);
    expect(() => parseSeedConfig(file(['signup:passes']))).not.toThrow();
    expect(() => parseSeedConfig(file(['admin', 'telemetry:write']))).not.toThrow();
  });
});

describe('AC-6: a pass is in no log, error or audit entry', () => {
  it('through a request refused for its origin', () => {
    const warned = vi.spyOn(logger, 'warn').mockImplementation((() => {}) as any);
    const refused = Object.assign(new Error('origin'), { code: CORS_FORBIDDEN });
    const res = { headersSent: false, status: () => res, json: () => res } as any;
    corsErrorHandler(refused, { method: 'GET', originalUrl: '/oauth2/authorize?client_id=shop-web&signup_pass=the-pass', headers: {} } as any, res, () => {});
    expect(warned).toHaveBeenCalledOnce();
    expect(warned.mock.calls[0][0]).toMatchObject({ path: '/oauth2/authorize' });
    expect(JSON.stringify(warned.mock.calls)).not.toContain('the-pass');
    warned.mockRestore();
  });

  it('through making it, a refusal, a sign-up and a second try', async () => {
    const lines: unknown[] = [];
    const spies = (['debug', 'info', 'warn', 'error'] as const).map((level) => vi.spyOn(logger, level).mockImplementation(((...args: unknown[]) => { lines.push(args); }) as any));
    await setPolicy(store, policy({ paused: true }));
    const pass = await makePass();
    const pages = [await turnedAway(await signIn('shop-web', { signup_pass: pass }), 'paused')];
    await setPolicy(store, policy({ perWeek: 0 }));
    await arrived(await signIn('shop-web', { signup_pass: pass }));
    google.person = { email: 'second@mail.test', sub: 'google-second', emailVerified: true };
    pages.push(await turnedAway(await signIn('shop-web', { signup_pass: pass }), 'week_full'));
    spies.forEach((spy) => spy.mockRestore());

    expect(lines.length).toBeGreaterThan(0);
    const entries = await store.audit.latest(50);
    const everything = JSON.stringify([lines, entries, pages, await everyItem(store)]);
    expect(everything).not.toContain(pass);
    expect(JSON.stringify([lines, entries])).not.toContain(sha256Hex(pass));
    const [made] = entries.filter((e) => e.action === 'signup_pass.create');
    expect(made).toMatchObject({ principalClientId: 'shop-passes', targetType: 'application', targetId: 'shop' });
    expect(entries.filter((e) => e.action === 'signup').map((e) => (e.meta as any).pass)).toEqual([true]);
  });
});
