/**
 * US-0577 (maestro ADR-0101): an application's sign-up policy lets new people in within its limits, and
 * refuses the rest without a trace. The real OAuth and admin routes and the MCP dispatch over a table of
 * the test's own, with a stub Google. Every name and address is made up.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { generateKeyPairSync, createPublicKey, createPrivateKey } from 'crypto';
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
  listPublicKeys: vi.fn(async () => [{ kid: 'test-kid', kty: 'RSA', alg: 'RS256', use: 'sig', n: jwk.n, e: jwk.e }]),
  rotateSigningKey: vi.fn()
}));

// Who Google says came back: each sign-in takes the next one, or the one set.
const google = vi.hoisted(() => ({
  person: { email: 'new.person@mail.test', sub: 'google-new', emailVerified: true },
  queue: [] as Array<{ email: string; sub: string; emailVerified: boolean }>
}));
vi.mock('../src/oauth/google.js', () => ({
  createGoogleIdp: () => ({
    buildAuthorizationUrl: ({ state, nonce }: { state: string; nonce: string }) => `https://accounts.google.test/auth?state=${state}&nonce=${nonce}`,
    exchangeCode: async () => ({ idToken: 'stub' }),
    verifyIdToken: async () => google.queue.shift() ?? google.person
  })
}));

// The process's store (the routes', the services' and the admin layer's) is the test's own table.
const holder = vi.hoisted(() => {
  // Read when the configuration and the routes are first imported.
  process.env.GOOGLE_CLIENT_ID = 'stub-client';
  process.env.GOOGLE_CLIENT_SECRET = 'stub-secret';
  process.env.GOOGLE_REDIRECT_URI = 'https://id.example.test/oauth2/callback';
  process.env.AUTH_AUTHORIZE_REQUESTS_PER_MINUTE = '1000';
  process.env.AUTH_REGISTRATION_MODE = 'invite';
  process.env.REALM_TIME_ZONE = 'Europe/Amsterdam';
  process.env.MAESTRO_WORKSPACE_ID = 'ws-identity-test';
  return { store: undefined as any };
});
vi.mock('../src/db/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/db/index.js')>();
  const store = new Proxy({}, { get: (_target, key) => holder.store[key] });
  return { ...actual, getStore: () => store };
});

import { CONFIG } from '../src/config.js';
import { Transaction, TransactionConflict, type Store } from '../src/db/index.js';
import { hashSecret } from '../src/utils/hash.js';
import logger from '../src/utils/logger.js';
import oauthRoutes from '../src/routes/oauth-routes.js';
import adminRoutes from '../src/routes/admin-routes.js';
import { handleRpc } from '../src/mcp/handler.js';
import { createAdminService } from '../src/services/admin.js';
import { createSignupPolicyService } from '../src/services/signup-policy.js';
import { parseSeedConfig } from '../src/services/seed-config.js';
import { dateIn, parseTimeZone, weekStart } from '../src/services/signup-rules.js';
import { weekCounter } from '../src/services/signup.js';
import { buildSeed } from '../scripts/dump-seed.js';
import { runSeed } from '../scripts/seed.js';
import { fixtures } from './helpers/fixtures.js';
import { answered, browser, everyItem, policy, seedRealm, setPolicy, REDIRECT } from './helpers/signup-realm.js';
import { testStore, type TestStore } from './helpers/store.js';

let db: TestStore;
let store: Store;
let server: Server;
let base: string;
const { signIn, token } = browser(() => base);

beforeAll(async () => {
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(express.json());
  app.use('/oauth2', oauthRoutes);
  app.use('/admin/v1', adminRoutes);
  await new Promise<void>((done) => { server = app.listen(0, '127.0.0.1', () => done()); });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => { server.close(); });

beforeEach(async () => {
  db = await testStore();
  store = db.store;
  holder.store = db.store;
  google.person = { email: 'new.person@mail.test', sub: 'google-new', emailVerified: true };
  google.queue = [];
  await seedRealm(store);
});

afterEach(async () => { await db.drop(); });

const outbox = async () => (await store.outbox.list()) as unknown as Array<{ type: string; body: any; acting: string; seat: string }>;
const audits = async (action: string) => (await store.audit.latest(200)).filter((e) => e.action === action);
const person = (n: number) => ({ email: `person${n}@mail.test`, sub: `google-${n}`, emailVerified: true });
const week = () => store.counters.read(weekCounter('shop', weekStart(new Date(), 'Europe/Amsterdam')));

/** The refusal page, or a failure saying what came instead. */
async function refusal(res: Response) {
  expect(res.status).toBe(403);
  expect(res.headers.get('content-type')).toContain('text/html');
  const html = await res.text();
  const back = new URL(/<p class="back"><a href="([^"]+)"/.exec(html)![1].replace(/&amp;/g, '&'));
  return { html, back };
}

describe('AC-1: the first sign-in is the sign-up', () => {
  it('makes the account, the role and the place together, and the person arrives in the application', async () => {
    await setPolicy(store, policy());
    const back = await signIn('shop-web');
    expect(back.status).toBe(302);
    expect(answered(back).get('code')).toBeTruthy();
    expect(answered(back).get('state')).toBe('consumer-state');

    // Made at the callback, before the application asks for a token.
    const user = (await store.users.getByIdentity('google', 'google-new'))!;
    expect(user).toMatchObject({ email: 'new.person@mail.test', emailVerified: true, status: 'active' });
    expect(await store.assignments.get(user._id, 'shop')).toMatchObject({ roles: ['learner'], status: 'active', createdBy: 'signup' });
    expect(await week()).toBe(1);

    const claims = decodeJwt((await (await token('shop-web', back.headers.get('location')!)).json() as any).access_token);
    expect(claims).toMatchObject({ sub: user._id, roles: ['learner'], prn: user.principalId });

    const events = await outbox();
    expect(events.map((e) => e.type)).toEqual(['PrincipalRegistered', 'SeatOccupancyChanged']);
    expect(events[1]).toMatchObject({ acting: user.principalId, seat: 'self', body: { seat: 'learner', application: 'shop', change: 'granted' } });
    const [entry] = await audits('signup');
    expect(entry).toMatchObject({ targetType: 'user', targetId: user._id, meta: { application: 'shop', role: 'learner', pass: false } });
    expect(JSON.stringify(entry)).not.toContain('mail.test');
  });

  it.each([
    ['whose Google identity the account holds', { identities: [{ provider: 'google' as const, subject: 'google-new', emailVerified: true, linkedAt: new Date(0) }] }],
    ['found by their verified address', {}],
    ['found by the Google address named on it', { email: 'work@example.test', namedGoogleEmail: 'new.person@mail.test' }]
  ])('gives the role to the account they have in the realm, %s', async (_how, over: Record<string, any>) => {
    await setPolicy(store, policy());
    const { namedGoogleEmail, ...account } = over;
    await fixtures.user(store, { _id: 'account-1', email: 'new.person@mail.test', ...account });
    if (namedGoogleEmail) {
      const tx = new Transaction();
      store.users.nameGoogleEmail(tx, 'account-1', namedGoogleEmail, new Date());
      await store.commit(tx);
    }
    const back = await signIn('shop-web');
    expect(answered(back).get('code')).toBeTruthy();
    expect(await store.users.count()).toBe(1);
    expect((await store.users.getByIdentity('google', 'google-new'))!._id).toBe('account-1');
    expect(await store.assignments.get('account-1', 'shop')).toMatchObject({ roles: ['learner'] });
    expect((await store.users.get('account-1'))!.namedGoogleEmail).toBeUndefined();
    expect(await week()).toBe(1);
    expect((await token('shop-web', back.headers.get('location')!)).status).toBe(200);
  });

  it('lets one of two people at the last place in the week in', async () => {
    await setPolicy(store, policy({ perWeek: 1 }));
    google.queue = [person(1), person(2)];
    const both = await Promise.all([signIn('shop-web'), signIn('shop-web')]);
    expect(both.map((r) => r.status).sort()).toEqual([302, 403]);
    expect(await store.users.count()).toBe(1);
    expect(await week()).toBe(1);
  });

  it('lets one of several people at the last place in all in', async () => {
    await setPolicy(store, policy({ total: 2 }));
    await fixtures.user(store, { _id: 'there', email: 'there@example.test' });
    await fixtures.assignment(store, { userId: 'there', applicationId: 'shop' });
    google.queue = [person(1), person(2), person(3)];
    const all = await Promise.all([signIn('shop-web'), signIn('shop-web'), signIn('shop-web')]);
    expect(all.map((r) => r.status).sort()).toEqual([302, 403, 403]);
    expect(await store.assignments.listByApplicationConsistently('shop')).toHaveLength(2);
  });

  it('counts one person once who comes back twice at the same moment', async () => {
    await setPolicy(store, policy());
    const both = await Promise.all([signIn('shop-web'), signIn('shop-web')]);
    expect(both.map((r) => r.status)).toEqual([302, 302]);
    expect(await store.users.count()).toBe(1);
    expect(await week()).toBe(1);
  });

  it('lets somebody whose access was removed sign up again', async () => {
    await setPolicy(store, policy());
    await signIn('shop-web');
    await createAdminService({ store }).revokeAssignment('new.person@mail.test', 'shop');
    expect(answered(await signIn('shop-web')).get('code')).toBeTruthy();
    expect(await week()).toBe(2);
  });

  it('takes no place from somebody who has access', async () => {
    await setPolicy(store, policy({ perWeek: 0, total: 0, paused: true }));
    await fixtures.user(store, { _id: 'there', email: 'new.person@mail.test' });
    await fixtures.assignment(store, { userId: 'there', applicationId: 'shop' });
    const back = await signIn('shop-web');
    expect((await token('shop-web', back.headers.get('location')!)).status).toBe(200);
    expect(await week()).toBe(0);
  });

  it('counts a week from Monday 00:00 in the realm\'s time zone', () => {
    // Sunday 23:30 UTC is Monday 00:30 in Amsterdam in winter.
    const at = new Date('2027-01-03T23:30:00Z');
    expect(weekStart(at, 'Europe/Amsterdam')).toBe('2027-01-04');
    expect(weekStart(at, 'UTC')).toBe('2026-12-28');
    expect(dateIn(at, 'Europe/Amsterdam')).toBe('2027-01-04');
    expect(weekStart(new Date('2027-01-04T00:00:00Z'), 'UTC')).toBe('2027-01-04');
    expect(parseTimeZone(undefined)).toBe('UTC');
    expect(() => parseTimeZone('Mars/Olympus')).toThrow(/REALM_TIME_ZONE/);
  });
});

describe('AC-2: a refusal is a page that says which, and a way back', () => {
  const DUTCH = {
    week_full: 'Deze week is The Shop vol. Probeer het maandag opnieuw.',
    full: 'Alle plekken zijn bezet.',
    paused: 'Aanmelden is even gepauzeerd.'
  };
  const CASES = [['week_full', { perWeek: 0 }], ['full', { total: 0 }], ['paused', { paused: true }]] as const;

  it.each(CASES)('%s: in the application\'s look and language', async (reason, over) => {
    await store.applications.update('shop', { language: 'nl', look: { name: 'Winkel', heading: 'Welkom' } });
    await setPolicy(store, policy(over));
    const { html, back } = await refusal(await signIn('shop-web'));
    expect(html).toContain('<html lang="nl">');
    expect(html).toContain('<span>Winkel</span>');
    expect(html).toContain('<h1>Nog geen plek</h1>');
    expect(html).toContain(DUTCH[reason]);
    expect(html).toContain('Er is geen account gemaakt en we hebben niets van je bewaard.');
    expect(html).toContain('Terug naar The Shop');
    expect(html).toContain('Je logt in bij <strong>The Shop</strong>.');
    expect(html).toContain('<footer class="realm">');
    expect(html).not.toMatch(/<form|<script/);
    expect(`${back.origin}${back.pathname}`).toBe(REDIRECT);
    expect(Object.fromEntries(back.searchParams)).toEqual({ error: 'access_denied', error_description: `signup_${reason}`, state: 'consumer-state' });
  });

  it.each(CASES)('%s: says the operator\'s message where one is written', async (reason, over) => {
    const messages = { weekFull: 'Week <full>', full: 'All <full>', paused: 'Resting <now>' };
    await setPolicy(store, policy({ ...over, messages }));
    const { html } = await refusal(await signIn('shop-web'));
    expect(html).toContain({ week_full: 'Week &lt;full&gt;', full: 'All &lt;full&gt;', paused: 'Resting &lt;now&gt;' }[reason]);
    expect(html).toContain('No account was made and nothing was kept.');
  });

  it('says all places are taken, and not that the week is full, when both are', async () => {
    await setPolicy(store, policy({ total: 0, perWeek: 0 }));
    expect((await refusal(await signIn('shop-web'))).back.searchParams.get('error_description')).toBe('signup_full');
  });
});

describe('AC-3: a refused person leaves nothing behind', () => {
  const stranger = { email: 'turned.away@mail.test', sub: 'google-turned-away', emailVerified: true };

  it('writes only the count of the day and reason', async () => {
    await setPolicy(store, policy({ paused: true }));
    google.person = stranger;
    const logged = (['debug', 'info', 'warn', 'error'] as const).map((level) => vi.spyOn(logger, level));
    const before = await everyItem(store);
    await refusal(await signIn('shop-web'));
    const lines = logged.flatMap((spy) => spy.mock.calls);
    logged.forEach((spy) => spy.mockRestore());
    expect(lines.length).toBeGreaterThan(0);
    expect(JSON.stringify(lines)).not.toMatch(/turned\.away|google-turned-away/);
    const after = await everyItem(store);
    // The login itself (no identity in it, swept after ten minutes) and one count.
    const added = after.filter((item) => !before.some((old) => old.pk === item.pk && old.sk === item.sk));
    const day = dateIn(new Date(), 'Europe/Amsterdam');
    expect(added.map((i) => i.kind).sort()).toEqual(['counter', 'oauth_authorization', 'unique']);
    expect(added.find((i) => i.kind === 'counter')).toMatchObject({ sk: `signup-refused#shop#${day}#paused`, value: 1 });
    expect(added.find((i) => i.kind === 'oauth_authorization')!.expires_at).toBeLessThanOrEqual(Math.floor(Date.now() / 1000) + 600);
    expect(JSON.stringify(after)).not.toMatch(/turned\.away|google-turned-away/);
    expect(await store.users.count()).toBe(0);
    expect(await outbox()).toEqual([]);
  });

  it('leaves the account of somebody in the realm as it was', async () => {
    await setPolicy(store, policy({ perWeek: 0 }));
    google.person = stranger;
    await fixtures.user(store, { _id: 'account-1', email: stranger.email });
    const before = await store.users.get('account-1');
    await refusal(await signIn('shop-web'));
    expect(await store.users.get('account-1')).toEqual(before);
    expect(await store.users.getByIdentity('google', stranger.sub)).toBeNull();
    expect(await store.assignments.get('account-1', 'shop')).toBeNull();
    expect(await store.principals.getBySubject('user', 'account-1')).toBeNull();
  });
});

describe('AC-4: no policy, or another client, lets nobody new in', () => {
  it.each([
    ['an application without a policy', 'plain-web'],
    ['a client the policy does not name', 'shop-other'],
    ['an assistant\'s client', 'shop-assistant']
  ])('%s', async (_what, clientId) => {
    await setPolicy(store, policy());
    const back = await signIn(clientId, clientId === 'shop-assistant' ? { resource: 'https://shop.example.test/mcp' } : {});
    expect(answered(back).get('error')).toBe('access_denied');
    expect(await store.users.count()).toBe(0);
    expect(await week()).toBe(0);
  });

  it('makes no account at another client of the application even where registration is open', async () => {
    await setPolicy(store, policy());
    const saved = CONFIG.auth.registrationMode;
    (CONFIG.auth as any).registrationMode = 'open';
    try {
      expect(answered(await signIn('shop-other')).get('error')).toBe('access_denied');
      expect(await store.users.count()).toBe(0);
    } finally {
      (CONFIG.auth as any).registrationMode = saved;
    }
  });

  it('signs nobody up with an address Google has not verified', async () => {
    await setPolicy(store, policy());
    google.person = { ...google.person, emailVerified: false };
    await fixtures.user(store, { _id: 'account-1', email: 'new.person@mail.test' });
    expect(answered(await signIn('shop-web')).get('error')).toBe('access_denied');
    expect(await store.users.count()).toBe(1);
    expect(await store.assignments.get('account-1', 'shop')).toBeNull();
  });

  it.each([
    ['suspended', { status: 'active' as const }, 'suspended' as const],
    ['disabled, with access', { status: 'disabled' as const }, 'active' as const],
    ['disabled, without access', { status: 'disabled' as const }, undefined]
  ])('refuses somebody %s, whatever the policy', async (_what, over, assignment) => {
    await setPolicy(store, policy());
    await fixtures.user(store, { _id: 'account-1', email: 'new.person@mail.test', ...over });
    if (assignment) await fixtures.assignment(store, { userId: 'account-1', applicationId: 'shop', status: assignment });
    const back = await signIn('shop-web');
    expect((await token('shop-web', back.headers.get('location')!)).status).toBeGreaterThanOrEqual(400);
    expect((await store.assignments.get('account-1', 'shop'))?.status).toBe(assignment);
    expect(await week()).toBe(0);
    expect(await audits('signup')).toEqual([]);
  });

  it('signs nobody up to a role that operates the realm', async () => {
    await store.applications.update('shop', { roles: [{ key: CONFIG.admin.operatorRoles[0] }] });
    await setPolicy(store, policy({ role: CONFIG.admin.operatorRoles[0] }));
    expect(answered(await signIn('shop-web')).get('error')).toBe('access_denied');
    expect(await store.users.count()).toBe(0);
  });
});

describe('AC-5: the operator reads and changes the policy, and nobody else', () => {
  const sign = (claims: Record<string, unknown>) => new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: 'test-kid' })
    .setIssuer(CONFIG.auth.jwtIssuer).setIssuedAt().setExpirationTime('5m')
    .sign(createPrivateKey(privatePem));
  const operator = () => sign({ sub: 'op-1', roles: [CONFIG.admin.operatorRoles[0]] });
  const machine = () => sign({ cid: 'shop-runtime', sub: 'shop-runtime', scope: 'admin admin:clients admin:users' });
  const workspaceAdmin = () => sign({ sub: 'op-1', roles: ['admin'] });

  const call = async (method: string, path: string, who: string, body?: unknown) => fetch(`${base}/admin/v1${path}`, {
    method, headers: { authorization: `Bearer ${who}`, 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {})
  });

  beforeEach(async () => {
    await fixtures.user(store, { _id: 'op-1', email: 'operator@example.test' });
  });

  it('gives the values, this week\'s sign-ups, everyone with access and the refusals by reason', async () => {
    await setPolicy(store, policy({ perWeek: 1 }));
    await fixtures.user(store, { _id: 'there', email: 'there@example.test' });
    await fixtures.assignment(store, { userId: 'there', applicationId: 'shop' });
    google.queue = [person(1), person(2), person(3)];
    await signIn('shop-web');
    await signIn('shop-web');
    await signIn('shop-web');
    const res = await call('GET', '/applications/shop/signup-policy', await operator());
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      policy: policy({ perWeek: 1 }),
      timeZone: 'Europe/Amsterdam',
      week: { from: weekStart(new Date(), 'Europe/Amsterdam'), signups: 1 },
      members: 2,
      refusals: { week_full: 2, full: 0, paused: 0 }
    });
    const none = await (await call('GET', '/applications/plain/signup-policy', await operator())).json() as any;
    expect(none.policy).toBeNull();
  });

  it('holds a change from the next sign-in, and audits who, before and after', async () => {
    await setPolicy(store, policy());
    const res = await call('PUT', '/applications/shop/signup-policy', await operator(), { policy: policy({ paused: true }) });
    expect(res.status).toBe(200);
    expect((await res.json() as any).policy).toEqual(policy({ paused: true }));
    expect((await refusal(await signIn('shop-web'))).back.searchParams.get('error_description')).toBe('signup_paused');
    const [entry] = await audits('application.setSignupPolicy');
    expect(entry).toMatchObject({ principalSubject: 'op-1', targetId: 'shop', meta: { before: policy(), after: policy({ paused: true }) } });
    expect((entry.meta as any).principal).toBeUndefined();
  });

  it.each([
    ['a pause left out', { perWeek: 1, total: 1, role: 'learner', clientId: 'shop-web' }, 'policy.paused'],
    ['a number below nothing', policy({ perWeek: -1 }), 'policy.perWeek'],
    ['a role the catalogue does not have', policy({ role: 'owner' }), 'policy.role'],
    ['a client of another application', policy({ clientId: 'plain-web' }), 'policy.clientId'],
    ['an assistant\'s client', policy({ clientId: 'shop-assistant' }), 'policy.clientId'],
    ['a message of two lines', policy({ messages: { full: 'a\nb' } }), 'policy.messages.full'],
    ['no policy at all', null, 'policy']
  ])('refuses %s', async (_what, value, field) => {
    const res = await call('PUT', '/applications/shop/signup-policy', await operator(), { policy: value });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'invalid_signup_policy', field });
    expect((await store.applications.get('shop'))!.signupPolicy).toBeUndefined();
  });

  it('refuses a role that operates the realm', async () => {
    await store.applications.update('shop', { roles: [{ key: CONFIG.admin.operatorRoles[0] }] });
    const res = await call('PUT', '/applications/shop/signup-policy', await operator(), { policy: policy({ role: CONFIG.admin.operatorRoles[0] }) });
    expect(res.status).toBe(400);
  });

  it.each([['an application\'s credential', machine], ['an application\'s admin', workspaceAdmin]])('refuses %s, reading and writing', async (_what, who) => {
    await setPolicy(store, policy());
    expect((await call('GET', '/applications/shop/signup-policy', await who())).status).toBe(403);
    expect((await call('PUT', '/applications/shop/signup-policy', await who(), { policy: policy({ total: 1000 }) })).status).toBe(403);
    expect((await store.applications.get('shop'))!.signupPolicy).toEqual(policy());
  });

  it('shows a policy in no other read of the application', async () => {
    await setPolicy(store, policy());
    const one = await (await call('GET', '/applications/shop', await machine())).json();
    const all = await (await call('GET', '/applications', await machine())).json();
    expect(JSON.stringify([one, all])).not.toContain('signupPolicy');
  });

  it('keeps the policy\'s role in the catalogue', async () => {
    await setPolicy(store, policy());
    await expect(createAdminService({ store }).setApplicationRoles('shop', [{ key: 'teacher' }])).rejects.toMatchObject({ code: 'role_in_signup_policy' });
  });

  it('does both over the admin MCP server for the operator, and neither for a credential', async () => {
    const rpc = async (who: { kind: 'machine' | 'operator' }, name: string, args: Record<string, unknown>) => {
      const res = await handleRpc({ id: 1, method: 'tools/call', params: { name, arguments: args } }, { ...who, subject: 'op-1', scopes: ['admin'] });
      return res!.result as { isError?: boolean; content: Array<{ text: string }> };
    };
    const set = await rpc({ kind: 'operator' }, 'set_signup_policy', { applicationId: 'shop', policy: policy({ total: 7 }) });
    expect(set.isError).toBeUndefined();
    const got = await rpc({ kind: 'operator' }, 'get_signup_policy', { applicationId: 'shop' });
    expect(JSON.parse(got.content[0].text).policy).toEqual(policy({ total: 7 }));
    expect((await audits('application.setSignupPolicy'))[0]).toMatchObject({ method: 'MCP', principalSubject: 'op-1' });

    for (const [name, args] of [['get_signup_policy', { applicationId: 'shop' }], ['set_signup_policy', { applicationId: 'shop', policy: policy() }]] as const) {
      const refused = await rpc({ kind: 'machine' }, name, args);
      expect(refused.isError).toBe(true);
      expect(refused.content[0].text).toContain('operator');
    }
    expect((await store.applications.get('shop'))!.signupPolicy).toEqual(policy({ total: 7 }));
  });
});

describe('AC-6: the seed writes a policy\'s first values only', () => {
  const file = (value: unknown) => ({
    applications: [{
      id: 'shop', name: 'The Shop', audience: 'shop-ws', roles: [{ key: 'learner' }], signupPolicy: value,
      credentials: [{ id: 'shop-web', grantTypes: ['authorization_code'], redirectUris: [REDIRECT] }]
    }],
    users: [{ email: 'operator@example.test', password: 'a-long-password-1' }]
  });
  const run = (value: unknown) => runSeed({
    config: parseSeedConfig(file(value)), store, operatorEmail: 'operator@example.test',
    record: { workspaceId: 'ws-identity-test', consequenceClass: 'c1' }
  });

  it('writes it where the application has none, audited, and leaves one that is there', async () => {
    await run(policy({ paused: true }));
    expect((await store.applications.get('shop'))!.signupPolicy).toEqual(policy({ paused: true }));
    const [entry] = await audits('application.setSignupPolicy');
    expect(entry).toMatchObject({ method: 'SEED', meta: { before: null, after: policy({ paused: true }) } });

    // The operator opens it and changes a number; the next deploy puts neither back.
    await createSignupPolicyService({ store }).set('shop', policy({ total: 80 }), { method: 'PUT', path: '/x' });
    await run(policy({ paused: true }));
    expect((await store.applications.get('shop'))!.signupPolicy).toEqual(policy({ total: 80 }));
    expect(await audits('application.setSignupPolicy')).toHaveLength(2);
  });

  it('refuses a file whose policy is not one', () => {
    expect(() => parseSeedConfig(file({ total: 1 }))).toThrow(/signupPolicy/);
  });

  it('is in what the realm is dumped to', () => {
    const { applications } = buildSeed([{ _id: 'shop', name: 'The Shop', signupPolicy: policy() }], [], [], [], { includeUsers: false });
    expect(applications[0]).toMatchObject({ signupPolicy: policy() });
  });
});

describe('an account deleted between the read and the write is not made again', () => {
  const identity = { provider: 'google' as const, subject: 'google-new', email: 'new.person@mail.test', emailVerified: true, linkedAt: new Date() };
  const remove = async (id: string) => {
    const tx = new Transaction();
    store.users.delete(tx, (await store.users.get(id))!);
    await store.commit(tx);
  };

  it('by linking an identity to it', async () => {
    const read = await fixtures.user(store, { _id: 'account-1', email: identity.email });
    await remove('account-1');
    await expect(store.users.linkIdentity(read, identity, new Date())).rejects.toMatchObject({ label: 'user' });
    await expect(store.users.linkIdentity(read, identity, new Date(), { evenIfDisabled: true })).rejects.toMatchObject({ label: 'user' });
    expect(await store.users.get('account-1')).toBeNull();
    expect(await store.users.getByIdentity('google', identity.subject)).toBeNull();
    expect((await everyItem(store)).filter((i) => String(i.sk).includes('account-1') || i.ref === 'account-1')).toEqual([]);
  });

  it('leaves an operator able to link an identity to a disabled account', async () => {
    const read = await fixtures.user(store, { _id: 'account-1', email: identity.email, status: 'disabled' });
    await expect(store.users.linkIdentity(read, identity, new Date())).rejects.toMatchObject({ label: 'user' });
    await createAdminService({ store }).linkUserIdentity(identity.email, { provider: 'google', subject: identity.subject });
    expect((await store.users.getByIdentity('google', identity.subject))!._id).toBe('account-1');
  });

  /** A sign-up whose account is deleted, and more, just before its transaction is committed. */
  async function signUpAcrossADeletion(meanwhile: () => Promise<void> = async () => {}) {
    await setPolicy(store, policy());
    await fixtures.user(store, { _id: 'account-1', email: identity.email });
    const commit = store.commit.bind(store);
    let deleted = false;
    const spy = vi.spyOn(store, 'commit').mockImplementation(async (tx) => {
      if (!deleted && tx.labels.includes('assignment')) {
        deleted = true;
        await remove('account-1');
        await meanwhile();
      }
      return commit(tx);
    });
    const res = await signIn('shop-web');
    spy.mockRestore();
    expect(deleted).toBe(true);
    expect(await store.users.get('account-1')).toBeNull();
    expect(await store.assignments.get('account-1', 'shop')).toBeNull();
    expect((await everyItem(store)).filter((i) => i.ref === 'account-1')).toEqual([]);
    return res;
  }

  it('by a sign-up: no row, no claim, no place taken', async () => {
    // Paused meanwhile too, so that deciding again lets nobody in and what is there is all the attempt left.
    // Written straight to the record, past the guard: the account's condition alone must stop this commit.
    const res = await signUpAcrossADeletion(async () => { await setPolicy(store, policy({ paused: true })); });
    expect((await refusal(res)).back.searchParams.get('error_description')).toBe('signup_paused');
    expect(await store.users.count()).toBe(0);
    expect(await store.users.getByIdentity('google', identity.subject)).toBeNull();
    expect(await week()).toBe(0);
  });

  it('by a sign-up: the person comes in as somebody new, taking one place', async () => {
    expect(answered(await signUpAcrossADeletion()).get('code')).toBeTruthy();
    const made = (await store.users.getByIdentity('google', identity.subject))!;
    expect(made._id).not.toBe('account-1');
    expect(await store.users.count()).toBe(1);
    expect(await week()).toBe(1);
  });
});

describe('a sign-up that other sign-ins keep getting in the way of', () => {
  it('sends the person back to try again, says so in the log, and writes nothing', async () => {
    await setPolicy(store, policy());
    const commit = store.commit.bind(store);
    const spy = vi.spyOn(store, 'commit').mockImplementation(async (tx) => {
      if (tx.labels.includes('assignment')) throw new TransactionConflict();
      return commit(tx);
    });
    const warned = vi.spyOn(logger, 'warn');
    const failed = vi.spyOn(logger, 'error');
    const back = await signIn('shop-web');

    expect(back.status).toBe(302);
    expect(Object.fromEntries(answered(back))).toEqual({ error: 'access_denied', error_description: 'signup_try_again', state: 'consumer-state' });
    expect(warned.mock.calls.map((c) => c[1])).toContainEqual(expect.stringContaining('try again'));
    expect(failed).not.toHaveBeenCalled();
    expect(await store.users.count()).toBe(0);
    expect(await week()).toBe(0);

    // The next one, unhindered, gets in.
    spy.mockRestore();
    warned.mockRestore();
    failed.mockRestore();
    expect(answered(await signIn('shop-web')).get('code')).toBeTruthy();
  });
});

describe('a password signs nobody up', () => {
  it('leaves somebody in the realm without the role where they were', async () => {
    await setPolicy(store, policy());
    await fixtures.user(store, { _id: 'account-1', email: 'new.person@mail.test', passwordHash: hashSecret('a-long-password-1') });
    await store.clients.update('shop-web', { grantTypes: ['authorization_code', 'password'] });
    const res = await fetch(`${base}/oauth2/token`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'password', client_id: 'shop-web', username: 'new.person@mail.test', password: 'a-long-password-1' }).toString()
    });
    expect(res.status).toBe(403);
    expect(await store.assignments.get('account-1', 'shop')).toBeNull();
    expect(await week()).toBe(0);
  });
});
