/**
 * A person sees their own assistants' sign-ins for an application and ends one with their own token
 * (maestro ADR-0087 §4 — US-0403): `GET /v1/me/connections` and `DELETE /v1/me/connections/:clientId`.
 *
 * The scenario is the one `revoke-sessions.test.ts` makes: a person signed in at two connector clients of one
 * application and at its plain web client, through the real routes (`/oauth2/*`, PKCE) over a real OAuth
 * server on a table of this file's own. The calls are made with the token the web sign-in gave them, over
 * HTTP and through `@themaestro-dev/identity-service-sdk`, so what is refused is refused where a caller meets
 * it. The names are the repository's fictional ones.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from 'crypto';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';
import { SignJWT } from 'jose';

// The sign-in page's abuse guards count per process, and this file signs in dozens of times: raise the ceilings.
vi.hoisted(() => {
  process.env.AUTH_LOGIN_ATTEMPTS_PER_MINUTE = '100000';
  process.env.AUTH_LOGIN_ATTEMPTS_GLOBAL_PER_MINUTE = '100000';
  process.env.AUTH_AUTHORIZE_REQUESTS_PER_MINUTE = '100000';
  process.env.AUTH_AUTHORIZE_REQUESTS_GLOBAL_PER_MINUTE = '100000';
});

const { privateKey: signingPrivatePem, publicKey: signingPublicPem } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const signingJwk = createPublicKey(signingPublicPem).export({ format: 'jwk' }) as Record<string, string>;

vi.mock('../src/utils/key-store.js', () => ({
  getActiveKeyPair: vi.fn(async () => ({ kid: 'test-kid', privateKeyPem: signingPrivatePem, publicKeyPem: signingPublicPem })),
  ensureActiveSigningKey: vi.fn(async () => ({ kid: 'test-kid', privateKeyPem: signingPrivatePem, publicKeyPem: signingPublicPem })),
  listPublicKeys: vi.fn(async () => [{ kid: 'test-kid', kty: 'RSA', alg: 'RS256', use: 'sig', n: signingJwk.n, e: signingJwk.e }]),
  rotateSigningKey: vi.fn()
}));

// The OAuth routes take the live server off the container; give them one built on the test's table.
const holder = vi.hoisted(() => ({ oauthServer: undefined as any, adminService: undefined as any, store: undefined as any }));
vi.mock('../src/container.js', () => ({
  oauthServer: new Proxy({}, { get: (_t, name: string) => (...a: unknown[]) => holder.oauthServer[name](...a) }),
  adminService: new Proxy({}, { get: (_t, name: string) => (...a: unknown[]) => holder.adminService[name](...a) }),
  store: new Proxy({}, { get: (_t, name: string) => holder.store[name] }),
  metricsRecorder: {},
  passwordLinkService: {}
}));

import { createOAuthServer } from '../src/oauth/server.js';
import { createAdminService } from '../src/services/admin.js';
import { verifyOwnToken } from '../src/core/own-token.js';
import { createConnectionRouter } from '../src/routes/connection-routes.js';
import { CONFIG } from '../src/config.js';
import { hashSecret } from '../src/utils/hash.js';
import { ensureUserPrincipal, operatorContext, type RecordConfig } from '../src/record/index.js';
import { ComponentAuthClient } from '../../sdk/src/index.js';
import { fixtures } from './helpers/fixtures.js';
import { testStore, type TestStore } from './helpers/store.js';

const { default: oauthRoutes } = await import('../src/routes/oauth-routes.js');

// --- the scenario -----------------------------------------------------------------------------------

const REDIRECT = 'https://assistant.example.test/api/mcp/auth_callback';
const WEB_REDIRECT = 'https://app.example.test/callback';
const WORKSPACE_A = 'https://api.example.test/v1/workspaces/ws-a/mcp/connector';
const WORKSPACE_B = 'https://api.example.test/v1/workspaces/ws-b/mcp/connector';
const OTHER_CONNECTOR = 'https://other.example.test/mcp';
const PASSWORD = 'correct-horse-battery-staple';
const VERIFIER = 'a-verifier-of-sufficient-length-for-pkce-0123456789';
const challenge = createHash('sha256').update(VERIFIER).digest('base64url');
const RECORD = { workspaceId: 'ws-identity-test', consequenceClass: 'c1' } as const;
let record: RecordConfig | undefined;

let db: TestStore;
let httpServer: Server;
let base: string;

const RESOURCES: Record<string, string> = { 'connector-a': WORKSPACE_A, 'connector-b': WORKSPACE_B, 'other-connector': OTHER_CONNECTOR };

async function seed() {
  const store = db.store;
  await fixtures.application(store, { _id: 'app-ops', name: 'Ops', audience: 'ops-default', roles: [{ key: 'member' }], resources: [WORKSPACE_A, WORKSPACE_B] });
  await fixtures.application(store, { _id: 'app-other', name: 'Other', audience: 'other-default', roles: [{ key: 'member' }], resources: [OTHER_CONNECTOR] });
  const client = (id: string, applicationId: string, extra: Record<string, unknown> = {}) => fixtures.client(store, {
    _id: id, name: `${id} (name)`, applicationId, grantTypes: ['authorization_code'], redirectUris: [REDIRECT, WEB_REDIRECT], isConfidential: false, ...extra
  });
  await client('connector-a', 'app-ops', { name: 'Claude', resources: [WORKSPACE_A] });
  await client('connector-b', 'app-ops', { name: 'ChatGPT', resources: [WORKSPACE_B] });
  await client('web', 'app-ops');
  await client('other-web', 'app-other');
  await client('other-connector', 'app-other', { resources: [OTHER_CONNECTOR] });
  // A confidential client of the application that names a resource is not what an assistant signs in at.
  await client('confidential-bound', 'app-ops', { isConfidential: true, resources: [WORKSPACE_A], grantTypes: ['authorization_code'] });
  await fixtures.client(store, { _id: 'robot', name: 'robot', applicationId: 'app-ops', grantTypes: ['client_credentials'], isConfidential: true, secretHash: hashSecret('robot-secret'), scopes: ['telemetry:write'] });
  for (const [id, email] of [['user-1', 'person@example.test'], ['user-2', 'other@example.test']]) {
    await fixtures.user(store, { _id: id, email, emailVerified: true, status: 'active', passwordHash: hashSecret(PASSWORD), failedAttempts: 0, lockedUntil: null });
    for (const applicationId of ['app-ops', 'app-other']) await fixtures.assignment(store, { applicationId, userId: id, roles: ['member'], status: 'active' });
  }
}

async function start(withRecord: boolean, rateLimit?: { perIpPerMinute: number; globalPerMinute: number; perPersonPerMinute: number }) {
  db = await testStore(RECORD.workspaceId);
  holder.store = db.store;
  holder.oauthServer = createOAuthServer({ store: db.store, logger: { info: () => {}, error: () => {} } as never });
  await seed();
  if (withRecord) {
    const owner = await ensureUserPrincipal(db.store, (await db.store.users.get('user-2'))!);
    record = { ...RECORD, accountable: owner.id };
  } else {
    record = undefined;
  }
  holder.adminService = createAdminService({ store: db.store, record });
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(express.json());
  app.use('/oauth2', oauthRoutes);
  app.use('/v1/me/connections', createConnectionRouter({ store: db.store, verifyToken: verifyOwnToken, record, rateLimit }));
  await new Promise<void>((resolve) => { httpServer = app.listen(0, '127.0.0.1', () => resolve()); });
  base = `http://127.0.0.1:${(httpServer.address() as AddressInfo).port}`;
}

beforeEach(() => start(true));

afterEach(async () => {
  await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  await db.drop();
});

const form = (body: Record<string, string | undefined>) => {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(body)) if (v !== undefined) q.set(k, v);
  return { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: q.toString(), redirect: 'manual' as const };
};

interface SignIn { clientId: string; accessToken: string; refreshToken: string }

/** Sign a person in at a client, through the sign-in page and the code exchange. */
async function signIn(clientId: string, email = 'person@example.test'): Promise<SignIn> {
  const resource = RESOURCES[clientId];
  const redirect = clientId.endsWith('web') ? WEB_REDIRECT : REDIRECT;
  const q = new URLSearchParams({ client_id: clientId, redirect_uri: redirect, code_challenge: challenge, code_challenge_method: 'S256', state: 's', ...(resource ? { resource } : {}) });
  const page = await fetch(`${base}/oauth2/authorize?${q}`, { redirect: 'manual' });
  expect(page.status).toBe(200);
  const loginToken = /name="login_token" value="([^"]+)"/.exec(await page.text())![1];
  const login = await fetch(`${base}/oauth2/authorize/login`, form({ login_token: loginToken, email, password: PASSWORD }));
  expect(login.status).toBe(302);
  const code = new URL(login.headers.get('location')!).searchParams.get('code')!;
  const res = await fetch(`${base}/oauth2/token`, form({ grant_type: 'authorization_code', code, code_verifier: VERIFIER, client_id: clientId, redirect_uri: redirect }));
  expect(res.status).toBe(200);
  const body = await res.json();
  return { clientId, accessToken: body.access_token, refreshToken: body.refresh_token };
}

const refreshOutcome = async (s: SignIn): Promise<{ status: number; error?: string }> => {
  const res = await fetch(`${base}/oauth2/token`, form({ grant_type: 'refresh_token', refresh_token: s.refreshToken, client_id: s.clientId }));
  return { status: res.status, ...(res.status === 200 ? {} : { error: (await res.json()).error }) };
};

const list = (token?: string) => fetch(`${base}/v1/me/connections`, { headers: token ? { authorization: `Bearer ${token}` } : {} });
const end = (clientId: string, token?: string) => fetch(`${base}/v1/me/connections/${encodeURIComponent(clientId)}`, { method: 'DELETE', headers: token ? { authorization: `Bearer ${token}` } : {} });
const clientIds = async (token: string) => ((await (await list(token)).json()).connections as Array<{ client_id: string }>).map((c) => c.client_id).sort();

/** A token signed with the service's key, for what no sign-in makes: a workload's, an agent's, an expired one. */
const sign = (claims: Record<string, unknown>, { aud = 'ops-default', exp = '5m' }: { aud?: string; exp?: string | number } = {}) =>
  new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: 'test-kid', typ: 'JWT' })
    .setIssuer(CONFIG.auth.jwtIssuer)
    .setAudience(aud)
    .setIssuedAt(typeof exp === 'number' ? exp - 3600 : undefined)
    .setExpirationTime(exp)
    .sign(createPrivateKey(signingPrivatePem));

const audit = async () => (await db.store.audit.latest(50)).filter((e) => e.action === 'connection.end');
const revokedEvents = async () => (await db.store.outbox.list()).filter((e: any) => e.type === 'SessionsRevoked') as any[];

// --- AC-1 -------------------------------------------------------------------------------------------

describe('AC-1 · a person sees their own sign-ins on the connector clients of the token\'s application', () => {
  it('lists each connector client they are signed in on, with its id, name and when the sign-in began, and nothing else', async () => {
    const before = Date.now();
    const web = await signIn('web');
    await signIn('connector-a');
    await signIn('connector-b');
    await signIn('connector-a'); // a second sign-in of theirs on the same client is one connection, from the earlier
    const after = Date.now();

    const res = await list(web.accessToken);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const { connections } = await res.json();
    expect(connections).toHaveLength(2);
    expect(connections.map((c: any) => [c.client_id, c.name])).toEqual(expect.arrayContaining([['connector-a', 'Claude'], ['connector-b', 'ChatGPT']]));
    for (const c of connections) {
      expect(Object.keys(c).sort()).toEqual(['client_id', 'name', 'since']);
      expect(Date.parse(c.since)).toBeGreaterThanOrEqual(before - 1000);
      expect(Date.parse(c.since)).toBeLessThanOrEqual(after + 1000);
    }
    // the web client itself is not a connector client, and neither is a confidential one that names a resource
    expect(connections.map((c: any) => c.client_id)).not.toContain('web');
    expect(connections.map((c: any) => c.client_id)).not.toContain('confidential-bound');
  });

  it('says when the earliest active sign-in on a client began', async () => {
    const web = await signIn('web');
    await fixtures.session(db.store, { _id: 'sess-old', contactId: 'user-1', clientId: 'connector-a', context: {}, createdAt: new Date('2026-12-01T10:00:00Z'), expiresAt: new Date(Date.now() + 86_400_000) });
    await fixtures.session(db.store, { _id: 'sess-new', contactId: 'user-1', clientId: 'connector-a', context: {}, createdAt: new Date('2026-12-10T10:00:00Z'), expiresAt: new Date(Date.now() + 86_400_000) });
    expect((await (await list(web.accessToken)).json()).connections).toEqual([{ client_id: 'connector-a', name: 'Claude', since: '2026-12-01T10:00:00.000Z' }]);
  });

  it('never lists another person\'s sign-in', async () => {
    const web = await signIn('web');
    await signIn('connector-a', 'other@example.test');
    expect(await clientIds(web.accessToken)).toEqual([]);
    const otherWeb = await signIn('web', 'other@example.test');
    expect(await clientIds(otherWeb.accessToken)).toEqual(['connector-a']);
  });

  it('never lists a client of another application, nor answers for one', async () => {
    const web = await signIn('web');
    const otherWeb = await signIn('other-web');
    await signIn('other-connector');
    await signIn('connector-b');
    expect(await clientIds(web.accessToken)).toEqual(['connector-b']);
    expect(await clientIds(otherWeb.accessToken)).toEqual(['other-connector']);
  });

  it('does not list an ended, expired or revoked sign-in', async () => {
    const web = await signIn('web');
    await fixtures.session(db.store, { _id: 'sess-done', contactId: 'user-1', clientId: 'connector-a', status: 'revoked', context: {} });
    await fixtures.session(db.store, { _id: 'sess-expired', contactId: 'user-1', clientId: 'connector-b', expiresAt: new Date(Date.now() - 1000), context: {} });
    expect(await clientIds(web.accessToken)).toEqual([]);
  });

  it('finds a federated person\'s sign-ins, whose sub is the provider\'s subject, and a sign-in made before sessions carried their client', async () => {
    await fixtures.user(db.store, { _id: 'user-fed', email: 'federated@example.test', emailVerified: true, identities: [{ provider: 'google', subject: 'google-sub-1', emailVerified: true, linkedAt: new Date() }] });
    await fixtures.session(db.store, { _id: 'sess-google', contactId: 'google-sub-1', clientId: 'connector-a', context: {} });
    await fixtures.session(db.store, { _id: 'sess-old', contactId: 'google-sub-1', context: {} });
    await fixtures.token(db.store, { _id: 'rt-old', clientId: 'connector-b', type: 'refresh', subject: 'google-sub-1', sessionId: 'sess-old', hashedToken: 'h-old' });
    const token = await sign({ sub: 'google-sub-1', azp: 'web', email: 'federated@example.test' });
    expect(await clientIds(token)).toEqual(['connector-a', 'connector-b']);
  });
});

// --- AC-2 -------------------------------------------------------------------------------------------

describe('AC-2 · a person ends their connection on one client', () => {
  it('ends every active sign-in of theirs on it, so no refresh on it succeeds after, and no other', async () => {
    const web = await signIn('web');
    const aPhone = await signIn('connector-a');
    const aLaptop = await signIn('connector-a');
    const b = await signIn('connector-b');
    const otherPerson = await signIn('connector-a', 'other@example.test');
    const otherApp = await signIn('other-connector');

    const res = await end('connector-a', web.accessToken);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toMatchObject({ client_id: 'connector-a', ended: 2, access_token_lifetime_minutes: Math.ceil(CONFIG.oauth.accessTokenTtlSec / 60) });
    expect(body.message).toMatch(/Ended 2 sign-ins/);
    expect(body.message).toMatch(new RegExp(`at most ${body.access_token_lifetime_minutes} minutes`));

    for (const s of [aPhone, aLaptop]) expect(await refreshOutcome(s)).toMatchObject({ status: 400, error: 'invalid_grant' });
    // their sign-ins on the other clients, the web one included, and another person's on this one, still refresh
    for (const s of [b, web, otherPerson, otherApp]) expect((await refreshOutcome(s)).status).toBe(200);
    expect(await clientIds(web.accessToken)).toEqual(['connector-b']);
  });

  it('records the act as the person\'s own, with the client: one audit entry and one event in the self seat', async () => {
    const web = await signIn('web');
    await signIn('connector-a');
    await signIn('connector-a');
    await signIn('connector-b');
    const person = (await ensureUserPrincipal(db.store, (await db.store.users.get('user-1'))!)).id;

    expect((await (await end('connector-a', web.accessToken)).json()).ended).toBe(2);

    const entries = await audit();
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      method: 'DELETE', path: '/v1/me/connections/connector-a', principalSubject: 'user-1', targetType: 'user', targetId: 'user-1', status: 200,
      meta: { principal: person, person, application: 'app-ops', client: 'connector-a', sessions: 2, own: true }
    });
    expect(entries[0].principalClientId).toBeUndefined(); // no client credential acted: the person did
    const events = await revokedEvents();
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ subject_type: 'principal', subject_id: person, body: { scope: 'client', client: 'connector-a', sessions: 2 } });
    expect(events[0].acting).toBe(person);
    expect(events[0].oversight_level).toBe('O0');
  });

  it('answers 0 and ends nothing when they have no sign-in on the client, leaving an entry of 0 and no event', async () => {
    const web = await signIn('web');
    const b = await signIn('connector-b');
    const res = await end('connector-a', web.accessToken);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ client_id: 'connector-a', ended: 0 });
    expect((await refreshOutcome(b)).status).toBe(200);
    expect((await audit()).map((e) => (e.meta as any).sessions)).toEqual([0]);
    expect(await revokedEvents()).toEqual([]);
  });

  it('ends sessions in batches under the transaction ceiling, with one audit entry and one event', async () => {
    const web = await signIn('web');
    for (let i = 0; i < 120; i++) await fixtures.session(db.store, { _id: `sess-${i}`, contactId: 'user-1', clientId: 'connector-a', context: {} });
    expect((await (await end('connector-a', web.accessToken)).json()).ended).toBe(120);
    expect((await db.store.sessions.listByPerson('user-1', 'connector-a')).every((s) => s.status === 'revoked')).toBe(true);
    expect(await audit()).toHaveLength(1);
    expect(await revokedEvents()).toHaveLength(1);
  });

  it('records what it ended when a later batch fails, and says it was cut short', async () => {
    const web = await signIn('web');
    for (let i = 0; i < 60; i++) await fixtures.session(db.store, { _id: `sess-${String(i).padStart(2, '0')}`, contactId: 'user-1', clientId: 'connector-a', context: {} });
    const real = db.store.sessions.endIn.bind(db.store.sessions);
    let calls = 0;
    const spy = vi.spyOn(db.store.sessions, 'endIn').mockImplementation((tx, id, at) => {
      if (++calls === 51) throw new Error('the write failed');
      real(tx, id, at);
    });
    const res = await end('connector-a', web.accessToken);
    expect(res.status).toBe(500);
    expect((await res.json()).error).toBe('sessions_partially_ended');
    expect((await audit()).map((e) => e.meta)).toEqual([expect.objectContaining({ sessions: 50, cutShort: true, of: 60 })]);
    expect((await revokedEvents()).map((e) => e.body)).toEqual([{ scope: 'client', client: 'connector-a', sessions: 50 }]);
    spy.mockRestore();
    expect((await (await end('connector-a', web.accessToken)).json()).ended).toBe(10);
  });

  it('is audited without an event on a deployment whose record is not wired', async () => {
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    await db.drop();
    await start(false);
    const web = await signIn('web');
    await signIn('connector-a');
    expect((await (await end('connector-a', web.accessToken)).json()).ended).toBe(1);
    expect(await audit()).toHaveLength(1);
    expect(await revokedEvents()).toEqual([]);
  });
});

// --- AC-3 -------------------------------------------------------------------------------------------

describe('AC-3 · what is refused ends nothing', () => {
  /** Two sign-ins of the person at a connector client, which every refusal below must leave as they were. */
  async function standing() {
    const web = await signIn('web');
    const a = await signIn('connector-a');
    return { web, a };
  }
  const stillThere = async (a: SignIn) => {
    expect((await refreshOutcome(a)).status).toBe(200);
    expect(await audit()).toEqual([]);
    expect(await revokedEvents()).toEqual([]);
  };

  it('refuses a call without a token, with a token that is not one, and with an expired one', async () => {
    const { a } = await standing();
    for (const call of [(t?: string) => list(t), (t?: string) => end('connector-a', t)]) {
      expect((await call()).status).toBe(401);
      expect((await call('not-a-token')).status).toBe(401);
      expect((await call(await sign({ sub: 'user-1', azp: 'web' }, { exp: Math.floor(Date.now() / 1000) - 60 }))).status).toBe(401);
    }
    await stillThere(a);
  });

  it('refuses a token signed by another key', async () => {
    const { a } = await standing();
    const other = generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
    const forged = await new SignJWT({ sub: 'user-1', azp: 'web' }).setProtectedHeader({ alg: 'RS256', kid: 'test-kid' })
      .setIssuer(CONFIG.auth.jwtIssuer).setAudience('ops-default').setExpirationTime('5m').sign(createPrivateKey(other.privateKey));
    expect((await end('connector-a', forged)).status).toBe(401);
    await stillThere(a);
  });

  it('refuses the token of a workload and of an agent: they name no person', async () => {
    const { a } = await standing();
    // a real client-credentials token, from the route
    const cc = await fetch(`${base}/oauth2/token`, form({ grant_type: 'client_credentials', client_id: 'robot', client_secret: 'robot-secret', scope: 'telemetry:write' }));
    expect(cc.status).toBe(200);
    const workload = (await cc.json()).access_token as string;
    const agent = await sign({ sub: 'user-1', azp: 'web', principal_kind: 'agent', prn: 'prn-a-x' });
    const withCid = await sign({ sub: 'user-1', azp: 'web', cid: 'robot' });
    for (const token of [workload, agent, withCid]) {
      expect((await list(token)).status).toBe(403);
      expect((await end('connector-a', token)).status).toBe(403);
    }
    await stillThere(a);
  });

  it('refuses a token that is not an application\'s sign-in: one naming no client, an unknown client, or another audience', async () => {
    const { a } = await standing();
    for (const token of [
      await sign({ sub: 'user-1' }),
      await sign({ sub: 'user-1', azp: 'no-such-client' }),
      await sign({ sub: 'user-1', azp: 'web' }, { aud: 'maestro' }),
      await sign({ sub: 'user-1', azp: 'web' }, { aud: 'other-default' }),
      await sign({ sub: 'user-1', azp: 'other-web' }, { aud: 'ops-default' })
    ]) {
      expect((await list(token)).status).toBe(403);
      expect((await end('connector-a', token)).status).toBe(403);
    }
    await stillThere(a);
  });

  it('refuses the token a connector client was issued: it is good at its resource and nowhere else', async () => {
    const { a } = await standing();
    expect((await list(a.accessToken)).status).toBe(401);
    expect((await end('connector-a', a.accessToken)).status).toBe(401);
    await stillThere(a);
  });

  it('refuses the token of a person who is disabled or unknown to the realm', async () => {
    const { a } = await standing();
    await db.store.users.update('user-2', { status: 'disabled' });
    expect((await end('connector-a', await sign({ sub: 'user-2', azp: 'web' }))).status).toBe(403);
    expect((await end('connector-a', await sign({ sub: 'nobody', azp: 'web' }))).status).toBe(403);
    await stillThere(a);
  });

  it('refuses a client that is not a connector client of the token\'s application, whatever its sign-ins', async () => {
    const web = await signIn('web');
    const a = await signIn('connector-a');
    const otherApp = await signIn('other-connector');
    for (const clientId of ['web', 'confidential-bound', 'robot', 'other-connector', 'other-web', 'no-such-client']) {
      const res = await end(clientId, web.accessToken);
      expect(res.status).toBe(404);
      expect((await res.json()).error).toBe('not_found');
    }
    expect((await refreshOutcome(otherApp)).status).toBe(200);
    expect((await refreshOutcome(web)).status).toBe(200);
    await stillThere(a);
  });

  it('answers a client of another application as it answers one that does not exist', async () => {
    const web = await signIn('web');
    const other = await (await end('other-connector', web.accessToken)).json();
    const none = await (await end('no-such-client', web.accessToken)).json();
    expect(other.error).toBe(none.error);
  });
});

// --- AC-4 -------------------------------------------------------------------------------------------

describe('AC-4 · the SDK\'s two calls', () => {
  it('listConnections(token) and endConnection(token, clientId), typed', async () => {
    const web = await signIn('web');
    const a = await signIn('connector-a');
    const b = await signIn('connector-b');
    const sdk = new ComponentAuthClient({ baseUrl: base });

    const listed = await sdk.listConnections(web.accessToken);
    expect(listed.map((c) => [c.clientId, c.name]).sort()).toEqual([['connector-a', 'Claude'], ['connector-b', 'ChatGPT']]);
    expect(typeof listed[0].since).toBe('string');

    const ended = await sdk.endConnection(web.accessToken, 'connector-a');
    expect(ended).toMatchObject({ clientId: 'connector-a', ended: 1, accessTokenLifetimeMinutes: Math.ceil(CONFIG.oauth.accessTokenTtlSec / 60) });
    expect(typeof ended.message).toBe('string');
    expect((await sdk.listConnections(web.accessToken)).map((c) => c.clientId)).toEqual(['connector-b']);
    expect(await refreshOutcome(a)).toMatchObject({ status: 400 });
    expect((await refreshOutcome(b)).status).toBe(200);
  });

  it('carries the person\'s token, not the client\'s own key, and throws a refusal with its status', async () => {
    const web = await signIn('web');
    const sdk = new ComponentAuthClient({ baseUrl: base, apiKey: 'a-key-that-is-not-a-token' });
    expect(await sdk.listConnections(web.accessToken)).toEqual([]);
    await expect(sdk.endConnection(web.accessToken, 'web')).rejects.toMatchObject({ status: 404, details: { error: 'not_found' } });
    await expect(sdk.listConnections('not-a-token')).rejects.toMatchObject({ status: 401 });
    await expect(sdk.listConnections('')).rejects.toThrow(/access token is required/);
    await expect(sdk.endConnection(web.accessToken, '')).rejects.toThrow(/clientId is required/);
  });
});

// --- AC-5 -------------------------------------------------------------------------------------------

describe('AC-5 · revoke_sessions and the other routes behave as before', () => {
  it('an administrator\'s revoke_sessions still ends a person\'s sign-ins on a client, as its own act, and the person\'s list shows it', async () => {
    const web = await signIn('web');
    await signIn('connector-a');
    // the administrator's act, by the service, ends the person's sessions on the client as it always did
    const ctx = operatorContext({ id: record!.accountable!, kind: 'human' });
    const result = await holder.adminService.revokeSessions({ email: 'person@example.test', clientId: 'connector-a' }, ctx);
    expect(result).toMatchObject({ ended: 1, clientId: 'connector-a' });
    expect((await db.store.audit.latest(20)).filter((e) => e.action === 'session.revoke')).toHaveLength(1);
    // and the person's list no longer shows it
    expect(await clientIds(web.accessToken)).toEqual([]);
  });
});

// --- the limits -------------------------------------------------------------------------------------

describe('both routes are bounded: the older-sessions read costs the realm, and any signed-in person may call them', () => {
  const restart = async (rateLimit: { perIpPerMinute: number; globalPerMinute: number; perPersonPerMinute: number }) => {
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    await db.drop();
    await start(true, rateLimit);
  };

  it('the defaults are ceilings on abuse: 20 a minute for one person, 60 for one address, 300 in all', async () => {
    expect(CONFIG.connections.rateLimit).toEqual({ perIpPerMinute: 60, globalPerMinute: 300, perPersonPerMinute: 20 });
  });

  it('answers 429 over a person\'s limit, on both routes together, and a DELETE then ends nothing and writes nothing', async () => {
    await restart({ perIpPerMinute: 1000, globalPerMinute: 1000, perPersonPerMinute: 3 });
    const web = await signIn('web');
    const a = await signIn('connector-a');
    expect((await list(web.accessToken)).status).toBe(200);
    expect((await list(web.accessToken)).status).toBe(200);
    expect((await list(web.accessToken)).status).toBe(200);

    const blockedList = await list(web.accessToken);
    expect(blockedList.status).toBe(429);
    expect(blockedList.headers.get('retry-after')).toBeTruthy();
    expect(await blockedList.json()).toMatchObject({ error: 'slow_down' });

    const blockedEnd = await end('connector-a', web.accessToken);
    expect(blockedEnd.status).toBe(429);
    expect((await refreshOutcome(a)).status).toBe(200); // not ended
    expect(await audit()).toEqual([]);
    expect(await revokedEvents()).toEqual([]);
    // and an end of nothing is bounded the same way: it did not reach its audit entry either
    expect((await end('connector-b', web.accessToken)).status).toBe(429);
    expect(await audit()).toEqual([]);
  });

  it('counts one person\'s calls, not another\'s', async () => {
    await restart({ perIpPerMinute: 1000, globalPerMinute: 1000, perPersonPerMinute: 2 });
    const mine = await signIn('web');
    const theirs = await signIn('web', 'other@example.test');
    await list(mine.accessToken);
    await list(mine.accessToken);
    expect((await list(mine.accessToken)).status).toBe(429);
    expect((await list(theirs.accessToken)).status).toBe(200);
  });

  it('answers 429 over an address\'s or the whole service\'s limit before the token is checked', async () => {
    await restart({ perIpPerMinute: 2, globalPerMinute: 1000, perPersonPerMinute: 1000 });
    const web = await signIn('web');
    expect((await list(web.accessToken)).status).toBe(200);
    expect((await list('not-a-token')).status).toBe(401);
    expect((await list('not-a-token')).status).toBe(429);
    expect((await end('connector-a', web.accessToken)).status).toBe(429);

    await restart({ perIpPerMinute: 1000, globalPerMinute: 1, perPersonPerMinute: 1000 });
    const web2 = await signIn('web');
    expect((await list(web2.accessToken)).status).toBe(200);
    expect((await list(web2.accessToken)).status).toBe(429);
  });

  it('lets the person ask again once the window has passed', async () => {
    await restart({ perIpPerMinute: 1000, globalPerMinute: 1000, perPersonPerMinute: 1 });
    const web = await signIn('web');
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      expect((await list(web.accessToken)).status).toBe(200);
      expect((await list(web.accessToken)).status).toBe(429);
      vi.setSystemTime(Date.now() + 61_000);
      expect((await list(web.accessToken)).status).toBe(200);
    } finally {
      vi.useRealTimers();
    }
  });
});
