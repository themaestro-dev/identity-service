/**
 * A public client bound to the resources it may ask for, and the authorization server's metadata for a
 * remote MCP client (maestro ADR-0086 §3.4, §4.2, §4.3, §4.7 — US-0381).
 *
 * The scenario is a connector product that signs a person in as a public client with PKCE and a
 * `resource`, one per workspace: its credential names its own workspace's connector address and no other,
 * so a token it holds is good there and nowhere else. The names below are the repository's fictional
 * ones; nothing here is a deployment's.
 *
 * Most of it is driven through the real routes (`/oauth2/*`) over a real OAuth server on a table of its
 * own, because what a client sees — a refusal before a page, a name above a form — is the route's.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { createHash, createPublicKey, generateKeyPairSync } from 'crypto';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';
import { decodeJwt } from 'jose';
import { parse as parseYaml } from 'yaml';

const { privateKey: signingPrivatePem, publicKey: signingPublicPem } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const signingJwk = createPublicKey(signingPublicPem).export({ format: 'jwk' }) as Record<string, string>;

// One key signs what the OAuth server issues and verifies it, as the service's own JWKS does.
vi.mock('../src/utils/key-store.js', () => ({
  getActiveKeyPair: vi.fn(async () => ({ kid: 'test-kid', privateKeyPem: signingPrivatePem, publicKeyPem: signingPublicPem })),
  ensureActiveSigningKey: vi.fn(async () => ({ kid: 'test-kid', privateKeyPem: signingPrivatePem, publicKeyPem: signingPublicPem })),
  listPublicKeys: vi.fn(async () => [{ kid: 'test-kid', kty: 'RSA', alg: 'RS256', use: 'sig', n: signingJwk.n, e: signingJwk.e }]),
  rotateSigningKey: vi.fn()
}));

// The routes take the live OAuth server off the container; give them one built on the test's table.
const holder = vi.hoisted(() => ({ server: undefined as undefined | Record<string, (...a: unknown[]) => unknown> }));
vi.mock('../src/container.js', () => ({
  oauthServer: new Proxy({}, { get: (_t, name: string) => (...a: unknown[]) => holder.server![name](...a) })
}));

import { createOAuthServer } from '../src/oauth/server.js';
import { authorizationServerMetadata, openIdConfiguration } from '../src/oauth/discovery.js';
import { verifyOwnToken } from '../src/core/own-token.js';
import { verifyAdminToken } from '../src/core/admin-auth.js';
import { createMeRouter } from '../src/routes/me-routes.js';
import { parseSeedConfig, SeedConfigError } from '../src/services/seed-config.js';
import { credentialUpdate } from '../scripts/seed.js';
import { buildSeed, toSeedYaml } from '../scripts/dump-seed.js';
import { hashSecret } from '../src/utils/hash.js';
import { CONFIG } from '../src/config.js';
import { fixtures } from './helpers/fixtures.js';
import { testStore, type TestStore } from './helpers/store.js';

const { default: oauthRoutes } = await import('../src/routes/oauth-routes.js');

// --- the scenario -----------------------------------------------------------------------------------

const REDIRECT = 'https://assistant.example.test/api/mcp/auth_callback';
const WORKSPACE_A = 'https://api.example.test/v1/workspaces/ws-a/mcp/connector';
const WORKSPACE_B = 'https://api.example.test/v1/workspaces/ws-b/mcp/connector';
const PASSWORD = 'correct-horse-battery-staple';
const VERIFIER = 'a-verifier-of-sufficient-length-for-pkce-0123456789';
const challenge = createHash('sha256').update(VERIFIER).digest('base64url');

let db: TestStore;
let httpServer: Server;
let base: string;

async function seed(client: Partial<Parameters<typeof fixtures.client>[1]> = {}) {
  const store = db.store;
  await fixtures.application(store, { _id: 'app-ops', name: 'Ops', audience: 'ops-default', roles: [], resources: [WORKSPACE_A, WORKSPACE_B] });
  await fixtures.client(store, {
    _id: 'connector-a',
    name: 'Assistant, connector for workspace A',
    applicationId: 'app-ops',
    grantTypes: ['authorization_code'],
    redirectUris: [REDIRECT],
    resources: [WORKSPACE_A],
    isConfidential: false,
    ...client
  });
  await fixtures.user(store, {
    _id: 'user-1', email: 'person@example.test', emailVerified: true, status: 'active',
    passwordHash: hashSecret(PASSWORD), failedAttempts: 0, lockedUntil: null
  });
  await fixtures.assignment(store, { applicationId: 'app-ops', userId: 'user-1', roles: ['operator'], status: 'active' });
}

beforeEach(async () => {
  db = await testStore();
  holder.server = createOAuthServer({ store: db.store, logger: { info: () => {}, error: () => {} } as never }) as never;
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(express.json());
  app.use('/oauth2', oauthRoutes);
  app.use('/v1/me', createMeRouter({ store: db.store, verifyToken: verifyOwnToken }));
  await new Promise<void>((resolve) => { httpServer = app.listen(0, '127.0.0.1', () => resolve()); });
  base = `http://127.0.0.1:${(httpServer.address() as AddressInfo).port}`;
});

afterEach(async () => {
  await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  await db.drop();
});

const authorizeUrl = (params: Record<string, string | undefined> = {}) => {
  const q = new URLSearchParams();
  const all: Record<string, string | undefined> = {
    client_id: 'connector-a', redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: 'S256',
    state: 'state-1', resource: WORKSPACE_A, ...params
  };
  for (const [k, v] of Object.entries(all)) if (v !== undefined) q.set(k, v);
  return `${base}/oauth2/authorize?${q}`;
};

const form = (body: Record<string, string | undefined>) => {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(body)) if (v !== undefined) q.set(k, v);
  return { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: q.toString(), redirect: 'manual' as const };
};

/** Sign in at the page and exchange the code, as a connector client would. */
async function signIn(params: { authorize?: Record<string, string | undefined>; exchange?: Record<string, string | undefined> } = {}) {
  const page = await fetch(authorizeUrl(params.authorize), { redirect: 'manual' });
  expect(page.status).toBe(200);
  const loginToken = /name="login_token" value="([^"]+)"/.exec(await page.text())![1];
  const login = await fetch(`${base}/oauth2/authorize/login`, form({ login_token: loginToken, email: 'person@example.test', password: PASSWORD }));
  expect(login.status).toBe(302);
  const code = new URL(login.headers.get('location')!).searchParams.get('code')!;
  return fetch(`${base}/oauth2/token`, form({
    grant_type: 'authorization_code', code, code_verifier: VERIFIER, client_id: 'connector-a', redirect_uri: REDIRECT,
    ...params.exchange
  }));
}

const refresh = (refreshToken: string, extra: Record<string, string | undefined> = {}) =>
  fetch(`${base}/oauth2/token`, form({ grant_type: 'refresh_token', refresh_token: refreshToken, client_id: 'connector-a', ...extra }));

// --- AC-1 -------------------------------------------------------------------------------------------

describe('AC-1 · a bound credential is refused without, or with another, resource', () => {
  beforeEach(() => seed());

  it('refuses a request with no resource, and says that is why', async () => {
    const res = await fetch(authorizeUrl({ resource: undefined }), { redirect: 'manual' });
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toBe('invalid_target');
    expect(body.error_description).toMatch(/resource is required/);
  });

  it('refuses a resource the credential does not name — even one its application owns — and says which', async () => {
    const res = await fetch(authorizeUrl({ resource: WORKSPACE_B }), { redirect: 'manual' });
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toBe('invalid_target');
    expect(body.error_description).toContain(WORKSPACE_B);
    expect(body.error_description).toMatch(/not one this client is registered for/);
  });

  it('refuses this service\'s own MCP resource, which an unbound credential could ask for', async () => {
    const res = await fetch(authorizeUrl({ resource: CONFIG.mcp.resourceUrl }), { redirect: 'manual' });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe('invalid_target');
  });

  it('issues no code and shows no sign-in page for a refused request', async () => {
    const res = await fetch(authorizeUrl({ resource: WORKSPACE_B }), { redirect: 'manual' });
    expect(res.headers.get('content-type')).not.toContain('text/html');
    expect(res.headers.get('location')).toBeNull();
  });

  it('serves a request naming a resource it does name', async () => {
    const res = await fetch(authorizeUrl(), { redirect: 'manual' });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/html');
  });

  it('leaves a credential that names no resources as it was: no resource needed, the application\'s apply', async () => {
    await fixtures.client(db.store, {
      _id: 'plain', name: 'Plain', applicationId: 'app-ops', grantTypes: ['authorization_code'], redirectUris: [REDIRECT], isConfidential: false
    });
    const without = await fetch(authorizeUrl({ client_id: 'plain', resource: undefined }), { redirect: 'manual' });
    expect(without.status).toBe(200);
    const owned = await fetch(authorizeUrl({ client_id: 'plain', resource: WORKSPACE_B }), { redirect: 'manual' });
    expect(owned.status).toBe(200);
    const stranger = await fetch(authorizeUrl({ client_id: 'plain', resource: 'https://elsewhere.example.test/mcp' }), { redirect: 'manual' });
    expect(stranger.status).toBe(400);
  });

  // The seed refuses these grants on a bound credential, so the table is written directly to reach the
  // server's own guards: a credential that holds the grant and passes the grant and secret checks.
  it('refuses the password grant to a bound credential that holds it, though the password is right', async () => {
    await fixtures.client(db.store, {
      _id: 'bound-password', name: 'Bound, with password', applicationId: 'app-ops', grantTypes: ['authorization_code', 'password'],
      redirectUris: [REDIRECT], resources: [WORKSPACE_A], isConfidential: false
    });
    const res = await fetch(`${base}/oauth2/token`, form({ grant_type: 'password', username: 'person@example.test', password: PASSWORD, client_id: 'bound-password' }));
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toBe('unauthorized_client');
    expect(body.error_description).toMatch(/resource-bound client has no password grant/);
    // The same credential, unbound, is served: it is the binding that refuses, nothing else.
    await db.store.clients.update('bound-password', { resources: [] });
    const unbound = await fetch(`${base}/oauth2/token`, form({ grant_type: 'password', username: 'person@example.test', password: PASSWORD, client_id: 'bound-password' }));
    expect(unbound.status).toBe(200);
    expect(decodeJwt((await unbound.json()).access_token).aud).toBe('ops-default');
  });

  it('refuses the machine grant to a bound confidential credential that holds it, with the right secret', async () => {
    await fixtures.client(db.store, {
      _id: 'bound-machine', name: 'Bound, machine', applicationId: 'app-ops', grantTypes: ['client_credentials'],
      secretHash: hashSecret('the-secret'), resources: [WORKSPACE_A], isConfidential: true
    });
    const basic = Buffer.from('bound-machine:the-secret').toString('base64');
    const ask = () => fetch(`${base}/oauth2/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${basic}` },
      body: new URLSearchParams({ grant_type: 'client_credentials', resource: WORKSPACE_A }).toString()
    });
    const res = await ask();
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toBe('unauthorized_client');
    expect(body.error_description).toMatch(/resource-bound client has no client_credentials grant/);
    await db.store.clients.update('bound-machine', { resources: [] });
    expect((await ask()).status).toBe(200);
  });
});

// --- AC-2 and AC-7 (exchange and refresh) -----------------------------------------------------------

describe('AC-2 · the token carries the resource alone as aud, and the client as azp', () => {
  beforeEach(() => seed());

  it('at the code exchange, and at every refresh', async () => {
    const first = await (await signIn()).json();
    const a = decodeJwt(first.access_token);
    expect(a.aud).toBe(WORKSPACE_A);
    expect(a.aud).not.toBe('maestro');
    expect(a.azp).toBe('connector-a');

    const second = await (await refresh(first.refresh_token)).json();
    const b = decodeJwt(second.access_token);
    expect(b.aud).toBe(WORKSPACE_A);
    expect(b.azp).toBe('connector-a');

    // And a client that sends the resource again at the refresh (some do) is served the same.
    const third = await (await refresh(second.refresh_token, { resource: WORKSPACE_A })).json();
    expect(decodeJwt(third.access_token).aud).toBe(WORKSPACE_A);
  });

  it('refuses an exchange that names another resource', async () => {
    const res = await signIn({ exchange: { resource: WORKSPACE_B } });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe('invalid_target');
  });

  it('refuses a refresh that names another resource, and the refresh token is not spent by it', async () => {
    const first = await (await signIn()).json();
    const wrong = await refresh(first.refresh_token, { resource: WORKSPACE_B });
    expect(wrong.status).toBe(400);
    expect((await wrong.json()).error).toBe('invalid_target');
    const right = await refresh(first.refresh_token);
    expect(right.status).toBe(200);
  });

});

// --- US-0387 AC-6: a chain ends when its client no longer names its resource (ADR-0086 §5.2) ----------

describe('US-0387 AC-6 · a refresh ends when the client no longer names the chain\'s resource', () => {
  beforeEach(() => seed());

  /** `invalid_grant`, and nothing that looks like a token. */
  const expectEnded = async (res: Response) => {
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toBe('invalid_grant');
    expect(body).not.toHaveProperty('access_token');
    expect(body).not.toHaveProperty('refresh_token');
  };

  /** A client of the same application that names no resources: a browser app, or a bridge. */
  const unbound = () => fixtures.client(db.store, {
    _id: 'plain', name: 'Plain', applicationId: 'app-ops', grantTypes: ['authorization_code'], redirectUris: [REDIRECT], isConfidential: false
  });
  const plainSignIn = async (resource: string | undefined) =>
    (await signIn({ authorize: { client_id: 'plain', resource }, exchange: { client_id: 'plain' } })).json();

  it('refuses the refresh when the seed moved the address, issues nothing and does not spend the token', async () => {
    const first = await (await signIn()).json();
    const accessBefore = await db.store.tokens.countIssuedSince('access', new Date(0));
    await db.store.clients.update('connector-a', { resources: [WORKSPACE_B] });

    await expectEnded(await refresh(first.refresh_token));
    // Whatever the refresh names: the old address, the new one, or nothing (above).
    await expectEnded(await refresh(first.refresh_token, { resource: WORKSPACE_A }));
    await expectEnded(await refresh(first.refresh_token, { resource: WORKSPACE_B }));
    expect(await db.store.tokens.countIssuedSince('access', new Date(0))).toBe(accessBefore);

    // The token was refused, not consumed.
    await db.store.clients.update('connector-a', { resources: [WORKSPACE_A] });
    expect((await refresh(first.refresh_token)).status).toBe(200);
  });

  it('refuses it when the seed took every resource off the client, though the application still owns it', async () => {
    const first = await (await signIn()).json();
    await db.store.clients.update('connector-a', { resources: [] });
    await expectEnded(await refresh(first.refresh_token));
  });

  it('refuses it on a later link of the chain too', async () => {
    const first = await (await signIn()).json();
    const second = await (await refresh(first.refresh_token)).json();
    await db.store.clients.update('connector-a', { resources: [] });
    await expectEnded(await refresh(second.refresh_token));
  });

  it('refuses a chain issued before the binding was kept with the token, whose client names another address', async () => {
    const first = await (await signIn()).json();
    const stored = await db.store.tokens.getRefreshByHash(createHash('sha256').update(first.refresh_token).digest('hex'));
    const { resourceBound, ...older } = stored!;
    expect(resourceBound).toBe(true);
    await db.store.tokens.create({ ...older, _id: 'older-chain', hashedToken: createHash('sha256').update('older-refresh-token').digest('hex') });

    await db.store.clients.update('connector-a', { resources: [WORKSPACE_B] });
    await expectEnded(await refresh('older-refresh-token'));
  });

  it('refreshes as before while the client still names the resource, among others', async () => {
    const first = await (await signIn()).json();
    await db.store.clients.update('connector-a', { resources: [WORKSPACE_B, WORKSPACE_A] });
    const res = await refresh(first.refresh_token);
    expect(res.status).toBe(200);
    expect(decodeJwt((await res.json()).access_token).aud).toBe(WORKSPACE_A);
  });

  // The case every browser app is in: a public client with PKCE that never names a resource.
  it('refreshes a chain issued with no resource as before, link after link', async () => {
    await unbound();
    let token = await plainSignIn(undefined);
    for (let i = 0; i < 3; i++) {
      const res = await refresh(token.refresh_token, { client_id: 'plain' });
      expect(res.status).toBe(200);
      token = await res.json();
      expect(decodeJwt(token.access_token).aud).toBe('ops-default');
      expect(decodeJwt(token.access_token).resource_bound).toBeUndefined();
    }
  });

  it('refreshes an unbound client\'s chain for a resource of its application, which the client never named', async () => {
    await unbound();
    for (const resource of [WORKSPACE_B, CONFIG.mcp.resourceUrl]) {
      const first = await plainSignIn(resource);
      const res = await refresh(first.refresh_token, { client_id: 'plain' });
      expect(res.status).toBe(200);
      expect(decodeJwt((await res.json()).access_token).aud).toBe(resource);
    }
  });
});

describe('AC-7 · a token for workspace A is good for workspace A only', () => {
  beforeEach(() => seed());

  it('is refused by identity-service\'s own routes and its admin plane, with whatever roles it carries', async () => {
    const { access_token } = await (await signIn()).json();
    expect(decodeJwt(access_token).roles).toEqual(['operator']);

    await expect(verifyOwnToken(access_token)).rejects.toThrow(/resource-bound/);
    const me = await fetch(`${base}/v1/me`, { headers: { authorization: `Bearer ${access_token}` } });
    expect(me.status).toBe(401);

    // Even as an operator: the role is the application's, the token is not good here.
    CONFIG.admin.operatorRoles.push('operator');
    try {
      await expect(verifyAdminToken(access_token, { method: 'GET', path: '/admin/v1/stats' })).rejects.toThrow();
    } finally {
      CONFIG.admin.operatorRoles.pop();
    }
  });

  it('is not refused by the same routes when the client is not bound (what the console\'s token does today)', async () => {
    await fixtures.client(db.store, {
      _id: 'plain', name: 'Plain', applicationId: 'app-ops', grantTypes: ['authorization_code'], redirectUris: [REDIRECT], isConfidential: false
    });
    const page = await fetch(authorizeUrl({ client_id: 'plain', resource: undefined }), { redirect: 'manual' });
    const loginToken = /name="login_token" value="([^"]+)"/.exec(await page.text())![1];
    const login = await fetch(`${base}/oauth2/authorize/login`, form({ login_token: loginToken, email: 'person@example.test', password: PASSWORD }));
    const code = new URL(login.headers.get('location')!).searchParams.get('code')!;
    const token = await (await fetch(`${base}/oauth2/token`, form({ grant_type: 'authorization_code', code, code_verifier: VERIFIER, client_id: 'plain', redirect_uri: REDIRECT }))).json();
    expect(decodeJwt(token.access_token).resource_bound).toBeUndefined();
    await expect(verifyOwnToken(token.access_token)).resolves.toMatchObject({ azp: 'plain' });
  });

  it('cannot be exchanged or refreshed for workspace B, the other credential of the same application being the way to B', async () => {
    // A second workspace has a credential of its own; A's cannot stand in for it, at the sign-in...
    const authorize = await fetch(authorizeUrl({ resource: WORKSPACE_B }), { redirect: 'manual' });
    expect(authorize.status).toBe(400);
    // ...at the exchange...
    expect((await signIn({ exchange: { resource: WORKSPACE_B } })).status).toBe(400);
    // ...and at a refresh.
    const { refresh_token } = await (await signIn()).json();
    expect((await refresh(refresh_token, { resource: WORKSPACE_B })).status).toBe(400);
  });
});

// --- AC-4 -------------------------------------------------------------------------------------------

describe('AC-4 · the redirect address is matched whole, before a page is shown', () => {
  beforeEach(() => seed());

  const variants: Record<string, string> = {
    'a trailing slash': `${REDIRECT}/`,
    'a query string': `${REDIRECT}?x=1`,
    'a fragment': `${REDIRECT}#x`,
    'a different case': REDIRECT.replace('auth_callback', 'Auth_Callback'),
    'a different host case': REDIRECT.replace('assistant', 'Assistant'),
    'a second host (subdomain)': REDIRECT.replace('assistant.', 'evil.assistant.'),
    'a second host (suffix)': REDIRECT.replace('example.test', 'example.test.evil.test'),
    'http instead of https': REDIRECT.replace('https', 'http'),
    'an explicit port': REDIRECT.replace('example.test', 'example.test:443'),
    'a loopback address': 'http://localhost:9416/callback',
    'a loopback address with a port': 'http://127.0.0.1:1234/api/mcp/auth_callback',
    'a pattern': 'https://*.example.test/api/mcp/auth_callback',
    'a prefix of the registered one': 'https://assistant.example.test/api/mcp',
    'a longer path': `${REDIRECT}/extra`,
    'a leading space': ` ${REDIRECT}`
  };

  for (const [name, redirect_uri] of Object.entries(variants)) {
    it(`refuses ${name}`, async () => {
      const res = await fetch(authorizeUrl({ redirect_uri }), { redirect: 'manual' });
      expect(res.status).toBe(400);
      expect(res.headers.get('content-type')).not.toContain('text/html');
      expect(res.headers.get('location')).toBeNull(); // never redirected to an address nobody registered
      expect((await res.json()).error).toBe('invalid_request');
    });
  }

  it('refuses the same address at the exchange when the code was issued for it', async () => {
    const res = await signIn({ exchange: { redirect_uri: `${REDIRECT}/` } });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe('invalid_grant');
  });

  it('serves exactly the registered one', async () => {
    expect((await fetch(authorizeUrl(), { redirect: 'manual' })).status).toBe(200);
  });
});

// --- AC-5 -------------------------------------------------------------------------------------------

describe('AC-5 · the sign-in page names the client being signed in to', () => {
  beforeEach(() => seed());

  it('shows the client\'s name above the form', async () => {
    const html = await (await fetch(authorizeUrl(), { redirect: 'manual' })).text();
    const name = html.indexOf('Assistant, connector for workspace A');
    expect(name).toBeGreaterThan(-1);
    expect(name).toBeLessThan(html.indexOf('<form'));
  });

  it('shows it again on the page a wrong password returns', async () => {
    const html = await (await fetch(authorizeUrl(), { redirect: 'manual' })).text();
    const loginToken = /name="login_token" value="([^"]+)"/.exec(html)![1];
    const retry = await fetch(`${base}/oauth2/authorize/login`, form({ login_token: loginToken, email: 'person@example.test', password: 'wrong' }));
    expect(retry.status).toBe(401);
    expect(await retry.text()).toContain('Assistant, connector for workspace A');
  });

  it('escapes the name, which is the seed\'s text', async () => {
    await db.store.clients.update('connector-a', { name: '<script>alert(1)</script> & co' });
    const html = await (await fetch(authorizeUrl(), { redirect: 'manual' })).text();
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt; &amp; co');
  });
});

// --- AC-6 -------------------------------------------------------------------------------------------

describe('AC-6 · a public client with PKCE and no scope is issued a refresh token, which rotates', () => {
  beforeEach(() => seed());

  it('issues one with the access token and spends it at each use', async () => {
    const first = await (await signIn()).json();
    expect(first.refresh_token).toBeTruthy();
    expect(first.scope).toBe('');

    const second = await (await refresh(first.refresh_token)).json();
    expect(second.refresh_token).toBeTruthy();
    expect(second.refresh_token).not.toBe(first.refresh_token);

    const replay = await refresh(first.refresh_token);
    expect(replay.status).toBe(400);
    expect((await replay.json()).error).toBe('invalid_grant');
  });
});

// --- AC-3 -------------------------------------------------------------------------------------------

describe('AC-3 · the RFC 8414 document fits a public client, with or without this service\'s own MCP transport', () => {
  const holdsFor = (doc: ReturnType<typeof authorizationServerMetadata>) => {
    const iss = CONFIG.auth.jwtIssuer;
    expect(doc.issuer).toBe(iss);
    expect(doc.authorization_endpoint).toBe(`${iss}/oauth2/authorize`);
    expect(doc.token_endpoint).toBe(`${iss}/oauth2/token`);
    expect(doc.revocation_endpoint).toBe(`${iss}/oauth2/revoke`);
    expect(doc.code_challenge_methods_supported).toContain('S256');
    expect(doc.token_endpoint_auth_methods_supported).toContain('none');
    expect(doc.revocation_endpoint_auth_methods_supported).toEqual(['none']);
    expect(doc.resource_indicators_supported).toBe(true);
    expect(doc).not.toHaveProperty('registration_endpoint');
    expect(doc).not.toHaveProperty('client_id_metadata_document_supported');
  };

  it('on a deployment that does not turn the MCP transport on', () => {
    const was = CONFIG.mcp.enabled;
    CONFIG.mcp.enabled = false;
    try {
      const doc = authorizationServerMetadata();
      holdsFor(doc);
      // The admin scopes are what the transport asks of a token; with it off there is nothing to offer.
      expect(doc).not.toHaveProperty('scopes_supported');
    } finally {
      CONFIG.mcp.enabled = was;
    }
  });

  it('and on one that does', () => {
    const was = CONFIG.mcp.enabled;
    CONFIG.mcp.enabled = true;
    try {
      const doc = authorizationServerMetadata();
      holdsFor(doc);
      expect(doc.scopes_supported).toContain(CONFIG.admin.requiredScope);
    } finally {
      CONFIG.mcp.enabled = was;
    }
  });

  it('agrees with the OpenID document on every endpoint both publish and on the methods a public client needs', () => {
    const as = authorizationServerMetadata();
    const oidc = openIdConfiguration();
    for (const k of ['issuer', 'authorization_endpoint', 'token_endpoint', 'revocation_endpoint', 'jwks_uri'] as const) {
      expect(as[k]).toBe(oidc[k]);
    }
    expect(oidc.token_endpoint_auth_methods_supported).toContain('none');
  });
});

describe('the revocation endpoint takes no client authentication, as the document says', () => {
  beforeEach(() => seed());

  it('revokes a refresh token presented with no client credentials, and the chain ends', async () => {
    const { refresh_token } = await (await signIn()).json();
    const revoked = await fetch(`${base}/oauth2/revoke`, form({ token: refresh_token }));
    expect(revoked.status).toBe(200);
    expect((await refresh(refresh_token)).status).toBe(400);
  });
});

// --- the seed ---------------------------------------------------------------------------------------

describe('the seed names a credential\'s resources', () => {
  const doc = (credential: Record<string, unknown>) => ({
    applications: [{ id: 'app-ops', name: 'Ops', audience: 'ops-default', credentials: [{ id: 'c', grantTypes: ['authorization_code'], ...credential }] }]
  });

  it('reads them, and a credential that names none holds none', () => {
    const bound = parseSeedConfig(doc({ resources: [WORKSPACE_A] })).applications[0].credentials![0];
    expect(bound.resources).toEqual([WORKSPACE_A]);
    expect(parseSeedConfig(doc({})).applications[0].credentials![0].resources).toEqual([]);
  });

  it('refuses a resource that is not absolute, or carries a fragment, or is not in canonical form', () => {
    expect(() => parseSeedConfig(doc({ resources: ['/mcp'] }))).toThrow(SeedConfigError);
    expect(() => parseSeedConfig(doc({ resources: [`${WORKSPACE_A}#x`] }))).toThrow(SeedConfigError);
    expect(() => parseSeedConfig(doc({ resources: [`${WORKSPACE_A}/`] }))).toThrow(/canonical/);
    expect(() => parseSeedConfig(doc({ resources: [WORKSPACE_A.replace('api.', 'API.')] }))).toThrow(/canonical/);
    expect(() => parseSeedConfig(doc({ resources: [WORKSPACE_A.replace('example.test', 'example.test:443')] }))).toThrow(/canonical/);
  });

  it('refuses a machine or password grant on a credential that names resources', () => {
    expect(() => parseSeedConfig(doc({ grantTypes: ['client_credentials'], resources: [WORKSPACE_A] }))).toThrow(/authorization_code and refresh_token/);
    expect(() => parseSeedConfig(doc({ grantTypes: ['authorization_code', 'password'], resources: [WORKSPACE_A] }))).toThrow(/password/);
  });

  it('is reconciled on every run, so dropping it unbinds the credential', () => {
    const now = new Date();
    const bound = parseSeedConfig(doc({ resources: [WORKSPACE_A] })).applications[0].credentials![0];
    expect(credentialUpdate(bound, 'app-ops', now).$set.resources).toEqual([WORKSPACE_A]);
    const unbound = parseSeedConfig(doc({})).applications[0].credentials![0];
    expect(credentialUpdate(unbound, 'app-ops', now).$set.resources).toEqual([]);
  });

  it('survives a dump and a re-read', () => {
    const seedDump = buildSeed(
      [{ _id: 'app-ops', name: 'Ops', audience: 'ops-default' }],
      [{ _id: 'c', applicationId: 'app-ops', name: 'C', grantTypes: ['authorization_code'], resources: [WORKSPACE_A], isConfidential: false }],
      [], [], { includeUsers: false }
    );
    const reread = parseSeedConfig(parseYaml(toSeedYaml(seedDump)));
    expect(reread.applications[0].credentials![0].resources).toEqual([WORKSPACE_A]);
  });
});
