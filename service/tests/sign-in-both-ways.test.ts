/**
 * US-0576 (maestro ADR-0101 §8): a client may offer Google first and a password beside it on one page, in
 * the application's language. The real OAuth and admin routes over a table of the test's own, with a stub
 * Google, and the service's own start-up as a process. The names and addresses are made up.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { createHash, generateKeyPairSync, createPublicKey, createPrivateKey } from 'crypto';
import { spawn } from 'child_process';
import { resolve } from 'path';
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

vi.mock('../src/oauth/google.js', () => ({
  createGoogleIdp: () => ({
    buildAuthorizationUrl: ({ state, nonce }: { state: string; nonce: string }) => `https://accounts.google.test/auth?state=${state}&nonce=${nonce}`,
    exchangeCode: async () => ({ idToken: 'stub' }),
    verifyIdToken: async () => ({ email: 'learner@example.test', sub: 'google-1', emailVerified: true })
  })
}));

// The process's store (the routes', the services' and the admin layer's) is the test's own table.
const holder = vi.hoisted(() => {
  // Read when the configuration and the routes are first imported.
  process.env.GOOGLE_CLIENT_ID = 'stub-client';
  process.env.GOOGLE_CLIENT_SECRET = 'stub-secret';
  process.env.GOOGLE_REDIRECT_URI = 'https://id.example.test/oauth2/callback';
  process.env.GOOGLE_FEDERATED_CLIENTS = 'app-google';
  process.env.GOOGLE_AND_PASSWORD_CLIENTS = 'app-both,plain-both';
  process.env.AUTH_LOGIN_ATTEMPTS_PER_MINUTE = '1000';
  process.env.AUTH_AUTHORIZE_REQUESTS_PER_MINUTE = '1000';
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
import { createAdminService } from '../src/services/admin.js';
import { assertBothWaysClients } from '../src/services/sign-in-ways.js';
import { parseSeedConfig } from '../src/services/seed-config.js';
import { buildSeed } from '../scripts/dump-seed.js';
import { runSeed } from '../scripts/seed.js';
import { hashSecret } from '../src/utils/hash.js';
import { fixtures } from './helpers/fixtures.js';
import { testStore, LOCAL_ENDPOINT, type TestStore } from './helpers/store.js';

const PASSWORD = 'a-long-password-1';
const VERIFIER = 'test-code-verifier-0123456789-abcdefghijklmnop';
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const REDIRECT = 'https://app.example.test/callback';
const config = CONFIG as any;

let db: TestStore;
let store: Store;
let server: Server;
let base: string;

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
  // `app` gives one subject per person and offers both on `app-both`; `plain` does not.
  for (const [id, accountSubject] of [['app', true], ['plain', false]] as const) {
    await fixtures.application(store, { _id: id, name: `The ${id}`, audience: `${id}-ws`, ...(accountSubject ? { accountSubject } : {}) });
  }
  for (const [id, applicationId] of [['app-both', 'app'], ['app-google', 'app'], ['app-password', 'app'], ['plain-web', 'plain']]) {
    await fixtures.client(store, {
      _id: id, name: `Client ${id}`, applicationId, grantTypes: ['authorization_code'], redirectUris: [REDIRECT]
    });
  }
  await fixtures.user(store, { _id: 'account-1', email: 'learner@example.test', passwordHash: hashSecret(PASSWORD), emailVerified: true });
  await fixtures.assignment(store, { userId: 'account-1', applicationId: 'app' });
});

afterEach(async () => { await db.drop(); });

const authorizeUrl = (clientId: string) =>
  `${base}/oauth2/authorize?${new URLSearchParams({ client_id: clientId, redirect_uri: REDIRECT, code_challenge: CHALLENGE, state: 'consumer-state' })}`;

const authorize = (clientId: string) => fetch(authorizeUrl(clientId), { redirect: 'manual' });

/** The sign-in page of a client, with what a person can do on it. */
async function open(clientId: string) {
  const res = await authorize(clientId);
  const html = await res.text();
  return {
    res, html,
    loginToken: /name="login_token" value="([^"]+)"/.exec(html)?.[1] ?? '',
    google: /<a class="google" href="([^"]+)"/.exec(html)?.[1]?.replace(/&amp;/g, '&') ?? ''
  };
}

const submit = (loginToken: string, password = PASSWORD) => fetch(`${base}/oauth2/authorize/login`, {
  method: 'POST', redirect: 'manual',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ login_token: loginToken, email: 'learner@example.test', password }).toString()
});

/** Google sending the browser back, for the page's own Google address. */
const comeBack = (googleUrl: string) =>
  fetch(`${base}/oauth2/callback?${new URLSearchParams({ code: 'g', state: new URL(googleUrl).searchParams.get('state')! })}`, { redirect: 'manual' });

async function tokenFor(clientId: string, location: string) {
  const back = new URL(location);
  expect(`${back.origin}${back.pathname}`).toBe(REDIRECT);
  expect(back.searchParams.get('state')).toBe('consumer-state');
  const res = await fetch(`${base}/oauth2/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code', client_id: clientId, code: back.searchParams.get('code')!, code_verifier: VERIFIER, redirect_uri: REDIRECT
    }).toString()
  });
  expect(res.status).toBe(200);
  return decodeJwt((await res.json() as any).access_token);
}

describe('AC-1: one page, Google first and the password form folded under it', () => {
  it('shows Google first and a closed fold that needs no script', async () => {
    const page = await open('app-both');
    expect(page.res.status).toBe(200);
    expect(page.google).toMatch(/^https:\/\/accounts\.google\.test\/auth\?state=/);
    expect(page.html).toContain('Continue with Google');
    expect(page.html).toMatch(/<details>\s*<summary>Sign in with your email and password<\/summary>[\s\S]*<form method="post"[\s\S]*<\/form>\s*<\/details>/);
    expect(page.html.indexOf('class="google"')).toBeLessThan(page.html.indexOf('<details'));
    expect(page.html).toContain('Signing in to <strong>Client app-both</strong>');
    expect(page.html).not.toContain('autofocus');
    expect(page.html).not.toContain('<script');
  });

  it('brings the person back to the application through Google, with the account as subject', async () => {
    const back = await comeBack((await open('app-both')).google);
    expect(back.status).toBe(302);
    expect((await tokenFor('app-both', back.headers.get('location')!)).sub).toBe('account-1');
  });

  it('brings the person back to the application through the password form, with the same subject', async () => {
    const back = await submit((await open('app-both')).loginToken);
    expect(back.status).toBe(302);
    expect((await tokenFor('app-both', back.headers.get('location')!)).sub).toBe('account-1');
  });
});

describe('AC-2: a wrong password', () => {
  it('comes back with the form open and the error, and Google still to choose', async () => {
    const first = await open('app-both');
    const res = await submit(first.loginToken, 'wrong');
    const html = await res.text();
    expect(res.status).toBe(401);
    expect(html).toMatch(/<details open>\s*<summary>[^<]*<\/summary>\s*<p class="error" role="alert">Invalid credentials<\/p>/);
    expect(html).toContain('autofocus');
    expect(html).toContain('Continue with Google');
    // Both ways of the page that came back still finish the one login.
    const google = /<a class="google" href="([^"]+)"/.exec(html)![1].replace(/&amp;/g, '&');
    expect(new URL(google).searchParams.get('state')).toBe(new URL(first.google).searchParams.get('state'));
    expect((await comeBack(google)).status).toBe(302);
  });
});

describe('AC-3: a client that offers one way is as before', () => {
  it('is sent straight to Google', async () => {
    const res = await authorize('app-google');
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toMatch(/^https:\/\/accounts\.google\.test\/auth/);
  });

  it('gets the form alone, which Google cannot finish', async () => {
    const page = await open('app-password');
    expect(page.res.status).toBe(200);
    expect(page.html).not.toMatch(/Google|<details|class="google"/);
    expect(page.html).toContain('autofocus');
    const state = (await store.authorizations.getByLoginToken(page.loginToken))!.googleState;
    expect((await comeBack(`https://accounts.google.test/auth?state=${state}`)).status).toBe(403);
    expect((await submit(page.loginToken)).status).toBe(302);
  });

  it('is served as before where a listed client\'s application stopped asking for the account id', async () => {
    await store.applications.update('app', { accountSubject: false });
    // `app-both` is not among the Google clients, so its old sign-in is the form.
    const page = await open('app-both');
    expect(page.res.status).toBe(200);
    expect(page.google).toBe('');
  });

  it('offers one way where the local IdP is off', async () => {
    config.auth.localIdpEnabled = false;
    config.google.federatedClients = [];
    try {
      expect((await authorize('app-both')).status).toBe(302);
    } finally {
      config.auth.localIdpEnabled = true;
      config.google.federatedClients = ['app-google'];
    }
  });
});

describe('AC-4: the service\'s own words are in the application\'s language', () => {
  const LOOK = { heading: 'Welkom bij Acme', line: 'Fijn dat je er bent.' };
  beforeEach(() => { config.realmLook = { name: 'Example Realm' }; });
  afterEach(() => { config.realmLook = undefined; });

  it('is Dutch for a Dutch application: the page, its frame and its errors', async () => {
    await store.applications.update('app', { language: 'nl', look: LOOK });
    const page = await open('app-both');
    expect(page.html).toContain('<html lang="nl">');
    for (const words of [
      '<title>Inloggen</title>', 'Verder met Google', '<summary>Inloggen met e-mail en wachtwoord</summary>',
      '>E-mailadres</label>', '>Wachtwoord</label>', '<button type="submit">Inloggen</button>',
      'Je logt in bij <strong>The app</strong>.', 'Inloggen wordt verzorgd door <strong>Example Realm</strong> · <strong>'
    ]) expect(page.html).toContain(words);
    // The application's own words are not the service's to translate.
    expect(page.html).toContain('<h1>Welkom bij Acme</h1>');
    expect(page.html).not.toMatch(/Signing in|Sign-in is provided|>Password<|>Email<|Continue with/);

    const wrong = await (await submit(page.loginToken, 'wrong')).text();
    expect(wrong).toContain('<p class="error" role="alert">Onjuist e-mailadres of wachtwoord.</p>');
    await store.users.update('account-1', { lockedUntil: new Date(Date.now() + 60_000) });
    expect(await (await submit(page.loginToken)).text()).toContain('Dit account is tijdelijk geblokkeerd.');
  });

  it.each([['nl', /^Het inloggen met Google is niet afgemaakt/], ['en', /^Missing code or state on callback$/]] as const)(
    'says a sign-in cancelled at Google in the application\'s language (%s)', async (language, sentence) => {
      await store.applications.update('app', { language });
      const state = new URL((await open('app-both')).google).searchParams.get('state')!;
      const res = await fetch(`${base}/oauth2/callback?${new URLSearchParams({ error: 'access_denied', state })}`, { redirect: 'manual' });
      expect(res.status).toBe(403);
      expect(await res.json()).toMatchObject({ error: 'access_denied', error_description: expect.stringMatching(sentence) });
    });

  it('has the form say its language, only where that is not English', async () => {
    expect((await open('app-both')).html).not.toContain('name="language"');
    await store.applications.update('app', { language: 'nl' });
    expect((await open('app-both')).html).toContain('<input type="hidden" name="language" value="nl">');
  });

  it('says a finished sign-in in Dutch, whichever way it is tried again', async () => {
    await store.applications.update('app', { language: 'nl' });
    const byGoogle = await open('app-both');
    await comeBack(byGoogle.google);
    const late = await submit(byGoogle.loginToken);
    expect(late.status).toBe(403);
    expect(await late.json()).toMatchObject({ error: 'access_denied', error_description: expect.stringMatching(/^Deze inlogpoging is niet meer geldig/) });

    const byForm = await open('app-both');
    await submit(byForm.loginToken);
    const lateGoogle = await comeBack(byForm.google);
    expect(await lateGoogle.json()).toMatchObject({ error_description: expect.stringMatching(/^Deze inlogpoging is niet meer geldig/) });
  });

  it('is Dutch on a Dutch application\'s page with one way too, without a look', async () => {
    config.realmLook = undefined;
    await store.applications.update('app', { language: 'nl' });
    const page = await open('app-password');
    expect(page.html).toContain('<h1>Inloggen</h1>');
    expect(page.html).toContain('Je logt in bij <strong>Client app-password</strong>.');
  });

  it.each([['English set', 'en'], ['none set', undefined]])('is English for an application with %s', async (_case, language) => {
    if (language) await store.applications.update('app', { language: 'en' });
    const page = await open('app-both');
    expect(page.html).toContain('<html lang="en">');
    expect(page.html).toContain('Sign-in is provided by <strong>Example Realm</strong> at <strong>');
    expect(await (await submit(page.loginToken, 'wrong')).text()).toContain('Invalid credentials');
  });
});

describe('the language: the admin API, the look preview and the seed', () => {
  const admin = (claims: Record<string, unknown>) => new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: 'test-kid', typ: 'JWT' })
    .setIssuer(CONFIG.auth.jwtIssuer).setAudience('admin').setIssuedAt().setExpirationTime('5m')
    .sign(createPrivateKey(privatePem));

  const call = async (method: string, path: string, body?: unknown, claims: Record<string, unknown> = { cid: 'machine-admin', scope: 'admin' }) =>
    fetch(`${base}/admin/v1${path}`, {
      method, headers: { authorization: `Bearer ${await admin(claims)}`, 'content-type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {})
    });

  it('is set and removed over the admin API, and previews the page in it', async () => {
    expect(await (await call('PUT', '/applications/app/language', { language: 'nl' })).json()).toEqual({ language: 'nl' });
    expect((await store.applications.get('app'))!.language).toBe('nl');
    const preview = await call('POST', '/applications/app/look/preview', { look: { heading: 'H' } }, { sub: 'user-op', roles: [CONFIG.admin.operatorRoles[0]], azp: 'console' });
    expect(await preview.text()).toContain('Voorbeeld: hier kan niemand inloggen');
    expect((await call('PUT', '/applications/app/language', { language: 'de' })).status).toBe(400);
    expect((await call('PUT', '/applications/app/language', {})).status).toBe(400);
    expect((await call('PUT', '/applications/none/language', { language: 'nl' })).status).toBe(404);
    expect((await call('PUT', '/applications/app/language', { language: null })).status).toBe(200);
    expect((await store.applications.get('app'))!.language).toBeUndefined();
    await createAdminService({ store }).createApplication({ id: 'dutch', name: 'Dutch', language: 'nl' });
    expect((await store.applications.get('dutch'))!.language).toBe('nl');
  });

  it('is read from the seed, kept by a run that does not mention it, and written by a dump', async () => {
    const seed = (language?: unknown) => parseSeedConfig({ applications: [{ id: 'seeded', name: 'Seeded', ...(language === undefined ? {} : { language }) }] });
    expect(() => seed('fr')).toThrow(/language must be one of en, nl/);
    const run = (language?: string) => runSeed({
      config: seed(language), store, operatorEmail: 'learner@example.test', record: { workspaceId: 'ws-identity-test', consequenceClass: 'c1' }
    });
    await run('nl');
    await run();
    expect((await store.applications.get('seeded'))!.language).toBe('nl');
    expect(buildSeed([{ _id: 'seeded', name: 'Seeded', language: 'nl' }], [], [], [], { includeUsers: false }).applications[0].language).toBe('nl');
  });
});

describe('AC-5: a client offering both needs an application that asks for the account id', () => {
  /** The service started as it is deployed, over this test's table: its output, and how it ended or that it listens. */
  function start(clients: string): Promise<{ code: number | null; output: string }> {
    const root = resolve(__dirname, '..');
    const child = spawn(process.execPath, ['--import', 'tsx', 'src/server.ts'], {
      cwd: root,
      env: {
        ...process.env, TABLE_NAME: store.tableName, DYNAMODB_ENDPOINT: LOCAL_ENDPOINT, AWS_REGION: 'local', PORT: '0',
        RECORD_SINK: 'off', LOG_PRETTY: 'false', LOG_LEVEL: 'info', GOOGLE_AND_PASSWORD_CLIENTS: clients
      }
    });
    let output = '';
    return new Promise((done) => {
      const read = (chunk: Buffer) => {
        output += chunk.toString();
        if (output.includes('identity-service is running')) child.kill('SIGKILL');
      };
      child.stdout.on('data', read);
      child.stderr.on('data', read);
      child.on('exit', (code) => done({ code, output }));
    });
  }

  it('does not start, and names the client', async () => {
    const { code, output } = await start('app-both,plain-web');
    expect(code).toBe(1);
    expect(output).not.toContain('identity-service is running');
    expect(output).toContain('plain-web (application plain)');
    expect(output).not.toContain('app-both (');
  }, 60_000);

  it('starts where every listed client\'s application asks for it', async () => {
    const { output } = await start('app-both');
    expect(output).toContain('identity-service is running');
  }, 60_000);

  it('passes over a listed client that is not registered, with a warning', async () => {
    const warn = vi.fn();
    await expect(assertBothWaysClients(store, ['not-yet'], { warn })).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledOnce();
  });

  it('refuses the changes that would stop the next start', async () => {
    const admin = createAdminService({ store });
    await expect(admin.setApplicationAccountSubject('app', false)).rejects.toMatchObject({ status: 409, code: 'offers_both_ways' });
    expect((await store.applications.get('app'))!.accountSubject).toBe(true);
    await expect(admin.createClient({ applicationId: 'plain', id: 'plain-both', name: 'x', grantTypes: ['authorization_code'] }))
      .rejects.toMatchObject({ status: 409, code: 'offers_both_ways' });
    expect(await store.clients.get('plain-both')).toBeNull();
  });
});

describe('AC-6: the page allows no script, loads nothing from elsewhere and finishes one sign-in once', () => {
  it('keeps the headers of every sign-in page and refers to no address it would load', async () => {
    const both = await open('app-both');
    const one = await open('app-password');
    const header = (res: Response, name: string) => res.headers.get(name);
    for (const name of ['content-security-policy', 'cache-control', 'x-frame-options', 'referrer-policy']) {
      expect(header(both.res, name)).toBe(header(one.res, name));
    }
    expect(header(both.res, 'content-security-policy')).toContain("default-src 'none'");
    expect(header(both.res, 'content-security-policy')).not.toContain('script-src');
    expect(both.html).not.toMatch(/<script|<link|<iframe|<img|\ssrc=|url\(|@import|\son[a-z]+=/i);
  });

  it('cannot be finished with the password after Google finished it', async () => {
    const page = await open('app-both');
    expect((await comeBack(page.google)).status).toBe(302);
    expect((await submit(page.loginToken)).status).toBe(403);
    expect((await comeBack(page.google)).status).toBe(403);
  });

  it('cannot be finished with Google after the password finished it', async () => {
    const page = await open('app-both');
    expect((await submit(page.loginToken)).status).toBe(302);
    expect((await comeBack(page.google)).status).toBe(403);
    expect((await submit(page.loginToken)).status).toBe(403);
  });

  it('gives one code when the two arrive at once', async () => {
    const page = await open('app-both');
    const results = await Promise.all([submit(page.loginToken), comeBack(page.google)]);
    const codes = results.filter((r) => r.status === 302 && new URL(r.headers.get('location')!).searchParams.has('code'));
    expect(codes).toHaveLength(1);
  });
});
