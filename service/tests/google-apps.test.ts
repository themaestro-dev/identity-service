/**
 * US-0596: a deployment may have a second Google app, for the clients named for it. The real OAuth server and
 * the real Google adapter, against a stand-in Google over HTTP that knows two apps and refuses a code or a
 * secret of the other. The names and addresses are made up.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { createHash, generateKeyPairSync, createPublicKey, createPrivateKey } from 'crypto';
import { spawn } from 'child_process';
import { resolve } from 'path';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';
import { SignJWT, decodeJwt } from 'jose';

const pem = () => generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const own = pem();
const googles = pem();
const jwkOf = (publicKey: string, kid: string) => ({ ...createPublicKey(publicKey).export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' });

vi.mock('../src/utils/key-store.js', () => ({
  getActiveKeyPair: vi.fn(async () => ({ kid: 'own', privateKeyPem: own.privateKey, publicKeyPem: own.publicKey })),
  listPublicKeys: vi.fn(async () => [jwkOf(own.publicKey, 'own')])
}));

import { CONFIG } from '../src/config.js';
import { createOAuthServer } from '../src/oauth/server.js';
import { assertSecondGoogleApp, googleAppOf, warnUnknownSecondAppClients } from '../src/oauth/google-apps.js';
import { fixtures } from './helpers/fixtures.js';
import { testStore, LOCAL_ENDPOINT, type TestStore } from './helpers/store.js';

const VERIFIER = 'test-code-verifier-0123456789-abcdefghijklmnop';
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const REDIRECT = 'https://app.example.test/callback';
const FIRST = { clientId: 'first-app', clientSecret: 'first-secret' };
const SECOND = { clientId: 'second-app', clientSecret: 'second-secret', clients: ['app-web', 'app-assistant'] };
const SECRETS: Record<string, string> = { [FIRST.clientId]: FIRST.clientSecret, [SECOND.clientId]: SECOND.clientSecret };
const config = CONFIG as any;

let google: Server;
let base: string;
/** What the stand-in Google was asked to exchange, and the app its next id token names when not the asking one. */
let exchanges: { client: string; ok: boolean }[] = [];
let tokenFor: string | undefined;
const codes = new Map<string, { client: string; nonce: string }>();

let db: TestStore;
let saved: any;
let oauth: ReturnType<typeof createOAuthServer>;

beforeAll(async () => {
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.get('/certs', (_req, res) => { res.json({ keys: [jwkOf(googles.publicKey, 'google')] }); });
  app.post('/token', async (req, res) => {
    const { code, client_id: client, client_secret: secret } = req.body;
    const issued = codes.get(code);
    const ok = issued?.client === client && SECRETS[client] === secret;
    exchanges.push({ client, ok });
    if (!ok) { res.status(400).json({ error: 'invalid_grant' }); return; }
    const idToken = await new SignJWT({ email: 'learner@example.test', email_verified: true, nonce: issued!.nonce })
      .setProtectedHeader({ alg: 'RS256', kid: 'google' }).setIssuer('https://google.test').setSubject('google-1')
      .setAudience(tokenFor ?? client).setIssuedAt().setExpirationTime('5m').sign(createPrivateKey(googles.privateKey));
    res.json({ id_token: idToken });
  });
  await new Promise<void>((done) => { google = app.listen(0, '127.0.0.1', () => done()); });
  base = `http://127.0.0.1:${(google.address() as AddressInfo).port}`;
});
afterAll(() => { google.close(); });

beforeEach(async () => {
  exchanges = [];
  tokenFor = undefined;
  codes.clear();
  saved = { ...CONFIG.google };
  Object.assign(config.google, {
    ...FIRST, second: SECOND, redirectUri: 'https://id.example.test/oauth2/callback', issuer: 'https://google.test',
    authorizationEndpoint: `${base}/auth`, tokenEndpoint: `${base}/token`, jwksUri: `${base}/certs`,
    federatedClients: ['other-web', 'app-web', 'app-assistant'], offerBothClients: []
  });
  db = await testStore();
  for (const id of ['app', 'other']) {
    await fixtures.application(db.store, { _id: id, name: `The ${id}`, audience: `${id}-ws`, ...(id === 'app' ? { accountSubject: true } : {}) });
  }
  for (const [id, applicationId] of [['app-web', 'app'], ['app-assistant', 'app'], ['other-web', 'other']]) {
    await fixtures.client(db.store, { _id: id, name: id, applicationId, grantTypes: ['authorization_code'], redirectUris: [REDIRECT] });
  }
  await fixtures.user(db.store, { _id: 'account-1', email: 'learner@example.test', emailVerified: true });
  for (const applicationId of ['app', 'other']) await fixtures.assignment(db.store, { userId: 'account-1', applicationId });
  oauth = createOAuthServer({ store: db.store, logger: { info: () => {}, warn: () => {}, error: () => {} } as any });
});
afterEach(async () => {
  Object.assign(config.google, saved);
  await db.drop();
});

/** Google's address for one client's sign-in. */
async function toGoogle(clientId: string): Promise<URL> {
  const started = await oauth.startAuthorization({ clientId, redirectUri: REDIRECT, codeChallenge: CHALLENGE, codeChallengeMethod: 'S256' });
  if (started.mode !== 'redirect') throw new Error('expected the Google leg');
  return new URL(started.redirectTo);
}

/** Google sending the browser back, with a code of the app it was sent to (or of `client`). */
async function back(at: URL, client = at.searchParams.get('client_id')!): Promise<URL> {
  const code = `code-${codes.size}`;
  codes.set(code, { client, nonce: at.searchParams.get('nonce')! });
  return new URL((await oauth.handleGoogleCallback({ code, state: at.searchParams.get('state')! })).redirectTo);
}

async function subjectAt(clientId: string): Promise<string | undefined> {
  const code = (await back(await toGoogle(clientId))).searchParams.get('code')!;
  const tokens = await oauth.issueAuthorizationCodeToken({ clientId, code, redirectUri: REDIRECT, codeVerifier: VERIFIER });
  return decodeJwt(tokens.accessToken).sub;
}

describe('the Google app of a client', () => {
  it.each(['app-web', 'app-assistant'])('AC-1: %s goes to the second app, which its code is exchanged and verified with', async (clientId) => {
    const at = await toGoogle(clientId);
    expect(at.searchParams.get('client_id')).toBe('second-app');
    expect((await back(at)).searchParams.get('code')).toBeTruthy();
    expect(exchanges).toEqual([{ client: 'second-app', ok: true }]);
  });

  it('AC-1: on the page with both ways, the Google button goes to the second app', async () => {
    Object.assign(config.google, { federatedClients: ['other-web'], offerBothClients: ['app-web'] });
    const started = await oauth.startAuthorization({ clientId: 'app-web', redirectUri: REDIRECT, codeChallenge: CHALLENGE, codeChallengeMethod: 'S256' });
    if (started.mode !== 'login') throw new Error('expected the page');
    const at = new URL(started.googleUrl!);
    expect(at.searchParams.get('client_id')).toBe('second-app');
    expect((await back(at)).searchParams.get('code')).toBeTruthy();
  });

  it('names a client that is not registered, and only that one', async () => {
    const warn = vi.fn();
    await warnUnknownSecondAppClients(db.store, ['app-web', 'app-wbe'], { warn } as any);
    expect(warn.mock.calls.map(([fields]) => fields)).toEqual([{ clientId: 'app-wbe' }]);
  });

  it('AC-2: another client goes to the first app, also after the second was used', async () => {
    await back(await toGoogle('app-web'));
    const at = await toGoogle('other-web');
    expect(at.searchParams.get('client_id')).toBe('first-app');
    expect((await back(at)).searchParams.get('code')).toBeTruthy();
    expect(exchanges.at(-1)).toEqual({ client: 'first-app', ok: true });
  });

  it.each([['app-web', 'first-app'], ['other-web', 'second-app']])('AC-3: at %s, an id token of %s is refused', async (clientId, other) => {
    tokenFor = other;
    const returned = await back(await toGoogle(clientId));
    expect(returned.searchParams.get('error')).toBe('access_denied');
    expect(returned.searchParams.has('code')).toBe(false);
  });

  it('AC-3: a code of the other app is refused', async () => {
    const returned = await back(await toGoogle('app-web'), 'first-app');
    expect(returned.searchParams.get('error')).toBe('access_denied');
    expect(exchanges).toEqual([{ client: 'second-app', ok: false }]);
  });

  it('AC-4: a person who signed in through the first app keeps their account and subject at the second', async () => {
    config.google.second = { clientId: '', clientSecret: '', clients: [] };
    const before = await subjectAt('app-web');
    config.google.second = SECOND;
    expect(await subjectAt('app-web')).toBe(before);
    expect(before).toBe('account-1');
    expect(exchanges.map((e) => e.client)).toEqual(['first-app', 'second-app']);
  });

  it('AC-5: with no second app every client uses the first', () => {
    const none = { ...config.google, second: { clientId: '', clientSecret: '', clients: [] } };
    expect(googleAppOf('app-web', none)?.clientId).toBe('first-app');
    expect(() => assertSecondGoogleApp(none)).not.toThrow();
  });
});

describe('AC-5: half of a second app', () => {
  it.each([
    [{ clientId: '' }, 'GOOGLE_SECOND_CLIENT_ID'],
    [{ clientSecret: '' }, 'GOOGLE_SECOND_CLIENT_SECRET'],
    [{ clients: [] }, 'GOOGLE_SECOND_APP_CLIENTS']
  ])('without %j is refused, naming what is missing and no value', (gone, missing) => {
    const refuse = () => assertSecondGoogleApp({ ...config.google, second: { ...SECOND, ...gone } });
    expect(refuse).toThrow(`configured without ${missing}. Set all of it`);
    expect(refuse).not.toThrow(/second-secret/);
  });

  it('the service does not start', async () => {
    const child = spawn(process.execPath, ['--import', 'tsx', 'src/server.ts'], {
      cwd: resolve(__dirname, '..'),
      env: {
        ...process.env, TABLE_NAME: db.store.tableName, DYNAMODB_ENDPOINT: LOCAL_ENDPOINT, AWS_REGION: 'local', PORT: '0', RECORD_SINK: 'off',
        LOG_PRETTY: 'false', GOOGLE_REDIRECT_URI: 'https://id.example.test/oauth2/callback', GOOGLE_SECOND_CLIENT_ID: 'second-app', GOOGLE_SECOND_APP_CLIENTS: 'app-web'
      }
    });
    let output = '';
    const code = await new Promise((done) => {
      const read = (chunk: Buffer) => { output += chunk; if (output.includes('identity-service is running')) child.kill('SIGKILL'); };
      child.stdout.on('data', read);
      child.stderr.on('data', read);
      child.on('exit', done);
    });
    expect(code).toBe(1);
    expect(output).toContain('without GOOGLE_SECOND_CLIENT_SECRET');
  }, 60_000);
});
