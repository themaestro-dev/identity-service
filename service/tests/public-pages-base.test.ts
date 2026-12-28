/**
 * The public base of the interactive pages (`PUBLIC_PAGES_BASE_URL`; maestro ADR-0086 §7.3 — US-0387): a
 * tenant serves the sign-in page on a domain of its own, and the issuer does not move.
 *
 * The real server (`src/server.ts`) is started as a child process on a table of the test's own, as in
 * well-known-served.test.ts, and asked over HTTP with the `Host` header a request on either domain carries.
 * That takes in what a unit would miss: the environment read at boot, the CORS allow-list and the routes.
 * The names are fictional.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import { request, type IncomingHttpHeaders } from 'node:http';
import { createServer } from 'node:net';
import { createHash, randomBytes } from 'node:crypto';
import { decodeJwt } from 'jose';
import { createDocumentClient, createDynamoClient } from '../src/db/client.js';
import { createStore } from '../src/db/store.js';
import { deleteTable, ensureTable } from '../src/db/table.js';
import { CONFIG, parsePublicPagesBase } from '../src/config.js';
import { ADMIN_SCOPES } from '../src/core/admin-auth.js';
import { hashSecret } from '../src/utils/hash.js';
import { fixtures } from './helpers/fixtures.js';
import { LOCAL_ENDPOINT } from './helpers/store.js';

const ISSUER = 'https://id.example.test';
const PAGES = 'https://console.example';
const PAGES_HOST = 'console.example';
const REDIRECT = 'https://assistant.example.test/api/mcp/auth_callback';
const PASSWORD = 'correct-horse-battery-staple';
const VERIFIER = 'a-verifier-of-sufficient-length-for-pkce-0123456789';
const GOOGLE_AUTHORIZE = 'https://google.example.test/o/oauth2/v2/auth';
const GOOGLE_REDIRECT = `${ISSUER}/oauth2/callback`;

const freePort = () => new Promise<number>((resolve, reject) => {
  const probe = createServer();
  probe.once('error', reject);
  probe.listen(0, '127.0.0.1', () => {
    const { port } = probe.address() as { port: number };
    probe.close(() => resolve(port));
  });
});

interface Answer { status: number; headers: IncomingHttpHeaders; body: string }

/** `fetch` will not set `Host`; the domain a request arrives on is what these tests are about. */
function send(port: number, host: string, path: string, options: { form?: Record<string, string>; headers?: Record<string, string> } = {}): Promise<Answer> {
  const body = options.form ? new URLSearchParams(options.form).toString() : undefined;
  return new Promise((resolve, reject) => {
    const req = request({
      host: '127.0.0.1',
      port,
      path,
      method: body === undefined ? 'GET' : 'POST',
      headers: {
        host,
        ...(body === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded', 'content-length': String(Buffer.byteLength(body)) }),
        ...options.headers
      }
    }, (res) => {
      let text = '';
      res.on('data', (d) => (text += d));
      res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, body: text }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

const dynamo = createDynamoClient({ endpoint: LOCAL_ENDPOINT, region: 'local' });
const stops: Array<() => Promise<void>> = [];

async function start(env: Record<string, string>) {
  const tableName = `identity-test-${randomBytes(6).toString('hex')}`;
  await ensureTable(dynamo, tableName);
  const port = await freePort();
  let output = '';
  const child: ChildProcess = spawn(process.execPath, ['--import', 'tsx', 'src/server.ts'], {
    cwd: new URL('..', import.meta.url).pathname,
    env: {
      ...process.env,
      // As a deployment runs: no development origins are allowed beside the service's own.
      NODE_ENV: 'production',
      LOG_PRETTY: 'false',
      PORT: String(port),
      TABLE_NAME: tableName,
      DYNAMODB_ENDPOINT: LOCAL_ENDPOINT,
      AWS_REGION: 'local',
      AWS_ACCESS_KEY_ID: 'local',
      AWS_SECRET_ACCESS_KEY: 'local',
      AUTH_JWT_ISSUER: ISSUER,
      OAUTH_KEY_PASSPHRASE: 'test-passphrase',
      RECORD_SINK: 'off',
      // A consumer's origin only, so the allow-list is not the permissive empty one.
      CORS_ORIGINS: 'https://app.example.test',
      ...env
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  child.stdout?.on('data', (d) => (output += d));
  child.stderr?.on('data', (d) => (output += d));
  const exited = new Promise<number | null>((resolve) => child.once('exit', (code) => resolve(code)));
  stops.push(async () => {
    if (child.exitCode === null) {
      child.kill('SIGTERM');
      await exited;
    }
    await deleteTable(dynamo, tableName);
  });

  const deadline = Date.now() + 45_000;
  const listening = async () => {
    for (;;) {
      if (child.exitCode !== null) throw new Error(`the server exited (${child.exitCode}) before it answered:\n${output}`);
      try {
        if ((await fetch(`http://127.0.0.1:${port}/health`)).ok) return;
      } catch { /* not listening yet */ }
      if (Date.now() > deadline) throw new Error(`the server did not answer in 45s:\n${output}`);
      await new Promise((r) => setTimeout(r, 250));
    }
  };
  return { port, tableName, listening, exited, output: () => output };
}

afterAll(async () => { await Promise.all(stops.map((stop) => stop())); });

/** Both documents as they were before the setting existed, whole. */
const openid = (authorize: string) => ({
  issuer: ISSUER,
  authorization_endpoint: authorize,
  token_endpoint: `${ISSUER}/oauth2/token`,
  revocation_endpoint: `${ISSUER}/oauth2/revoke`,
  jwks_uri: `${ISSUER}/.well-known/jwks.json`,
  response_types_supported: ['code'],
  grant_types_supported: ['authorization_code', 'refresh_token', 'password', 'client_credentials'],
  token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
  code_challenge_methods_supported: ['S256'],
  subject_types_supported: ['public'],
  id_token_signing_alg_values_supported: ['RS256']
});

const authorizationServer = (authorize: string) => ({
  issuer: ISSUER,
  authorization_endpoint: authorize,
  token_endpoint: `${ISSUER}/oauth2/token`,
  revocation_endpoint: `${ISSUER}/oauth2/revoke`,
  revocation_endpoint_auth_methods_supported: ['none'],
  jwks_uri: `${ISSUER}/.well-known/jwks.json`,
  grant_types_supported: ['client_credentials', 'authorization_code', 'refresh_token'],
  token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
  response_types_supported: ['code'],
  code_challenge_methods_supported: ['S256'],
  scopes_supported: [CONFIG.admin.requiredScope, ...Object.values(ADMIN_SCOPES)],
  resource_indicators_supported: true
});

const documents = async (port: number, host: string) => ({
  openid: JSON.parse((await send(port, host, '/.well-known/openid-configuration')).body),
  authorizationServer: JSON.parse((await send(port, host, '/.well-known/oauth-authorization-server')).body)
});

describe('with the public base set', () => {
  let port: number;

  beforeAll(async () => {
    const server = await start({
      PUBLIC_PAGES_BASE_URL: PAGES,
      GOOGLE_CLIENT_ID: 'google-client',
      GOOGLE_CLIENT_SECRET: 'google-secret',
      GOOGLE_REDIRECT_URI: GOOGLE_REDIRECT,
      GOOGLE_AUTHORIZATION_ENDPOINT: GOOGLE_AUTHORIZE,
      GOOGLE_FEDERATED_CLIENTS: 'federated'
    });
    port = server.port;

    const store = createStore(
      { tableName: server.tableName, endpoint: LOCAL_ENDPOINT, region: 'local', workspaceId: 'ws-identity-test' },
      { client: dynamo, doc: createDocumentClient(dynamo) }
    );
    await fixtures.application(store, { _id: 'app-ops', name: 'Ops', audience: 'ops-default' });
    for (const id of ['local', 'federated']) {
      await fixtures.client(store, {
        _id: id, name: id, applicationId: 'app-ops', grantTypes: ['authorization_code'], redirectUris: [REDIRECT], isConfidential: false
      });
    }
    await fixtures.user(store, {
      _id: 'user-1', email: 'person@example.test', emailVerified: true, passwordHash: hashSecret(PASSWORD)
    });
    await fixtures.assignment(store, { applicationId: 'app-ops', userId: 'user-1' });
    await server.listening();
  }, 60_000);

  const authorizePath = (clientId: string) => `/oauth2/authorize?${new URLSearchParams({
    client_id: clientId,
    redirect_uri: REDIRECT,
    code_challenge: createHash('sha256').update(VERIFIER).digest('base64url'),
    code_challenge_method: 'S256',
    state: 'state-1'
  })}`;

  /** The page on the public base's host, and the one-use handle its form carries. */
  const signInPage = async () => {
    const page = await send(port, PAGES_HOST, authorizePath('local'));
    expect(page.status).toBe(200);
    return { page, loginToken: /name="login_token" value="([^"]+)"/.exec(page.body)![1] };
  };

  const submit = (loginToken: string, headers: Record<string, string>) =>
    send(port, PAGES_HOST, '/oauth2/authorize/login', { form: { login_token: loginToken, email: 'person@example.test', password: PASSWORD }, headers });

  const expectCode = (answer: Answer) => {
    expect(answer.status).toBe(302);
    const location = new URL(answer.headers.location!);
    expect(`${location.origin}${location.pathname}`).toBe(REDIRECT);
    expect(location.searchParams.get('state')).toBe('state-1');
    expect(location.searchParams.get('code')).toBeTruthy();
    return location.searchParams.get('code')!;
  };

  it('AC-1 · both documents advertise the authorize endpoint on the base, and everything else on the issuer', async () => {
    for (const host of ['id.example.test', PAGES_HOST]) {
      expect(await documents(port, host)).toEqual({
        openid: openid(`${PAGES}/oauth2/authorize`),
        authorizationServer: authorizationServer(`${PAGES}/oauth2/authorize`)
      });
    }
  });

  it('AC-4 · a person signs in through the form on that host, and the code is exchanged at the issuer', async () => {
    const { page, loginToken } = await signInPage();
    // A relative address, so the form posts to whichever host served it.
    expect(page.body).toContain('action="/oauth2/authorize/login"');
    expect(page.headers['content-security-policy']).toContain("form-action 'self' https://assistant.example.test;");

    // What a browser sends: the page's `Referrer-Policy: no-referrer` makes the `Origin` opaque.
    const code = expectCode(await submit(loginToken, { origin: 'null', 'sec-fetch-site': 'same-origin' }));

    const token = await send(port, 'id.example.test', '/oauth2/token', {
      form: { grant_type: 'authorization_code', code, code_verifier: VERIFIER, client_id: 'local', redirect_uri: REDIRECT }
    });
    expect(token.status).toBe(200);
    expect(decodeJwt(JSON.parse(token.body).access_token).iss).toBe(ISSUER);
  });

  // A browser that sends no `Sec-Fetch-Site` meets the allow-list, which holds the service's own origins
  // though `CORS_ORIGINS` does not name the public base.
  it('AC-4 · accepts the form where the browser names the public base as its Origin, and no other', async () => {
    const { loginToken } = await signInPage();
    const foreign = await submit(loginToken, { origin: 'https://elsewhere.example.test' });
    expect(foreign.status).toBe(403);
    expectCode(await submit(loginToken, { origin: PAGES }));
  });

  it('AC-5 · a federated client\'s request on that host goes to Google with the callback unchanged', async () => {
    const answer = await send(port, PAGES_HOST, authorizePath('federated'));
    expect(answer.status).toBe(302);
    const location = new URL(answer.headers.location!);
    expect(`${location.origin}${location.pathname}`).toBe(GOOGLE_AUTHORIZE);
    expect(location.searchParams.get('redirect_uri')).toBe(GOOGLE_REDIRECT);
  });
});

describe('AC-2 · with the setting unset', () => {
  // Empty is how compose forwards a variable nobody set.
  for (const [name, env] of [['absent', {}], ['empty', { PUBLIC_PAGES_BASE_URL: '' }]] as const) {
    it(`both documents are what they were, whole (${name})`, async () => {
      const server = await start(env);
      await server.listening();
      expect(await documents(server.port, 'id.example.test')).toEqual({
        openid: openid(`${ISSUER}/oauth2/authorize`),
        authorizationServer: authorizationServer(`${ISSUER}/oauth2/authorize`)
      });
    }, 60_000);
  }
});

describe('AC-3 · the setting is an origin in canonical form, or the service does not start', () => {
  const refused: Record<string, string> = {
    'http on another host than localhost': 'http://console.example',
    'http on a loopback address': 'http://127.0.0.1:3000',
    'another scheme': 'ftp://console.example',
    'no scheme': 'console.example',
    'an upper-case scheme': 'HTTPS://console.example',
    'an upper-case host': 'https://Console.example',
    'a default port': 'https://console.example:443',
    'a trailing slash': 'https://console.example/',
    'a path': 'https://console.example/identity',
    'a query': 'https://console.example?x=1',
    'an empty query': 'https://console.example?',
    'a fragment': 'https://console.example#x',
    'credentials': 'https://someone:something@console.example',
    'a space around it': ' https://console.example',
    'two origins': 'https://console.example,https://other.example',
    'nothing but a space': ' '
  };

  for (const [name, value] of Object.entries(refused)) {
    it(`refuses ${name}, naming the setting and not the value`, () => {
      expect(() => parsePublicPagesBase(value)).toThrow(/^PUBLIC_PAGES_BASE_URL must be an origin/);
      expect(() => parsePublicPagesBase(value)).not.toThrow(/something/);
    });
  }

  it('takes https, a port that is not the default, and http for localhost', () => {
    for (const value of ['https://console.example', 'https://console.example:8443', 'http://localhost', 'http://localhost:3000']) {
      expect(parsePublicPagesBase(value)).toBe(value);
    }
    expect(parsePublicPagesBase(undefined)).toBeUndefined();
    expect(parsePublicPagesBase('')).toBeUndefined();
  });

  it('stops the boot of the real server', async () => {
    const server = await start({ PUBLIC_PAGES_BASE_URL: 'https://console.example/' });
    expect(await server.exited).not.toBe(0);
    expect(server.output()).toContain('PUBLIC_PAGES_BASE_URL must be an origin in canonical form');
    expect(server.output()).not.toContain('identity-service is running');
  }, 60_000);
});
