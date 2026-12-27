/**
 * US-0423 (maestro ADR-0088 §2): an operator's authority is honoured only from a token issued to a client
 * the deployment names in `ADMIN_OPERATOR_CLIENTS`, on the HTTP admin plane and on both MCP transports.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { generateKeyPairSync, createPublicKey, createPrivateKey, randomBytes } from 'crypto';
import { spawn } from 'node:child_process';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';
import { SignJWT } from 'jose';

// Tokens are verified against the service's own JWKS: mock the key store with a known test key.
const { privateKey: testPrivateKeyPem, publicKey: testPublicKeyPem } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const testJwk = createPublicKey(testPublicKeyPem).export({ format: 'jwk' }) as Record<string, string>;

vi.mock('../src/utils/key-store.js', () => ({
  listPublicKeys: vi.fn(async () => [{ kid: 'test-kid', kty: 'RSA', alg: 'RS256', use: 'sig', n: testJwk.n, e: testJwk.e }]),
  rotateSigningKey: vi.fn(async () => ({ kid: 'rotated-kid', privateKeyPem: '', publicKeyPem: '' }))
}));

// The process's store (the routes', the tools' and the admin layer's) is the test's own table.
const holder = vi.hoisted(() => ({ store: undefined as any }));
vi.mock('../src/db/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/db/index.js')>();
  const store = new Proxy({}, { get: (_target, key) => holder.store[key] });
  return { ...actual, getStore: () => store };
});

import { CONFIG } from '../src/config.js';
import { warnIfAnyClientMayOperate } from '../src/core/admin-auth.js';
import { createMcpRouter } from '../src/mcp/http-transport.js';
import adminRoutes from '../src/routes/admin-routes.js';
import { createDynamoClient } from '../src/db/client.js';
import { deleteTable, ensureTable } from '../src/db/table.js';
import { fixtures } from './helpers/fixtures.js';
import { LOCAL_ENDPOINT, testStore, type TestStore } from './helpers/store.js';

const CONSOLE = 'ops-console';
const SECOND_CONSOLE = 'second-console';
/** What AC-2 names: another product's web app, a connector client, a Claude Code client. */
const OTHER_CLIENTS = ['product-web', 'connector-a', 'claude-code'];

const sign = (claims: Record<string, unknown>, audience = CONFIG.mcp.resourceUrl) =>
  new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: 'test-kid', typ: 'JWT' })
    .setIssuer(CONFIG.auth.jwtIssuer).setAudience(audience).setIssuedAt().setExpirationTime('5m')
    .sign(createPrivateKey(testPrivateKeyPem));

/** A person who holds an operator role, their token issued to `azp` (left out when undefined). */
const operator = (azp?: unknown) =>
  sign({ sub: 'user-op', email: 'operator@example.test', roles: [CONFIG.admin.operatorRoles[0]], ...(azp === undefined ? {} : { azp }) });

const name = (...clients: string[]) => { CONFIG.admin.operatorClients.push(...clients); };

let db: TestStore;
let server: Server;
let base: string;

beforeAll(async () => {
  const app = express();
  app.use(express.json());
  app.use('/admin/v1', adminRoutes);
  app.use('/mcp', createMcpRouter());
  await new Promise<void>((resolve) => { server = app.listen(0, '127.0.0.1', () => resolve()); });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

beforeEach(async () => {
  db = await testStore();
  holder.store = db.store;
  await fixtures.user(db.store, { _id: 'user-op', email: 'operator@example.test', status: 'active' });
});
afterEach(async () => {
  CONFIG.admin.operatorClients.length = 0;
  await db.drop();
});

const createApplication = (token: string, id: string) =>
  fetch(`${base}/admin/v1/applications`, {
    method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify({ id, name: id })
  });

const mcpCreateApplication = (token: string, id: string) =>
  fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'create_application', arguments: { id, name: id } } })
  });

const audit = () => db.store.audit.latest(50);
const refusals = async () => (await audit()).filter((e) => e.action === 'operator.refused');

/** The audit entry of a performed act is written after the answer: wait for it. */
const auditOf = (action: string) => vi.waitFor(async () => {
  const entry = (await audit()).find((e) => e.action === action);
  expect(entry).toBeDefined();
  return entry!;
});

describe('US-0423 AC-1: an operator token of a named client is accepted, and the audit names the person', () => {
  it('on /admin/v1, from each client named', async () => {
    name(CONSOLE, SECOND_CONSOLE);
    expect((await createApplication(await operator(CONSOLE), 'one')).status).toBe(201);
    expect((await createApplication(await operator(SECOND_CONSOLE), 'two')).status).toBe(201);
    expect(await auditOf('application.create')).toMatchObject({ principalSubject: 'user-op', status: 201 });
    expect(await refusals()).toEqual([]);
  });

  it('on the admin MCP server', async () => {
    name(CONSOLE);
    const res = await mcpCreateApplication(await operator(CONSOLE), 'one');
    expect(res.status).toBe(200);
    expect((await res.json()).result.isError).toBeUndefined();
    expect(await auditOf('mcp:create_application')).toMatchObject({ principalSubject: 'user-op', status: 200 });
    expect(await refusals()).toEqual([]);
  });
});

describe('US-0423 AC-2: an operator token of another client is refused 403, and the refusal audited', () => {
  it.each(OTHER_CLIENTS)('on /admin/v1: %s', async (client) => {
    name(CONSOLE);
    const res = await createApplication(await operator(client), 'one');
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ error: 'forbidden', error_description: expect.stringMatching(/ADMIN_OPERATOR_CLIENTS.*azp/) });
    expect(await db.store.applications.get('one')).toBeFalsy();
    // Written before the answer, so it is there to read at once.
    expect(await refusals()).toEqual([expect.objectContaining({
      principalSubject: 'user-op', method: 'POST', path: '/admin/v1/applications', status: 403,
      meta: { reason: 'client_not_named', client }
    })]);
  });

  it('on a read too, and for a token that names no client or names it as anything but that one string', async () => {
    name(CONSOLE);
    for (const azp of [undefined, '', [CONSOLE], 'Ops-Console', `${CONSOLE} `]) {
      const res = await fetch(`${base}/admin/v1/applications`, { headers: { authorization: `Bearer ${await operator(azp)}` } });
      expect(res.status, JSON.stringify(azp)).toBe(403);
    }
    expect(await refusals()).toHaveLength(5);
  });

  it.each(OTHER_CLIENTS)('on the admin MCP server over HTTP: %s', async (client) => {
    name(CONSOLE);
    const res = await mcpCreateApplication(await operator(client), 'one');
    expect(res.status).toBe(403);
    expect(res.headers.get('www-authenticate')).toContain('ADMIN_OPERATOR_CLIENTS');
    expect((await res.json()).error_description).toMatch(/ADMIN_OPERATOR_CLIENTS/);
    expect(await db.store.applications.get('one')).toBeFalsy();
    expect(await refusals()).toEqual([expect.objectContaining({
      principalSubject: 'user-op', method: 'POST', path: '/mcp', status: 403, meta: { reason: 'client_not_named', client }
    })]);
  });

  it('on the admin MCP server over stdio, which does not start', async () => {
    name(CONSOLE);
    process.env.IDENTITY_SERVICE_ADMIN_TOKEN = await operator('claude-code');
    const exit = vi.spyOn(process, 'exit').mockImplementation((() => undefined) as never);
    try {
      await import('../src/mcp/server.js');
      await vi.waitFor(() => expect(exit).toHaveBeenCalledWith(1));
    } finally {
      exit.mockRestore();
      delete process.env.IDENTITY_SERVICE_ADMIN_TOKEN;
    }
    expect(await refusals()).toEqual([expect.objectContaining({ principalSubject: 'user-op', method: 'MCP', path: 'stdio' })]);
  });

  it('stays refused when the audit entry cannot be written', async () => {
    name(CONSOLE);
    holder.store = { ...db.store, audit: { ...db.store.audit, create: async () => { throw new Error('the table is away'); } } };
    const res = await createApplication(await operator('product-web'), 'one');
    expect(res.status).toBe(403);
    holder.store = db.store;
    expect(await db.store.applications.get('one')).toBeFalsy();
  });

  it('a person with no operator role is refused as before, and leaves no refusal entry', async () => {
    name(CONSOLE);
    for (const azp of [CONSOLE, 'product-web']) {
      const res = await createApplication(await sign({ sub: 'user-1', roles: ['member'], azp }), 'one');
      expect(res.status).toBe(403);
      expect((await res.json()).error_description).toMatch(/neither a machine/);
    }
    expect(await refusals()).toEqual([]);
  });
});

describe('US-0423 AC-3: unset, any client is accepted as before, and the start says so once', () => {
  it('accepts an operator token of any client, or naming none, on both planes', async () => {
    expect(CONFIG.admin.operatorClients).toEqual([]);
    expect((await createApplication(await operator('product-web'), 'one')).status).toBe(201);
    expect((await createApplication(await operator(), 'two')).status).toBe(201);
    expect((await mcpCreateApplication(await operator('claude-code'), 'three')).status).toBe(200);
    expect(await db.store.applications.get('three')).toBeTruthy();
    expect(await refusals()).toEqual([]);
  });

  it('warns only when no client is named and there is an operator role to accept', () => {
    const warn = vi.fn();
    expect(warnIfAnyClientMayOperate({ warn }, [], ['platform_admin'])).toBe(true);
    expect(warn).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/ADMIN_OPERATOR_CLIENTS is not set; operator tokens are accepted from any client/));
    expect(warnIfAnyClientMayOperate({ warn }, [CONSOLE], ['platform_admin'])).toBe(false);
    expect(warnIfAnyClientMayOperate({ warn }, [], [])).toBe(false);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  /** The real server, started on a table of its own and stopped once it listens: what it logged. */
  async function startLog(operatorClients: string): Promise<string> {
    const tableName = `identity-test-${randomBytes(6).toString('hex')}`;
    const client = createDynamoClient({ endpoint: LOCAL_ENDPOINT, region: 'local' });
    await ensureTable(client, tableName);
    const child = spawn(process.execPath, ['--import', 'tsx', 'src/server.ts'], {
      cwd: new URL('..', import.meta.url).pathname,
      env: {
        ...process.env,
        PORT: '0',
        TABLE_NAME: tableName,
        DYNAMODB_ENDPOINT: LOCAL_ENDPOINT,
        AWS_REGION: 'local',
        AWS_ACCESS_KEY_ID: 'local',
        AWS_SECRET_ACCESS_KEY: 'local',
        RECORD_SINK: 'off',
        LOG_LEVEL: 'info',
        LOG_DESTINATION: 'stdout',
        ADMIN_OPERATOR_CLIENTS: operatorClients
      },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let output = '';
    child.stdout.on('data', (d) => (output += d));
    child.stderr.on('data', (d) => (output += d));
    try {
      await vi.waitFor(() => expect(output).toContain('identity-service is running'), { timeout: 30_000, interval: 100 });
      return output;
    } finally {
      const exited = new Promise<void>((resolve) => child.once('exit', () => resolve()));
      if (child.exitCode === null) { child.kill(); await exited; }
      await deleteTable(client, tableName);
    }
  }

  it('the service logs it once at start when unset, and not when set', async () => {
    const said = /operator tokens are accepted from any client/g;
    expect((await startLog('')).match(said)).toHaveLength(1);
    expect((await startLog(CONSOLE)).match(said)).toBeNull();
  }, 90_000);

  it('reads the setting as a comma-separated list of client ids', async () => {
    process.env.ADMIN_OPERATOR_CLIENTS = ' ops-console , second-console,, ';
    try {
      vi.resetModules();
      const fresh = await import('../src/config.js');
      expect(fresh.CONFIG.admin.operatorClients).toEqual([CONSOLE, SECOND_CONSOLE]);
    } finally {
      delete process.env.ADMIN_OPERATOR_CLIENTS;
    }
  });
});

describe('US-0423 AC-4: a machine token is read as before', () => {
  const machine = (claims: Record<string, unknown>) => sign({ cid: 'ci-1', sub: 'ci-1', scope: CONFIG.admin.requiredScope, ...claims });

  it('with the setting set, is accepted on both planes with no azp, another client\'s, or an operator role', async () => {
    name(CONSOLE);
    await fixtures.client(db.store, { _id: 'ci-1', name: 'ci', applicationId: 'app-ops', grantTypes: ['client_credentials'], scopes: ['admin'] });
    for (const [i, claims] of [{}, { azp: 'product-web' }, { roles: [CONFIG.admin.operatorRoles[0]] }].entries()) {
      // The plane attributes a machine's write to an accountable human (ADR-0022), which is not what is
      // tested here: a read, and an MCP listing, pass the same authorization.
      const http = await fetch(`${base}/admin/v1/applications`, { headers: { authorization: `Bearer ${await machine(claims)}` } });
      expect(http.status, `claims ${i}`).toBe(200);
      const mcp = await fetch(`${base}/mcp`, {
        method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${await machine(claims)}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_applications', arguments: {} } })
      });
      expect((await mcp.json()).result.isError, `claims ${i}`).toBeUndefined();
    }
    expect(await refusals()).toEqual([]);
  });

  it('without an admin scope, is refused as before', async () => {
    name(CONSOLE);
    const res = await fetch(`${base}/admin/v1/applications`, { headers: { authorization: `Bearer ${await machine({ scope: 'read' })}` } });
    expect(res.status).toBe(403);
    expect((await res.json()).error_description).toMatch(/Requires scope/);
    expect(await refusals()).toEqual([]);
  });
});
