/**
 * US-0581 (maestro ADR-0088 §2): the service itself refuses to drop a role a member holds from an
 * application's catalogue, and to disable or delete oneself or the last person who can operate the realm.
 *
 * The acts are made through the management plane's two doors, the HTTP routes with real tokens and the MCP
 * tools, over a table of this file's own with the record wired, so what is refused is refused where a
 * caller meets it and "nothing changes" is read off the table and the outbox. The names are fictional.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { generateKeyPairSync, createPublicKey, createPrivateKey } from 'crypto';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';
import { SignJWT } from 'jose';

const { privateKey: testPrivateKeyPem, publicKey: testPublicKeyPem } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const testJwk = createPublicKey(testPublicKeyPem).export({ format: 'jwk' }) as Record<string, string>;

vi.mock('../src/utils/key-store.js', () => ({
  listPublicKeys: vi.fn(async () => [{ kid: 'test-kid', kty: 'RSA', alg: 'RS256', use: 'sig', n: testJwk.n, e: testJwk.e }]),
  rotateSigningKey: vi.fn()
}));

// The routes and the MCP core take the live services off the container; give them ones built on the test's table.
const holder = vi.hoisted(() => ({ adminService: undefined as any, store: undefined as any }));
vi.mock('../src/container.js', () => ({
  adminService: new Proxy({}, { get: (_t, name: string) => (...a: unknown[]) => holder.adminService[name](...a) }),
  store: new Proxy({}, { get: (_t, name: string) => holder.store[name] }),
  metricsRecorder: {},
  passwordLinkService: {}
}));
vi.mock('../src/db/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/db/index.js')>();
  return { ...actual, getStore: () => holder.store };
});

import { createAdminService } from '../src/services/admin.js';
import { OUTBOX_COUNTER } from '../src/db/index.js';
import { handleRpc } from '../src/mcp/handler.js';
import type { AdminPrincipal } from '../src/core/admin-auth.js';
import { CONFIG } from '../src/config.js';
import { ensureUserPrincipal, actContextFor, type ActContext } from '../src/record/index.js';
import type { AssignmentDocument, UserDocument } from '../src/models/index.js';
import { fixtures } from './helpers/fixtures.js';
import { testStore, type TestStore } from './helpers/store.js';

const { default: adminRoutes } = await import('../src/routes/admin-routes.js');

const CONSOLE = 'ops-console';
const ADA = 'ada@example.test';
const BEN = 'ben@example.test';
const CY = 'cy@example.test';

let db: TestStore;
let server: Server;
let base: string;

beforeAll(async () => {
  const app = express();
  app.use(express.json());
  app.use('/admin/v1', adminRoutes);
  await new Promise<void>((resolve) => { server = app.listen(0, '127.0.0.1', () => resolve()); });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

/** A person with a password, registered as a principal, holding `roles` on the console's application. */
async function person(id: string, roles: string[] | null, extra: Partial<UserDocument> = {}, assignment: Partial<AssignmentDocument> = {}) {
  const user = await fixtures.user(db.store, { _id: id, email: `${id}@example.test`, passwordHash: 'a-hash', ...extra });
  await ensureUserPrincipal(db.store, user);
  if (roles) await fixtures.assignment(db.store, { userId: id, applicationId: 'app-console', roles, ...assignment });
}

/** The console's application, its client the one an operator signs in with, and a product with a role of the same name. */
async function seed() {
  const store = db.store;
  const roles = ['platform_admin', 'member', 'lead'].map((key) => ({ key }));
  await fixtures.application(store, { _id: 'app-console', name: 'Console', audience: 'console', roles });
  await fixtures.application(store, { _id: 'app-product', name: 'Product', audience: 'product', roles });
  await fixtures.client(store, { _id: CONSOLE, applicationId: 'app-console', grantTypes: ['password'] });
  await fixtures.client(store, { _id: 'product-web', applicationId: 'app-product', grantTypes: ['password'] });
  await fixtures.client(store, { _id: 'svc', applicationId: 'app-console', grantTypes: ['client_credentials'], scopes: ['admin'] });
}

beforeEach(async () => {
  db = await testStore();
  holder.store = db.store;
  await seed();
  // Ada is the realm's only operator; a test that wants a second adds one.
  await person('ada', ['platform_admin']);
  const accountable = (await db.store.users.get('ada'))!.principalId!;
  holder.adminService = createAdminService({ store: db.store, record: { workspaceId: 'ws-identity-test', consequenceClass: 'c1', accountable } });
  CONFIG.admin.operatorClients.push(CONSOLE);
});
afterEach(async () => {
  CONFIG.admin.operatorClients.length = 0;
  await db.drop();
});

const admin = () => holder.adminService as ReturnType<typeof createAdminService>;

// --- who asks, at which door ---------------------------------------------------------------------------

const sign = (claims: Record<string, unknown>) =>
  new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: 'test-kid', typ: 'JWT' })
    .setIssuer(CONFIG.auth.jwtIssuer).setAudience(CONFIG.mcp.resourceUrl).setIssuedAt().setExpirationTime('5m')
    .sign(createPrivateKey(testPrivateKeyPem));

interface Caller { token: () => Promise<string>; principal: AdminPrincipal }
const machine: Caller = {
  token: () => sign({ cid: 'svc', scope: 'admin' }),
  principal: { kind: 'machine', clientId: 'svc', scopes: ['admin'] }
};
const operator = (id: string): Caller => ({
  token: () => sign({ sub: id, roles: ['platform_admin'], azp: CONSOLE }),
  principal: { kind: 'operator', subject: id, scopes: ['admin'] }
});

interface Answer { refused: boolean; code?: string; reason?: string; status?: number }

async function http(caller: Caller, method: string, path: string, body: unknown): Promise<Answer> {
  const res = await fetch(`${base}/admin/v1${path}`, {
    method, headers: { 'content-type': 'application/json', authorization: `Bearer ${await caller.token()}` }, body: JSON.stringify(body)
  });
  if (res.ok) return { refused: false, status: res.status };
  const { error, error_description } = await res.json();
  return { refused: true, status: res.status, code: error, reason: error_description };
}

async function mcp(caller: Caller, name: string, args: Record<string, unknown>): Promise<Answer> {
  const res = await handleRpc({ id: 1, method: 'tools/call', params: { name, arguments: args } }, caller.principal);
  const result = (res as any).result;
  return result.isError ? { refused: true, reason: (result.content[0].text as string).replace(/^Error: /, '') } : { refused: false };
}

const disable = (caller: Caller, email: string) => http(caller, 'POST', '/users/status', { email, status: 'disabled' });
const mcpDisable = (caller: Caller, email: string) => mcp(caller, 'set_user_status', { email, status: 'disabled' });
const remove = (caller: Caller, email: string) => http(caller, 'POST', '/users/delete', { email });
const saveRoles = (caller: Caller, keys: string[]) => http(caller, 'PUT', '/applications/app-console/roles', { roles: keys.map((key) => ({ key })) });
const mcpSaveRoles = (caller: Caller, keys: string[]) => mcp(caller, 'set_application_roles', { applicationId: 'app-console', roles: keys.map((key) => ({ key })) });

/** Everything an act on a person or a catalogue could have changed, the record's events included. */
async function state() {
  return {
    users: (await db.store.users.list()).map((u) => [u._id, u.status]).sort(),
    assignments: (await Promise.all((await db.store.users.list()).map((u) => db.store.assignments.listByUser(u._id))))
      .flat().map((a) => [a.userId, a.applicationId, a.status, (a.roles ?? []).join()]).sort(),
    catalogue: (await db.store.applications.get('app-console'))!.roles.map((r) => r.key),
    events: (await db.store.outbox.list()).length
  };
}

// --- AC-1 -------------------------------------------------------------------------------------------

describe('AC-1 · a role a member holds stays in the catalogue', () => {
  it('refuses, names each member of each role, and leaves the catalogue as it was', async () => {
    await person('ben', ['member']);
    await person('cy', ['member', 'lead'], {}, { status: 'suspended' });
    const before = await state();

    const answer = await saveRoles(machine, ['platform_admin']);

    expect(answer).toMatchObject({ refused: true, status: 409, code: 'role_held' });
    expect(answer.reason).toBe(`The catalogue was not saved: role "member" is held by ${BEN}, ${CY} (suspended); role "lead" is held by ${CY} (suspended). Take the role from each of them before removing it.`);
    expect(await state()).toEqual(before);
  });

  it('refuses the operator\'s own role the same way', async () => {
    expect((await saveRoles(operator('ada'), ['member', 'lead'])).reason).toContain(`"platform_admin" is held by ${ADA}`);
  });

  it('refuses a key renamed away from its holder, and an empty catalogue', async () => {
    await person('ben', ['lead']);
    expect((await saveRoles(machine, ['platform_admin', 'member', 'head'])).code).toBe('role_held');
    expect((await saveRoles(machine, [])).code).toBe('role_held');
  });

  it('saves every other change: an unheld role dropped, one added, another application\'s holders aside', async () => {
    await person('ben', null);
    await fixtures.assignment(db.store, { userId: 'ben', applicationId: 'app-product', roles: ['lead'] });
    expect(await saveRoles(machine, ['platform_admin', 'member', 'guest'])).toMatchObject({ refused: false });
    expect((await state()).catalogue).toEqual(['platform_admin', 'member', 'guest']);
  });

  it('saves it once the role is taken from its holder', async () => {
    await person('ben', ['lead']);
    await admin().updateAssignment(BEN, 'app-console', { roles: [] }, await actContextFor(db.store, machine.principal));
    expect(await saveRoles(machine, ['platform_admin', 'member'])).toMatchObject({ refused: false });
  });

  it('answers not found for an unknown application', async () => {
    expect(await http(machine, 'PUT', '/applications/ghost/roles', { roles: [] })).toMatchObject({ status: 404, code: 'application_not_found' });
  });
});

// --- AC-2 -------------------------------------------------------------------------------------------

describe('AC-2 · nobody disables or deletes their own user', () => {
  beforeEach(() => person('ben', ['platform_admin']));

  it('refuses to disable or delete oneself, though another operator remains', async () => {
    const before = await state();
    expect(await disable(operator('ada'), ADA)).toEqual({ refused: true, status: 409, code: 'own_user', reason: 'You cannot disable your own user. Another operator has to do it.' });
    expect(await remove(operator('ada'), ADA)).toEqual({ refused: true, status: 409, code: 'own_user', reason: 'You cannot delete your own user. Another operator has to do it.' });
    expect(await state()).toEqual(before);
  });

  it('knows a federated sign-in, whose sub is the provider\'s subject, as the same person', async () => {
    await person('cy', ['platform_admin'], { identities: [{ provider: 'google', subject: 'google-cy', emailVerified: true, linkedAt: new Date() }] });
    expect((await disable(operator('google-cy'), CY)).code).toBe('own_user');
  });

  it('lets a person set themselves active, as before', async () => {
    expect(await http(operator('ada'), 'POST', '/users/status', { email: ADA, status: 'active' })).toMatchObject({ refused: false });
  });
});

// --- AC-3 -------------------------------------------------------------------------------------------

describe('AC-3 · the last person who can operate the realm stays', () => {
  const reason = `${ADA} is the last person who can operate the realm: nobody else holds an operator role (platform_admin) with an account that is not disabled and a way to sign in. Give another person the role first.`;

  it('refuses a machine client that disables or deletes them, and changes nothing', async () => {
    await person('ben', ['member']);
    const before = await state();
    expect(await disable(machine, ADA)).toEqual({ refused: true, status: 409, code: 'last_operator', reason });
    expect(await remove(machine, ADA)).toEqual({ refused: true, status: 409, code: 'last_operator', reason });
    expect(await state()).toEqual(before);
  });

  it('changes nothing when they also hold an assignment that confers nothing', async () => {
    await fixtures.assignment(db.store, { userId: 'ada', applicationId: 'app-product', roles: ['member'] });
    const before = await state();
    expect((await remove(machine, ADA)).code).toBe('last_operator');
    expect(await state()).toEqual(before);
  });

  it.each<[string, () => Promise<unknown>]>([
    ['is disabled', () => person('ben', ['platform_admin'], { status: 'disabled' })],
    ['has their assignment suspended', () => person('ben', ['platform_admin'], {}, { status: 'suspended' })],
    ['holds no operator role', () => person('ben', ['lead'])],
    ['holds the role only on an application no operator client belongs to', async () => {
      await person('ben', null);
      await fixtures.assignment(db.store, { userId: 'ben', applicationId: 'app-product', roles: ['platform_admin'] });
    }],
    ['has no password for a password client', () => person('ben', ['platform_admin'], { passwordHash: undefined })]
  ])('does not count a second person who %s', async (_why, second) => {
    await second();
    expect((await disable(machine, ADA)).code).toBe('last_operator');
  });

  it('counts a second operator who is locked out for now', async () => {
    await person('ben', ['platform_admin'], { lockedUntil: new Date(Date.now() + 60_000) });
    expect(await disable(machine, ADA)).toMatchObject({ refused: false });
  });

  it('counts a linked identity where the operator client signs in with a code', async () => {
    await db.store.clients.update(CONSOLE, { grantTypes: ['authorization_code'] });
    const { clientId, clientSecret, redirectUri, federatedClients } = CONFIG.google;
    Object.assign(CONFIG.google, { clientId: 'g', clientSecret: 's', redirectUri: 'https://id.example.test/cb', federatedClients: [CONSOLE] });
    try {
      await person('ben', ['platform_admin']);
      expect((await disable(machine, ADA)).code).toBe('last_operator');
      await person('cy', ['platform_admin'], { passwordHash: undefined, identities: [{ provider: 'google', subject: 'google-cy', emailVerified: true, linkedAt: new Date() }] });
      expect(await disable(machine, ADA)).toMatchObject({ refused: false });
    } finally {
      Object.assign(CONFIG.google, { clientId, clientSecret, redirectUri, federatedClients });
    }
  });

  it('takes any client\'s application as the realm\'s when none is named', async () => {
    await person('ben', null);
    await fixtures.assignment(db.store, { userId: 'ben', applicationId: 'app-product', roles: ['platform_admin'] });
    CONFIG.admin.operatorClients.length = 0;
    expect(await disable(machine, ADA)).toMatchObject({ refused: false });
    expect((await disable(machine, BEN)).code).toBe('last_operator');
  });

  it('lets one of two go and then keeps the other', async () => {
    await person('ben', ['platform_admin']);
    expect(await disable(operator('ada'), BEN)).toMatchObject({ refused: false });
    expect((await disable(machine, ADA)).code).toBe('last_operator');
    // Ben no longer counts, so deleting him takes nothing from the realm.
    expect(await remove(operator('ada'), BEN)).toMatchObject({ refused: false });
  });

  it('deletes an operator while another remains, seats revoked and recorded as before', async () => {
    await person('ben', ['platform_admin']);
    await fixtures.assignment(db.store, { userId: 'ben', applicationId: 'app-product', roles: ['member'] });
    expect(await remove(operator('ada'), BEN)).toMatchObject({ refused: false });
    expect(await db.store.users.get('ben')).toBeNull();
    expect((await db.store.outbox.list()).map((e) => e.type)).toEqual(['SeatOccupancyChanged', 'SeatOccupancyChanged', 'PrincipalSuspended']);
  });

  /** More seats than one transaction holds, over three applications. */
  async function giveManySeats(userId: string) {
    const keys = Array.from({ length: 40 }, (_, i) => `seat-${i}`);
    for (const id of ['wide-1', 'wide-2', 'wide-3']) {
      await fixtures.application(db.store, { _id: id, name: id, roles: keys.map((key) => ({ key })) });
      await fixtures.assignment(db.store, { userId, applicationId: id, roles: keys });
    }
  }

  it('deletes a person with more seats than one transaction holds, every seat recorded', async () => {
    await person('ben', null);
    await giveManySeats('ben');
    expect(await remove(machine, BEN)).toMatchObject({ refused: false });
    expect(await db.store.users.get('ben')).toBeNull();
    expect(await db.store.assignments.listByUser('ben')).toEqual([]);
    const events = await db.store.outbox.list();
    expect(events.filter((e) => e.type === 'SeatOccupancyChanged')).toHaveLength(120);
    expect(events.filter((e) => e.type === 'PrincipalSuspended')).toHaveLength(1);
  });

  it('refuses the last operator with that many seats before any of them is revoked', async () => {
    await giveManySeats('ada');
    const before = await state();
    expect((await remove(machine, ADA)).code).toBe('last_operator');
    expect(await state()).toEqual(before);
  });

  it('disables and deletes a person who is no operator, as before', async () => {
    await person('ben', ['member']);
    expect(await disable(machine, BEN)).toMatchObject({ refused: false });
    expect(await http(machine, 'POST', '/users/status', { email: BEN, status: 'active' })).toMatchObject({ refused: false });
    expect(await remove(machine, BEN)).toMatchObject({ refused: false });
  });
});

describe('AC-3 · only a client whose token the plane accepts makes an operator', () => {
  // Nobody named, so every client is looked at; Ben's role is on an application whose one client cannot
  // carry an operator: a connector's, bound to its resource, or a machine's.
  const connector = { grantTypes: ['authorization_code'], resources: ['https://api.example.test/connector'] };
  const boundWithPassword = { grantTypes: ['password', 'authorization_code'], resources: ['https://api.example.test/connector'] };
  const machineOnly = { grantTypes: ['client_credentials'] };

  async function benBehind(client: { grantTypes: string[]; resources?: string[] }) {
    await fixtures.application(db.store, { _id: 'app-tool', name: 'Tool', audience: 'tool', roles: [{ key: 'platform_admin' }] });
    await fixtures.client(db.store, { _id: 'tool-client', applicationId: 'app-tool', ...client });
    await person('ben', null);
    await fixtures.assignment(db.store, { userId: 'ben', applicationId: 'app-tool', roles: ['platform_admin'] });
    CONFIG.admin.operatorClients.length = 0;
  }

  it.each([['resource-bound', connector], ['resource-bound, password grant named', boundWithPassword], ['machine-only', machineOnly]])(
    'does not count them as another operator: %s', async (_kind, client) => {
      await benBehind(client);
      const before = await state();
      expect((await disable(machine, ADA)).code).toBe('last_operator');
      expect((await remove(machine, ADA)).code).toBe('last_operator');
      expect(await state()).toEqual(before);
    });

  it.each([['resource-bound', connector], ['machine-only', machineOnly]])(
    'does not keep them as the last operator: %s', async (_kind, client) => {
      await benBehind(client);
      // Nobody can operate the realm, so taking Ben from it loses nothing.
      await db.store.users.update('ada', { status: 'disabled' });
      expect(await disable(machine, BEN)).toMatchObject({ refused: false });
      expect(await remove(machine, BEN)).toMatchObject({ refused: false });
    });

  it('nor when such a client is named', async () => {
    await benBehind(connector);
    CONFIG.admin.operatorClients.push(CONSOLE, 'tool-client');
    expect((await disable(machine, ADA)).code).toBe('last_operator');
  });
});

// --- AC-3, two at the same moment -------------------------------------------------------------------

describe('AC-3 · two acts at the same moment leave one operator', () => {
  const as = (id: string): Promise<ActContext> => actContextFor(db.store, operator(id).principal);
  const operatorsLeft = async () => {
    const holders = await db.store.assignments.listByApplicationConsistently('app-console');
    const users = await db.store.users.getMany(holders.filter((a) => a.roles.includes('platform_admin')).map((a) => a.userId));
    return users.filter((u) => u.status !== 'disabled').length;
  };

  /**
   * The order that loses the last operator without the guard: both acts have read the realm, and the second
   * reads the record's counter only once the first has committed, so the record does not send it back to
   * its reads. Left to chance the record's counter hides this.
   */
  function bothCheckBeforeEitherCommits() {
    const gate = () => { let open!: () => void; const passed = new Promise<void>((resolve) => { open = resolve; }); return { open, passed }; };
    const [secondHasChecked, firstHasCommitted] = [gate(), gate()];
    const read = db.store.counters.read.bind(db.store.counters);
    const commit = db.store.commit.bind(db.store);
    let arrived = 0;
    vi.spyOn(db.store.counters, 'read').mockImplementation(async (name) => {
      if (name === OUTBOX_COUNTER) {
        const turn = ++arrived;
        if (turn === 1) await secondHasChecked.passed;
        if (turn === 2) { secondHasChecked.open(); await firstHasCommitted.passed; }
      }
      return read(name);
    });
    vi.spyOn(db.store, 'commit').mockImplementation(async (tx) => {
      await commit(tx);
      firstHasCommitted.open();
    });
  }

  type Act = (email: string, ctx: ActContext) => Promise<unknown>;
  const disabling: Act = (email, ctx) => admin().setUserStatus(email, 'disabled', ctx);
  const deleting: Act = (email, ctx) => admin().deleteUser(email, ctx);

  it.each<[string, Act, Act]>([
    ['disables the other', disabling, disabling],
    ['deletes the other', deleting, deleting],
    ['one disables and one deletes', disabling, deleting]
  ])('two operators, each %s: one is refused', async (_what, byAda, byBen) => {
    await person('ben', ['platform_admin']);
    const [ada, ben] = [await as('ada'), await as('ben')];
    bothCheckBeforeEitherCommits();

    const settled = await Promise.allSettled([byAda(BEN, ada), byBen(ADA, ben)]);

    const refused = settled.filter((s) => s.status === 'rejected');
    expect(refused).toHaveLength(1);
    expect((refused[0] as PromiseRejectedResult).reason).toMatchObject({ code: 'last_operator' });
    expect(await operatorsLeft()).toBe(1);
  });

  /** Run `meanwhile` once, around the first call of `method` that `when` picks. */
  function interleave(target: object, method: string, when: (...args: any[]) => boolean, order: 'before' | 'after', meanwhile: () => Promise<unknown>) {
    const real = ((target as any)[method] as (...args: any[]) => Promise<unknown>).bind(target);
    let done = false;
    vi.spyOn(target as any, method as never).mockImplementation((async (...args: any[]) => {
      const mine = !done && when(...args);
      if (mine) done = true;
      if (mine && order === 'before') await meanwhile();
      const result = await real(...args);
      if (mine && order === 'after') await meanwhile();
      return result;
    }) as never);
  }

  /** Ada operates from two applications, the console and a second one, both named; Ben from the console. */
  async function adaOperatesFromTwo() {
    await fixtures.client(db.store, { _id: 'second-console', applicationId: 'app-product', grantTypes: ['password'] });
    await fixtures.assignment(db.store, { userId: 'ada', applicationId: 'app-product', roles: ['platform_admin'] });
    CONFIG.admin.operatorClients.push('second-console');
    await person('ben', ['platform_admin']);
  }

  it('deletes an operator of two applications whole: nothing is left to refuse halfway', async () => {
    await adaOperatesFromTwo();
    const ctx = await actContextFor(db.store, machine.principal);
    let meanwhile: unknown;
    interleave(db.store, 'commit', () => true, 'after', async () => {
      meanwhile = await admin().setUserStatus(BEN, 'disabled', ctx).catch((err) => err);
    });

    await admin().deleteUser(ADA, ctx);

    expect(meanwhile).toMatchObject({ code: 'last_operator' });
    expect(await db.store.users.get('ada')).toBeNull();
    expect(await db.store.assignments.listByUser('ada')).toEqual([]);
    expect(await operatorsLeft()).toBe(1);
  });

  it('refuses that deletion with nothing changed when the other operator goes first', async () => {
    await adaOperatesFromTwo();
    const ctx = await actContextFor(db.store, machine.principal);
    interleave(db.store.counters, 'read', (name) => name === OUTBOX_COUNTER, 'before', () => admin().setUserStatus(BEN, 'disabled', ctx));

    await expect(admin().deleteUser(ADA, ctx)).rejects.toMatchObject({ code: 'last_operator' });

    expect((await db.store.assignments.listByUser('ada')).map((a) => a.applicationId).sort()).toEqual(['app-console', 'app-product']);
    expect((await db.store.outbox.list()).map((e) => e.type)).toEqual(['PrincipalSuspended']); // Ben's alone
  });

  it.each<[string, (ctx: ActContext) => Promise<unknown>]>([
    ['delete', (ctx) => admin().deleteUser(CY, ctx)],
    ['disable', (ctx) => admin().setUserStatus(CY, 'disabled', ctx)]
  ])('refuses to %s a person who was given the role, and left alone with it, while the act was under way', async (_act, act) => {
    await person('ben', ['platform_admin']);
    await person('cy', ['member']);
    const ctx = await actContextFor(db.store, machine.principal);
    interleave(db.store.counters, 'read', (name) => name === OUTBOX_COUNTER, 'before', async () => {
      await admin().updateAssignment(CY, 'app-console', { roles: ['platform_admin'] }, ctx);
      await admin().setUserStatus(ADA, 'disabled', ctx);
      await admin().setUserStatus(BEN, 'disabled', ctx);
    });

    await expect(act(ctx)).rejects.toMatchObject({ code: 'last_operator' });

    expect((await db.store.users.get('cy'))!.status).toBe('active');
    expect(await operatorsLeft()).toBe(1);
  });

  it('refuses neither of two acts that together still leave an operator', async () => {
    await person('ben', ['platform_admin']);
    await person('cy', ['platform_admin']);
    const ada = await as('ada');
    await Promise.all([admin().setUserStatus(BEN, 'disabled', ada), admin().deleteUser(CY, ada)]);
    expect(await operatorsLeft()).toBe(1);
  });
});

// --- AC-4 -------------------------------------------------------------------------------------------

describe('AC-4 · the admin MCP server refuses as the API does', () => {
  it('a held role, with the same reason', async () => {
    await person('ben', ['lead']);
    const before = await state();
    const api = await saveRoles(machine, ['platform_admin', 'member']);
    expect(await mcpSaveRoles(machine, ['platform_admin', 'member'])).toEqual({ refused: true, reason: api.reason });
    expect(await state()).toEqual(before);
  });

  it('one\'s own user and the last operator, with the same reasons', async () => {
    const before = await state();
    const own = await disable(operator('ada'), ADA);
    expect(await mcpDisable(operator('ada'), ADA)).toEqual({ refused: true, reason: own.reason });
    const last = await disable(machine, ADA);
    expect(await mcpDisable(machine, ADA)).toEqual({ refused: true, reason: last.reason });
    expect(await state()).toEqual(before);
  });

  it('and lets every other change through', async () => {
    await person('ben', ['member']);
    expect(await mcpDisable(machine, BEN)).toEqual({ refused: false });
    expect(await mcpSaveRoles(machine, ['platform_admin', 'member'])).toEqual({ refused: false });
  });
});
