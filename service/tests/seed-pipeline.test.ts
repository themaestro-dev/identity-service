/**
 * The seed run by a pipeline (maestro US-0586, ADR-0022 §4): the pipeline is the one acting, a workload
 * principal bound to its name, and the deployment's answerable person is accountable.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { runSeed } from '../scripts/seed.js';
import { parseSeedConfig } from '../src/services/seed-config.js';
import { Transaction, type Store } from '../src/db/index.js';
import { principalRow } from '../src/record/index.js';
import { testStore, type TestStore } from './helpers/store.js';

const record = { workspaceId: 'ws-identity-test', consequenceClass: 'c1' };

const application = (opts: { name?: string; roles?: string[]; signup?: boolean } = {}) => ({
  id: 'app1', name: opts.name ?? 'app1', audience: 'app1-ws',
  roles: [{ key: 'member' }, { key: 'author' }],
  ...(opts.signup ? { signupPolicy: { role: 'member', clientId: 'app1-web', perWeek: 1, total: 1, paused: false } } : {}),
  credentials: [
    { id: 'app1-web', name: 'web', grantTypes: ['authorization_code'], redirectUris: ['https://app1.example.test/cb'], isConfidential: false },
    ...(opts.roles ? [{ id: 'app1-worker', name: 'worker', grantTypes: ['client_credentials'], isConfidential: true, claims: { roles: opts.roles } }] : [])
  ]
});

/** What a deploy hands on: applications and their clients, no user. */
const deployed = (opts: Parameters<typeof application>[0] = {}) => parseSeedConfig({ applications: [application(opts)], users: [] }, {});

/** A realm a person seeded by hand: the person who answers, and no machine client yet. */
const byHand = parseSeedConfig({ applications: [application()], users: [{ email: 'ops@example.test', password: 'ops-password-123' }] }, {});

async function everything(store: Store): Promise<string[]> {
  const items: string[] = [];
  for await (const page of store.scan()) items.push(...page.map((item) => JSON.stringify(item, Object.keys(item).sort())));
  return items.sort();
}

/** The store with every write held back, as a plan rehearses the apply (maestro US-0429). */
const holdingBack = (store: Store): Store => ({
  ...store,
  applications: { ...store.applications, upsert: async () => null as never },
  clients: { ...store.clients, setPrincipalIdIfAbsent: async () => null as never },
  audit: { ...store.audit, create: async () => null as never },
  commit: async () => {}
});

describe('seed: a pipeline acting', () => {
  let t: TestStore;
  let person: string;
  let personId: string;
  beforeEach(async () => {
    t = await testStore();
    person = (await runSeed({ config: byHand, store: t.store, operatorEmail: 'ops@example.test', record })).operatorPrincipalId;
    personId = (await t.store.users.getByEmail('ops@example.test'))!._id;
  });
  afterEach(async () => { await t.drop(); });

  const answered = () => ({ ...record, accountable: person });
  const run = (config = deployed({ roles: ['member'] }), store: Store = t.store) =>
    runSeed({ config, store, pipeline: 'deploy-test', record: answered() });
  const since = async (from: number) => (await t.store.outbox.list()).slice(from);

  it('records a new machine client, and its changed roles, as the pipeline\'s acts with the person accountable', async () => {
    const before = (await t.store.outbox.list()).length;
    const first = await run();
    const pipeline = first.operatorPrincipalId;
    expect(pipeline).toMatch(/^prn-w-/);
    expect(await t.store.principals.get(pipeline)).toMatchObject({ kind: 'workload', status: 'active', subjectType: 'pipeline', subjectId: 'deploy-test' });
    const client = (await t.store.clients.get('app1-worker'))!.principalId!;

    const second = await run(deployed({ roles: ['author'] }));
    expect(second.operatorPrincipalId).toBe(pipeline);

    const events = await since(before);
    expect(events.map((e) => ({ type: e.type, subject: e.subject_id, ...e.body }))).toEqual([
      { type: 'PrincipalRegistered', subject: pipeline, kind: 'workload', source: 'seed', realm: 'identity-test' },
      { type: 'PrincipalRegistered', subject: client, kind: 'workload', source: 'seed', realm: 'identity-test' },
      { type: 'SeatOccupancyChanged', subject: client, seat: 'member', application: 'app1', change: 'granted', oversight_level: 'O1' },
      { type: 'SeatOccupancyChanged', subject: client, seat: 'author', application: 'app1', change: 'granted', oversight_level: 'O1' },
      { type: 'SeatOccupancyChanged', subject: client, seat: 'member', application: 'app1', change: 'revoked', oversight_level: 'O1' }
    ]);
    for (const event of events) expect(event).toMatchObject({ acting: pipeline, accountable: person, seat: 'operator', oversight_level: 'O4' });
    expect(first.eventsEmitted + second.eventsEmitted).toBe(events.length);
    expect(first).toMatchObject({ usersCreated: 0, assignmentsUpserted: 0 });
  });

  it('acts as the same principal on the next run, registers no second one and records nothing', async () => {
    const first = await run();
    const before = (await t.store.outbox.list()).length;
    const again = await run();
    expect(again).toMatchObject({ operatorPrincipalId: first.operatorPrincipalId, eventsEmitted: 0 });
    expect(await t.store.outbox.list()).toHaveLength(before);
    expect((await t.store.principals.getBySubject('pipeline', 'deploy-test'))!._id).toBe(first.operatorPrincipalId);
  });

  it('names the pipeline in the audit entry of a sign-up policy it writes', async () => {
    const { operatorPrincipalId } = await run(deployed({ signup: true }));
    const entry = (await t.store.audit.latest(5)).find((a) => a.action === 'application.setSignupPolicy');
    expect(entry).toMatchObject({ principalSubject: 'deploy-test', meta: { principal: operatorPrincipalId } });
  });

  // A change of an application's name, to show that applications are not written either.
  const changed = deployed({ name: 'renamed', roles: ['member'] });

  const refused = async (accountable: string | undefined, reason: RegExp) => {
    const before = await everything(t.store);
    for (const store of [t.store, holdingBack(t.store)]) {
      await expect(runSeed({ config: changed, store, pipeline: 'deploy-test', record: { ...record, accountable } })).rejects.toThrow(reason);
    }
    expect(await everything(t.store)).toEqual(before);
  };

  it('is refused, writing nothing, where no answerable person is configured', async () => {
    await refused(undefined, /`deploy-test` cannot act: no person is configured as answerable .*MAESTRO_ACCOUNTABLE/);
  });

  it('is refused, writing nothing, where the one configured is not a person of the realm', async () => {
    const reason = /`deploy-test` cannot act: .*is not an active person of this realm/;
    await refused('prn-h-000000000000', reason);
    await run();
    const workload = (await t.store.clients.get('app1-worker'))!.principalId!;
    await refused(workload, reason);
  });

  it('is refused, writing nothing, where the answerable person is disabled', async () => {
    await t.store.users.update(personId, { status: 'disabled' });
    await refused(person, /is not an active person of this realm/);
  });

  // Each of the two below has an active user behind it, so only the registry's own entry can refuse it.
  it('is refused, writing nothing, where the registry entry of the one configured is not a person\'s', async () => {
    const agent = 'prn-a-000000000000';
    const tx = new Transaction();
    t.store.principals.register(tx, principalRow(agent, 'agent', 'active', 'client', personId, new Date()));
    await t.store.commit(tx);
    await refused(agent, /is not an active person of this realm/);
  });

  it.each(['suspended', 'retired'] as const)('is refused, writing nothing, where the person\'s registry entry is %s and their user is not', async (status) => {
    const tx = new Transaction();
    t.store.principals.setStatus(tx, person, status, new Date());
    await t.store.commit(tx);
    expect((await t.store.users.get(personId))!.status).toBe('active');
    await refused(person, /is not an active person of this realm/);
  });

  it('records the pipeline\'s registration before any other event of the run', async () => {
    const before = (await t.store.outbox.list()).length;
    const withPeople = parseSeedConfig({
      applications: [application({ roles: ['member'] })],
      users: [{ email: 'ann@example.test', password: 'ann-password-123', assignments: [{ application: 'app1', roles: ['member'] }] }]
    }, {});
    const { operatorPrincipalId: pipeline } = await run(withPeople);
    const events = await since(before);
    expect(events.length).toBeGreaterThan(1);
    expect(events[0]).toMatchObject({ type: 'PrincipalRegistered', subject_id: pipeline });
    expect(events.filter((e) => e.subject_id === pipeline)).toHaveLength(1);
  });

  it('registers the pipeline on its first run, where that run has nothing else to record', async () => {
    const before = (await t.store.outbox.list()).length;
    // No client, so no later transaction of the run registers it either.
    const bare = parseSeedConfig({ applications: [{ id: 'app1', name: 'app1', audience: 'app1-ws' }], users: [] }, {});
    const { operatorPrincipalId: pipeline } = await run(bare);
    expect((await since(before)).map((e) => [e.type, e.subject_id])).toEqual([['PrincipalRegistered', pipeline]]);
  });

  it('is judged the same with its writes held back, before the pipeline is registered, and writes nothing', async () => {
    const before = await everything(t.store);
    await expect(run(changed, holdingBack(t.store))).resolves.toMatchObject({ clientsUpserted: 2 });
    expect(await everything(t.store)).toEqual(before);
  });

  it('is run by a person or by a pipeline, one of the two', async () => {
    const before = await everything(t.store);
    const both = { config: changed, store: t.store, record: answered(), operatorEmail: 'ops@example.test', pipeline: 'deploy-test' };
    await expect(runSeed(both as never)).rejects.toThrow(/name exactly one/);
    await expect(runSeed({ config: changed, store: t.store, record: answered() } as never)).rejects.toThrow(/name exactly one/);
    expect(await everything(t.store)).toEqual(before);
  });
});
