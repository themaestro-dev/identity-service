/**
 * Idempotent seed loader (RQ-0004, ADR-0018). Reads a gitignored YAML config of OAuth clients + local
 * users (one deployment = one realm, so no tenant layer) and upserts them into the table. Operator-run
 * (NOT an HTTP endpoint — ADR-0003); it needs no secret of its own — the table is reached with the
 * operator's AWS credentials (or DynamoDB Local on a laptop).
 *
 *   cd service
 *   npm run seed                       # reads ../config/seed.yaml
 *   npm run seed -- --file=/abs/path   # explicit file
 *
 * TABLE_NAME / DYNAMODB_ENDPOINT / AWS_REGION come from the environment (.env), same as the service
 * (ADR-0023). Re-running is
 * safe: applications and credential STRUCTURE are upserted; existing users are left untouched
 * (insert-if-absent), so a re-run never resets a password — use `manage-users set-password` to change
 * one. Credential SECRETS follow the same insert-if-absent rule (ADR-0021, {@link credentialUpdate}):
 * a re-seed never overwrites one, so it cannot revert a rotation.
 *
 * The seed is an OPERATOR'S act on maestro's record (ADR-0022). Every principal it creates and every
 * seat it grants or revokes is emitted to the spine, attributed to the person running it:
 *
 *   npm run seed -- --as=<email>       # the operator; default: the FIRST user in the seed file
 *
 * That person is registered first (by themselves, `source: seed`) if the file introduces them, so the
 * bootstrap operator's own registration is the first event of a fresh realm. A re-run emits only what
 * changed — a new credential, a role that changed hands — never the whole file again.
 *
 * A pipeline that applies the seed calls {@link runSeed} with `pipeline` in place of the person (maestro
 * US-0586): its acts are the pipeline's, a workload principal, and the deployment's `MAESTRO_ACCOUNTABLE`
 * answers for them.
 */
import process from 'process';
import { randomUUID, randomBytes } from 'crypto';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { parse as parseYaml } from 'yaml';
import { uuidv7 } from '@fps4/maestro-spine';
import { getStore, type Store, type Transaction } from '../src/db/index.js';
import { hashSecret } from '../src/utils/hash.js';
import { CONFIG } from '../src/config.js';
import { parseSeedConfig, type SeedConfig, type SeedCredential, type SeedUser } from '../src/services/seed-config.js';
import { assertPasswordPolicy, normalizeEmail } from '../src/services/users.js';
import { createSignupPolicyService } from '../src/services/signup-policy.js';
import {
  ActRefused,
  clientPrincipalKind,
  createRecorder,
  ensureClientPrincipal,
  ensureUserPrincipal,
  mintPrincipalId,
  operatorContext,
  principalRow,
  realmOf,
  selfContext,
  withRecordTransaction,
  type Act,
  type KnownPrincipal,
  type RecordConfig
} from '../src/record/index.js';

/**
 * The update for one seeded credential, split into what a re-seed may reconcile and what it may only
 * ever write once (ADR-0021).
 *
 * Structure — grants, redirect URIs, audience, claims — is declarative, so it goes in `$set` and is
 * reconciled on every run. The secret hash is NOT. A confidential credential's secret is minted by
 * identity-service and handed to its consumer once, so re-hashing a config value on every run would
 * silently revert an operational rotation: the credential keeps working here and stops working for
 * whoever holds the rotated value. It goes in `$setOnInsert`, written only where the attribute is still
 * absent (`if_not_exists`) — the same insert-if-absent rule users have always had.
 *
 * A confidential credential declared with no `secret:` is inserted with an unguessable random hash that
 * nobody holds. That is deliberate, not a gap: the credential exists structurally and cannot
 * authenticate until an operator calls `rotate_client_secret` and stores the returned value with the
 * consumer. Structure arrives by PR; the secret never enters git or this repo's CI.
 */
export function credentialUpdate(c: SeedCredential, applicationId: string, now: Date): {
  $set: Record<string, unknown>;
  $setOnInsert?: Record<string, unknown>;
} {
  const $set: Record<string, unknown> = {
    applicationId, name: c.name, grantTypes: c.grantTypes,
    redirectUris: c.redirectUris, scopes: c.scopes, audience: c.audience,
    // Reconciled like the rest: dropping `resources` from the file unbinds the credential on the next run.
    resources: c.resources ?? [],
    isConfidential: c.isConfidential, updatedAt: now
  };
  // A client-credentials machine principal (US-0086): the runtime subject + additive claims.
  if (c.subject !== undefined) $set.subject = c.subject;
  if (c.claims !== undefined) $set.claims = c.claims;

  if (c.secret) return { $set, $setOnInsert: { secretHash: hashSecret(c.secret) } };
  if (c.isConfidential) return { $set, $setOnInsert: { secretHash: hashSecret(randomBytes(32).toString('base64url')) } };
  return { $set };   // a public client authenticates with no secret at all (PKCE / password grant)
}

function resolveFile(): string {
  const arg = process.argv.slice(2).find((a) => a.startsWith('--file='));
  if (arg) return arg.slice('--file='.length);
  if (process.env.SEED_FILE) return process.env.SEED_FILE;
  return new URL('../../config/seed.yaml', import.meta.url).pathname; // repo-root/config/seed.yaml
}

/** The operator the seed's acts are attributed to: `--as=<email>`, `SEED_AS`, else the file's first user. */
export function resolveOperatorEmail(argv: string[], env: NodeJS.ProcessEnv, firstUser?: string): string | undefined {
  const arg = argv.find((a) => a.startsWith('--as='));
  const raw = arg ? arg.slice('--as='.length) : env.SEED_AS || firstUser;
  return raw ? normalizeEmail(raw) : undefined;
}

/** The roles a machine credential declares — its seats on maestro's record (ADR-0022). */
export function declaredRoles(claims?: Record<string, unknown>): string[] {
  const roles = claims?.roles;
  if (Array.isArray(roles)) return roles.filter((r): r is string => typeof r === 'string' && r.length > 0);
  if (typeof roles === 'string') return roles.split(/[\s,]+/).filter(Boolean);
  return [];
}

/** One `SeatOccupancyChanged` per role that changed hands. */
export function seatChanges(principal: string, application: string, before: readonly string[], after: readonly string[], oversight_level: 'O0' | 'O1'): Act[] {
  const was = new Set(before);
  const is = new Set(after);
  const acts: Act[] = [];
  for (const seat of after) if (!was.has(seat)) acts.push({ type: 'SeatOccupancyChanged', subject: principal, body: { seat, application, change: 'granted', oversight_level } });
  for (const seat of before) if (!is.has(seat)) acts.push({ type: 'SeatOccupancyChanged', subject: principal, body: { seat, application, change: 'revoked', oversight_level } });
  return acts;
}

/** Who runs the seed, and so who its acts are attributed to: a person by their email, or a pipeline by its name. */
export type SeedActor =
  | { operatorEmail: string; pipeline?: never }
  /** A name the pipeline keeps from run to run, such as `deploy-acme`: the same name is the same principal. */
  | { pipeline: string; operatorEmail?: never };

export type SeedRunDeps = SeedActor & {
  config: SeedConfig;
  store: Store;
  record: RecordConfig;
  now?: Date;
};

export interface SeedRunReport {
  appsUpserted: number;
  clientsUpserted: number;
  usersCreated: number;
  usersSkipped: number;
  assignmentsUpserted: number;
  eventsEmitted: number;
  /** The principal the run's acts are attributed to: the operator's, or the pipeline's. */
  operatorPrincipalId: string;
}

async function main() {
  const file = resolveFile();
  let text: string;
  try {
    text = readFileSync(file, 'utf-8');
  } catch {
    throw new Error(`Seed file not found: ${file} (copy config/seed.example.yaml to config/seed.yaml)`);
  }

  const config = parseSeedConfig(parseYaml(text), process.env);
  // Fail fast on weak passwords before touching the DB.
  for (const u of config.users) assertPasswordPolicy(u.password);

  const operatorEmail = resolveOperatorEmail(process.argv.slice(2), process.env, config.users[0]?.email);
  if (!operatorEmail) throw new Error('The seed needs an operator to attribute its acts to: pass --as=<email> or list a user in the seed file');

  const r = await runSeed({
    config,
    store: getStore(),
    operatorEmail,
    record: { workspaceId: CONFIG.record.workspaceId, accountable: CONFIG.record.accountable, consequenceClass: CONFIG.record.consequenceClass }
  });
  console.log(`seed: ${r.appsUpserted} applications, ${r.clientsUpserted} credentials upserted; ${r.usersCreated} users created, ${r.usersSkipped} existing skipped; ${r.assignmentsUpserted} assignments upserted; ${r.eventsEmitted} events recorded as ${operatorEmail} (${r.operatorPrincipalId})`);
}

/** The seed run itself, over a store — what `main` calls and a test drives against DynamoDB Local. */
/**
 * A declared `id` is the subject a person already holds somewhere else (a realm they are moving from),
 * so it may only ever describe them: the user by that email must have it, or nobody may yet hold it. A
 * subject is never rewritten — every consumer that keyed data by it would lose that data silently.
 */
export async function assertSubjects(
  store: { users: { get(id: string): Promise<{ email: string } | null>; getByEmail(email: string): Promise<{ _id: string } | null> } },
  users: Pick<SeedUser, 'id' | 'email'>[]
): Promise<void> {
  for (const u of users) {
    if (!u.id) continue;
    const email = normalizeEmail(u.email);
    const existing = await store.users.getByEmail(email);
    if (existing && existing._id !== u.id) {
      throw new Error(`${email} already exists as ${existing._id}, not ${u.id}; a subject is never changed — fix or drop the id`);
    }
    if (!existing) {
      const holder = await store.users.get(u.id);
      if (holder) throw new Error(`id ${u.id} for ${email} is already held by ${holder.email}`);
    }
  }
}

/**
 * The principal a pipeline acts as (ADR-0022 §4): the workload bound to its name, or, until it has one, the
 * one its first transaction registers. Refused where no person of this realm answers for it.
 */
async function pipelinePrincipal(store: Store, pipeline: string, accountable: string | undefined): Promise<KnownPrincipal> {
  const refused = (why: string) => new ActRefused(`The pipeline \`${pipeline}\` cannot act: ${why}.`);
  if (!accountable) throw refused('no person is configured as answerable for this deployment\'s automation (MAESTRO_ACCOUNTABLE)');
  const person = await store.principals.get(accountable);
  const user = person?.kind === 'human' && person.status === 'active' ? await store.users.get(person.subjectId) : null;
  if (!user || user.status === 'disabled') throw refused(`\`${accountable}\`, configured as answerable (MAESTRO_ACCOUNTABLE), is not an active person of this realm`);
  const bound = await store.principals.getBySubject('pipeline', pipeline);
  return { id: bound?._id ?? mintPrincipalId('workload'), kind: 'workload' };
}

export async function runSeed({ config, store, operatorEmail, pipeline, record, now = new Date() }: SeedRunDeps): Promise<SeedRunReport> {
  const realm = realmOf(record.workspaceId);
  const correlation_id = uuidv7(); // one per run: every event the seed records carries it
  let appsUpserted = 0, clientsUpserted = 0, usersCreated = 0, usersSkipped = 0, assignmentsUpserted = 0, eventsEmitted = 0;

  // Before anything is written: who is acting is settled or refused, and every declared id must agree with the
  // realm, or the run stops whole.
  if (!operatorEmail === !pipeline) throw new Error('The seed is run by a person (operatorEmail) or by a pipeline (pipeline): name exactly one');
  const automation = pipeline ? await pipelinePrincipal(store, pipeline, record.accountable) : undefined;
  await assertSubjects(store, config.users);

  for (const app of config.applications) {
    // The application owns its name, default audience, role catalogue, and protected-resource registry
    // (ADR-0020, ADR-0009 Phase 2). Like `roles`, `resources` is REPLACED wholesale on every run — a seed
    // file naming an application must restate both in full or it silently empties them.
    await store.applications.upsert(app.id, {
      name: app.name, audience: app.audience, roles: app.roles ?? [], resources: app.resources ?? [],
      ...(app.accountSubject !== undefined ? { accountSubject: app.accountSubject } : {}),
      ...(app.language !== undefined ? { language: app.language } : {})
    }, now);
    appsUpserted++;
  }

  // The operator first (ADR-0022): the person every other act of this run is attributed to. If the file
  // introduces them, their own registration — by themselves, in the `self` seat — is the run's first
  // event; otherwise they must already exist in the pool. A pipeline's run has no operator.
  const seededOperator = operatorEmail ? config.users.find((u) => normalizeEmail(u.email) === operatorEmail) : undefined;
  let operator: { _id: string; principalId?: string; status?: string } | null = operatorEmail ? await store.users.getByEmail(operatorEmail) : null;
  let operatorCreatedHere = false;
  if (!operator && seededOperator && operatorEmail) {
    const principalId = mintPrincipalId('human');
    const userId = seededOperator.id ?? randomUUID();
    operator = await withRecordTransaction(store, async (tx) => {
      store.users.put(tx, {
        _id: userId, email: operatorEmail, passwordHash: hashSecret(seededOperator.password), identities: [], emailVerified: false,
        status: seededOperator.status ?? 'active', failedAttempts: 0, passwordUpdatedAt: now, principalId, createdAt: now, updatedAt: now
      });
      store.principals.register(tx, principalRow(principalId, 'human', seededOperator.status === 'disabled' ? 'suspended' : 'active', 'user', userId, now));
      const self = createRecorder({ store, config: record, ...selfContext({ id: principalId, kind: 'human' }, correlation_id) });
      eventsEmitted += (await self.emit(tx, [{ type: 'PrincipalRegistered', subject: principalId, body: { kind: 'human', source: 'seed', realm } }])).length;
      return { _id: userId, principalId, status: seededOperator.status };
    });
    usersCreated++;
    operatorCreatedHere = true;
  }
  if (!operator && !automation) throw new Error(`The operator ${operatorEmail} is neither in the pool nor in the seed file; pass --as=<email> naming an existing user`);
  const actor = automation ?? await ensureUserPrincipal(store, operator!);
  const recorder = createRecorder({ store, config: record, ...operatorContext(actor, correlation_id) });
  // A pipeline is registered, by itself, in the first transaction that records for it. Asked in every one: a
  // caller that holds the writes back (a plan's rehearsal) has registered nothing, and is judged as the apply is.
  const emit = async (tx: Transaction, acts: Act[]): Promise<void> => {
    const registration: Act[] = [];
    if (pipeline && !(await store.principals.get(actor.id))) {
      store.principals.register(tx, principalRow(actor.id, 'workload', 'active', 'pipeline', pipeline, now));
      registration.push({ type: 'PrincipalRegistered', subject: actor.id, body: { kind: 'workload', source: 'seed', realm } });
    }
    eventsEmitted += (await recorder.emit(tx, [...registration, ...acts])).length;
  };
  // Like the operator, the pipeline is on the record before anything else is written.
  if (pipeline) await withRecordTransaction(store, (tx) => emit(tx, []));

  for (const app of config.applications) {
    // Each credential (OAuth client) under the application. Structure is reconciled every run; the
    // secret hash is written once on insert and never again — see credentialUpdate. A machine credential
    // is a principal (ADR-0022): registered when inserted, its declared roles seats that follow the diff.
    for (const c of app.credentials ?? []) {
      const before = await store.clients.get(c.id);
      const kind = clientPrincipalKind({ grantTypes: c.grantTypes, claims: c.claims });
      const update = credentialUpdate(c, app.id, now);
      const principalId = !before && kind ? mintPrincipalId(kind) : undefined;
      const acts: Act[] = [];
      if (principalId && kind) {
        acts.push({ type: 'PrincipalRegistered', subject: principalId, body: { kind, source: 'seed', realm } });
        acts.push(...seatChanges(principalId, app.id, [], declaredRoles(c.claims), 'O1'));
      } else if (kind && before) {
        const principal = await ensureClientPrincipal(store, { ...before, grantTypes: c.grantTypes, claims: c.claims });
        if (principal) acts.push(...seatChanges(principal.id, app.id, declaredRoles(before.claims), declaredRoles(c.claims), 'O1'));
      }
      await withRecordTransaction(store, async (tx) => {
        store.clients.upsert(tx, c.id, update.$set, { ...(update.$setOnInsert ?? {}), ...(principalId ? { principalId } : {}) }, now);
        if (principalId && kind) store.principals.register(tx, principalRow(principalId, kind, 'active', 'client', c.id, now));
        await emit(tx, acts);
      });
      clientsUpserted++;
    }
  }

  // A sign-up policy's first values, after the credential it names is there (maestro ADR-0101 §9): a policy
  // that is there is left as it is, so no run puts back a number or lifts a pause.
  const policies = createSignupPolicyService({ store, now: () => now });
  for (const app of config.applications) {
    if (app.signupPolicy) {
      await policies.setIfAbsent(app.id, app.signupPolicy, { subject: pipeline ?? operator!._id, prn: actor.id, method: 'SEED', path: 'seed' });
    }
  }

  for (const u of config.users) {
    const email = normalizeEmail(u.email);
    // Never clobber an existing account's credentials on re-run, but always reconcile its assignments
    // below (idempotent) — this is what keeps the bootstrap operator's console access guaranteed.
    let userId: string;
    const existing = await store.users.getByEmail(email);
    if (existing) {
      userId = existing._id;
      await ensureUserPrincipal(store, existing);
      if (!(email === operatorEmail && operatorCreatedHere)) usersSkipped++;
    } else {
      const principalId = mintPrincipalId('human');
      userId = u.id ?? randomUUID();
      await withRecordTransaction(store, async (tx) => {
        store.users.put(tx, {
          _id: userId, email, passwordHash: hashSecret(u.password), identities: [], emailVerified: false,
          status: u.status ?? 'active', failedAttempts: 0, passwordUpdatedAt: now, principalId, createdAt: now, updatedAt: now
        });
        store.principals.register(tx, principalRow(principalId, 'human', u.status === 'disabled' ? 'suspended' : 'active', 'user', userId, now));
        await emit(tx, [{ type: 'PrincipalRegistered', subject: principalId, body: { kind: 'human', source: 'seed', realm } }]);
      });
      usersCreated++;
    }
    const principal = await ensureUserPrincipal(store, { _id: userId, principalId: (await store.users.get(userId))?.principalId });

    // Application assignments (ADR-0019/0020): entitlement + app-scoped roles. Upserted every run so the
    // seed is the safety net for the operator — the bootstrap operator always keeps its console
    // assignment and thus console access. Each role that changes hands is a seat on the record.
    for (const a of u.assignments ?? []) {
      await withRecordTransaction(store, async (tx) => {
        const before = await store.assignments.get(userId, a.application);
        store.assignments.put(tx, {
          userId, applicationId: a.application, roles: a.roles ?? [], status: 'active',
          createdBy: before?.createdBy ?? 'seed', createdAt: before?.createdAt ?? now, updatedAt: now
        });
        const wasActive = before && before.status !== 'suspended' ? (before.roles ?? []) : [];
        await emit(tx, seatChanges(principal.id, a.application, wasActive, a.roles ?? [], 'O0'));
      });
      assignmentsUpserted++;
    }
  }

  return { appsUpserted, clientsUpserted, usersCreated, usersSkipped, assignmentsUpserted, eventsEmitted, operatorPrincipalId: actor.id };
}

// Only hit the table when run as a script — importing the pure helpers (tests) must not.
// Same guard as scripts/dump-seed.ts.
const invokedDirectly = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (invokedDirectly) {
  main().catch((err) => { console.error(err.message ?? err); process.exitCode = 1; });
}
