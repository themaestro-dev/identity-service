import { randomUUID, randomBytes } from 'crypto';
import { CONFIG } from '../config.js';
import { hashSecret } from '../utils/hash.js';
import { rotateSigningKey, listPublicKeys } from '../utils/key-store.js';
import { activeSessionsOf, endSessionsInBatches, SessionsCutShort } from './person-sessions.js';
import { generateInviteCode, inviteCodeDigest, deriveInviteStatus } from './invites.js';
import { operatorStanding, OPERATOR_GUARD } from './operators.js';
import { LANGUAGES, type Language } from '../look/words.js';
import { passScopeProblem } from './signup-rules.js';
import type { Logger } from '../utils/logger.js';
import type { AppRole, ApplicationDocument, AssignmentDocument, OAuthClientDocument, UserDocument } from '../models/index.js';
import { ConditionFailed, type Store, type Transaction } from '../db/index.js';
import {
  ActRefused,
  clientPrincipalKind,
  createRecorder,
  ensureClientPrincipal,
  ensureUserPrincipal,
  isBodyToken,
  mintPrincipalId,
  principalRow,
  realmOf,
  setPrincipalStatus,
  withRecordTransaction,
  type Act,
  type ActContext,
  type RecordConfig,
  type Recorder
} from '../record/index.js';

const EMAIL_RE = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;

/** A management failure with an HTTP status + machine code (mapped by the route / MCP adapter). */
export class AdminServiceError extends Error {
  constructor(message: string, public readonly status: number, public readonly code: string) {
    super(message);
    this.name = new.target.name;
  }
}

export interface AdminServiceDependencies {
  /** The table (ADR-0023). Injectable so tests drive the service over a table of their own. */
  store: Store;
  now?: () => Date;
  logger?: Logger;
  /**
   * maestro's record (ADR-0022). With it wired, every act that registers, suspends, reinstates a
   * principal or changes a seat is emitted to the spine in the same transaction — and needs the act
   * context (who is acting) the route or MCP tool resolved at the edge. The container always wires it;
   * it is optional only so a unit test can exercise an operation without the registry.
   */
  record?: RecordConfig;
  /** The deployment's token lifetimes, in seconds — what `revoke_sessions` tells its caller about. Default: `CONFIG.oauth`. */
  lifetimes?: { accessTokenTtlSec: number; refreshTokenTtlSec: number };
}

/** Who made a `revoke_sessions` call and by which door, as its audit entry names them. */
export interface RevokeSessionsCaller {
  clientId?: string;
  subject?: string;
  method: string;
  path: string;
}

export interface RevokeSessionsResult {
  email: string;
  /** The client the call named, or null for every client of the person's. */
  clientId: string | null;
  /** How many sessions were ended; 0 when the call found none, and then nothing was ended. */
  ended: number;
  /** An access token already issued is not recalled; this is how long one can still be good, at most. */
  accessTokenLifetimeMinutes: number;
  message: string;
}

/** An Application (ADR-0020) — a product: owns its name, default audience, role catalogue, and the
 *  protected resources it exposes. */
export interface CreateApplicationInput {
  id?: string;             // stable application id; omit to generate a UUID
  name: string;
  audience?: string;       // default token `aud` for tokens minted through this app's credentials
  roles?: AppRole[];       // the application's role catalogue
  /** Protected resources this app owns — the RFC 8707 `resource` values its credentials may bind a
   *  token to (ADR-0009 Phase 2), e.g. its MCP endpoint URL. */
  resources?: string[];
  /** Tokens carry the person's account id as `sub`, however they signed in (maestro ADR-0101 §7). */
  accountSubject?: boolean;
  /** The language of its sign-in page's own words; English when absent (maestro ADR-0101 §8). */
  language?: Language;
}

/** A credential under an application (ADR-0020) — an OAuth client (web / machine-runtime / CI). */
export interface CreateClientInput {
  applicationId: string;   // REQUIRED: the application this credential belongs to (ADR-0020)
  /** Optional stable client id (becomes the OAuth `client_id` / the document `_id`). Omit to generate a UUID. */
  id?: string;
  name: string;
  grantTypes: string[];
  scopes?: string[];
  redirectUris?: string[];
  audience?: string;       // optional per-credential audience OVERRIDE (else inherits the application's)
  subject?: string;
  isConfidential?: boolean;
  /**
   * Additive token claims (US-0086) merged into this credential's `client_credentials` token — e.g. a
   * product_runtime credential's `{ role: 'product_runtime', email: 'runtime@…' }`. Registered claims
   * (`iss`/`aud`/`exp`/`sub`) are always set by the signer and cannot be overridden.
   */
  claims?: Record<string, unknown>;
}

export interface CreateUserInput {
  email: string;
  password: string;
}

/** Who named or took back a Google address, and by which door, as the audit entry names them. */
export interface GoogleNamingCaller {
  clientId?: string;
  subject?: string;
  /** The maestro principal behind the token, where it names one. */
  prn?: string;
  method: string;
  path: string;
}

export interface CreateInviteInput {
  applicationId: string;   // the application this invite entitles the redeemer to (ADR-0020, required)
  email?: string;          // optional binding — redemption then requires this address and vouches it
  roles?: string[];        // app-scoped roles granted on redemption; validated against the app's catalogue
  maxUses?: number;        // default 1; >1 for cohort codes
  expiresInHours?: number; // default 7 days
  note?: string;
  createdBy?: string;      // acting principal, threaded from the route/MCP layer for the audit trail
}

export interface AssignUserInput {
  email: string;           // the user to entitle
  applicationId: string;   // the application
  roles?: string[];        // app-scoped roles (subset of the application's catalogue)
  createdBy?: string;
}

const INVITE_DEFAULT_TTL_HOURS = 24 * 7;

function newSecret(): string {
  return randomBytes(32).toString('base64url');
}

function requireBoolean(value: unknown, field: string): boolean {
  if (typeof value !== 'boolean') throw new AdminServiceError(`${field} must be true or false`, 400, 'invalid_input');
  return value;
}

function requireLanguage(value: unknown): Language {
  if (!LANGUAGES.includes(value as Language)) throw new AdminServiceError(`language must be one of ${LANGUAGES.join(', ')}`, 400, 'invalid_input');
  return value as Language;
}

/** The roles a machine credential declares in its `claims.roles` — its seats on maestro's record. */
function declaredRoles(claims?: Record<string, unknown>): string[] {
  const roles = claims?.roles;
  if (Array.isArray(roles)) return roles.filter((r): r is string => typeof r === 'string' && r.length > 0);
  if (typeof roles === 'string') return roles.split(/[\s,]+/).filter(Boolean);
  return [];
}

/** Validate + normalize an application role catalogue (ADR-0019): each entry needs a non-empty `key`. */
function normalizeRoleCatalogue(roles?: AppRole[]): AppRole[] {
  if (roles === undefined) return [];
  if (!Array.isArray(roles)) throw new AdminServiceError('roles must be an array of { key, name?, description? }', 400, 'invalid_input');
  const seen = new Set<string>();
  return roles.map((r) => {
    if (!r || typeof r.key !== 'string' || !r.key.trim()) throw new AdminServiceError('each role needs a non-empty key', 400, 'invalid_input');
    const key = r.key.trim();
    // A role key is a SEAT on maestro's record (ADR-0022) and a body token there: an identifier, never
    // prose. Refused here so a catalogue never holds a role whose grant could not be recorded.
    if (!isBodyToken(key)) throw new AdminServiceError(`role key "${key}" must be an identifier (letters, digits, . _ : @ / + = # -), not free text`, 400, 'invalid_input');
    if (seen.has(key)) throw new AdminServiceError(`duplicate role key "${key}"`, 400, 'invalid_input');
    seen.add(key);
    return { key, name: typeof r.name === 'string' ? r.name : undefined, description: typeof r.description === 'string' ? r.description : undefined };
  });
}

/**
 * Validate + normalize an application's protected-resource registry (ADR-0009 Phase 2). A resource
 * indicator is matched as an exact string at token time, so anything that is not an absolute,
 * fragment-free URI could never match what a client sends — refuse it here rather than store a resource
 * that silently never validates.
 */
function normalizeResources(resources?: string[]): string[] {
  if (resources === undefined) return [];
  if (!Array.isArray(resources)) throw new AdminServiceError('resources must be an array of absolute resource URIs', 400, 'invalid_input');
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const r of resources) {
    if (typeof r !== 'string' || !r.trim()) throw new AdminServiceError('each resource must be a non-empty string', 400, 'invalid_input');
    const value = r.trim();
    let parsed: URL;
    try {
      parsed = new URL(value);
    } catch {
      throw new AdminServiceError(`resource "${value}" must be an absolute URI`, 400, 'invalid_input');
    }
    if (parsed.hash) throw new AdminServiceError(`resource "${value}" must not carry a fragment`, 400, 'invalid_input');
    if (seen.has(value)) throw new AdminServiceError(`duplicate resource "${value}"`, 400, 'invalid_input');
    seen.add(value);
    normalized.push(value);
  }
  return normalized;
}

/** Assert every requested role exists in the application's catalogue (ADR-0019/0020). */
function assertRolesInCatalogue(roles: string[], catalogue: AppRole[], applicationId: string): void {
  const keys = new Set(catalogue.map((r) => r.key));
  const stray = roles.find((r) => !keys.has(r));
  if (stray) throw new AdminServiceError(`Role "${stray}" is not in application ${applicationId}'s role catalogue`, 400, 'invalid_role');
}

export function createAdminService(deps: AdminServiceDependencies) {
  const nowFn = deps.now ?? (() => new Date());
  const { store } = deps;

  // --- maestro's record (ADR-0022) ---

  /** The recorder for this act, or null when the record is not wired. With it wired, an act without a
   *  known actor is refused: there is nobody to attribute it to, so it is not performed. */
  function recorderFor(ctx: ActContext | undefined): Recorder | null {
    if (!deps.record) return null;
    if (!ctx) throw new ActRefused('This act has no acting principal and cannot be recorded; it is not performed.', 403, 'unattributed_act');
    return createRecorder({ store, config: deps.record, actor: ctx.actor, correlation_id: ctx.correlation_id, logger: deps.logger, now: () => nowFn().toISOString() });
  }

  /** Run the act's writes and its emit as one unit (ADR-0023 §3). */
  const transact = <T>(fn: (tx: Transaction) => Promise<T>): Promise<T> => withRecordTransaction(store, fn, deps.logger);

  const realm = () => realmOf(deps.record?.workspaceId ?? 'ws-identity-dev');

  /** One `SeatOccupancyChanged` per role that changed hands, for a human's assignment. */
  function seatChanges(principal: string, applicationId: string, before: readonly string[], after: readonly string[]): Act[] {
    const was = new Set(before);
    const is = new Set(after);
    const acts: Act[] = [];
    for (const seat of after) if (!was.has(seat)) acts.push({ type: 'SeatOccupancyChanged', subject: principal, body: { seat, application: applicationId, change: 'granted', oversight_level: 'O0' } });
    for (const seat of before) if (!is.has(seat)) acts.push({ type: 'SeatOccupancyChanged', subject: principal, body: { seat, application: applicationId, change: 'revoked', oversight_level: 'O0' } });
    return acts;
  }

  /** The roles an assignment actually confers: none while it is suspended. */
  const effectiveRoles = (a: { roles?: string[]; status?: string } | null | undefined): string[] =>
    a && a.status !== 'suspended' ? (a.roles ?? []) : [];

  // --- The acts the service refuses (maestro ADR-0088 §2) ---

  /** A person does not take their own user away. The actor is compared as a principal, so it holds for either door. */
  function refuseOwnUser(user: UserDocument, act: 'disable' | 'delete', ctx?: ActContext): void {
    if (!ctx || ctx.actor.principal !== user.principalId) return;
    throw new AdminServiceError(`You cannot ${act} your own user. Another operator has to do it.`, 409, 'own_user');
  }

  /**
   * Inside the transaction of an act that disables or deletes this person: refuse it if they can operate the
   * realm and nobody else could. Every such act advances the guard, whoever it is about, and reads it before
   * it reads the realm: of two that read the same realm one fails its condition, is run again from its reads
   * and decides on what is then true. A person given the role after the read is caught the same way.
   */
  async function keepAnOperator(tx: Transaction, userId: string): Promise<void> {
    const seen = await store.counters.read(OPERATOR_GUARD);
    store.counters.advance(tx, OPERATOR_GUARD, seen, 1);
    const standing = await operatorStanding(store);
    if (!(await store.assignments.listByUser(userId)).some(standing.confers)) return;
    const user = await store.users.get(userId);
    if (!user || user.status === 'disabled') return;
    if (!(await standing.hasAnother(userId))) {
      throw new AdminServiceError(
        `${user.email} is the last person who can operate the realm: nobody else holds an operator role (${CONFIG.admin.operatorRoles.join(', ')}) with an account that is not disabled and a way to sign in. Give another person the role first.`,
        409, 'last_operator'
      );
    }
  }

  /** A role somebody holds stays in its catalogue; a suspended assignment holds its roles too. */
  async function refuseHeldRoleRemoval(application: { _id: string; roles?: AppRole[] }, catalogue: AppRole[]): Promise<void> {
    const kept = new Set(catalogue.map((r) => r.key));
    const removed = (application.roles ?? []).map((r) => r.key).filter((key) => !kept.has(key));
    if (removed.length === 0) return;
    const members = await store.assignments.listByApplicationConsistently(application._id);
    const users = await store.users.getMany(members.map((a) => a.userId));
    const emails = new Map(users.map((u) => [u._id, u.email]));
    const held = removed.flatMap((role) => {
      const holders = members
        .filter((a) => a.roles?.includes(role) && emails.has(a.userId))
        .map((a) => `${emails.get(a.userId)}${a.status === 'suspended' ? ' (suspended)' : ''}`)
        .sort();
      return holders.length > 0 ? [`"${role}" is held by ${holders.join(', ')}`] : [];
    });
    if (held.length === 0) return;
    throw new AdminServiceError(`The catalogue was not saved: role ${held.join('; role ')}. Take the role from each of them before removing it.`, 409, 'role_held');
  }

  /** The assignments and seats a deletion carries in its one transaction; its other writes fit beside them. */
  const DELETION_CARRIES = 80;

  /** The assignments too many for that transaction, to be revoked ahead of it: none, for all but a very wide person. */
  function beyondOneDeletion(assignments: AssignmentDocument[]): AssignmentDocument[] {
    let carried = 0;
    return assignments.filter((a) => (carried += 1 + effectiveRoles(a).length) > DELETION_CARRIES);
  }

  /**
   * Revoke a set of assignments, each with the seats it conferred, one transaction per assignment — what
   * a deletion cascades to. A transaction holds at most a hundred writes and an application may have more
   * members than that; each step is atomic on its own, the counter serialises them, and a run cut short
   * leaves the rest to the next call. Events chain by causation to the first of the whole act.
   */
  async function revokeAssignments(
    assignments: AssignmentDocument[],
    recorder: Recorder | null,
    guard?: (tx: Transaction, assignment: AssignmentDocument) => Promise<void>
  ): Promise<string | null> {
    let causation: string | null = null;
    for (const a of assignments) {
      const roles = effectiveRoles(a);
      // The principal is backfilled before the transaction, so a pool that predates the registry still records its revocations.
      const user = recorder && roles.length > 0 ? await store.users.get(a.userId) : null;
      const principal = user ? await ensureUserPrincipal(store, user) : null;
      const emitted = await transact(async (tx) => {
        await guard?.(tx, a);
        store.assignments.delete(tx, a.userId, a.applicationId);
        return recorder && principal ? recorder.emit(tx, seatChanges(principal.id, a.applicationId, roles, []), causation) : [];
      });
      causation ??= emitted[0]?.event_id ?? null;
    }
    return causation;
  }

  // --- Applications (ADR-0020): the product-level registration ---

  /** An application without its look, which has a read of its own (services/looks.ts): a logo is bulk. And
   *  without its sign-up policy, which only the operator reads (services/signup-policy.ts). */
  const registration = ({ look: _look, signupPolicy: _policy, ...rest }: ApplicationDocument) => rest;

  async function listApplications() {
    return (await store.applications.list()).map(registration);
  }

  async function getApplication(id: string) {
    const app = await store.applications.get(id);
    if (!app) throw new AdminServiceError('Application not found', 404, 'application_not_found');
    return registration(app);
  }

  /** Create an application. */
  async function createApplication(input: CreateApplicationInput): Promise<{ applicationId: string }> {
    if (!input.name?.trim()) throw new AdminServiceError('name is required', 400, 'invalid_input');
    const roles = normalizeRoleCatalogue(input.roles);
    const resources = normalizeResources(input.resources);
    const accountSubject = input.accountSubject === undefined ? undefined : requireBoolean(input.accountSubject, 'accountSubject');
    const language = input.language === undefined || input.language === null ? undefined : requireLanguage(input.language);
    const applicationId = input.id?.trim() || randomUUID();
    // An application id names the application on maestro's record (ADR-0022, `SeatOccupancyChanged`)
    // and must be a body token there; refused here rather than at the first assignment.
    if (!isBodyToken(applicationId)) throw new AdminServiceError(`application id "${applicationId}" must be an identifier (letters, digits, . _ : @ / + = # -), not free text`, 400, 'invalid_input');
    try {
      await store.applications.create({
        _id: applicationId, name: input.name, audience: input.audience, roles, resources,
        ...(accountSubject !== undefined ? { accountSubject } : {}),
        ...(language !== undefined ? { language } : {})
      }, nowFn());
    } catch (err) {
      if (err instanceof ConditionFailed) throw new AdminServiceError(`Application '${applicationId}' already exists`, 409, 'application_exists');
      throw err;
    }
    deps.logger?.info?.({ applicationId }, 'admin created application');
    return { applicationId };
  }

  /** Delete an application. Refuses while it still has credentials (delete or move those first). Every
   *  seat its assignments conferred is revoked on the record (ADR-0022). */
  async function deleteApplication(applicationId: string, ctx?: ActContext): Promise<{ applicationId: string; deleted: true }> {
    const recorder = recorderFor(ctx);
    const credentials = await store.clients.countByApplication(applicationId);
    if (credentials > 0) throw new AdminServiceError(`Application still has ${credentials} credential(s); delete them first`, 409, 'application_has_credentials');
    const exists = await store.applications.get(applicationId);
    if (!exists) throw new AdminServiceError('Application not found', 404, 'application_not_found');
    await revokeAssignments(await store.assignments.listByApplication(applicationId), recorder);
    try {
      await transact(async (tx) => { store.applications.delete(tx, applicationId); });
    } catch (err) {
      if (err instanceof ConditionFailed) throw new AdminServiceError('Application not found', 404, 'application_not_found');
      throw err;
    }
    deps.logger?.info?.({ applicationId }, 'admin deleted application');
    return { applicationId, deleted: true };
  }

  async function getApplicationRoles(applicationId: string): Promise<AppRole[]> {
    const app = await getApplication(applicationId);
    return app.roles ?? [];
  }

  /** Replace an application's role catalogue. A role a member holds cannot be dropped from it. */
  async function setApplicationRoles(applicationId: string, roles: AppRole[]): Promise<AppRole[]> {
    const catalogue = normalizeRoleCatalogue(roles);
    await refuseHeldRoleRemoval(await getApplication(applicationId), catalogue);
    const signedUpTo = (await store.applications.get(applicationId))?.signupPolicy?.role;
    if (signedUpTo && !catalogue.some((r) => r.key === signedUpTo)) {
      throw new AdminServiceError(`The catalogue was not saved: role "${signedUpTo}" is the one the sign-up policy gives a new person. Change the policy first.`, 409, 'role_in_signup_policy');
    }
    const updated = await store.applications.update(applicationId, { roles: catalogue, updatedAt: nowFn() });
    if (!updated) throw new AdminServiceError('Application not found', 404, 'application_not_found');
    deps.logger?.info?.({ applicationId, roles: catalogue.length }, 'admin set application role catalogue');
    return updated.roles ?? [];
  }

  async function getApplicationResources(applicationId: string): Promise<string[]> {
    const app = await getApplication(applicationId);
    return app.resources ?? [];
  }

  /** Replace an application's protected-resource registry (ADR-0009 Phase 2). Tokens already bound to a
   *  resource dropped here keep their `aud` until they expire — the registry gates *issuance*, and a
   *  refresh re-mints against the same resource, so revoke the session to cut an in-flight chain off. */
  async function setApplicationResources(applicationId: string, resources: string[]): Promise<string[]> {
    const registry = normalizeResources(resources);
    const updated = await store.applications.update(applicationId, { resources: registry, updatedAt: nowFn() });
    if (!updated) throw new AdminServiceError('Application not found', 404, 'application_not_found');
    deps.logger?.info?.({ applicationId, resources: registry.length }, 'admin set application resource registry');
    return updated.resources ?? [];
  }

  /**
   * Whether tokens of an application carry the person's account id as `sub` (maestro ADR-0101 §7). Changing
   * it changes what Google sign-ins are called from the next token on, a refresh of an old chain included.
   */
  async function setApplicationAccountSubject(applicationId: string, value: unknown): Promise<boolean> {
    const accountSubject = requireBoolean(value, 'accountSubject');
    // Turned off under a client that offers both ways, the service would not start again.
    if (!accountSubject) {
      const both = (await store.clients.list(applicationId)).map((c) => c._id).filter((id) => CONFIG.google.offerBothClients.includes(id));
      if (both.length > 0) {
        throw new AdminServiceError(
          `${both.join(', ')} offers Google and a password, which needs the account id as subject. Take it out of GOOGLE_AND_PASSWORD_CLIENTS first.`,
          409, 'offers_both_ways'
        );
      }
    }
    const updated = await store.applications.update(applicationId, { accountSubject, updatedAt: nowFn() });
    if (!updated) throw new AdminServiceError('Application not found', 404, 'application_not_found');
    deps.logger?.info?.({ applicationId, accountSubject }, 'admin set application account subject');
    return accountSubject;
  }

  /** The language of an application's sign-in page (maestro ADR-0101 §8); `null` removes it, which is English. */
  async function setApplicationLanguage(applicationId: string, value: unknown): Promise<Language | null> {
    const language = value === null ? null : requireLanguage(value);
    const updated = await store.applications.update(applicationId, { language: language ?? undefined, updatedAt: nowFn() });
    if (!updated) throw new AdminServiceError('Application not found', 404, 'application_not_found');
    deps.logger?.info?.({ applicationId, language }, 'admin set application language');
    return language;
  }

  // --- Credentials (OAuth clients under an application) ---

  /** List credentials — all, or (with applicationId) just one application's. Never exposes secretHash. */
  async function listClients(applicationId?: string) {
    return store.clients.list(applicationId);
  }

  /** Register a credential under an application. Returns the generated secret ONCE (only its hash stored).
   *  A `client_credentials` credential is a machine PRINCIPAL — an agent or a workload — and is registered
   *  on maestro's record (ADR-0022); the roles its `claims.roles` declare are seats granted to it. */
  async function createClient(input: CreateClientInput, ctx?: ActContext): Promise<{ clientId: string; secret: string; principalId?: string }> {
    if (!input.applicationId?.trim()) throw new AdminServiceError('applicationId is required', 400, 'invalid_input');
    if (!input.name?.trim()) throw new AdminServiceError('name is required', 400, 'invalid_input');
    if (!Array.isArray(input.grantTypes) || input.grantTypes.length === 0) {
      throw new AdminServiceError('grantTypes must be a non-empty array', 400, 'invalid_input');
    }
    if (input.claims !== undefined && (typeof input.claims !== 'object' || input.claims === null || Array.isArray(input.claims))) {
      throw new AdminServiceError('claims must be an object', 400, 'invalid_input');
    }
    const scopeProblem = passScopeProblem(input.scopes ?? []);
    if (scopeProblem) throw new AdminServiceError(`The credential was not registered: ${scopeProblem}`, 400, 'invalid_input');
    const application = await store.applications.get(input.applicationId);
    if (!application) throw new AdminServiceError('Application not found', 404, 'application_not_found');

    const clientId = input.id?.trim() || randomUUID();
    // A client already named to offer both ways needs one subject per person, or the service does not start.
    if (CONFIG.google.offerBothClients.includes(clientId) && !application.accountSubject) {
      throw new AdminServiceError(
        `${clientId} is named in GOOGLE_AND_PASSWORD_CLIENTS, so its application must have accountSubject set first.`,
        409, 'offers_both_ways'
      );
    }
    const secret = newSecret();
    const recorder = recorderFor(ctx);
    const kind = clientPrincipalKind({ grantTypes: input.grantTypes, claims: input.claims });
    const principalId = recorder && kind ? mintPrincipalId(kind) : undefined;
    const now = nowFn();
    const client: OAuthClientDocument = {
      _id: clientId,
      applicationId: input.applicationId,
      name: input.name,
      secretHash: hashSecret(secret),
      grantTypes: input.grantTypes,
      scopes: input.scopes ?? [],
      redirectUris: input.redirectUris ?? [],
      audience: input.audience,
      subject: input.subject,
      isConfidential: input.isConfidential ?? true,
      claims: input.claims,
      ...(principalId ? { principalId } : {}),
      createdAt: now,
      updatedAt: now
    };
    try {
      await transact(async (tx) => {
        store.clients.put(tx, client);
        if (recorder && principalId && kind) {
          const acts: Act[] = [{ type: 'PrincipalRegistered', subject: principalId, body: { kind, source: 'client_credentials', realm: realm() } }];
          for (const seat of declaredRoles(input.claims)) {
            acts.push({ type: 'SeatOccupancyChanged', subject: principalId, body: { seat, application: input.applicationId, change: 'granted', oversight_level: 'O1' } });
          }
          store.principals.register(tx, principalRow(principalId, kind, 'active', 'client', clientId, now));
          await recorder.emit(tx, acts);
        }
      });
    } catch (err) {
      if (err instanceof ConditionFailed) {
        throw new AdminServiceError(`Client '${clientId}' already exists`, 409, 'client_exists');
      }
      throw err;
    }
    deps.logger?.info?.({ clientId, applicationId: input.applicationId, principalId }, 'admin created credential');
    return { clientId, secret, ...(principalId ? { principalId } : {}) };
  }

  /** Rotate a credential secret. Returns the new secret ONCE. */
  async function rotateClientSecret(clientId: string): Promise<{ clientId: string; secret: string }> {
    const secret = newSecret();
    const updated = await store.clients.update(clientId, { secretHash: hashSecret(secret), updatedAt: nowFn() });
    if (!updated) throw new AdminServiceError('Client not found', 404, 'client_not_found');
    deps.logger?.info?.({ clientId }, 'admin rotated client secret');
    return { clientId, secret };
  }

  /** Delete a credential by id. 404 if it does not exist. A machine principal is retired on the record
   *  (ADR-0022): suspended for deletion, its declared seats revoked; the registry row stays. */
  async function deleteClient(clientId: string, ctx?: ActContext): Promise<{ clientId: string; deleted: true }> {
    const recorder = recorderFor(ctx);
    const client = await store.clients.get(clientId);
    if (!client) throw new AdminServiceError('Client not found', 404, 'client_not_found');
    const principal = recorder ? await ensureClientPrincipal(store, client) : null;
    try {
      await transact(async (tx) => {
        const acts: Act[] = [];
        if (recorder && principal) {
          for (const seat of declaredRoles(client.claims)) {
            acts.push({ type: 'SeatOccupancyChanged', subject: principal.id, body: { seat, application: client.applicationId ?? 'unknown', change: 'revoked', oversight_level: 'O1' } });
          }
          acts.push({ type: 'PrincipalSuspended', subject: principal.id, body: { reason: 'deleted' } });
          setPrincipalStatus(store, tx, principal.id, 'retired', nowFn());
        }
        store.clients.delete(tx, clientId);
        if (recorder) await recorder.emit(tx, acts);
      });
    } catch (err) {
      if (err instanceof ConditionFailed) throw new AdminServiceError('Client not found', 404, 'client_not_found');
      throw err;
    }
    deps.logger?.info?.({ clientId }, 'admin deleted credential');
    return { clientId, deleted: true };
  }

  // --- Users (local-credential IdP) ---

  /** List the deployment's local-credential users. Never exposes passwordHash. */
  async function listUsers() {
    return store.users.list();
  }

  /** Create a local-credential user. The person is registered as a HUMAN principal on maestro's record
   *  (ADR-0022), by the operator acting. Roles are per-application (ADR-0019/0020): a new user has no
   *  access until assigned to an application — `assignUser`, or an invite that carries the app + roles. */
  async function createUser(input: CreateUserInput, ctx?: ActContext): Promise<{ id: string; email: string; principalId?: string }> {
    const email = (input.email ?? '').trim().toLowerCase();
    if (!EMAIL_RE.test(email)) throw new AdminServiceError('A valid email is required', 400, 'invalid_email');
    if (!input.password || input.password.length < 1) throw new AdminServiceError('password is required', 400, 'invalid_input');
    const recorder = recorderFor(ctx);

    const existing = await store.users.getByEmail(email);
    if (existing) throw new AdminServiceError('An account with this email already exists', 409, 'email_taken');

    const id = randomUUID();
    const now = nowFn();
    const principalId = recorder ? mintPrincipalId('human') : undefined;
    const user: UserDocument = {
      _id: id,
      email,
      passwordHash: hashSecret(input.password),
      status: 'active',
      emailVerified: false,
      identities: [],
      failedAttempts: 0,
      passwordUpdatedAt: now,
      createdAt: now,
      updatedAt: now,
      ...(principalId ? { principalId } : {})
    };
    try {
      await transact(async (tx) => {
        store.users.put(tx, user);
        if (recorder && principalId) {
          store.principals.register(tx, principalRow(principalId, 'human', 'active', 'user', id, now));
          await recorder.emit(tx, [{ type: 'PrincipalRegistered', subject: principalId, body: { kind: 'human', source: 'local', realm: realm() } }]);
        }
      });
    } catch (err) {
      // The email was taken between the check and the commit: the same answer, from the transaction.
      if (err instanceof ConditionFailed && err.label === 'email') throw new AdminServiceError('An account with this email already exists', 409, 'email_taken');
      throw err;
    }
    deps.logger?.info?.({ userId: id, principalId }, 'admin created user');
    return { id, email, ...(principalId ? { principalId } : {}) };
  }

  async function resetUserPassword(email: string, password: string): Promise<void> {
    if (!password) throw new AdminServiceError('password is required', 400, 'invalid_input');
    const user = await store.users.getByEmail(email.trim().toLowerCase());
    if (!user) throw new AdminServiceError('User not found', 404, 'user_not_found');
    const updated = await store.users.update(user._id, { passwordHash: hashSecret(password), passwordUpdatedAt: nowFn(), failedAttempts: 0, lockedUntil: null, updatedAt: nowFn() });
    if (!updated) throw new AdminServiceError('User not found', 404, 'user_not_found');
    deps.logger?.info?.({ email }, 'admin reset user password');
  }

  /** Disable or re-enable a user. On the record (ADR-0022) that is `PrincipalSuspended` / `PrincipalReinstated`
   *  — emitted only when the status actually changes, so a repeated call records nothing twice. */
  async function setUserStatus(email: string, status: 'active' | 'disabled', ctx?: ActContext): Promise<void> {
    const recorder = recorderFor(ctx);
    const normalized = email.trim().toLowerCase();
    const user = await store.users.getByEmail(normalized);
    if (!user) throw new AdminServiceError('User not found', 404, 'user_not_found');
    if (status === 'disabled') refuseOwnUser(user, 'disable', ctx);
    const principal = recorder ? await ensureUserPrincipal(store, user) : null;
    await transact(async (tx) => {
      if (status === 'disabled') await keepAnOperator(tx, user._id);
      store.users.updateIn(tx, user._id, { status, updatedAt: nowFn() });
      if (!recorder || !principal) return;
      const acts: Act[] = [];
      if (status === 'disabled' && user.status !== 'disabled') acts.push({ type: 'PrincipalSuspended', subject: principal.id, body: { reason: 'disabled' } });
      if (status === 'active' && user.status !== 'active') acts.push({ type: 'PrincipalReinstated', subject: principal.id, body: { reason: user.status === 'locked' ? 'unlocked' : 'enabled' } });
      if (acts.length === 0) return;
      setPrincipalStatus(store, tx, principal.id, status === 'disabled' ? 'suspended' : 'active', nowFn());
      await recorder.emit(tx, acts);
    });
    deps.logger?.info?.({ email, status }, 'admin set user status');
  }

  /** Clear a brute-force lockout (and reactivate if locked). A user that was disabled or locked is
   *  reinstated on the record (ADR-0022); clearing counters on an active user records nothing. */
  async function unlockUser(email: string, ctx?: ActContext): Promise<void> {
    const recorder = recorderFor(ctx);
    const normalized = email.trim().toLowerCase();
    const user = await store.users.getByEmail(normalized);
    if (!user) throw new AdminServiceError('User not found', 404, 'user_not_found');
    const reinstates = Boolean(recorder) && user.status !== 'active' && user.status !== undefined;
    const principal = reinstates ? await ensureUserPrincipal(store, user) : null;
    await transact(async (tx) => {
      store.users.updateIn(tx, user._id, { failedAttempts: 0, lockedUntil: null, status: 'active', updatedAt: nowFn() });
      if (!recorder || !principal) return;
      setPrincipalStatus(store, tx, principal.id, 'active', nowFn());
      await recorder.emit(tx, [{ type: 'PrincipalReinstated', subject: principal.id, body: { reason: 'unlocked' } }]);
    });
    deps.logger?.info?.({ email }, 'admin unlocked user');
  }

  /** Link a federated identity onto an existing user (RQ-0011 US-5). */
  async function linkUserIdentity(
    email: string,
    identity: { provider: 'google'; subject: string; identityEmail?: string; emailVerified?: boolean }
  ): Promise<{ email: string; provider: string; subject: string; linked: true }> {
    if (identity?.provider !== 'google') throw new AdminServiceError("provider must be 'google'", 400, 'invalid_input');
    if (!identity.subject?.trim()) throw new AdminServiceError('subject is required', 400, 'invalid_input');
    const normalized = email.trim().toLowerCase();
    const user = await store.users.getByEmail(normalized);
    if (!user) throw new AdminServiceError('User not found', 404, 'user_not_found');

    const owner = await store.users.getByIdentity('google', identity.subject);
    if (owner && owner._id !== user._id) {
      throw new AdminServiceError('Identity is already linked to another user', 409, 'identity_linked');
    }

    const already = (user.identities ?? []).some((i) => i.provider === 'google' && i.subject === identity.subject);
    if (!already) {
      try {
        await store.users.linkIdentity(user, {
          provider: 'google',
          subject: identity.subject,
          email: identity.identityEmail?.trim().toLowerCase(),
          emailVerified: identity.emailVerified ?? false,
          linkedAt: nowFn()
        }, nowFn(), { evenIfDisabled: true });   // an operator may prepare a disabled account
      } catch (err) {
        if (err instanceof ConditionFailed && err.label === 'identity') throw new AdminServiceError('Identity is already linked to another user', 409, 'identity_linked');
        throw err;
      }
    }
    deps.logger?.info?.({ email: normalized, subject: identity.subject }, 'admin linked user identity');
    return { email: normalized, provider: 'google', subject: identity.subject, linked: true };
  }

  /** Remove a linked federated identity from a user (RQ-0011 US-5). */
  async function unlinkUserIdentity(
    email: string,
    identity: { provider: 'google'; subject: string }
  ): Promise<{ email: string; provider: string; subject: string; unlinked: true }> {
    if (identity?.provider !== 'google') throw new AdminServiceError("provider must be 'google'", 400, 'invalid_input');
    if (!identity.subject?.trim()) throw new AdminServiceError('subject is required', 400, 'invalid_input');
    const normalized = email.trim().toLowerCase();
    const user = await store.users.getByEmail(normalized);
    if (!user) throw new AdminServiceError('User not found', 404, 'user_not_found');
    const remaining = (user.identities ?? []).filter((i) => !(i.provider === 'google' && i.subject === identity.subject));
    await store.users.setIdentities(user, remaining, nowFn());
    deps.logger?.info?.({ email: normalized, subject: identity.subject }, 'admin unlinked user identity');
    return { email: normalized, provider: 'google', subject: identity.subject, unlinked: true };
  }

  // --- A Google address named on an account (maestro ADR-0101 §7, US-0575) ---

  function namingEntry(action: string, user: UserDocument, googleEmail: string, caller: GoogleNamingCaller, at: Date) {
    return {
      at,
      principalClientId: caller.clientId,
      principalSubject: caller.subject,
      action,
      method: caller.method,
      path: caller.path,
      targetType: 'user',
      targetId: user._id,
      status: 200,
      meta: { ...(caller.prn ? { principal: caller.prn } : {}), email: user.email, googleEmail }
    };
  }

  function readEmail(value: unknown, field: string): string {
    const email = typeof value === 'string' ? value.trim().toLowerCase() : '';
    if (!EMAIL_RE.test(email)) throw new AdminServiceError(`${field} must be a valid address`, 400, 'invalid_email');
    return email;
  }

  /** Why this address cannot be named on this account, or nothing. */
  async function refuseNaming(user: UserDocument, googleEmail: string): Promise<void> {
    const owner = await store.users.getByEmail(googleEmail);
    if (owner) {
      throw new AdminServiceError(
        owner._id === user._id
          ? `${googleEmail} is this account's own address: a verified Google sign-in with it joins the account already`
          : `${googleEmail} is the address of another account`,
        409, 'email_taken'
      );
    }
    // No key leads from an identity's address to its account, so the pool is read; naming is rare.
    const linked = (await store.users.list()).find((u) => (u.identities ?? []).some((i) => i.email === googleEmail));
    if (linked) {
      throw new AdminServiceError(
        linked._id === user._id ? `${googleEmail} is already linked to this account` : `${googleEmail} is a Google identity linked to another person`,
        409, 'identity_linked'
      );
    }
    const named = await store.users.getByNamedGoogleEmail(googleEmail);
    if (named && named._id !== user._id) {
      throw new AdminServiceError(`${googleEmail} is already named on another account`, 409, 'google_email_named');
    }
  }

  /**
   * Name a Google address on a person's account, so that their first sign-in with it joins this account.
   * One at a time; naming the one already named does nothing. The name and its audit entry are one write.
   */
  async function nameGoogleEmail(
    input: { email: string; googleEmail: string },
    caller: GoogleNamingCaller = { method: 'ADMIN', path: 'name_google_email' }
  ): Promise<{ email: string; googleEmail: string }> {
    const googleEmail = readEmail(input.googleEmail, 'googleEmail');
    const user = await resolveUserByEmail(readEmail(input.email, 'email'));
    await refuseNaming(user, googleEmail);
    if (user.namedGoogleEmail === googleEmail) return { email: user.email, googleEmail };
    if (user.namedGoogleEmail) {
      throw new AdminServiceError(
        `${user.email} already has ${user.namedGoogleEmail} named; take it back first`, 409, 'google_email_already_named'
      );
    }
    const now = nowFn();
    try {
      await transact(async (tx) => {
        store.users.nameGoogleEmail(tx, user._id, googleEmail, now);
        store.audit.put(tx, namingEntry('user.googleEmail.name', user, googleEmail, caller, now));
      });
    } catch (err) {
      // Changed between the read and the write: the same answers, from the transaction.
      if (err instanceof ConditionFailed && err.label === 'email') throw new AdminServiceError(`${googleEmail} is the address of an account`, 409, 'email_taken');
      if (err instanceof ConditionFailed && err.label === 'named_google_email') throw new AdminServiceError(`${googleEmail} is already named on an account`, 409, 'google_email_named');
      if (err instanceof ConditionFailed) throw new AdminServiceError('The account changed while the address was being named; read it and try again', 409, 'user_changed');
      throw err;
    }
    deps.logger?.info?.({ userId: user._id }, 'admin named a google address');
    return { email: user.email, googleEmail };
  }

  /** Take a named address back before it was used. */
  async function takeBackGoogleEmail(
    input: { email: string },
    caller: GoogleNamingCaller = { method: 'ADMIN', path: 'take_back_google_email' }
  ): Promise<{ email: string; googleEmail: string; takenBack: true }> {
    const user = await resolveUserByEmail(readEmail(input.email, 'email'));
    const googleEmail = user.namedGoogleEmail;
    const none = () => new AdminServiceError(`${user.email} has no Google address named`, 404, 'google_email_not_named');
    if (!googleEmail) throw none();
    const now = nowFn();
    try {
      await transact(async (tx) => {
        store.users.takeBackGoogleEmail(tx, user._id, googleEmail, now);
        store.audit.put(tx, namingEntry('user.googleEmail.takeBack', user, googleEmail, caller, now));
      });
    } catch (err) {
      if (err instanceof ConditionFailed) throw none();
      throw err;
    }
    deps.logger?.info?.({ userId: user._id }, 'admin took back a google address');
    return { email: user.email, googleEmail, takenBack: true };
  }

  /** Delete a local-credential user (and their assignments). 404 if it does not exist. On the record
   *  (ADR-0022) every seat they held is revoked and the principal is suspended for deletion; the registry
   *  row is retired, never removed, so the archive can still say a human acted. The user, the assignments
   *  and the events are one transaction, so a refused deletion has changed nothing. */
  async function deleteUser(email: string, ctx?: ActContext): Promise<{ email: string; deleted: true }> {
    const recorder = recorderFor(ctx);
    const normalized = email.trim().toLowerCase();
    const user = await store.users.getByEmail(normalized);
    if (!user) throw new AdminServiceError('User not found', 404, 'user_not_found');
    refuseOwnUser(user, 'delete', ctx);
    const principal = recorder ? await ensureUserPrincipal(store, user) : null;
    const causation = await revokeAssignments(
      beyondOneDeletion(await store.assignments.listByUser(user._id)),
      recorder,
      (tx) => keepAnOperator(tx, user._id)
    );
    await transact(async (tx) => {
      await keepAnOperator(tx, user._id);
      const acts: Act[] = [];
      for (const a of await store.assignments.listByUser(user._id)) {
        store.assignments.delete(tx, a.userId, a.applicationId);
        if (principal) acts.push(...seatChanges(principal.id, a.applicationId, effectiveRoles(a), []));
      }
      if (recorder && principal) {
        acts.push({ type: 'PrincipalSuspended', subject: principal.id, body: { reason: 'deleted' } });
        setPrincipalStatus(store, tx, principal.id, 'retired', nowFn());
      }
      // Read again here, so that an address named a moment ago is released with the account.
      store.users.delete(tx, (await store.users.get(user._id)) ?? user);
      if (recorder) await recorder.emit(tx, acts, causation);
    });
    deps.logger?.info?.({ email: normalized }, 'admin deleted user');
    return { email: normalized, deleted: true };
  }

  // --- Assignments (ADR-0019/0020): a user's entitlement + app-scoped roles for an application ---

  async function resolveUserByEmail(email: string): Promise<UserDocument> {
    const user = await store.users.getByEmail(email.trim().toLowerCase());
    if (!user) throw new AdminServiceError('User not found', 404, 'user_not_found');
    return user;
  }

  async function requireApplicationDoc(applicationId: string): Promise<{ _id: string; roles?: AppRole[]; name?: string }> {
    const app = await store.applications.get(applicationId);
    if (!app) throw new AdminServiceError('Application not found', 404, 'application_not_found');
    return app;
  }

  /** Assign (or re-assign) a user to an application with app-scoped roles. Idempotent upsert. On the
   *  record (ADR-0022) each role that changes hands is a `SeatOccupancyChanged`: the application's role is
   *  the seat, the assignment its occupancy; an unchanged re-assignment records nothing. */
  async function assignUser(input: AssignUserInput, ctx?: ActContext): Promise<{ email: string; applicationId: string; roles: string[]; status: string }> {
    const email = (input.email ?? '').trim().toLowerCase();
    if (!input.applicationId?.trim()) throw new AdminServiceError('applicationId is required', 400, 'invalid_input');
    const recorder = recorderFor(ctx);
    const user = await resolveUserByEmail(email);
    const application = await requireApplicationDoc(input.applicationId);
    const roles = input.roles ?? [];
    assertRolesInCatalogue(roles, application.roles ?? [], input.applicationId);
    const principal = recorder ? await ensureUserPrincipal(store, user) : null;

    const now = nowFn();
    const assignment = await transact(async (tx) => {
      const before = await store.assignments.get(user._id, input.applicationId);
      const updated: AssignmentDocument = {
        userId: user._id,
        applicationId: input.applicationId,
        roles,
        status: 'active',
        createdBy: before?.createdBy ?? input.createdBy,
        createdAt: before?.createdAt ?? now,
        updatedAt: now
      };
      store.assignments.put(tx, updated);
      if (recorder && principal) await recorder.emit(tx, seatChanges(principal.id, input.applicationId, effectiveRoles(before), roles));
      return updated;
    });
    deps.logger?.info?.({ email, applicationId: input.applicationId, roles }, 'admin assigned user to application');
    return { email, applicationId: input.applicationId, roles: assignment.roles, status: assignment.status };
  }

  /** Change an existing assignment's roles and/or status (suspend/reactivate). A suspended assignment
   *  confers no seats, so suspending revokes every role on the record and reactivating grants them back. */
  async function updateAssignment(
    email: string,
    applicationId: string,
    changes: { roles?: string[]; status?: 'active' | 'suspended' },
    ctx?: ActContext
  ): Promise<{ email: string; applicationId: string; roles: string[]; status: string }> {
    const recorder = recorderFor(ctx);
    const user = await resolveUserByEmail(email);
    if (changes.roles !== undefined) {
      const application = await requireApplicationDoc(applicationId);
      assertRolesInCatalogue(changes.roles, application.roles ?? [], applicationId);
    }
    if (changes.status !== undefined && changes.status !== 'active' && changes.status !== 'suspended') {
      throw new AdminServiceError("status must be 'active' or 'suspended'", 400, 'invalid_input');
    }
    const principal = recorder ? await ensureUserPrincipal(store, user) : null;
    const updated = await transact(async (tx) => {
      const before = await store.assignments.get(user._id, applicationId);
      if (!before) throw new AdminServiceError('Assignment not found', 404, 'assignment_not_found');
      const after: AssignmentDocument = {
        ...before,
        ...(changes.roles !== undefined ? { roles: changes.roles } : {}),
        ...(changes.status !== undefined ? { status: changes.status } : {}),
        updatedAt: nowFn()
      };
      store.assignments.put(tx, after);
      if (recorder && principal) await recorder.emit(tx, seatChanges(principal.id, applicationId, effectiveRoles(before), effectiveRoles(after)));
      return after;
    });
    deps.logger?.info?.({ email, applicationId }, 'admin updated assignment');
    return { email, applicationId, roles: updated.roles ?? [], status: updated.status };
  }

  /** Revoke a user's entitlement to an application (deletes the assignment); every seat it conferred is
   *  revoked on the record (ADR-0022). */
  async function revokeAssignment(email: string, applicationId: string, ctx?: ActContext): Promise<{ email: string; applicationId: string; revoked: true }> {
    const recorder = recorderFor(ctx);
    const user = await resolveUserByEmail(email);
    const principal = recorder ? await ensureUserPrincipal(store, user) : null;
    try {
      await transact(async (tx) => {
        const before = await store.assignments.get(user._id, applicationId);
        if (!before) throw new AdminServiceError('Assignment not found', 404, 'assignment_not_found');
        store.assignments.delete(tx, user._id, applicationId);
        if (recorder && principal) await recorder.emit(tx, seatChanges(principal.id, applicationId, effectiveRoles(before), []));
      });
    } catch (err) {
      if (err instanceof ConditionFailed) throw new AdminServiceError('Assignment not found', 404, 'assignment_not_found');
      throw err;
    }
    deps.logger?.info?.({ email, applicationId }, 'admin revoked assignment');
    return { email, applicationId, revoked: true };
  }

  /**
   * End every session a person has on one client, or on all of theirs (maestro ADR-0086 §5.3 —
   * US-0382). A refresh checks its session, so no refresh token of an ended session works again;
   * an access token already issued is not recalled and lasts until it expires. The sessions are found by
   * the person's subjects (`sub` is the user's id, or a linked identity's provider subject) through the
   * sessions' own index, and — for sessions made before they carried a client — through the refresh
   * tokens issued inside the refresh lifetime. They are ended in batches under the transaction ceiling;
   * the last batch carries the audit entry and the `SessionsRevoked` event, so a call that ends sessions
   * leaves exactly one of each. A call that finds none ends nothing, records no event and still leaves its
   * audit entry (with a count of 0), so a mistyped call is visible.
   */
  async function revokeSessions(
    input: { email: string; clientId?: string },
    ctx?: ActContext,
    caller: RevokeSessionsCaller = { method: 'ADMIN', path: 'revoke_sessions' }
  ): Promise<RevokeSessionsResult> {
    const recorder = recorderFor(ctx);
    if (typeof input.email !== 'string' || !input.email.trim()) throw new AdminServiceError('email is required', 400, 'invalid_input');
    if (input.clientId !== undefined && input.clientId !== null && typeof input.clientId !== 'string') throw new AdminServiceError('clientId must be a string', 400, 'invalid_input');
    // Only an absent (or null) client means every client. A blank one is a mistake, and the wide reading of it would end sign-ins nobody named.
    if (typeof input.clientId === 'string' && !input.clientId.trim()) throw new AdminServiceError('clientId must not be blank; leave it out to end the sessions on every client', 400, 'invalid_input');
    const clientId = typeof input.clientId === 'string' ? input.clientId.trim() : undefined;
    const user = await resolveUserByEmail(input.email);
    if (clientId) {
      // The record's event names the client as a token, so one that is not could not be recorded.
      if (!isBodyToken(clientId)) throw new AdminServiceError(`client id "${clientId}" must be an identifier, not free text`, 400, 'invalid_input');
      if (!(await store.clients.get(clientId))) throw new AdminServiceError('Client not found', 404, 'client_not_found');
    }
    const lifetimes = deps.lifetimes ?? CONFIG.oauth;
    const accessTokenLifetimeMinutes = Math.ceil(lifetimes.accessTokenTtlSec / 60);
    const at = nowFn();

    const active = (await activeSessionsOf(store, user, at, lifetimes.refreshTokenTtlSec, clientId)).map((p) => p.session);

    const principal = recorder ? await ensureUserPrincipal(store, user) : null;
    const entry = (ended: number) => ({
      at,
      principalClientId: caller.clientId,
      principalSubject: caller.subject,
      action: 'session.revoke',
      method: caller.method,
      path: caller.path,
      targetType: 'user',
      targetId: user._id,
      status: 200,
      meta: {
        ...(ctx ? { principal: ctx.actor.principal } : {}),
        person: principal?.id ?? user.principalId ?? user._id,
        client: clientId ?? 'all',
        sessions: ended
      }
    });
    const result = (ended: number): RevokeSessionsResult => ({
      email: user.email,
      clientId: clientId ?? null,
      ended,
      accessTokenLifetimeMinutes,
      message: `${ended === 0 ? 'No active session found; nothing was ended.' : `Ended ${ended} session${ended === 1 ? '' : 's'}: no refresh token of ${ended === 1 ? 'it' : 'them'} works again.`} Access tokens already issued are not recalled: each stays good until it expires, at most ${accessTokenLifetimeMinutes} minutes.`
    });

    if (active.length === 0) {
      await store.audit.create(entry(0));
      deps.logger?.info?.({ email: user.email, clientId }, 'admin found no session to revoke');
      return result(0);
    }

    // The audit entry and the event say how many sessions this call ended, written in the transaction of the
    // last batch that ended any. A batch that fails after earlier ones ended theirs is recorded for what had
    // ended by then (below), so an ended session is never without its entry and its event.
    const record = async (tx: Transaction, ended: number, cutShortOf?: number) => {
      const e = entry(ended);
      store.audit.put(tx, cutShortOf === undefined ? e : { ...e, meta: { ...e.meta, cutShort: true, of: cutShortOf } });
      if (recorder && principal) {
        await recorder.emit(tx, [{
          type: 'SessionsRevoked', subject: principal.id,
          body: { scope: clientId ? 'client' : 'all', ...(clientId ? { client: clientId } : {}), sessions: ended }
        }]);
      }
    };
    try {
      await endSessionsInBatches({
        store, transact, logger: deps.logger, act: 'revoke_sessions', sessions: active, at,
        record: (tx, ended, cutShortOf) => record(tx, ended, cutShortOf), context: { email: user.email, clientId }
      });
    } catch (err) {
      if (err instanceof SessionsCutShort) {
        throw new AdminServiceError(
          `Ended ${err.ended} of ${err.of} sessions before a write failed: the act was cut short (recorded for the ${err.ended} ended). Call again to end the rest.`,
          500, 'sessions_partially_ended'
        );
      }
      throw err;
    }
    deps.logger?.info?.({ email: user.email, clientId, sessions: active.length }, 'admin revoked sessions');
    return result(active.length);
  }

  /** List the users assigned to an application (its "members"), with their app-scoped roles. */
  async function listApplicationMembers(applicationId: string) {
    await requireApplicationDoc(applicationId);
    const assignments = await store.assignments.listByApplication(applicationId);
    const users = await store.users.getMany(assignments.map((a) => a.userId));
    const byId = new Map(users.map((u) => [u._id, u]));
    return assignments.map((a) => ({
      userId: a.userId,
      email: byId.get(a.userId)?.email,
      userStatus: byId.get(a.userId)?.status,
      status: a.status,
      roles: a.roles ?? []
    }));
  }

  /** List the applications a user is assigned to, with their app-scoped roles. */
  async function listUserAssignments(email: string) {
    const user = await resolveUserByEmail(email);
    const assignments = await store.assignments.listByUser(user._id);
    const apps = await store.applications.getMany(assignments.map((a) => a.applicationId));
    const byId = new Map(apps.map((a) => [a._id, a]));
    return assignments.map((a) => ({
      applicationId: a.applicationId,
      applicationName: byId.get(a.applicationId)?.name,
      status: a.status,
      roles: a.roles ?? []
    }));
  }

  // --- Invites (RQ-0013) ---

  /** Mint a registration invite entitling the redeemer to an application. Returns the code ONCE. */
  async function createInvite(input: CreateInviteInput): Promise<{ inviteId: string; code: string; expiresAt: Date }> {
    if (!input.applicationId?.trim()) throw new AdminServiceError('applicationId is required', 400, 'invalid_input');

    const application = await requireApplicationDoc(input.applicationId);
    const roles = input.roles ?? [];
    assertRolesInCatalogue(roles, application.roles ?? [], input.applicationId);

    const email = input.email?.trim().toLowerCase();
    if (email !== undefined && !EMAIL_RE.test(email)) {
      throw new AdminServiceError('email must be a valid address', 400, 'invalid_email');
    }
    const maxUses = input.maxUses ?? 1;
    if (!Number.isInteger(maxUses) || maxUses < 1) {
      throw new AdminServiceError('maxUses must be a positive integer', 400, 'invalid_input');
    }
    const ttlHours = input.expiresInHours ?? INVITE_DEFAULT_TTL_HOURS;
    if (!(ttlHours > 0)) throw new AdminServiceError('expiresInHours must be positive', 400, 'invalid_input');

    const now = nowFn();
    const inviteId = randomUUID();
    const code = generateInviteCode();
    const expiresAt = new Date(now.getTime() + ttlHours * 60 * 60 * 1000);
    await store.invites.create({
      _id: inviteId,
      applicationId: input.applicationId,
      codeDigest: inviteCodeDigest(code),
      email: email ?? null,
      roles,
      maxUses,
      usesRemaining: maxUses,
      expiresAt,
      revokedAt: null,
      createdBy: input.createdBy,
      note: input.note,
      createdAt: now,
      updatedAt: now
    });
    deps.logger?.info?.({ inviteId, applicationId: input.applicationId, maxUses }, 'admin created invite');
    return { inviteId, code, expiresAt };
  }

  /** List the deployment's invites with derived status. Never exposes the code or its digest. */
  async function listInvites() {
    const now = nowFn();
    const invites = await store.invites.list();
    return invites.map((invite) => {
      const { codeDigest: _digest, usesRemaining: _usesRemaining, ...rest } = invite;
      return {
        ...rest,
        usedCount: invite.maxUses - invite.usesRemaining,
        status: deriveInviteStatus(invite, now)
      };
    });
  }

  /** Revoke an invite so no further redemptions succeed. Idempotent on an already-revoked invite. */
  async function revokeInvite(inviteId: string): Promise<{ inviteId: string; revoked: true }> {
    const updated = await store.invites.revoke(inviteId, nowFn());
    if (!updated) throw new AdminServiceError('Invite not found', 404, 'invite_not_found');
    deps.logger?.info?.({ inviteId }, 'admin revoked invite');
    return { inviteId, revoked: true };
  }

  // --- Signing keys ---

  async function rotateKey() {
    const key = await rotateSigningKey();
    deps.logger?.info?.({ kid: key.kid }, 'admin rotated signing key');
    return { kid: key.kid };
  }

  async function keyStatus() {
    return listPublicKeys();
  }

  // --- Statistics (feeds the console dashboards) ---

  async function getStats() {
    const now = nowFn();
    const hourAgo = new Date(now.getTime() - 60 * 60 * 1000);
    const dayAgo = new Date(now.getTime() - 24 * 60 * 60 * 1000);

    const [
      applications, clients, users, lockedUsers, disabledUsers, assignments,
      tokensLastHour, tokensLastDay, activeRefresh, activeKeys
    ] = await Promise.all([
      store.applications.count(),
      store.clients.count(),
      store.users.count(),
      store.users.countLocked(now),
      store.users.countByStatus('disabled'),
      store.assignments.countActive(),
      store.tokens.countIssuedSince('access', hourAgo),
      store.tokens.countIssuedSince('access', dayAgo),
      store.tokens.countActiveRefresh(),
      store.signingKeys.countActive()
    ]);

    return {
      applications: { total: applications },
      clients: { total: clients },
      users: { total: users, locked: lockedUsers, disabled: disabledUsers },
      assignments: { active: assignments },
      tokens: { accessLastHour: tokensLastHour, accessLastDay: tokensLastDay, activeRefresh },
      keys: { active: activeKeys },
      at: now.toISOString()
    };
  }

  return {
    listApplications, getApplication, createApplication, deleteApplication, getApplicationRoles, setApplicationRoles,
    getApplicationResources, setApplicationResources, setApplicationAccountSubject, setApplicationLanguage,
    listClients, createClient, rotateClientSecret, deleteClient,
    listUsers, createUser, resetUserPassword, setUserStatus, unlockUser, deleteUser,
    linkUserIdentity, unlinkUserIdentity, nameGoogleEmail, takeBackGoogleEmail,
    assignUser, updateAssignment, revokeAssignment, revokeSessions, listApplicationMembers, listUserAssignments,
    createInvite, listInvites, revokeInvite,
    rotateKey, keyStatus, getStats
  };
}

export type AdminService = ReturnType<typeof createAdminService>;
