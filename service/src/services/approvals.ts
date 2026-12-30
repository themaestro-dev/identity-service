/**
 * Approval requests (maestro ADR-0063 §1, §3, §4, §7): a machine credential asks a named person to
 * authorise one or more acts; the person lists, reads, approves or refuses with their own token; a request
 * nobody answers expires. The rules here are the story's AC-1 to AC-7; the routes only carry them.
 *
 * Who may do what:
 *  - a MACHINE (a `client_credentials` credential that is a registered agent or workload principal) makes
 *    requests and reads its own; a person's token never makes one;
 *  - a PERSON lists and reads the requests that name them as approver, with a token of any client; they
 *    answer one only with a token issued to the console's client (`APPROVAL_ANSWER_CLIENTS`, read from the
 *    token's `azp`) — a token of another client (an MCP bridge's, a CLI's) or one that names none is refused
 *    — and a machine token never answers one;
 *  - anyone else who asks for a request by id is told it does not exist.
 *
 * A request moves once, from `pending` to exactly one of `approved`, `refused`, `expired`, by a conditional
 * write (`db/approvals.ts`). The move, its audit-log entry and its event through the outbox are one
 * transaction (`withRecordTransaction`): none of the three is written without the others. An expiry is
 * noticed when the request is next read, listed or answered — there is no sweeper — and, being a
 * conditional write like any other, recorded once however many readers see it at the same moment.
 *
 * What the event says is tokens only (`record/types.ts`): never an act's sentence or parameters. The audit
 * log is this service's own and names the acts (audience, action, subject, parameters' hash), not the
 * sentence or the parameters themselves.
 */
import { createHash } from 'crypto';
import { canonicalize, uuidv7 } from '@fps4/maestro-spine';
import { CONFIG } from '../config.js';
import { ConditionFailed, type Store } from '../db/index.js';
import type { ApprovalAct, ApprovalDocument, ApprovalState, JsonValue } from '../models/index.js';
import {
  createRecorder,
  ensureClientPrincipal,
  ensureUserPrincipal,
  isBodyToken,
  mintApprovalId,
  withRecordTransaction,
  type Act,
  type Actor,
  type RecordConfig
} from '../record/index.js';
import type { Logger } from '../utils/logger.js';
import { SIGNUP_PASS_SCOPE } from './signup-passes.js';

/** A refusal with its HTTP status and machine code; the route maps it. */
export class ApprovalError extends Error {
  constructor(message: string, public readonly status: number, public readonly code: string) {
    super(message);
    this.name = 'ApprovalError';
  }
}

const fail = (status: number, message: string): ApprovalError =>
  new ApprovalError(message, status, ({ 400: 'invalid_request', 401: 'unauthorized', 403: 'forbidden', 404: 'not_found', 409: 'conflict' } as Record<number, string>)[status] ?? 'error');

/** Who a verified token names, once resolved against this realm's registry. */
export type Caller =
  | { kind: 'machine'; principalId: string; principalKind: 'agent' | 'workload'; clientId: string; clientName: string; subject?: string }
  | { kind: 'person'; principalId: string; userId: string; subject: string; /** The client the token was issued to (`azp`); absent on a token issued before the claim existed. */ clientId?: string };

/** An approval as the API shows it (snake_case, like the rest of the contract). */
export interface ApprovalView {
  id: string;
  state: ApprovalState;
  created_at: string;
  expires_at: string;
  requester: { principal: string; client_id: string; client_name: string };
  approver: { principal: string; user_id: string };
  acts: Array<{
    audience: string;
    action: string;
    subject: { [key: string]: JsonValue };
    params: JsonValue;
    params_sha256: string;
    description: string;
  }>;
  /** Who answered and when; `null` while pending and once expired. */
  answered: { by: string; at: string } | null;
}

/**
 * The SHA-256 of an act's `params` as canonical JSON — RFC 8785 (keys sorted, no whitespace, numbers and
 * strings as ECMAScript writes them) — as 64 lower-case hex digits. The rule a service that checks a grant
 * applies to the parameters it was called with (README, "Approval requests").
 */
export function paramsSha256(params: unknown): string {
  return createHash('sha256').update(canonicalize(params), 'utf8').digest('hex');
}

const ACTION = /^[a-z][a-z0-9_.-]{0,63}$/;
const PRINCIPAL_HUMAN = /^prn-h-[a-z0-9][a-z0-9._-]{0,62}$/;

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
  && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);

/**
 * Keys no act's `subject` or `params` may hold, at any depth. `__proto__` (and `constructor`, `prototype`)
 * would change what a copy of the value is — `{"__proto__":{"z":1},"k":1}` copied by assignment is
 * `{"z":1,"k":1}`, so the audit entry could name a subject the request does not hold — and an empty key is
 * an attribute name DynamoDB cannot store.
 */
const REFUSED_KEYS = new Set(['', '__proto__', 'constructor', 'prototype']);

/** A number DynamoDB can keep as a map value: an integer within 2^53, or a fraction between 1e-100 and 2^53. */
const storableNumber = (n: number): boolean =>
  Number.isFinite(n) && (Number.isInteger(n) ? Number.isSafeInteger(n) : Math.abs(n) >= 1e-100);

/**
 * Why a value is not JSON this service will keep, or null: finite numbers that fit the store (integers
 * within 2^53), plain objects without a refused key, bounded depth. Naming what is wrong, so a 400 can.
 */
function jsonIssue(value: unknown, depth = 1): string | null {
  if (depth > CONFIG.approvals.maxJsonDepth) return `nests deeper than ${CONFIG.approvals.maxJsonDepth} levels`;
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return null;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return 'holds a number that is not finite';
    return storableNumber(value) ? null : `holds the number ${shown(value)}, which is outside what can be kept (integers within 2^53, fractions of at least 1e-100)`;
  }
  if (Array.isArray(value)) {
    for (const item of value) { const issue = jsonIssue(item, depth + 1); if (issue) return issue; }
    return null;
  }
  if (isPlainObject(value)) {
    for (const [key, item] of Object.entries(value)) {
      if (REFUSED_KEYS.has(key)) return key === '' ? 'holds an empty key, which is not accepted' : `holds the key '${key}', which is not accepted`;
      const issue = jsonIssue(item, depth + 1);
      if (issue) return issue;
    }
    return null;
  }
  return 'is not JSON';
}

const shown = (value: unknown): string => {
  const text = typeof value === 'string' ? value : JSON.stringify(value) ?? String(value);
  return text.length > 60 ? `${text.slice(0, 57)}...` : text;
};

interface ParsedRequest {
  approver: { principalId: string; userId: string };
  acts: ApprovalAct[];
  expiresInSec: number;
}

export interface ApprovalServiceDependencies {
  store: Store;
  /** maestro's record (ADR-0022): every move of a request is an event, so the service does not run without it. */
  record: RecordConfig;
  /** The clients whose person's tokens answer a request; `CONFIG.approvals.answerClients` when absent. */
  answerClients?: readonly string[];
  now?: () => Date;
  logger?: Logger;
}

export type Trigger = 'read' | 'list' | 'answer';

export function createApprovalService(deps: ApprovalServiceDependencies) {
  const { store, record, logger } = deps;
  const now = deps.now ?? (() => new Date());
  const limits = CONFIG.approvals;
  const answerClients = deps.answerClients ?? limits.answerClients;

  /**
   * The caller a verified token names: a machine credential that is a registered principal, or a person
   * who is an active user of this realm. Anything else is refused with 403 — the token is genuine, it
   * just names nobody who may use this surface.
   */
  async function resolveCaller(claims: Record<string, unknown>): Promise<Caller> {
    if (typeof claims.cid === 'string') {
      const client = await store.clients.get(claims.cid);
      if (!client) throw fail(403, 'The credential behind this token is not registered in this realm');
      // A credential that makes sign-up passes does that and nothing else (maestro ADR-0101 §6).
      if ((client.scopes ?? []).includes(SIGNUP_PASS_SCOPE)) throw fail(403, 'A credential that makes sign-up passes asks for nothing else');
      const principal = await ensureClientPrincipal(store, client);
      if (!principal || principal.kind === 'human') {
        throw fail(403, 'This credential is not a machine principal (an agent or a workload)');
      }
      return {
        kind: 'machine',
        principalId: principal.id,
        principalKind: principal.kind,
        clientId: client._id,
        clientName: client.name,
        ...(typeof claims.sub === 'string' ? { subject: claims.sub } : {})
      };
    }
    if (typeof claims.sub !== 'string') throw fail(403, 'The token names no principal');
    const user = await store.users.getBySubject(claims.sub);
    if (!user || user.status === 'disabled') throw fail(403, 'The token names no active user of this realm');
    const principal = await ensureUserPrincipal(store, user);
    return {
      kind: 'person',
      principalId: principal.id,
      userId: user._id,
      subject: claims.sub,
      ...(typeof claims.azp === 'string' && claims.azp !== '' ? { clientId: claims.azp } : {})
    };
  }

  /** The services this realm knows: every application's audience and every resource it owns. */
  async function knownAudiences(): Promise<Set<string>> {
    const known = new Set<string>();
    for (const app of await store.applications.list()) {
      if (app.audience) known.add(app.audience);
      for (const resource of app.resources ?? []) known.add(resource);
    }
    return known;
  }

  /** The person a `prn` names, if they are an active person of this realm. */
  async function activePerson(prn: string): Promise<{ principalId: string; userId: string } | null> {
    const principal = await store.principals.get(prn);
    if (!principal || principal.kind !== 'human' || principal.status !== 'active' || principal.subjectType !== 'user') return null;
    const user = await store.users.get(principal.subjectId);
    if (!user || user.status === 'disabled') return null;
    return { principalId: principal._id, userId: user._id };
  }

  /** The request's rules (AC-1, AC-2): everything wrong with it, named, or the parsed request. */
  async function parseRequest(body: unknown): Promise<ParsedRequest> {
    const issues: string[] = [];
    if (!isPlainObject(body)) throw fail(400, 'The body is a JSON object with an approver, acts and optionally expires_in');

    // expires_in: whole seconds, at most 24 hours.
    let expiresInSec = limits.defaultExpirySec;
    if (body.expires_in !== undefined) {
      const asked = body.expires_in;
      if (typeof asked !== 'number' || !Number.isInteger(asked) || asked < 1) {
        issues.push('expires_in is a whole number of seconds, at least 1');
      } else if (asked > limits.maxExpirySec) {
        issues.push(`expires_in is at most ${limits.maxExpirySec} seconds (24 hours)`);
      } else {
        expiresInSec = asked;
      }
    }

    let approver: { principalId: string; userId: string } | null = null;
    if (typeof body.approver !== 'string' || !PRINCIPAL_HUMAN.test(body.approver)) {
      issues.push('approver is a person\'s principal id (prn-h-…)');
    } else {
      approver = await activePerson(body.approver);
      if (!approver) issues.push('approver is not an active person of this realm');
    }

    const acts: ApprovalAct[] = [];
    let actsBytes = 0;
    if (!Array.isArray(body.acts) || body.acts.length === 0) {
      issues.push('acts is a list of at least one act');
    } else if (body.acts.length > limits.maxActs) {
      issues.push(`acts holds at most ${limits.maxActs} acts`);
    } else {
      const known = await knownAudiences();
      body.acts.forEach((raw: unknown, i: number) => {
        const at = `acts[${i}]`;
        if (!isPlainObject(raw)) { issues.push(`${at} is an object`); return; }
        const before = issues.length;

        if (typeof raw.audience !== 'string' || raw.audience === '') issues.push(`${at}.audience is missing`);
        else if (!known.has(raw.audience)) issues.push(`${at}.audience '${shown(raw.audience)}' is not a service this realm knows`);

        if (typeof raw.action !== 'string' || raw.action === '') issues.push(`${at}.action is missing`);
        else if (!ACTION.test(raw.action) || !isBodyToken(raw.action)) issues.push(`${at}.action is a lower-case token such as decide or confirm_facets`);

        let subjectBytes = 0;
        if (raw.subject === undefined || raw.subject === null) issues.push(`${at}.subject is missing`);
        else if (!isPlainObject(raw.subject) || Object.keys(raw.subject).length === 0) issues.push(`${at}.subject is an object naming what the act is about`);
        else {
          const issue = jsonIssue(raw.subject);
          if (issue) issues.push(`${at}.subject ${issue}`);
          else {
            subjectBytes = Buffer.byteLength(canonicalize(raw.subject), 'utf8');
            if (subjectBytes > limits.maxSubjectBytes) issues.push(`${at}.subject is at most ${limits.maxSubjectBytes} bytes`);
          }
        }

        let paramsBytes = 0;
        if (raw.params === undefined || raw.params === null) issues.push(`${at}.params is missing`);
        else {
          const issue = jsonIssue(raw.params);
          if (issue) issues.push(`${at}.params ${issue}`);
          else {
            paramsBytes = Buffer.byteLength(canonicalize(raw.params), 'utf8');
            if (paramsBytes > limits.maxParamsBytes) issues.push(`${at}.params is at most ${limits.maxParamsBytes} bytes`);
          }
        }

        // The sentence a person reads: one line of visible characters. A control or format character
        // (a newline, a bidi override, a zero-width space) could make the sentence say what it does not.
        let description = '';
        if (typeof raw.description !== 'string' || raw.description.trim() === '') issues.push(`${at}.description is missing`);
        else {
          description = raw.description.trim();
          if ([...description].length > limits.maxDescriptionLength) issues.push(`${at}.description is at most ${limits.maxDescriptionLength} characters`);
          else if (/[\p{C}\p{Zl}\p{Zp}]/u.test(description)) issues.push(`${at}.description is one line, with no control or invisible character`);
        }

        if (issues.length === before) {
          actsBytes += subjectBytes + paramsBytes + Buffer.byteLength(description, 'utf8');
          acts.push({
            audience: raw.audience as string,
            action: raw.action as string,
            subject: raw.subject as { [key: string]: JsonValue },
            params: raw.params as JsonValue,
            description,
            paramsSha256: paramsSha256(raw.params)
          });
        }
      });
      if (actsBytes > limits.maxActsBytes) issues.push(`the acts together are at most ${limits.maxActsBytes} bytes`);
    }

    if (issues.length > 0 || !approver) throw fail(400, issues.join('; '));
    return { approver, acts, expiresInSec };
  }

  const view = (doc: ApprovalDocument): ApprovalView => ({
    id: doc._id,
    state: doc.state,
    created_at: doc.createdAt.toISOString(),
    expires_at: doc.expiresAt.toISOString(),
    requester: { principal: doc.requester.principalId, client_id: doc.requester.clientId, client_name: doc.requester.clientName },
    approver: { principal: doc.approver.principalId, user_id: doc.approver.userId },
    acts: doc.acts.map((act) => ({
      audience: act.audience,
      action: act.action,
      subject: act.subject,
      params: act.params,
      params_sha256: act.paramsSha256,
      description: act.description
    })),
    answered: doc.answeredBy && doc.answeredAt ? { by: doc.answeredBy, at: doc.answeredAt.toISOString() } : null
  });

  /** The tokens an event carries: ids, principals, the actions in order — never a sentence or parameters. */
  const eventBody = (doc: ApprovalDocument) => ({
    approval: doc._id,
    requester: doc.requester.principalId,
    approver: doc.approver.principalId,
    actions: doc.acts.map((act) => act.action)
  });

  /** The audit-log entry's `meta`: the principal, the request, its acts by what names them — no sentence, no parameters. */
  const auditMeta = (doc: ApprovalDocument, principal: string, extra: Record<string, unknown> = {}) => ({
    principal,
    approval: doc._id,
    requester: doc.requester.principalId,
    approver: doc.approver.principalId,
    acts: doc.acts.map((act) => ({ audience: act.audience, action: act.action, subject: act.subject, params_sha256: act.paramsSha256 })),
    ...extra
  });

  /** Make a request (AC-1, AC-2): a machine's own act, in the `self` seat. */
  async function request(caller: Caller, body: unknown): Promise<ApprovalView> {
    if (caller.kind !== 'machine') throw fail(403, 'A person\'s token does not make a request; a machine credential does, naming the person who is to approve');
    const parsed = await parseRequest(body);
    const at = now();
    const doc: ApprovalDocument = {
      _id: mintApprovalId(),
      requester: { principalId: caller.principalId, clientId: caller.clientId, clientName: caller.clientName },
      approver: parsed.approver,
      acts: parsed.acts,
      state: 'pending',
      createdAt: at,
      expiresAt: new Date(at.getTime() + parsed.expiresInSec * 1000)
    };
    const actor: Actor = { principal: caller.principalId, kind: caller.principalKind, seat: 'self' };
    const recorder = createRecorder({ store, config: record, actor, correlation_id: uuidv7(), logger, now: () => at.toISOString() });
    await withRecordTransaction(store, async (tx) => {
      store.approvals.put(tx, doc);
      store.audit.put(tx, {
        at,
        principalClientId: caller.clientId,
        ...(caller.subject ? { principalSubject: caller.subject } : {}),
        action: 'approval.request',
        method: 'POST',
        path: '/v1/approvals',
        targetType: 'approval',
        targetId: doc._id,
        status: 201,
        meta: auditMeta(doc, caller.principalId)
      });
      await recorder.emit(tx, [approvalAct('ApprovalRequested', doc, eventBody(doc))]);
    }, logger);
    return view(doc);
  }

  const approvalAct = (type: Act['type'], doc: ApprovalDocument, body: Record<string, unknown>): Act =>
    ({ type, subject: doc._id, subjectType: 'approval', body });

  /**
   * A pending request past its expiry becomes `expired` (AC-6), once: the conditional write fails for
   * whoever comes second, and the entry and the event are in the winner's transaction alone. Returns the
   * request as it is now, whoever moved it.
   */
  async function settle(doc: ApprovalDocument, trigger: Trigger): Promise<ApprovalDocument> {
    const at = now();
    if (doc.state !== 'pending' || doc.expiresAt.getTime() > at.getTime()) return doc;
    // Nobody acts when a request lapses; the request is the requester's, so it is the requester's act —
    // the same attribution its ApprovalRequested had, and the same answerable human.
    const requester = await store.principals.get(doc.requester.principalId);
    const actor: Actor = { principal: doc.requester.principalId, kind: requester?.kind ?? 'workload', seat: 'self' };
    const recorder = createRecorder({ store, config: record, actor, correlation_id: uuidv7(), logger, now: () => at.toISOString() });
    try {
      await withRecordTransaction(store, async (tx) => {
        store.approvals.transition(tx, doc, { to: 'expired', at });
        store.audit.put(tx, {
          at,
          principalClientId: doc.requester.clientId,
          action: 'approval.expire',
          method: 'SYSTEM',
          path: `/v1/approvals/${doc._id}`,
          targetType: 'approval',
          targetId: doc._id,
          status: 200,
          meta: auditMeta(doc, doc.requester.principalId, { outcome: 'expired', trigger })
        });
        await recorder.emit(tx, [approvalAct('ApprovalExpired', doc, { ...eventBody(doc), outcome: 'expired' })]);
      }, logger);
    } catch (err) {
      // Someone moved it first — an answer before the expiry, or the expiry itself. Theirs stands.
      if (!(err instanceof ConditionFailed && err.label === 'approval_state')) throw err;
    }
    return (await store.approvals.get(doc._id)) ?? doc;
  }

  /** Read one request (AC-3): its requester or its approver, whole; anyone else is told there is none. */
  async function get(caller: Caller, id: string): Promise<ApprovalView> {
    const doc = await store.approvals.get(id);
    const mine = doc && (caller.kind === 'machine' ? doc.requester.principalId : doc.approver.principalId) === caller.principalId;
    if (!doc || !mine) throw fail(404, `No approval request '${shown(id)}' for this caller`);
    return view(await settle(doc, 'read'));
  }

  /** The pending requests that name the person, newest first (AC-4); an expired one is settled and left out (AC-6). */
  async function listPending(caller: Caller): Promise<ApprovalView[]> {
    if (caller.kind !== 'person') throw fail(403, 'The list is a person\'s own: the requests that name them as approver');
    const out: ApprovalView[] = [];
    for (const doc of await store.approvals.listByApprover(caller.principalId, 'pending', limits.maxListed)) {
      const current = await settle(doc, 'list');
      if (current.state === 'pending' && current.approver.principalId === caller.principalId) out.push(view(current));
    }
    return out;
  }

  /**
   * Approve or refuse (AC-5): the approver's own act, in the `self` seat, once, from the console only. A
   * second answer or one after expiry is 409; one from anyone else is 403 — a machine token included — and
   * changes nothing. Who may answer is checked before the request is read, so a refusal of that kind writes
   * nothing, tells nothing about whether the request exists, and is not a move of the request (ADR-0063 §7):
   * it is a warning in the service log, naming the principal, the request and the token's client.
   */
  async function answer(caller: Caller, id: string, outcome: 'approved' | 'refused'): Promise<ApprovalView> {
    const refuseAnswer = (message: string): never => {
      logger?.warn(
        { principal: caller.principalId, approval: id, client: caller.clientId ?? null },
        `approvals: an answer was refused: ${message}`
      );
      throw fail(403, message);
    };
    if (answerClients.length === 0) {
      return refuseAnswer('No console client is configured, so no request can be answered: set APPROVAL_ANSWER_CLIENTS to the console\'s client id');
    }
    if (caller.kind !== 'person') {
      return refuseAnswer('An agent or a service never answers a request, only the person it names');
    }
    if (!caller.clientId || !answerClients.includes(caller.clientId)) {
      return refuseAnswer('A request is answered only from the console, with the token the console signed you in with');
    }
    const found = await store.approvals.get(id);
    if (!found) throw fail(404, `No approval request '${shown(id)}'`);
    if (found.approver.principalId !== caller.principalId) throw fail(403, 'This request names another person as approver');
    const doc = await settle(found, 'answer');
    if (doc.state !== 'pending') throw fail(409, `This request is already ${doc.state}`);

    const at = now();
    const verb = outcome === 'approved' ? 'approve' : 'refuse';
    const actor: Actor = { principal: caller.principalId, kind: 'human', seat: 'self' };
    const recorder = createRecorder({ store, config: record, actor, correlation_id: uuidv7(), logger, now: () => at.toISOString() });
    try {
      await withRecordTransaction(store, async (tx) => {
        store.approvals.transition(tx, doc, { to: outcome, by: caller.principalId, at });
        store.audit.put(tx, {
          at,
          principalSubject: caller.subject,
          action: `approval.${verb}`,
          method: 'POST',
          path: `/v1/approvals/${doc._id}/${verb}`,
          targetType: 'approval',
          targetId: doc._id,
          status: 200,
          meta: auditMeta(doc, caller.principalId, { outcome })
        });
        await recorder.emit(tx, [approvalAct('ApprovalAnswered', doc, { ...eventBody(doc), outcome })]);
      }, logger);
    } catch (err) {
      if (!(err instanceof ConditionFailed && err.label === 'approval_state')) throw err;
      // Lost: another answer committed first, or the request lapsed between our read and our write.
      const latest = await store.approvals.get(id);
      const state = latest ? (await settle(latest, 'answer')).state : 'gone';
      throw fail(409, `This request is already ${state}`);
    }
    return view((await store.approvals.get(id)) as ApprovalDocument);
  }

  return { resolveCaller, request, get, listPending, approve: (c: Caller, id: string) => answer(c, id, 'approved'), refuse: (c: Caller, id: string) => answer(c, id, 'refused') };
}

export type ApprovalService = ReturnType<typeof createApprovalService>;

/** The start-up warning for an unset `APPROVAL_ANSWER_CLIENTS` (as for an unset `MAESTRO_ACCOUNTABLE`); true when it warned. */
export function warnIfNoAnswerClients(log: Pick<Logger, 'warn'>, answerClients: readonly string[] = CONFIG.approvals.answerClients): boolean {
  if (answerClients.length > 0) return false;
  log.warn('approvals: APPROVAL_ANSWER_CLIENTS is not set; no approval request can be approved or refused until it names the console\'s client (requests can still be made, read and listed)');
  return true;
}
