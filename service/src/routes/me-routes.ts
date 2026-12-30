/**
 * The person's own routes (maestro ADR-0029): `/v1/me` — who they are here (their email and the name
 * they set, maestro ADR-0062 §2) — and `/v1/me/preferences/:application` — what an application wants to
 * show them first. Called with the person's own access token, for that person only: the token
 * is verified against this service's own keys, and a machine token (`cid`) is refused, since it names no
 * person. Any application's user token will do — the document is the person's, namespaced by application.
 *
 * Not the registry: a preference authorises nothing and is not recorded on maestro's spine (ADR-0022
 * records acts on users, credentials and assignments). Not in the admin plane either — it is not an
 * operator's to see.
 *
 * A name is different: it is an act on a user, so with the record wired a change is recorded as
 * `PrincipalProfileChanged` in the same transaction, by the person in the `self` seat — who changed it
 * and when is kept, the name itself is not (ADR-0022: no free text in an event body).
 *
 * The person also looks after how they sign in (maestro ADR-0088 §4): `/v1/me/sign-in` says whether they
 * hold a password and which Google identities are linked, `/v1/me/password` changes the password with the
 * current one, and `/v1/me/identities/google/:id` removes a linked identity while another way remains.
 * `/v1/me/sign-ins` lists where they are signed in on clients that are not a connector's, ends one, or every
 * one but the token's own (`services/sign-ins.ts`).
 *
 * Every one of them finds the account from the token and takes no user id. They are counted per address
 * before the token is checked and per person after it (`utils/rate-limit.ts`): a password is guessed here,
 * and listing sign-ins reads every refresh token of the window.
 */
import express, { type NextFunction, type Request, type Response } from 'express';
import type { JWTPayload } from 'jose';
import type { Store } from '../db/index.js';
import type { UserDocument } from '../models/index.js';
import { bearerToken } from '../core/own-token.js';
import { CONFIG } from '../config.js';
import { ActRefused, ensureUserPrincipal, selfContext, type RecordConfig } from '../record/index.js';
import { createUserService, signInWaysOf, UserServiceError, type UserService } from '../services/users.js';
import logger from '../utils/logger.js';
import { createSignInsService, type SignInsCaller } from '../services/sign-ins.js';
import { createRateLimiter } from '../utils/rate-limit.js';

/** A preferences document is small by design: filters and pins, never data (ADR-0029). */
export const PREFERENCES_MAX_BYTES = 8 * 1024;

const APPLICATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export interface MeRouterDependencies {
  store: Store;
  verifyToken: (token: string) => Promise<JWTPayload>;
  now?: () => Date;
  /** maestro's record (ADR-0022). The container wires it; without it a name change is stored, not recorded. */
  record?: RecordConfig;
  /** The user service the name is set through (ADR-0022: an act on a user goes through the service layer). Built from `store` and `record` when absent. */
  users?: Pick<UserService, 'setName'>;
  /** The ceilings on the routes of how and where a person signs in. Defaults to `CONFIG.connections.rateLimit`, a person's own calls. */
  rateLimit?: { perIpPerMinute: number; globalPerMinute: number; perPersonPerMinute: number };
}

/** A verified person: their account and what their token says. */
interface Caller {
  user: UserDocument;
  claims: JWTPayload & { sub: string };
}

type Refusal = { refused: true; status: number; error: string; description: string };

const refuse = (res: Response, r: Refusal) => res.status(r.status).json({ error: r.error, error_description: r.description });

export function createMeRouter(deps: MeRouterDependencies) {
  const router = express.Router();
  const now = deps.now ?? (() => new Date());
  const users = deps.users ?? createUserService({ store: deps.store, now: deps.now, logger, record: deps.record });
  const accounts = createUserService({ store: deps.store, now: deps.now, logger, record: deps.record });

  const signIns = createSignInsService({ store: deps.store, now: deps.now, logger, record: deps.record });

  /**
   * The person the token names. A local login's `sub` is the user's id; a federated login's is the
   * provider's subject, resolved through the user's linked identity — the same person either way.
   */
  async function caller(req: Request): Promise<Caller | Refusal> {
    const token = bearerToken(req.headers.authorization);
    if (!token) return { refused: true, status: 401, error: 'unauthorized', description: 'Bearer token required' };
    let claims: JWTPayload;
    try {
      claims = await deps.verifyToken(token);
    } catch (err) {
      logger.warn({ err }, 'me: token verification failed');
      return { refused: true, status: 401, error: 'unauthorized', description: 'Invalid or expired token' };
    }
    if (typeof claims.cid === 'string' || typeof claims.sub !== 'string') {
      return { refused: true, status: 403, error: 'forbidden', description: 'A machine token names no person; this route is a person\'s own' };
    }
    const user = (await deps.store.users.get(claims.sub)) ?? (await deps.store.users.getByIdentity('google', claims.sub));
    if (!user || user.status === 'disabled') {
      return { refused: true, status: 403, error: 'forbidden', description: 'The token names no active user of this realm' };
    }
    return { user, claims: { ...claims, sub: claims.sub } };
  }

  async function person(req: Request): Promise<UserDocument | Refusal> {
    const who = await caller(req);
    return 'refused' in who ? who : who.user;
  }

  const limits = deps.rateLimit ?? CONFIG.connections.rateLimit;
  const perAddress = createRateLimiter({ limit: limits.perIpPerMinute, globalLimit: limits.globalPerMinute });
  const perPerson = createRateLimiter({
    limit: limits.perPersonPerMinute,
    globalLimit: Number.MAX_SAFE_INTEGER,
    key: (_req, res) => (res.locals.who as Caller).user._id
  });

  function fail(res: Response, err: unknown) {
    if (err instanceof UserServiceError) return res.status(err.status).json({ error: err.code, error_description: err.message });
    // An act maestro's record would refuse is not performed (ADR-0022); the reason goes to the caller.
    if (err instanceof ActRefused) return res.status(err.status).json({ error: err.code, error_description: err.message });
    logger.error({ err }, 'me: an act on the account failed');
    return res.status(500).json({ error: 'server_error', error_description: 'Internal Server Error' });
  }

  /** The person the token names, kept in `res.locals.who`, or the response already sent. */
  async function authenticate(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const who = await caller(req);
      if ('refused' in who) return void refuse(res, who);
      res.locals.who = who;
    } catch (err) {
      return void fail(res, err);
    }
    next();
  }

  const own = [perAddress, authenticate, perPerson];
  const ownContext = async (user: UserDocument) => (deps.record ? selfContext(await ensureUserPrincipal(deps.store, user)) : undefined);

  router.get('/', async (req: Request, res: Response) => {
    const who = await person(req);
    if ('refused' in who) return refuse(res, who);
    res.set('Cache-Control', 'no-store');
    return res.json({ email: who.email, name: who.name ?? null });
  });

  router.put('/', async (req: Request, res: Response) => {
    const who = await person(req);
    if ('refused' in who) return refuse(res, who);
    const body: unknown = req.body;
    if (!req.is('application/json') || typeof body !== 'object' || body === null || Array.isArray(body)) {
      return refuse(res, { refused: true, status: 400, error: 'invalid_request', description: 'The body is a JSON object' });
    }
    try {
      // The act is the person's own, in the `self` seat; the service validates, writes and records it.
      const ctx = deps.record ? selfContext(await ensureUserPrincipal(deps.store, who)) : undefined;
      const name = await users.setName(ctx, who._id, (body as { name?: unknown }).name);
      res.set('Cache-Control', 'no-store');
      return res.json({ email: who.email, name });
    } catch (err) {
      if (err instanceof UserServiceError) return res.status(err.status).json({ error: err.status === 400 ? 'invalid_request' : err.code, error_description: err.message });
      // An act maestro's record would refuse is not performed (ADR-0022); the reason goes to the caller.
      if (err instanceof ActRefused) return res.status(err.status).json({ error: err.code, error_description: err.message });
      logger.error({ err }, 'me: setting the name failed');
      return res.status(500).json({ error: 'server_error', error_description: 'Internal Server Error' });
    }
  });

  router.get('/sign-in', ...own, (_req: Request, res: Response) => {
    res.set('Cache-Control', 'no-store');
    return res.json(signInWaysOf((res.locals.who as Caller).user));
  });

  router.put('/password', ...own, async (req: Request, res: Response) => {
    const { user, claims } = res.locals.who as Caller;
    const body: unknown = req.body;
    if (!req.is('application/json') || typeof body !== 'object' || body === null || Array.isArray(body)) {
      return refuse(res, { refused: true, status: 400, error: 'invalid_request', description: 'The body is a JSON object' });
    }
    try {
      const { current, next } = body as { current?: unknown; next?: unknown };
      await accounts.changePassword(await ownContext(user), user._id, { current, next }, claims.sub);
      res.set('Cache-Control', 'no-store');
      return res.status(204).end();
    } catch (err) { return fail(res, err); }
  });

  router.delete('/identities/google/:id', ...own, async (req: Request, res: Response) => {
    const { user, claims } = res.locals.who as Caller;
    try {
      const ways = await accounts.removeIdentity(await ownContext(user), user._id, req.params.id ?? '', claims.sub);
      res.set('Cache-Control', 'no-store');
      return res.json(ways);
    } catch (err) { return fail(res, err); }
  });

  /** Whose sign-ins, and which one the call was made from. */
  const signInsCaller = (res: Response): SignInsCaller => {
    const { user, claims } = res.locals.who as Caller;
    return { user, subject: claims.sub, ...(typeof claims.sid === 'string' ? { sid: claims.sid } : {}) };
  };

  router.get('/sign-ins', ...own, async (_req: Request, res: Response) => {
    try {
      const list = await signIns.listSignIns(signInsCaller(res));
      res.set('Cache-Control', 'no-store');
      return res.json({
        sign_ins: list.map((s) => ({
          id: s.id, application: s.application, client: s.client, since: s.since, last_refreshed: s.lastRefreshed, current: s.current
        }))
      });
    } catch (err) { return fail(res, err); }
  });

  router.delete('/sign-ins/:id', ...own, async (req: Request, res: Response) => {
    try {
      const r = await signIns.endSignIn(signInsCaller(res), req.params.id ?? '');
      res.set('Cache-Control', 'no-store');
      return res.json({ ended: r.ended, access_token_lifetime_minutes: r.accessTokenLifetimeMinutes, message: r.message });
    } catch (err) { return fail(res, err); }
  });

  router.post('/sign-ins/end-others', ...own, async (_req: Request, res: Response) => {
    try {
      const r = await signIns.endOtherSignIns(signInsCaller(res));
      res.set('Cache-Control', 'no-store');
      return res.json({ ended: r.ended, access_token_lifetime_minutes: r.accessTokenLifetimeMinutes, message: r.message });
    } catch (err) { return fail(res, err); }
  });

  /** The application must be one this realm knows: a preference for nothing is refused, not stored. */
  async function application(req: Request): Promise<string | Refusal> {
    const id = req.params.application ?? '';
    if (!APPLICATION_ID.test(id) || !(await deps.store.applications.get(id))) {
      return { refused: true, status: 404, error: 'not_found', description: `No application '${id}' in this realm` };
    }
    return id;
  }

  router.get('/preferences/:application', async (req: Request, res: Response) => {
    const who = await person(req);
    if ('refused' in who) return refuse(res, who);
    const app = await application(req);
    if (typeof app !== 'string') return refuse(res, app);
    const doc = await deps.store.preferences.get(who._id, app);
    res.set('Cache-Control', 'no-store');
    return res.json(doc?.preferences ?? {});
  });

  router.put('/preferences/:application', async (req: Request, res: Response) => {
    const who = await person(req);
    if ('refused' in who) return refuse(res, who);
    const app = await application(req);
    if (typeof app !== 'string') return refuse(res, app);
    const body: unknown = req.body;
    if (!req.is('application/json') || typeof body !== 'object' || body === null || Array.isArray(body)) {
      return refuse(res, { refused: true, status: 400, error: 'invalid_request', description: 'The body is a JSON object' });
    }
    if (Buffer.byteLength(JSON.stringify(body), 'utf8') > PREFERENCES_MAX_BYTES) {
      return refuse(res, {
        refused: true,
        status: 413,
        error: 'too_large',
        description: `Preferences are at most ${PREFERENCES_MAX_BYTES} bytes; anything larger is data, not a preference`
      });
    }
    const preferences = body as Record<string, unknown>;
    await deps.store.preferences.put({ userId: who._id, applicationId: app, preferences, updatedAt: now() });
    res.set('Cache-Control', 'no-store');
    return res.json(preferences);
  });

  return router;
}
