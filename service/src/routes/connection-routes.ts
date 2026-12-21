/**
 * A person's own connections (maestro ADR-0087 §4 — US-0403): `GET /v1/me/connections` lists the connector
 * clients of the application their token is for on which they hold an active sign-in, and
 * `DELETE /v1/me/connections/:clientId` ends every one of theirs on one of them. Called with the person's own
 * access token from that application's sign-in, verified against this service's own keys; a token of a
 * workload or an agent, an expired one, or one issued for anything but an application's sign-in is refused
 * (`services/connections.ts` says what is asked of it). Mounted under `/v1/me` beside the person's name and
 * preferences, and, like them, never the administrator's plane: `revoke_sessions` is not touched.
 *
 * Both routes read the older-sessions path (`db/tokens.ts`), whose cost grows with the realm, and any signed-in
 * person may call them, so they are bounded (`utils/rate-limit.ts`): per IP and in all before the token is
 * checked, and per person after it. A call over a limit is a 429 that has done nothing: no read of sessions,
 * no end, no audit entry.
 */
import express, { type NextFunction, type Request, type Response } from 'express';
import type { JWTPayload } from 'jose';
import type { Store } from '../db/index.js';
import { bearerToken } from '../core/own-token.js';
import { CONFIG } from '../config.js';
import { ActRefused, type RecordConfig } from '../record/index.js';
import { ConnectionError, createConnectionsService, type ConnectionsCaller, type ConnectionsService } from '../services/connections.js';
import logger from '../utils/logger.js';
import { createRateLimiter } from '../utils/rate-limit.js';

export interface ConnectionRouterDependencies {
  store: Store;
  verifyToken: (token: string) => Promise<JWTPayload>;
  now?: () => Date;
  record?: RecordConfig;
  /** Built from `store` and `record` when absent. */
  connections?: ConnectionsService;
  /** Defaults to `CONFIG.connections.rateLimit`. */
  rateLimit?: { perIpPerMinute: number; globalPerMinute: number; perPersonPerMinute: number };
}

const refuse = (res: Response, status: number, error: string, description: string) =>
  res.status(status).json({ error, error_description: description });

export function createConnectionRouter(deps: ConnectionRouterDependencies) {
  const router = express.Router();
  const service = deps.connections ?? createConnectionsService({ store: deps.store, now: deps.now, logger, record: deps.record });

  const limits = deps.rateLimit ?? CONFIG.connections.rateLimit;
  // Before the token check: the signature check is the first cost worth bounding.
  router.use(createRateLimiter({ limit: limits.perIpPerMinute, globalLimit: limits.globalPerMinute }));
  // After it, per person (their user id, however many addresses they call from).
  const perPerson = createRateLimiter({
    limit: limits.perPersonPerMinute,
    globalLimit: Number.MAX_SAFE_INTEGER,
    key: (_req, res) => String((res.locals.who as ConnectionsCaller).user._id)
  });

  /** The caller the bearer token names, kept in `res.locals.who`, or the response already sent. */
  async function authenticate(req: Request, res: Response, next: NextFunction): Promise<void> {
    const token = bearerToken(req.headers.authorization);
    if (!token) return void refuse(res, 401, 'unauthorized', 'Bearer token required');
    let claims: JWTPayload;
    try {
      claims = await deps.verifyToken(token);
    } catch (err) {
      logger.warn({ err }, 'connections: token verification failed');
      return void refuse(res, 401, 'unauthorized', 'Invalid or expired token');
    }
    try {
      res.locals.who = await service.identify(claims);
    } catch (err) {
      return void fail(res, err);
    }
    next();
  }

  function fail(res: Response, err: unknown) {
    if (err instanceof ConnectionError) return refuse(res, err.status, err.code, err.message);
    // An act maestro's record would refuse is not performed (ADR-0022); the reason goes to the caller.
    if (err instanceof ActRefused) return refuse(res, err.status, err.code, err.message);
    logger.error({ err }, 'connections: failed');
    return refuse(res, 500, 'server_error', 'Internal Server Error');
  }

  router.get('/', authenticate, perPerson, async (_req: Request, res: Response) => {
    const who = res.locals.who as ConnectionsCaller;
    try {
      const connections = await service.listConnections(who);
      res.set('Cache-Control', 'no-store');
      return res.json({ connections: connections.map((c) => ({ client_id: c.clientId, name: c.name, since: c.since })) });
    } catch (err) { return fail(res, err); }
  });

  router.delete('/:clientId', authenticate, perPerson, async (req: Request, res: Response) => {
    const who = res.locals.who as ConnectionsCaller;
    try {
      const r = await service.endConnection(who, req.params.clientId ?? '');
      res.set('Cache-Control', 'no-store');
      return res.json({ client_id: r.clientId, ended: r.ended, access_token_lifetime_minutes: r.accessTokenLifetimeMinutes, message: r.message });
    } catch (err) { return fail(res, err); }
  });

  return router;
}
