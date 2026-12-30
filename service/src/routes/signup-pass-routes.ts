/**
 * `POST /v1/signup-passes` (maestro ADR-0101 §6, US-0578): an application's service asks for a pass for a
 * person it invited, with a client-credentials token holding `signup:passes`. The pass is for the
 * credential's own application; the request names no application and no person.
 *
 *   201  { pass, expiresIn, expiresAt }   shown once
 *   400  invalid_request                  anything but `expiresIn` (seconds) in the body
 *   401  unauthorized                     no bearer token, or one this service cannot verify
 *   403  forbidden                        a person's token, or a credential without the scope
 *   429  slow_down                        per IP and deployment-wide before the token check, per client after
 *
 * Every answer is `Cache-Control: no-store`. Passed on at `GET /oauth2/authorize?…&signup_pass=…`.
 */
import express, { type NextFunction, type Request, type Response } from 'express';
import type { JWTPayload } from 'jose';
import type { Store } from '../db/index.js';
import { bearerToken } from '../core/own-token.js';
import { CONFIG } from '../config.js';
import { createSignupPass } from '../services/signup-passes.js';
import { SIGNUP_PASS_SCOPE } from '../services/signup-rules.js';
import { createRateLimiter } from '../utils/rate-limit.js';
import logger from '../utils/logger.js';

export interface SignupPassRouterDependencies {
  store: Store;
  verifyToken: (token: string) => Promise<JWTPayload>;
  now?: () => Date;
  /** Defaults to `CONFIG.signupPasses.rateLimit`. */
  rateLimit?: { perIpPerMinute: number; globalPerMinute: number; perClientPerMinute: number };
}

const scopesOf = (claim: unknown): string[] => (typeof claim === 'string' ? claim.split(' ').filter(Boolean) : []);

export function createSignupPassRouter(deps: SignupPassRouterDependencies) {
  const router = express.Router();
  const now = deps.now ?? (() => new Date());
  const limits = deps.rateLimit ?? CONFIG.signupPasses.rateLimit;

  // Before the token check, as the management plane's is: the signature check is the cost worth bounding.
  const perSource = createRateLimiter({ limit: limits.perIpPerMinute, globalLimit: limits.globalPerMinute });

  const forbid = (res: Response) =>
    res.status(403).json({ error: 'forbidden', error_description: `Requires a client-credentials token with scope '${SIGNUP_PASS_SCOPE}'` });

  async function authenticate(req: Request, res: Response, next: NextFunction): Promise<void> {
    res.set('Cache-Control', 'no-store');
    try {
      const token = bearerToken(req.headers.authorization);
      if (!token) return void res.status(401).json({ error: 'unauthorized', error_description: 'Bearer token required' });
      let claims: JWTPayload;
      try {
        claims = await deps.verifyToken(token);
      } catch (err) {
        logger.warn({ err }, 'signup-passes: token verification failed');
        return void res.status(401).json({ error: 'unauthorized', error_description: 'Invalid or expired token' });
      }
      // A machine token names its client (`cid`); a person's token never does.
      const cid = typeof claims.cid === 'string' ? claims.cid : undefined;
      if (!cid || !scopesOf(claims.scope).includes(SIGNUP_PASS_SCOPE)) return void forbid(res);
      // The scope as the credential holds it now, not only when the token was minted.
      const client = await deps.store.clients.get(cid);
      if (!client?.applicationId || !(client.scopes ?? []).includes(SIGNUP_PASS_SCOPE)) return void forbid(res);
      if (!(await deps.store.applications.get(client.applicationId))) return void forbid(res);
      res.locals.askingClient = cid;
      res.locals.askingPrincipal = typeof claims.prn === 'string' ? claims.prn : undefined;
      res.locals.application = client.applicationId;
      next();
    } catch (err) {
      logger.error({ err }, 'signup-passes: authentication failed');
      res.status(500).json({ error: 'server_error', error_description: 'Internal Server Error' });
    }
  }

  const perClient = createRateLimiter({
    limit: limits.perClientPerMinute,
    globalLimit: Number.MAX_SAFE_INTEGER,
    key: (_req, res) => String(res.locals.askingClient)
  });

  router.post('/', perSource, authenticate, perClient, async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    // Nothing but how long: a person or an application named here would be one this service was told of.
    if (Object.keys(body).some((key) => key !== 'expiresIn')) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'The body holds expiresIn and nothing else: a pass is for your own application and names nobody' });
    }
    const seconds = body.expiresIn === undefined ? undefined : Number(body.expiresIn);
    if (seconds !== undefined && (!Number.isInteger(seconds) || seconds <= 0)) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'expiresIn is a whole number of seconds above 0' });
    }
    try {
      const made = await createSignupPass(deps.store, {
        applicationId: res.locals.application, clientId: res.locals.askingClient, prn: res.locals.askingPrincipal,
        seconds, method: req.method, path: req.baseUrl, now: now()
      });
      return res.status(201).json({ pass: made.pass, expiresIn: made.expiresIn, expiresAt: made.expiresAt.toISOString() });
    } catch (err) {
      logger.error({ err }, 'signup-passes: making a pass failed');
      return res.status(500).json({ error: 'server_error', error_description: 'Internal Server Error' });
    }
  });

  return router;
}
