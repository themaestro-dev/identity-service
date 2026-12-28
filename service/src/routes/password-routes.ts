/**
 * The set-password page: what the browser receives when a person opens a link an operator issued
 * (services/password-links.ts), and what happens when the form posts back. Server-rendered like the
 * first-party login (oauth-routes.ts): no script, a strict CSP, `no-store`, never indexed. The token
 * travels in the URL the person was handed and in a hidden field; the page shows whose link it is
 * and asks for the password twice. It takes the look of the application the link was given for, else
 * the realm's (look/page.ts, US-0415).
 */
import express, { type Request, type Response } from 'express';
import { passwordLinkService } from '../container.js';
import { CONFIG } from '../config.js';
import { UserServiceError } from '../services/users.js';
import logger from '../utils/logger.js';
import { frameFor, pageHeaders, passwordPage, type Frame, type FramedApplication, type PasswordPage } from '../look/page.js';
import { createRateLimiter } from '../utils/rate-limit.js';

const router = express.Router();

// The page is public by nature — a link is opened by whoever holds it. A token is 256 random bits, so
// guessing is not the risk; the budget is the login's: a GET reads two items, a POST runs scrypt.
const pageLimiter = createRateLimiter({
  limit: CONFIG.auth.loginRateLimit.authorizePerIpPerMinute,
  globalLimit: CONFIG.auth.loginRateLimit.authorizeGlobalPerMinute
});
const setLimiter = createRateLimiter({
  limit: CONFIG.auth.loginRateLimit.loginPerIpPerMinute,
  globalLimit: CONFIG.auth.loginRateLimit.loginGlobalPerMinute
});

router.get('/password', pageLimiter, async (req: Request, res: Response) => {
  const token = typeof req.query.token === 'string' ? req.query.token : '';
  const whose = token ? await passwordLinkService.peek(token) : null;
  if (!whose) return sendPage(res, { kind: 'invalid' });
  return sendPage(res, { kind: 'form', token, email: whose.email }, frameOf(whose.application));
});

router.post('/password', setLimiter, async (req: Request, res: Response) => {
  const token = typeof req.body?.token === 'string' ? req.body.token : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const confirm = typeof req.body?.password_confirm === 'string' ? req.body.password_confirm : '';
  const whose = token ? await passwordLinkService.peek(token) : null;
  if (!whose) return sendPage(res, { kind: 'invalid' });
  const frame = frameOf(whose.application);
  if (password !== confirm) {
    return sendPage(res, { kind: 'form', token, email: whose.email, error: 'The two passwords differ.', status: 400 }, frame);
  }
  try {
    const { email } = await passwordLinkService.redeem({ token, password });
    return sendPage(res, { kind: 'done', email }, frame);
  } catch (error) {
    if (error instanceof UserServiceError) {
      if (error.code === 'invalid_link') return sendPage(res, { kind: 'invalid' });
      return sendPage(res, { kind: 'form', token, email: whose.email, error: error.message, status: error.status }, frame);
    }
    logger.error({ err: error }, 'set password by link failed');
    return sendPage(res, { kind: 'invalid', status: 500 });
  }
});

/** The page's frame. A link is built on the issuer (services/password-links.ts), so its page is served there. */
function frameOf(application?: FramedApplication): Frame | undefined {
  return frameFor({ application, realmLook: CONFIG.realmLook, pageBase: CONFIG.auth.jwtIssuer });
}

/** A link that is not valid names no application: its page takes the realm's look. */
function sendPage(res: Response, page: PasswordPage, frame: Frame | undefined = frameOf()) {
  return res
    .status(page.kind === 'invalid' ? (page.status ?? 404) : page.kind === 'form' ? (page.status ?? 200) : 200)
    .set(pageHeaders(frame))
    .send(passwordPage(page, { frame, minLength: CONFIG.auth.password.minLength }));
}

export default router;
