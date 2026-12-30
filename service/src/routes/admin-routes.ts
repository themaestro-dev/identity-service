import express from 'express';
import type { Request, Response } from 'express';
import { adminService, lookService, metricsRecorder, passwordLinkService, signupPolicyService, store } from '../container.js';
import { requireAdmin, requireOperator, ADMIN_SCOPES } from '../core/admin-auth.js';
import { frameFor, pageHeaders, signInPage } from '../look/page.js';
import { languageOf } from '../look/words.js';
import { LookRefused } from '../look/rules.js';
import { SignupPolicyRefused } from '../services/signup-rules.js';
import { AdminServiceError } from '../services/admin.js';
import { UserServiceError } from '../services/users.js';
import { createRateLimiter } from '../utils/rate-limit.js';
import { CONFIG } from '../config.js';
import logger from '../utils/logger.js';
import { ActRefused, actContextFor, type ActContext } from '../record/index.js';

const router = express.Router();

/**
 * One abuse guard across the whole management plane, mounted BEFORE `requireAdmin` — deliberately, since
 * the thing worth bounding is the admin-token verification itself: an RS256 signature check runs on every
 * request, before any principal exists, so an unauthenticated flood costs the event loop real asymmetric
 * crypto for the price of a junk `Authorization` header. Keyed on client IP with a spoof-proof global
 * ceiling behind it (see `utils/rate-limit.ts`).
 *
 * Router-level rather than per-route, so a route added later is covered by construction rather than by
 * whoever adds it remembering to. Being network-restricted (ADR-0007) is a separate control and does not
 * replace this one; the limits are set high enough that a working console or agent never reaches them.
 */
router.use(createRateLimiter({
  limit: CONFIG.admin.rateLimit.perIpPerMinute,
  globalLimit: CONFIG.admin.rateLimit.globalPerMinute
}));

/** Append-only audit write (ADR-0007). Fire-and-forget after the response so it never blocks a call. */
function audit(req: Request, res: Response, action: string, target?: { type?: string; id?: string }, meta?: Record<string, unknown>): void {
  res.on('finish', () => {
    void (async () => {
      try {
        await store.audit.create({
          at: new Date(),
          principalClientId: req.admin?.clientId,
          principalSubject: req.admin?.subject,
          action,
          method: req.method,
          path: req.originalUrl,
          targetType: target?.type,
          targetId: target?.id,
          status: res.statusCode,
          meta
        });
      } catch (err) {
        logger.error({ err, action }, 'failed to write audit log');
      }
    })();
  });
}

/**
 * Who is acting (ADR-0022): the maestro principal behind the verified admin token, resolved once per
 * request and handed to every mutating service call so the act is attributed where it happens.
 */
async function actOf(req: Request): Promise<ActContext> {
  return actContextFor(store, req.admin!);
}

function handleError(res: Response, error: unknown): Response {
  // A look refused names its field, so a screen can put the sentence beside it.
  if (error instanceof LookRefused || error instanceof SignupPolicyRefused) {
    return res.status(error.status).json({ error: error.code, error_description: error.message, field: error.field });
  }
  if (error instanceof AdminServiceError || error instanceof UserServiceError) {
    return res.status(error.status).json({ error: error.code, error_description: error.message });
  }
  // An act maestro's record would refuse is not performed (ADR-0022); the reason goes to the caller.
  if (error instanceof ActRefused) {
    return res.status(error.status).json({ error: error.code, error_description: error.message });
  }
  logger.error({ err: error }, 'admin route error');
  return res.status(500).json({ error: 'server_error', error_description: 'Internal Server Error' });
}

// --- Applications (ADR-0020): the product-level registration (name, audience, role catalogue, members) ---

router.get('/applications', requireAdmin(ADMIN_SCOPES.clients), async (_req, res) => {
  try {
    res.json({ applications: await adminService.listApplications() });
  } catch (e) { handleError(res, e); }
});

router.get('/applications/:id', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    res.json(await adminService.getApplication(req.params.id));
  } catch (e) { handleError(res, e); }
});

router.post('/applications', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    const result = await adminService.createApplication(req.body ?? {});
    audit(req, res, 'application.create', { type: 'application', id: result.applicationId });
    res.status(201).json(result);
  } catch (e) { handleError(res, e); }
});

router.delete('/applications/:id', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    const result = await adminService.deleteApplication(req.params.id, await actOf(req));
    audit(req, res, 'application.delete', { type: 'application', id: req.params.id });
    res.json(result);
  } catch (e) { handleError(res, e); }
});

router.get('/applications/:id/roles', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    res.json({ roles: await adminService.getApplicationRoles(req.params.id) });
  } catch (e) { handleError(res, e); }
});

router.put('/applications/:id/roles', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    const roles = await adminService.setApplicationRoles(req.params.id, req.body?.roles ?? []);
    audit(req, res, 'application.setRoles', { type: 'application', id: req.params.id }, { roles: roles.map((r: { key: string }) => r.key) });
    res.json({ roles });
  } catch (e) { handleError(res, e); }
});

// The protected resources the application owns (ADR-0009 Phase 2) — the RFC 8707 `resource` values its
// credentials may bind a token's `aud` to.
router.get('/applications/:id/resources', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    res.json({ resources: await adminService.getApplicationResources(req.params.id) });
  } catch (e) { handleError(res, e); }
});

router.put('/applications/:id/resources', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    const resources = await adminService.setApplicationResources(req.params.id, req.body?.resources ?? []);
    audit(req, res, 'application.setResources', { type: 'application', id: req.params.id }, { resources });
    res.json({ resources });
  } catch (e) { handleError(res, e); }
});

// Whether its tokens carry the person's account id as `sub` (maestro ADR-0101 §7). Read with the application.
router.put('/applications/:id/account-subject', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    const accountSubject = await adminService.setApplicationAccountSubject(req.params.id, req.body?.accountSubject);
    audit(req, res, 'application.setAccountSubject', { type: 'application', id: req.params.id }, { accountSubject });
    res.json({ accountSubject });
  } catch (e) { handleError(res, e); }
});

// The language of its sign-in page's own words (maestro ADR-0101 §8). `null` removes it: English.
router.put('/applications/:id/language', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    const language = await adminService.setApplicationLanguage(req.params.id, req.body?.language);
    audit(req, res, 'application.setLanguage', { type: 'application', id: req.params.id }, { language });
    res.json({ language });
  } catch (e) { handleError(res, e); }
});

// The application's look (maestro ADR-0088 §3, US-0415): how the sign-in and set-password pages look for
// its clients. Read with the other registration reads; written and previewed by the operator alone.
const lookLimiter = createRateLimiter({
  limit: CONFIG.admin.rateLimit.perIpPerMinute,
  globalLimit: CONFIG.admin.rateLimit.globalPerMinute
});

router.get('/applications/:id/look', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    res.json({ look: await lookService.get(req.params.id) });
  } catch (e) { handleError(res, e); }
});

// The audit entry is written in the save's own transaction (services/looks.ts).
router.put('/applications/:id/look', lookLimiter, requireAdmin(ADMIN_SCOPES.clients), requireOperator, async (req, res) => {
  try {
    const look = await lookService.set(req.params.id, req.body?.look, {
      subject: req.admin?.subject, prn: req.admin?.prn, method: req.method, path: req.originalUrl
    });
    res.json({ look });
  } catch (e) { handleError(res, e); }
});

// The sign-in page itself, rendered with a look that is not saved (§3.8).
router.post('/applications/:id/look/preview', lookLimiter, requireAdmin(ADMIN_SCOPES.clients), requireOperator, async (req, res) => {
  try {
    const application = await lookService.preview(req.params.id, req.body?.look);
    const frame = frameFor({ application, realmLook: CONFIG.realmLook, pageBase: CONFIG.oauth.publicPagesBaseUrl ?? CONFIG.auth.jwtIssuer });
    res.status(200).set(pageHeaders(frame, "'none'")).send(signInPage({ frame, preview: true, language: languageOf(application) }));
  } catch (e) { handleError(res, e); }
});

// The application's sign-up policy (maestro ADR-0101, US-0577). Read and written by the operator alone: no
// application's credential and no other. The write's audit entry is in its own transaction.
const signupPolicyLimiter = createRateLimiter({
  limit: CONFIG.admin.rateLimit.perIpPerMinute,
  globalLimit: CONFIG.admin.rateLimit.globalPerMinute
});

router.get('/applications/:id/signup-policy', signupPolicyLimiter, requireAdmin(ADMIN_SCOPES.clients), requireOperator, async (req, res) => {
  try {
    res.set('Cache-Control', 'no-store').json(await signupPolicyService.status(req.params.id));
  } catch (e) { handleError(res, e); }
});

router.put('/applications/:id/signup-policy', signupPolicyLimiter, requireAdmin(ADMIN_SCOPES.clients), requireOperator, async (req, res) => {
  try {
    const policy = await signupPolicyService.set(req.params.id, req.body?.policy, {
      subject: req.admin?.subject, prn: req.admin?.prn, method: req.method, path: req.originalUrl
    });
    res.json({ policy });
  } catch (e) { handleError(res, e); }
});

// The users assigned to an application, with their app-scoped roles.
router.get('/applications/:id/members', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    res.json({ members: await adminService.listApplicationMembers(req.params.id) });
  } catch (e) { handleError(res, e); }
});

// The credentials under an application.
router.get('/applications/:id/credentials', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    res.json({ clients: await adminService.listClients(req.params.id) });
  } catch (e) { handleError(res, e); }
});

// --- Credentials (OAuth clients under an application) ---

router.get('/clients', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    const applicationId = typeof req.query.applicationId === 'string' ? req.query.applicationId : undefined;
    res.json({ clients: await adminService.listClients(applicationId) });
  } catch (e) { handleError(res, e); }
});

router.post('/clients', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    const result = await adminService.createClient(req.body ?? {}, await actOf(req));
    audit(req, res, 'client.create', { type: 'client', id: result.clientId }, { applicationId: req.body?.applicationId });
    // The secret is returned ONCE — only its hash is persisted.
    res.status(201).json(result);
  } catch (e) { handleError(res, e); }
});

router.post('/clients/:id/rotate-secret', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    const result = await adminService.rotateClientSecret(req.params.id);
    audit(req, res, 'client.rotateSecret', { type: 'client', id: req.params.id });
    res.json(result);
  } catch (e) { handleError(res, e); }
});

router.delete('/clients/:id', requireAdmin(ADMIN_SCOPES.clients), async (req, res) => {
  try {
    const result = await adminService.deleteClient(req.params.id, await actOf(req));
    audit(req, res, 'client.delete', { type: 'client', id: req.params.id });
    res.json(result);
  } catch (e) { handleError(res, e); }
});

// --- Users ---

router.get('/users', requireAdmin(ADMIN_SCOPES.users), async (_req, res) => {
  try {
    res.json({ users: await adminService.listUsers() });
  } catch (e) { handleError(res, e); }
});

router.post('/users', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const result = await adminService.createUser(req.body ?? {}, await actOf(req));
    audit(req, res, 'user.create', { type: 'user', id: result.id });
    res.status(201).json(result);
  } catch (e) { handleError(res, e); }
});

router.post('/users/reset-password', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email, password } = req.body ?? {};
    await adminService.resetUserPassword(email, password);
    audit(req, res, 'user.resetPassword', { type: 'user', id: email });
    res.json({ ok: true });
  } catch (e) { handleError(res, e); }
});

// A set-password link for an existing user (services/password-links.ts): the URL is returned once;
// only the token's digest is stored. Handed over out of band, like an invite code.
const passwordLinkLimiter = createRateLimiter({
  limit: CONFIG.admin.rateLimit.perIpPerMinute,
  globalLimit: CONFIG.admin.rateLimit.globalPerMinute
});
router.post('/users/password-link', passwordLinkLimiter, requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const hours = req.body?.hours !== undefined ? Number(req.body.hours) : undefined;
    const applicationId = typeof req.body?.applicationId === 'string' ? req.body.applicationId : undefined;
    const link = await passwordLinkService.issue({
      ...(typeof req.body?.email === 'string' ? { email: req.body.email } : {}),
      ...(typeof req.body?.userId === 'string' ? { userId: req.body.userId } : {}),
      ...(applicationId !== undefined ? { applicationId } : {}),
      ...(hours !== undefined ? { hours } : {}),
      createdBy: req.admin?.subject ?? req.admin?.clientId
    });
    audit(req, res, 'user.password_link', { type: 'user', id: link.email }, {
      expiresAt: link.expiresAt.toISOString(), ...(applicationId?.trim() ? { applicationId: applicationId.trim() } : {})
    });
    res.status(201).json({ url: link.url, email: link.email, expiresAt: link.expiresAt.toISOString() });
  } catch (e) { handleError(res, e); }
});

router.post('/users/status', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email, status } = req.body ?? {};
    if (status !== 'active' && status !== 'disabled') {
      return res.status(400).json({ error: 'invalid_input', error_description: "status must be 'active' or 'disabled'" });
    }
    await adminService.setUserStatus(email, status, await actOf(req));
    audit(req, res, 'user.setStatus', { type: 'user', id: email }, { status });
    res.json({ ok: true });
  } catch (e) { handleError(res, e); }
});

/** End a person's sessions on one client, or on all (US-0382): the same act as the `revoke_sessions` tool. It writes its own audit entry in its transaction. */
router.post('/users/sessions/revoke', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email, clientId } = req.body ?? {};
    res.json(await adminService.revokeSessions({ email, clientId }, await actOf(req), {
      clientId: req.admin?.clientId, subject: req.admin?.subject, method: req.method, path: req.originalUrl
    }));
  } catch (e) { handleError(res, e); }
});

router.post('/users/unlock', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email } = req.body ?? {};
    await adminService.unlockUser(email, await actOf(req));
    audit(req, res, 'user.unlock', { type: 'user', id: email });
    res.json({ ok: true });
  } catch (e) { handleError(res, e); }
});

router.post('/users/link-identity', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email, provider, subject, identityEmail, emailVerified } = req.body ?? {};
    const result = await adminService.linkUserIdentity(email, { provider, subject, identityEmail, emailVerified });
    audit(req, res, 'user.linkIdentity', { type: 'user', id: email }, { provider, subject });
    res.json(result);
  } catch (e) { handleError(res, e); }
});

router.post('/users/unlink-identity', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email, provider, subject } = req.body ?? {};
    const result = await adminService.unlinkUserIdentity(email, { provider, subject });
    audit(req, res, 'user.unlinkIdentity', { type: 'user', id: email }, { provider, subject });
    res.json(result);
  } catch (e) { handleError(res, e); }
});

// A Google address named on an account (maestro ADR-0101 §7), and taken back. Each writes its own audit
// entry in its transaction.
const namingCaller = (req: Request) => ({
  clientId: req.admin?.clientId, subject: req.admin?.subject, prn: req.admin?.prn, method: req.method, path: req.originalUrl
});

router.post('/users/name-google-email', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email, googleEmail } = req.body ?? {};
    res.json(await adminService.nameGoogleEmail({ email, googleEmail }, namingCaller(req)));
  } catch (e) { handleError(res, e); }
});

router.post('/users/take-back-google-email', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    res.json(await adminService.takeBackGoogleEmail({ email: req.body?.email }, namingCaller(req)));
  } catch (e) { handleError(res, e); }
});

router.post('/users/delete', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email } = req.body ?? {};
    const result = await adminService.deleteUser(email, await actOf(req));
    audit(req, res, 'user.delete', { type: 'user', id: email });
    res.json(result);
  } catch (e) { handleError(res, e); }
});

// --- Invites (RQ-0013) ---

router.post('/invites', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const result = await adminService.createInvite({
      ...(req.body ?? {}),
      createdBy: req.admin?.subject ?? req.admin?.clientId
    });
    audit(req, res, 'invite.create', { type: 'invite', id: result.inviteId }, { maxUses: req.body?.maxUses });
    // The code is returned ONCE — only its digest is persisted.
    res.status(201).json(result);
  } catch (e) { handleError(res, e); }
});

router.get('/invites', requireAdmin(ADMIN_SCOPES.users), async (_req, res) => {
  try {
    res.json({ invites: await adminService.listInvites() });
  } catch (e) { handleError(res, e); }
});

router.post('/invites/:id/revoke', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const result = await adminService.revokeInvite(req.params.id);
    audit(req, res, 'invite.revoke', { type: 'invite', id: req.params.id });
    res.json(result);
  } catch (e) { handleError(res, e); }
});

// --- Assignments (ADR-0019/0020): a user's entitlement + app-scoped roles for an application ---

// A user's applications: GET /assignments?email=<email>
router.get('/assignments', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const email = typeof req.query.email === 'string' ? req.query.email : '';
    if (!email) return res.status(400).json({ error: 'invalid_input', error_description: 'email query param is required' });
    res.json({ assignments: await adminService.listUserAssignments(email) });
  } catch (e) { handleError(res, e); }
});

router.post('/assignments', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email, applicationId, roles } = req.body ?? {};
    const result = await adminService.assignUser({ email, applicationId, roles, createdBy: req.admin?.subject ?? req.admin?.clientId }, await actOf(req));
    audit(req, res, 'assignment.create', { type: 'assignment', id: `${email}@${applicationId}` }, { email, applicationId, roles });
    res.status(201).json(result);
  } catch (e) { handleError(res, e); }
});

router.post('/assignments/update', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email, applicationId, roles, status } = req.body ?? {};
    const result = await adminService.updateAssignment(email, applicationId, { roles, status }, await actOf(req));
    audit(req, res, 'assignment.update', { type: 'assignment', id: `${email}@${applicationId}` }, { roles, status });
    res.json(result);
  } catch (e) { handleError(res, e); }
});

router.post('/assignments/revoke', requireAdmin(ADMIN_SCOPES.users), async (req, res) => {
  try {
    const { email, applicationId } = req.body ?? {};
    const result = await adminService.revokeAssignment(email, applicationId, await actOf(req));
    audit(req, res, 'assignment.revoke', { type: 'assignment', id: `${email}@${applicationId}` }, { email, applicationId });
    res.json(result);
  } catch (e) { handleError(res, e); }
});

// --- Signing keys ---

router.post('/keys/rotate', requireAdmin(ADMIN_SCOPES.keys), async (req, res) => {
  try {
    const result = await adminService.rotateKey();
    audit(req, res, 'key.rotate', { type: 'key', id: result.kid });
    res.json(result);
  } catch (e) { handleError(res, e); }
});

router.get('/keys', requireAdmin(ADMIN_SCOPES.keys), async (_req, res) => {
  try {
    res.json({ keys: await adminService.keyStatus() });
  } catch (e) { handleError(res, e); }
});

// --- Statistics + audit log (console dashboards) ---

// Counts from the database, plus the in-process golden signals for the current rolling window
// (`runtime`) — liveness and request/error/latency rates this instance observed for itself.
router.get('/stats', requireAdmin(ADMIN_SCOPES.stats), async (_req, res) => {
  try {
    res.json({ ...(await adminService.getStats()), runtime: metricsRecorder.snapshot() });
  } catch (e) { handleError(res, e); }
});

router.get('/audit', requireAdmin(ADMIN_SCOPES.stats), async (req, res) => {
  try {
    const limit = Math.min(Number(req.query.limit) || 50, 200);
    res.json({ entries: await store.audit.latest(limit) });
  } catch (e) { handleError(res, e); }
});

export default router;
