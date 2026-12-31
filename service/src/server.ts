import express from 'express';
import cors from 'cors';
import { Server } from 'http';
import { CONFIG } from './config.js';
import { connectStore } from './db/index.js';
import logger from './utils/logger.js';
import { metricsRecorder, recordConfig, relay, store } from './container.js';
import { startRelayLoop } from './record/index.js';
import sessionRoutes from './routes/session-routes.js';
import oauthRoutes from './routes/oauth-routes.js';
import adminRoutes from './routes/admin-routes.js';
import { createMeRouter } from './routes/me-routes.js';
import { createConnectionRouter } from './routes/connection-routes.js';
import { createApprovalRouter } from './routes/approval-routes.js';
import { createPrincipalRouter } from './routes/principal-routes.js';
import { createSignupPassRouter } from './routes/signup-pass-routes.js';
import { warnIfNoAnswerClients } from './services/approvals.js';
import { assertBothWaysClients } from './services/sign-in-ways.js';
import { verifyOwnToken } from './core/own-token.js';
import { warnIfAnyClientMayOperate } from './core/admin-auth.js';
import passwordRoutes from './routes/password-routes.js';
import { buildCorsOptions, corsErrorHandler, selfOrigins, isBrowserSameOriginRequest } from './utils/cors.js';
import { listPublicKeys, ensureActiveSigningKey } from './utils/key-store.js';
import { assertSecondGoogleApp, warnUnknownSecondAppClients } from './oauth/google-apps.js';
import { createMcpRouter, protectedResourceMetadata } from './mcp/http-transport.js';
import { openIdConfiguration, authorizationServerMetadata } from './oauth/discovery.js';

async function bootstrap() {
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(express.json({ limit: '512kb' }));

  const isProd = CONFIG.environment === 'production';
  const staticOrigins = new Set(CONFIG.cors.staticOrigins);
  const devOrigins = isProd
    ? []
    : [
        'http://localhost:3000',
        'http://127.0.0.1:3000',
        'http://localhost:5173',
        'http://127.0.0.1:5173',
        'http://localhost:8080',
        'http://127.0.0.1:8080'
      ];
  // The deployment's configured origins, plus the service's own — CORS_ORIGINS lists the CONSUMERS that
  // call this API from a browser, so it is routinely written without the issuer itself, which silently
  // breaks the first-party login form's same-origin POST (see `selfOrigins`).
  const allowedOrigins = new Set([
    ...staticOrigins,
    ...devOrigins,
    ...selfOrigins([CONFIG.auth.jwtIssuer, CONFIG.mcp.resourceUrl, CONFIG.oauth.publicPagesBaseUrl])
  ]);

  // A request the browser itself marks same-origin skips the allow-list entirely: there is no CORS
  // decision to make, and a form-submission navigation can arrive with `Origin: null` that no allow-list
  // could ever match (see `isBrowserSameOriginRequest`). Everything else goes through the policy.
  const corsMiddleware = cors(buildCorsOptions({ allowedOrigins, isProd, methods: Array.from(CONFIG.cors.allowedMethods) }));
  app.use((req, res, next) => (isBrowserSameOriginRequest(req) ? next() : corsMiddleware(req, res, next)));

  // Time every request into the shared rolling window. Recording only — /admin/v1/stats reads the
  // rollup on demand; nothing is pushed anywhere.
  app.use(metricsRecorder.middleware);

  assertSecondGoogleApp();
  // The table must answer before the server listens: a wrong name or an unreachable endpoint fails the
  // start, not the first request (and the bundle smoke reads this failure as the database step).
  await connectStore();
  // A client that offers both Google and a password needs one subject per person (maestro ADR-0101 §8).
  await assertBothWaysClients(store, CONFIG.google.offerBothClients, logger);
  await warnUnknownSecondAppClients(store, CONFIG.google.second.clients, logger);

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', uptime: process.uptime() });
  });

  app.get('/.well-known/jwks.json', async (_req, res) => {
    await ensureActiveSigningKey();
    const keys = await listPublicKeys();
    res.json({ keys });
  });

  // OIDC discovery for relying parties that verify tokens generically (oauth/discovery.ts).
  app.get('/.well-known/openid-configuration', (_req, res) => {
    res.json(openIdConfiguration());
  });
  // RFC 8414, always: a remote MCP client of another resource server finds this authorization server by it,
  // whether or not this service's own MCP transport is on (maestro ADR-0086 §3.4).
  app.get('/.well-known/oauth-authorization-server', (_req, res) => {
    res.json(authorizationServerMetadata());
  });

  app.use('/oauth2', oauthRoutes);
  // The person's own routes (maestro ADR-0029): their name and preferences, with their own token. Before the
  // legacy `/v1` router, which owns nothing under `/v1/me`.
  // A person's own assistants' sign-ins on one application, seen and ended with their own token (maestro ADR-0087 §4).
  app.use('/v1/me/connections', createConnectionRouter({ store, verifyToken: verifyOwnToken, record: recordConfig }));
  app.use('/v1/me', createMeRouter({ store, verifyToken: verifyOwnToken, record: recordConfig }));
  // Approval requests (maestro ADR-0063): a machine asks a named person to authorise acts, the person answers
  // with their own token. Also before the legacy `/v1` router.
  app.use('/v1/approvals', createApprovalRouter({ store, verifyToken: verifyOwnToken, record: recordConfig }));
  // An application makes a pass for a person it invited (maestro ADR-0101 §6). Also before the legacy `/v1` router.
  app.use('/v1/signup-passes', createSignupPassRouter({ store, verifyToken: verifyOwnToken }));
  app.use('/v1', sessionRoutes);
  // A service granted `principals:read_email` reads one person's email by principal id (maestro US-0283).
  app.use('/principals', createPrincipalRouter({ store, verifyToken: verifyOwnToken }));
  // The set-password page a link opens (services/password-links.ts): first-party, server-rendered.
  app.use(passwordRoutes);

  // Management plane (ADR-0007): authenticated admin API. Every route is guarded by an admin-scoped
  // client-credentials token and writes an append-only audit entry. Disable per-deployment with
  // ADMIN_API_ENABLED=false; on ds1 it must be bound off the public tunnel (network-restricted).
  if (CONFIG.admin.enabled) {
    app.use(CONFIG.admin.basePath, adminRoutes);
    logger.info({ basePath: CONFIG.admin.basePath }, 'management API enabled');
  }

  // Remote MCP transport (ADR-0009 Phase 1): the management MCP server over MCP Streamable HTTP, as an
  // OAuth-protected resource verified through the SAME admin-auth + audit path as /admin/v1. The two
  // discovery documents let a standard MCP client find the authorization server and obtain a token.
  if (CONFIG.mcp.enabled) {
    app.get('/.well-known/oauth-protected-resource', (_req, res) => { res.json(protectedResourceMetadata()); });
    app.use(CONFIG.mcp.basePath, createMcpRouter());
    logger.info({ basePath: CONFIG.mcp.basePath, resource: CONFIG.mcp.resourceUrl }, 'MCP HTTP transport enabled');
  }

  // A disallowed CORS Origin reaches here as a tagged error; return a clean 403 JSON (OAuth-style)
  // rather than Express's default 500 HTML. Other errors fall through to the default handler.
  app.use(corsErrorHandler);

  // maestro's record (ADR-0022): drain the outbox on an interval into the configured sink. `local`
  // writes RECORD_ARCHIVE_DIR — the laptop's spine; `s3` is maestro's; `off` leaves it to the Lambda.
  let stopRelay: (() => void) | undefined;
  if (relay) {
    stopRelay = startRelayLoop(relay, CONFIG.record.intervalMs, logger);
    logger.info({ sink: CONFIG.record.sink, workspace: CONFIG.record.workspaceId }, 'record: relay started');
  } else {
    logger.info({ workspace: CONFIG.record.workspaceId }, 'record: sink is off; the outbox is drained by the scheduled relay');
  }
  if (!CONFIG.record.accountable) {
    logger.warn('record: MAESTRO_ACCOUNTABLE is not set; acts by a machine principal (an agent or a workload with an admin token) will be refused until a human is named as answerable for them');
  }

  warnIfNoAnswerClients(logger);
  warnIfAnyClientMayOperate(logger);

  let server: Server;

  server = app.listen(CONFIG.port, () => {
    logger.info({ port: CONFIG.port }, 'identity-service is running');
  });

  const shutdown = (signal: NodeJS.Signals) => {
    logger.info({ signal }, 'shutting down');
    stopRelay?.();
    server.close(async (err) => {
      if (err) {
        logger.error({ err }, 'error while closing server');
        process.exit(1);
        return;
      }
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

bootstrap().catch((error) => {
  logger.error({ err: error }, 'failed to start identity-service');
  process.exit(1);
});
