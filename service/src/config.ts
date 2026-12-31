import dotenv from 'dotenv';
import { parseRealmLook } from './look/rules.js';
import { parseTimeZone } from './services/signup-rules.js';

dotenv.config();

const toNumber = (value: string | undefined, fallback: number): number => {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
};

const parseList = (value: string | undefined): string[] =>
  (value ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);

const parseOrigins = parseList;

/**
 * The public base of the interactive pages (`PUBLIC_PAGES_BASE_URL`, maestro ADR-0086 §7.3): the origin a
 * person's browser is sent to for the sign-in page, where a tenant serves it on a domain of its own. Unset
 * (or empty), it is the issuer. It is put straight in front of `/oauth2/authorize` in both metadata
 * documents, so it must be an origin exactly as a browser writes one: `https` (`http` for `localhost`
 * only), lower-case scheme and host, and nothing after the host and port. Anything else stops the start.
 * The value is not repeated in the error: an address carrying credentials would put them in the log.
 */
export function parsePublicPagesBase(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const url = URL.canParse(value) ? new URL(value) : undefined;
  const scheme = url?.protocol === 'https:' || (url?.protocol === 'http:' && url.hostname === 'localhost');
  if (!url || !scheme || url.origin !== value) {
    throw new Error(
      'PUBLIC_PAGES_BASE_URL must be an origin in canonical form, such as https://console.example: ' +
      'https (http for localhost only), a lower-case host, and no path, query, fragment, credentials or trailing slash'
    );
  }
  return value;
}

export const CONFIG = {
  environment: process.env.NODE_ENV ?? 'development',
  port: Number(process.env.PORT ?? 7305),
  // The table (ADR-0023, maestro ADR-0018): one DynamoDB table per deployment, made by the Terraform
  // module and named here; on a laptop DynamoDB Local behind DYNAMODB_ENDPOINT. No credential: a
  // deployment's function has a role, DynamoDB Local takes any key.
  db: {
    tableName: process.env.TABLE_NAME ?? '',
    endpoint: process.env.DYNAMODB_ENDPOINT || undefined,
    region: process.env.AWS_REGION || undefined
  },
  auth: {
    sessionTtlMinutes: toNumber(process.env.SESSION_TTL_MINUTES, 15),
    jwtSecret: process.env.AUTH_JWT_SECRET ?? '',
    jwtIssuer: process.env.AUTH_JWT_ISSUER ?? 'identity-service',
    jwtAudience: process.env.AUTH_JWT_AUDIENCE ?? 'identity-service-clients',
    // Deployment realm config (ADR-0018). One deployment = one realm = one user pool, so what used to
    // be per-tenant Tenant fields is now deployment-wide configuration here:
    //   - registrationMode: self-registration policy (RQ-0013) — open (default) | invite | closed.
    //   - localIdpEnabled: whether identity-service's own email/password IdP (RQ-0002) accepts logins
    //     and self-registration. Google SSO (RQ-0001) is independently gated by the GOOGLE_* config.
    //   - allowedRoles: optional role vocabulary for invites/users (RQ-0005); empty = any role allowed.
    registrationMode: ((process.env.AUTH_REGISTRATION_MODE ?? 'open') as 'open' | 'invite' | 'closed'),
    localIdpEnabled: (process.env.AUTH_LOCAL_IDP_ENABLED ?? 'true') !== 'false',
    allowedRoles: parseOrigins(process.env.AUTH_ALLOWED_ROLES),
    // Local-credential IdP (RQ-0002): password policy + brute-force lockout.
    password: {
      minLength: toNumber(process.env.AUTH_PASSWORD_MIN_LENGTH, 10),
      maxFailedAttempts: toNumber(process.env.AUTH_PASSWORD_MAX_ATTEMPTS, 5),
      lockoutMinutes: toNumber(process.env.AUTH_PASSWORD_LOCKOUT_MINUTES, 15),
      // Deployment-wide self-service registration rate limit (abuse guard on the public endpoint).
      registrationsPerMinute: toNumber(process.env.AUTH_REGISTRATIONS_PER_MINUTE, 20)
    },
    // Abuse guards on the unauthenticated browser-login endpoints. `perIp` is the first line but is
    // spoofable via `x-forwarded-for`; `global` is the ceiling that is not. Verifying a password costs a
    // synchronous scrypt on the event loop, and starting an authorization writes a record — so both
    // endpoints are throttled, not just the one that checks credentials.
    loginRateLimit: {
      authorizePerIpPerMinute: toNumber(process.env.AUTH_AUTHORIZE_REQUESTS_PER_MINUTE, 60),
      authorizeGlobalPerMinute: toNumber(process.env.AUTH_AUTHORIZE_REQUESTS_GLOBAL_PER_MINUTE, 600),
      loginPerIpPerMinute: toNumber(process.env.AUTH_LOGIN_ATTEMPTS_PER_MINUTE, 20),
      loginGlobalPerMinute: toNumber(process.env.AUTH_LOGIN_ATTEMPTS_GLOBAL_PER_MINUTE, 200)
    }
  },
  oauth: {
    accessTokenTtlSec: toNumber(process.env.OAUTH_ACCESS_TOKEN_TTL_SEC, 15 * 60),
    refreshTokenTtlSec: toNumber(process.env.OAUTH_REFRESH_TOKEN_TTL_SEC, 30 * 24 * 60 * 60),
    defaultClientCredentialsScopes: parseOrigins(process.env.OAUTH_CLIENT_CREDENTIALS_SCOPE),
    // The short-lived authorization record (state + PKCE challenge + nonce, then the minted code)
    // that ties the Google redirect leg to the consumer's token exchange. Kept small.
    authorizationTtlSec: toNumber(process.env.OAUTH_AUTHORIZATION_TTL_SEC, 10 * 60),
    // Where the pages a person sees at sign-in are advertised, when that is not the issuer's host.
    publicPagesBaseUrl: parsePublicPagesBase(process.env.PUBLIC_PAGES_BASE_URL),
    key: {
      encryptionPassphrase: process.env.OAUTH_KEY_PASSPHRASE ?? '',
      rotationIntervalHours: toNumber(process.env.OAUTH_KEY_ROTATION_HOURS, 24 * 30)
    },
    // Deployment-wide OAuth limits (ADR-0018 — formerly per-tenant `tenantDefaults`). One realm per
    // deployment, so these are simply the limits, applied globally.
    limits: {
      maxClients: toNumber(process.env.OAUTH_MAX_CLIENTS, 50),
      maxAccessTokensPerMinute: toNumber(process.env.OAUTH_MAX_TOKENS_PER_MINUTE, 200),
      maxRefreshTokens: toNumber(process.env.OAUTH_MAX_REFRESH_TOKENS, 10_000)
    }
  },
  // Management plane (ADR-0007): the authenticated admin API (/admin/v1) + MCP server. Admin principals
  // are OAuth client-credentials clients whose token carries the `requiredScope` below (default `admin`),
  // verified against this service's own JWKS. `enabled` lets a deployment turn the whole surface off; on
  // ds1 it should be bound off the public tunnel (network-restricted) — see ADR-0007.
  admin: {
    enabled: (process.env.ADMIN_API_ENABLED ?? 'true') !== 'false',
    basePath: process.env.ADMIN_API_BASE_PATH ?? '/admin/v1',
    // The scope a client-credentials token must carry to reach the management plane. Granular
    // per-area scopes (`admin:clients`, `admin:users`, …) also satisfy their own routes for
    // least-privilege agents; this superscope satisfies all of them.
    requiredScope: process.env.ADMIN_API_SCOPE ?? 'admin',
    // Per-actor operator login (ADR-0010): a USER identity token (`sub`, no `cid`) whose `roles` claim
    // (RQ-0005) contains one of these roles is accepted as an operator principal and mapped to the
    // `requiredScope` superscope. This is what lets the admin console attribute actions to a human
    // instead of one shared machine client. Empty list → no operator-by-role path (machine tokens only).
    operatorRoles: (process.env.ADMIN_OPERATOR_ROLES ?? 'platform_admin')
      .split(',').map((r) => r.trim()).filter(Boolean),
    /**
     * The clients whose tokens carry an operator's authority (`ADMIN_OPERATOR_CLIENTS`, client ids,
     * comma-separated; maestro ADR-0088 §2). A role comes from each application's own catalogue, so the role
     * alone would let any product that names one `platform_admin`, or a person's assistant through a client of
     * theirs, act as the realm's operator. Set, a person's token is an operator's only when its `azp` is one of
     * these. Unset, any client's is, as before, and the start-up log says so. Machine tokens do not read it.
     */
    operatorClients: parseList(process.env.ADMIN_OPERATOR_CLIENTS),
    // Abuse guard in front of the whole management plane. Authenticated is not the same as bounded: the
    // admin token is verified with an RS256 signature check on every request, BEFORE the principal is
    // known, so an unauthenticated flood buys unbounded asymmetric crypto on the event loop for the price
    // of a malformed header — the same shape of exposure as the login endpoint's scrypt. Being
    // network-restricted (ADR-0007) narrows who can reach it; it does not bound what they can spend.
    // Generous by design: these are ceilings on abuse, not a throttle a legitimate console or agent
    // should ever feel.
    rateLimit: {
      perIpPerMinute: toNumber(process.env.ADMIN_API_REQUESTS_PER_MINUTE, 300),
      globalPerMinute: toNumber(process.env.ADMIN_API_REQUESTS_GLOBAL_PER_MINUTE, 3000)
    }
  },
  // `GET /principals/{prn}/email` (maestro US-0283): the one read of a person's email a service may make.
  // Ceilings on abuse and on one client's reading, not a throttle a working caller should feel: work-service
  // asks for an email when it opens an incident's channel, a few times an hour. The per-IP and global limits
  // run before the token check (as the management plane's do); the per-client limit after it.
  principals: {
    // The audience a token must carry to read an email: a token minted for another service (or for this
    // one's MCP endpoint) and replayed here is refused. A caller asks for it with the RFC 8707 `resource`
    // parameter at /oauth2/token, which needs the value in its application's `resources` registry.
    audience: process.env.PRINCIPAL_EMAIL_AUDIENCE || `${(process.env.AUTH_JWT_ISSUER || 'http://localhost:7305').replace(/\/+$/, '')}/principals`,
    rateLimit: {
      perIpPerMinute: toNumber(process.env.PRINCIPAL_EMAIL_REQUESTS_PER_IP_PER_MINUTE, 60),
      globalPerMinute: toNumber(process.env.PRINCIPAL_EMAIL_REQUESTS_GLOBAL_PER_MINUTE, 600),
      perClientPerMinute: toNumber(process.env.PRINCIPAL_EMAIL_REQUESTS_PER_CLIENT_PER_MINUTE, 30)
    }
  },
  // Sign-up by policy (maestro ADR-0101, US-0577): a week of places begins on Monday 00:00 in the realm's
  // time zone, and refusals are counted by its day.
  signup: {
    timeZone: parseTimeZone(process.env.REALM_TIME_ZONE)
  },
  // `POST /v1/signup-passes` (US-0578). Fixed ceilings on abuse, not deployment knobs: an application asks
  // for a pass when a person accepts an invitation.
  signupPasses: {
    rateLimit: { perIpPerMinute: 60, globalPerMinute: 600, perClientPerMinute: 60 }
  },
  // `GET /v1/me/connections` and `DELETE /v1/me/connections/{clientId}` (maestro US-0403): a person's own
  // calls. Each reads the older-sessions path, which reads every refresh token issued in the refresh
  // window, so any signed-in person could drive that cost: bound it. Per IP and global run before the
  // token check (as the management plane's do), per person after it. A person looking at a screen asks a
  // few times a minute; these are ceilings on abuse, not a throttle a working caller should feel.
  connections: {
    rateLimit: {
      perIpPerMinute: toNumber(process.env.CONNECTIONS_REQUESTS_PER_IP_PER_MINUTE, 60),
      globalPerMinute: toNumber(process.env.CONNECTIONS_REQUESTS_GLOBAL_PER_MINUTE, 300),
      perPersonPerMinute: toNumber(process.env.CONNECTIONS_REQUESTS_PER_PERSON_PER_MINUTE, 20)
    }
  },
  // Remote MCP transport (ADR-0009 Phase 1): the management MCP server exposed in-process over MCP
  // Streamable HTTP as an OAuth-protected resource, so agents connect with a bearer admin token instead
  // of SSH+stdio. Same admin-auth + audit path as /admin/v1 and the stdio server. `resourceUrl` is the
  // canonical resource identifier advertised in the protected-resource metadata (Phase 1: this origin +
  // basePath; Phase 2 moves it to the dedicated auth-mcp.fps4.nl origin).
  mcp: {
    enabled: (process.env.MCP_HTTP_ENABLED || 'true') !== 'false',
    basePath: process.env.MCP_HTTP_BASE_PATH || '/mcp',
    // `||` (not `??`) so an empty string threaded by compose falls back to the default rather than
    // becoming an empty resource identifier.
    resourceUrl: process.env.MCP_RESOURCE_URL || `${process.env.AUTH_JWT_ISSUER || 'http://localhost:7305'}/mcp`,
    // Audience-binding (RFC 8707, ADR-0009 Phase 2): require the presented token's `aud` to include the
    // MCP resource, so a token minted for another resource (e.g. a generic admin token) can't be replayed
    // here. Clients obtain a bound token by passing `resource=<resourceUrl>` to /oauth2/token. Default on;
    // set MCP_REQUIRE_AUDIENCE=false to soft-launch before clients are updated.
    requireAudience: (process.env.MCP_REQUIRE_AUDIENCE || 'true') !== 'false',
    // DNS-rebinding defence (MCP spec, ADR-0009 Phase 2): a browser request carrying an `Origin` is only
    // accepted if the origin is on this allow-list — stricter than the service-wide CORS policy (which has
    // permissive fallbacks not appropriate for high-privilege admin tooling). Non-browser agent clients
    // send no `Origin` and are unaffected. Empty (default) → no browser origins accepted.
    allowedOrigins: parseOrigins(process.env.MCP_ALLOWED_ORIGINS)
  },
  // Upstream Google OIDC app (RQ-0001). One Google app per deployment federates user login, and a second may
  // serve the clients named for it (`second`, below; oauth/google-apps.ts);
  // the issued user token's `aud` is still per-consumer (oauth_clients.audience), not Google's.
  // Endpoints are overridable so tests can inject a stub IdP with no network.
  google: {
    clientId: process.env.GOOGLE_CLIENT_ID ?? '',
    clientSecret: process.env.GOOGLE_CLIENT_SECRET ?? '',
    issuer: process.env.GOOGLE_ISSUER ?? 'https://accounts.google.com',
    authorizationEndpoint: process.env.GOOGLE_AUTHORIZATION_ENDPOINT ?? 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenEndpoint: process.env.GOOGLE_TOKEN_ENDPOINT ?? 'https://oauth2.googleapis.com/token',
    jwksUri: process.env.GOOGLE_JWKS_URI ?? 'https://www.googleapis.com/oauth2/v3/certs',
    // Which clients' browser login goes to Google. Empty means every client's, as before. Set, the others
    // keep the local form, so one application can move without moving the realm (ADR-0025).
    federatedClients: parseOrigins(process.env.GOOGLE_FEDERATED_CLIENTS),
    // Which clients' sign-in page offers Google first and a password beside it (maestro ADR-0101 §8). Each
    // one's application must ask for the account id as subject, or the service does not start.
    offerBothClients: parseList(process.env.GOOGLE_AND_PASSWORD_CLIENTS),
    // A Google app of their own for the clients named here (maestro US-0596); all three, or none. It says which
    // app, not whether: that a client goes to Google at all is still the two lists' above.
    second: {
      clientId: process.env.GOOGLE_SECOND_CLIENT_ID ?? '',
      clientSecret: process.env.GOOGLE_SECOND_CLIENT_SECRET ?? '',
      clients: parseList(process.env.GOOGLE_SECOND_APP_CLIENTS)
    },
    // Where Google redirects back to this service; must be a registered redirect URI on the Google app.
    redirectUri: process.env.GOOGLE_REDIRECT_URI ?? ''
  },
  cors: {
    // Allowed browser origins for the deployment (ADR-0018). Formerly the union of per-tenant
    // `allowedOrigins`; now a single deployment-wide list from CORS_ORIGINS.
    staticOrigins: parseOrigins(process.env.CORS_ORIGINS),
    allowedMethods: ['GET', 'POST', 'PUT', 'PATCH', 'OPTIONS']
  },
  // The realm's look (maestro ADR-0088 §3.6, US-0415): what a page shows where the application has no look
  // of its own. REALM_DISPLAY_NAME, REALM_ACCENT and REALM_LOGO_SVG, held to the rules of an application's
  // look; a bad value stops the start. None set: no realm look, and the pages are as they were.
  realmLook: parseRealmLook(process.env),
  // Approval requests (maestro ADR-0063): an agent or a service asks a named person to authorise acts.
  // Fixed rules, not deployment knobs: a request lives 15 minutes unless it asks for longer, and never
  // longer than 24 hours; the rest are ceilings that keep one request inside one table item.
  approvals: {
    defaultExpirySec: 15 * 60,
    maxExpirySec: 24 * 60 * 60,
    maxActs: 50,
    /** The sentence a person reads: code points, once trimmed. */
    maxDescriptionLength: 500,
    /** An act's `subject`, and its `params`, as canonical JSON, in bytes. */
    maxSubjectBytes: 4 * 1024,
    maxParamsBytes: 64 * 1024,
    /** All the acts of one request together, as canonical JSON, in bytes — below DynamoDB's 400 KB item. */
    maxActsBytes: 256 * 1024,
    /** How deep an act's `subject` or `params` may nest (DynamoDB's own ceiling is 32 levels). */
    maxJsonDepth: 12,
    /** What `GET /v1/approvals` answers at most. */
    maxListed: 100,
    /**
     * The client(s) whose tokens may approve or refuse a request (`APPROVAL_ANSWER_CLIENTS`, client ids,
     * comma-separated): the console's. A person's access token names the client it was issued to (`azp`),
     * and only a token of one of these answers a request — an MCP bridge's or a CLI's, where an agent is at
     * work, does not. NO default: unset, no answer is accepted and the start-up log says so. Making,
     * reading and listing requests do not depend on it.
     */
    answerClients: parseList(process.env.APPROVAL_ANSWER_CLIENTS)
  },
  // Self-hosted runtime observability. The golden-signal recorder times requests into this rolling
  // window and /admin/v1/stats reports the rollup. Nothing leaves the process: this replaced the
  // outbound maestro heartbeat/telemetry channel, which made an upstream service depend on a
  // downstream consumer.
  observability: {
    metricsWindowMs: toNumber(process.env.METRICS_WINDOW_MS, 60_000)
  },
  // maestro's record (ADR-0022): the principal registry emits its lifecycle to the spine through a
  // transactional outbox, and a relay drains it into an archive. Names match `@fps4/maestro-spine`'s
  // handlers and maestro-specs' `RECORD_SINK`, so one tenant module configures every component alike.
  record: {
    // `local` relays the outbox to a filesystem archive with in-process delivery — the laptop's spine,
    // readable by `spine-verify` with everything off. `s3` is maestro's: the archive bucket and the FIFO
    // topic the spine's Terraform module outputs. `off` writes the outbox and relays nothing here (the
    // scheduled relay Lambda drains it instead).
    sink: ((process.env.RECORD_SINK ?? 'local') as 'local' | 's3' | 'off'),
    archiveDir: process.env.RECORD_ARCHIVE_DIR || './archive',
    intervalMs: toNumber(process.env.RECORD_SINK_INTERVAL_MS, 2_000),
    archiveBucket: process.env.ARCHIVE_BUCKET || undefined,
    archivePrefix: process.env.ARCHIVE_PREFIX || undefined,
    eventsTopicArn: process.env.EVENTS_TOPIC_ARN || undefined,
    // This deployment's workspace on maestro's record. One deployment is one realm (ADR-0018), so one
    // workspace: `ws-<realm slug>`. The dev default keeps a laptop run recordable; a tenant sets its own.
    workspaceId: process.env.MAESTRO_WORKSPACE_ID || 'ws-identity-dev',
    // The human answerable for what this deployment's own automation does — an agent or a workload
    // acting through the management plane with a machine token. A maestro principal id (`prn-h-…`) of a
    // user in this pool. NO default: without one a machine actor cannot act, and the refusal is logged.
    accountable: process.env.MAESTRO_ACCOUNTABLE || undefined,
    // The consequence class every event of this deployment carries (CONTEXT.md). `c1` unless a tenant
    // says otherwise: an identity registry matters, but nothing here files to a government endpoint.
    consequenceClass: process.env.MAESTRO_CONSEQUENCE_CLASS || 'c1'
  }
} as const;

export default CONFIG;
