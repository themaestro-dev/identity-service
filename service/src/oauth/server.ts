import { randomUUID, randomBytes } from 'crypto';
import { SignJWT, importPKCS8 } from 'jose';
import { CONFIG } from '../config.js';
import type {
  OAuthServerDependencies,
  ClientCredentialsInput,
  TokenResponse,
  StartAuthorizationInput,
  StartAuthorizationResult,
  LocalLoginInput,
  LocalLoginResult,
  HandleCallbackInput,
  HandleCallbackResult,
  AuthorizationCodeInput,
  RefreshTokenInput,
  RevokeTokenInput,
  PasswordGrantInput,
  UserTokenResponse
} from './types.js';
import {
  InvalidClientError,
  UnauthorizedClientError,
  InvalidScopeError,
  InvalidRequestError,
  RateLimitExceededError,
  InvalidGrantError,
  AccessDeniedError,
  InvalidTargetError
} from './errors.js';
import { verifySecret, sha256Hex, sessionHandle } from '../utils/hash.js';
import { getActiveKeyPair } from '../utils/key-store.js';
import { verifyPkceS256 } from './pkce.js';
import { createGoogleIdp, type GoogleIdp } from './google.js';
import { googleAppOf } from './google-apps.js';
import { countFailedPassword } from '../services/lockout.js';
import type { OAuthClientDocument } from '../models/oauth-client.js';
import type { UserDocument } from '../models/user.js';
import type { ApplicationDocument } from '../models/application.js';
import type { OAuthAuthorizationDocument } from '../models/oauth-authorization.js';
import { languageOf, type Language } from '../look/words.js';
import { ConditionFailed, type Store } from '../db/index.js';
import { createSignupService } from '../services/signup.js';
import { ensureClientPrincipal, ensureUserPrincipal, mintPrincipalId, principalRow, realmOf, selfContext, createRecorder, withRecordTransaction } from '../record/index.js';

const GRANT_CLIENT_CREDENTIALS = 'client_credentials';
const GRANT_AUTHORIZATION_CODE = 'authorization_code';
const GRANT_PASSWORD = 'password';
const GOOGLE_SCOPE = ['openid', 'email', 'profile'];

function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

export function createOAuthServer(deps: OAuthServerDependencies) {
  const nowFn = deps.now ?? (() => new Date());
  const { store } = deps;
  // Built lazily so client-credentials-only deployments (no Google config) never construct one. One for each
  // Google app, since an app's id and secret are what an exchange and a verification are made with.
  const googleIdps = new Map<string, GoogleIdp>();
  const isGoogleConfigured = (clientId: string): boolean => Boolean(deps.googleIdp) || googleAppOf(clientId) !== null;
  const getGoogleIdp = (clientId: string): GoogleIdp => {
    if (deps.googleIdp) return deps.googleIdp;
    const app = googleAppOf(clientId);
    if (!app) {
      throw new InvalidRequestError('Google login is not configured on this service');
    }
    let idp = googleIdps.get(app.clientId);
    if (!idp) {
      idp = createGoogleIdp(app);
      googleIdps.set(app.clientId, idp);
    }
    return idp;
  };

  // A first sign-in at an application with a sign-up policy (maestro ADR-0101).
  const signups = createSignupService({ store, record: deps.record, logger: deps.logger, now: nowFn });

  /**
   * The protected resources a token may be bound to (RFC 8707): this service's own MCP resource, plus
   * whatever the *credential's own application* declares it owns (ADR-0020 `resources`). Scoping the
   * registry to the application is what stops one product's credential minting a token audienced at
   * another product's resource; before it existed, only this service's own MCP URL was ever accepted, so
   * no other product could put its MCP endpoint behind this authorization server at all.
   *
   * Read from CONFIG at call time so a deployment's resource URL is not frozen at module load.
   */
  function assertAllowedResource(resource: string, application: { resources?: string[] } | null): void {
    const allowedResources = [CONFIG.mcp.resourceUrl, ...(application?.resources ?? [])];
    if (!allowedResources.includes(resource)) {
      throw new InvalidTargetError(`Unknown resource: ${resource}`);
    }
  }

  /**
   * A credential that names `resources` is bound to them (maestro ADR-0086 §4.3):
   * it may ask for a token for one of those and for nothing else — and must ask, since a token with no
   * `resource` would carry the application's audience. The refusal says which of the two it is.
   */
  function isResourceBound(client: { resources?: string[] }): boolean {
    return (client.resources?.length ?? 0) > 0;
  }

  function assertClientMayAsk(client: { resources?: string[] }, resource?: string): void {
    if (!resource) {
      throw new InvalidTargetError('resource is required: this client may ask only for the resources it is registered for');
    }
    if (!(client.resources ?? []).includes(resource)) {
      throw new InvalidTargetError(`resource ${resource} is not one this client is registered for`);
    }
  }

  /**
   * The `aud` of a user token. An RFC 8707 resource indicator wins when the caller names one
   * (audience-binding, ADR-0009 Phase 2) — that is how an MCP client gets a token its resource server
   * will accept, since the MCP resource is not the application's own audience. Otherwise the
   * credential override / application default applies (ADR-0020).
   */
  function resolveUserAudience(
    client: { audience?: string; resources?: string[] },
    application: { audience?: string; resources?: string[] } | null,
    resource?: string
  ): string {
    // A resource-bound credential names the resources it may ask for, and that list is the whole of its
    // authority: the application's wider list and audience never apply to it, so the credential can never
    // hold a token for anything it does not name — the default audience included.
    if (isResourceBound(client)) {
      assertClientMayAsk(client, resource);
      return resource as string;
    }
    if (resource) {
      assertAllowedResource(resource, application);
      return resource;
    }
    // A user token is only meaningful if it can be audience-bound to a consumer (RQ-0001 AC4).
    const audience = effectiveAudience(client, application);
    if (!audience) {
      throw new UnauthorizedClientError('Application has no audience configured for user tokens');
    }
    return audience;
  }

  async function issueClientCredentialsToken(input: ClientCredentialsInput): Promise<TokenResponse> {
    if (!input.clientId || !input.clientSecret) {
      throw new InvalidRequestError('client_id and client_secret are required');
    }

    const client = await store.clients.get(input.clientId);
    if (!client) {
      throw new InvalidClientError('Client not found');
    }

    if (!client.isConfidential) {
      throw new UnauthorizedClientError('Client credentials grant requires confidential client');
    }

    if (!verifySecret(input.clientSecret, client.secretHash)) {
      throw new InvalidClientError('Client secret mismatch');
    }

    if (!client.grantTypes.includes(GRANT_CLIENT_CREDENTIALS)) {
      throw new UnauthorizedClientError('Grant type not allowed for client');
    }
    // A resource-bound credential signs a person in; it has no machine grant, so no token of its own.
    if (isResourceBound(client)) {
      throw new UnauthorizedClientError('A resource-bound client has no client_credentials grant');
    }

    // Scope is constrained by the client's own allow-list (ADR-0018: no tenant layer above the client).
    const requestedScope = input.scope ?? [];
    let candidateScopes = requestedScope.length ? [...requestedScope] : [...(client.scopes ?? [])];
    if (!candidateScopes.length && CONFIG.oauth.defaultClientCredentialsScopes.length) {
      candidateScopes = [...CONFIG.oauth.defaultClientCredentialsScopes];
    }

    const allowedScopes = new Set(client.scopes ?? []);
    const effectiveScopes: string[] = [];
    for (const scope of candidateScopes) {
      if (!allowedScopes.has(scope)) {
        throw new InvalidScopeError(`Scope ${scope} not permitted for client`);
      }
      if (!effectiveScopes.includes(scope)) {
        effectiveScopes.push(scope);
      }
    }

    const issuedAt = nowFn();
    await enforceRateLimit(store, issuedAt, CONFIG.oauth.limits.maxAccessTokensPerMinute);
    const expiresIn = CONFIG.oauth.accessTokenTtlSec;
    const expDate = new Date(issuedAt.getTime() + expiresIn * 1000);
    const jti = randomUUID();

    const keyPair = await getActiveKeyPair();
    const privateKey = await importPKCS8(keyPair.privateKeyPem, 'RS256');

    // Extra, additive claims the client carries (US-0086) — e.g. a product_runtime credential's
    // `role` + `email`, which the resource server matches its principal on. Spread first so the
    // controlled claims below (and the signer's registered claims) always win; never let a stored
    // claim override identity.
    const extraClaims = (client.claims && typeof client.claims === 'object') ? client.claims : {};
    const payload: Record<string, unknown> = {
      ...extraClaims,
      cid: client._id,
      scope: effectiveScopes.join(' '),
      sub: input.subject ?? client.subject ?? client._id
    };
    if (input.sessionId) {
      payload.sid = input.sessionId;
    }
    // The credential's maestro principal (ADR-0022): `prn` is the id maestro's record names, minted here
    // and backfilled on first use. `principal_kind` stays as consumers read it today — the credential's
    // own declaration passes through; a machine credential that declares none is a `workload`.
    if (deps.record) {
      const principal = await ensureClientPrincipal(store, client);
      if (principal) {
        payload.prn = principal.id;
        if (typeof payload.principal_kind !== 'string') payload.principal_kind = principal.kind;
      }
    }

    // Per-client audience when configured (US-0086) — a machine principal is audience-bound to one
    // workspace (e.g. `maestro-workspace`) exactly like a user token, falling back to the service-wide
    // default for an unscoped client.
    //
    // RFC 8707 resource indicator (ADR-0009 Phase 2): if the caller names a protected resource its own
    // application owns, bind the token's `aud` to it instead — so the token is only accepted at that
    // resource. An unrecognized resource is rejected rather than silently issuing a broadly-scoped token.
    // Audience: a credential override wins, else the application default, else the service-wide default.
    const application = client.applicationId
      ? await store.applications.get(client.applicationId)
      : null;
    let audience = effectiveAudience(client, application) ?? CONFIG.auth.jwtAudience;
    if (input.resource) {
      assertAllowedResource(input.resource, application);
      audience = input.resource;
    }

    const token = await new SignJWT(payload)
      .setProtectedHeader({ alg: 'RS256', kid: keyPair.kid, typ: 'JWT' })
      .setIssuer(CONFIG.auth.jwtIssuer)
      .setAudience(audience)
      .setJti(jti)
      .setIssuedAt(Math.floor(issuedAt.getTime() / 1000))
      .setExpirationTime(Math.floor(expDate.getTime() / 1000))
      .sign(privateKey);

    await store.tokens.create({
      _id: jti,
      clientId: client._id,
      subject: payload.sub as string,
      sessionId: input.sessionId,
      type: 'access',
      scope: effectiveScopes,
      expiresAt: expDate,
      issuedAt,
      status: 'active'
    });

    deps.logger?.info?.({ clientId: client._id, scopes: effectiveScopes }, 'issued client credentials token');

    return {
      accessToken: token,
      tokenType: 'Bearer',
      expiresIn,
      scope: effectiveScopes
    };
  }

  // --- User login flow (RQ-0001: Google SSO, OIDC Authorization Code + PKCE) ---

  /**
   * Load + validate a client for a user-token grant (`authorization_code` or `password`). The client's
   * own `grantTypes` is the sole gate (ADR-0018: no tenant layer above the client).
   */
  async function loadFlowClient(clientId: string, grantType: string): Promise<{
    client: OAuthClientDocument;
  }> {
    const client = await store.clients.get(clientId);
    if (!client) {
      throw new InvalidClientError('Client not found');
    }
    if (!client.grantTypes.includes(grantType)) {
      throw new UnauthorizedClientError(`Grant ${grantType} not allowed for client`);
    }
    return { client };
  }

  /** Where the browser is sent to sign in with Google for one login. */
  const googleAuthorizeUrl = (record: { clientId: string; googleState: string; nonce: string }): string =>
    getGoogleIdp(record.clientId).buildAuthorizationUrl({ state: record.googleState, nonce: record.nonce, scope: GOOGLE_SCOPE });

  async function startAuthorization(input: StartAuthorizationInput): Promise<StartAuthorizationResult> {
    if ((input.codeChallengeMethod ?? 'S256') !== 'S256') {
      throw new InvalidRequestError('Only the S256 PKCE method is supported');
    }
    if (!input.codeChallenge) {
      throw new InvalidRequestError('code_challenge is required');
    }
    if (!input.redirectUri) {
      throw new InvalidRequestError('redirect_uri is required');
    }

    const { client } = await loadFlowClient(input.clientId, GRANT_AUTHORIZATION_CODE);

    // Which provider authenticates this person. Google when the deployment configures it, for every
    // client or for those it names (ADR-0025), otherwise this service's own local-credential IdP
    // (RQ-0002) — so an install with no external IdP is still able to log a human in, rather than
    // failing the browser leg outright. A client with neither genuinely cannot serve an interactive
    // login, and says so. A client named to offer both gets a page with Google and the form (below).
    const federated = isGoogleConfigured(client._id) && (CONFIG.google.federatedClients.length === 0 || CONFIG.google.federatedClients.includes(client._id));
    let idpKind: 'google' | 'local' | 'both' = federated ? 'google' : 'local';
    if (idpKind === 'local' && !CONFIG.auth.localIdpEnabled) {
      throw new InvalidRequestError('No interactive login is configured on this service');
    }

    // The redirect_uri MUST be pre-registered on the client (open-redirect / token-theft guard).
    if (!client.redirectUris?.includes(input.redirectUri)) {
      throw new InvalidRequestError('redirect_uri is not registered for this client');
    }
    // Resolve the audience now, so a request naming an unknown resource — or a client whose
    // application has no audience — fails before a login prompt is ever shown.
    const application = await requireApplication(store, client);
    resolveUserAudience(client, application, input.resource);

    // Both ways on one page (maestro ADR-0101 §8): a client named for it, with Google and the local IdP
    // there, of an application that gives a person one subject whichever they take. The start-up check
    // refuses a listed client without that; one registered or changed since is served as if not listed.
    if (CONFIG.google.offerBothClients.includes(client._id) && isGoogleConfigured(client._id) && CONFIG.auth.localIdpEnabled) {
      if (application.accountSubject) idpKind = 'both';
      else deps.logger?.warn?.({ clientId: client._id }, 'client is named to offer both ways, but its application does not ask for the account id as subject');
    }

    const requestedScope = input.scope ?? [];
    const allowedScopes = new Set(client.scopes ?? []);
    const scope = requestedScope.filter((s) => allowedScopes.has(s));

    const issuedAt = nowFn();
    const googleState = randomToken();
    const nonce = randomToken();
    const loginToken = idpKind === 'google' ? undefined : randomToken();
    const expiresAt = new Date(issuedAt.getTime() + CONFIG.oauth.authorizationTtlSec * 1000);

    await store.authorizations.create({
      _id: randomUUID(),
      clientId: client._id,
      consumerRedirectUri: input.redirectUri,
      consumerState: input.state,
      codeChallenge: input.codeChallenge,
      codeChallengeMethod: 'S256',
      scope,
      idp: idpKind,
      resource: input.resource,
      ...(input.signupPass ? { signupPassHash: sha256Hex(input.signupPass) } : {}),
      loginToken,
      googleState,
      nonce,
      status: 'pending',
      expiresAt,
      createdAt: issuedAt
    });

    deps.logger?.info?.({ clientId: client._id, idp: idpKind }, 'started user authorization');
    if (idpKind === 'google') {
      return { mode: 'redirect', redirectTo: googleAuthorizeUrl({ clientId: client._id, googleState, nonce }) };
    }
    return {
      mode: 'login', loginToken: loginToken as string, clientName: client.name, redirectUri: input.redirectUri, application,
      ...(idpKind === 'both' ? { googleUrl: googleAuthorizeUrl({ clientId: client._id, googleState, nonce }) } : {})
    };
  }

  /**
   * The pre-registered redirect target of a pending local login, so a re-rendered login page can name it
   * in its CSP `form-action` (see StartAuthorizationResult). Read-only and non-committal: it neither
   * consumes the login nor reveals anything the consumer did not already supply. Null when the login is
   * unknown, expired, or already used.
   */
  async function getLoginContext(loginToken: string): Promise<{ redirectUri: string; clientName?: string; application?: ApplicationDocument; googleUrl?: string } | null> {
    if (!loginToken) return null;
    const record = await pendingByLoginToken(loginToken);
    if (!record?.consumerRedirectUri) return null;
    if (record.expiresAt && record.expiresAt.getTime() < nowFn().getTime()) return null;
    const client = await store.clients.get(record.clientId);
    const application = client?.applicationId ? await store.applications.get(client.applicationId) : null;
    return {
      redirectUri: record.consumerRedirectUri, clientName: client?.name, application: application ?? undefined,
      ...(record.idp === 'both' ? { googleUrl: googleAuthorizeUrl(record) } : {})
    };
  }

  /**
   * The language to refuse a sign-in in, from whatever handle the browser came back with — a login that is
   * finished or expired included, since that is when it is refused. English when nothing says otherwise.
   */
  async function getLoginLanguage(handle: { loginToken?: string; state?: string }): Promise<Language> {
    const record = handle.loginToken
      ? await store.authorizations.getByLoginToken(handle.loginToken)
      : handle.state ? await store.authorizations.getByState(handle.state) : null;
    if (!record) return 'en';
    const client = await store.clients.get(record.clientId);
    const application = client?.applicationId ? await store.applications.get(client.applicationId) : null;
    return languageOf(application ?? undefined);
  }

  /**
   * Complete an interactive login against the local-credential IdP (RQ-0002) — the first-party
   * equivalent of the Google callback leg. `loginToken` is the unguessable, single-use handle minted
   * with the form, so the POST is bound to the authorization request that produced it; no cookie or
   * ambient session is involved, which is also why there is no separate CSRF token to carry (a forged
   * cross-site POST would still have to supply the person's password).
   */
  async function completeLocalLogin(input: LocalLoginInput): Promise<LocalLoginResult> {
    if (!input.loginToken) {
      throw new InvalidRequestError('login_token is required');
    }
    const record = await pendingByLoginToken(input.loginToken);
    if (!record || record.expiresAt.getTime() < nowFn().getTime()) {
      throw new AccessDeniedError('Login session is invalid or expired');
    }
    if (record.idp === 'google') {
      throw new AccessDeniedError('This authorization does not use local login');
    }
    // Re-check at submit: an operator may have disabled the local IdP mid-flight.
    if (!CONFIG.auth.localIdpEnabled) {
      throw new AccessDeniedError('Local login is disabled on this service');
    }

    const user = await authenticateLocalUser(input.email, input.password);

    // Single-use: the form handle dies with the login it authorized; a local login's subject IS the user
    // record id. A form submitted twice finds the login no longer pending.
    const code = randomToken();
    const authenticated = await store.authorizations.authenticate(record, { idp: 'local', code, email: user.email, sub: user._id, emailVerified: user.emailVerified === true });
    if (!authenticated) {
      throw new AccessDeniedError('Login session is invalid or expired');
    }

    const sep = record.consumerRedirectUri.includes('?') ? '&' : '?';
    const params = new URLSearchParams({ code });
    if (record.consumerState) params.set('state', record.consumerState);
    deps.logger?.info?.({ clientId: record.clientId, userId: user._id }, 'local authentication succeeded');
    return { redirectTo: `${record.consumerRedirectUri}${sep}${params.toString()}` };
  }

  async function handleGoogleCallback(input: HandleCallbackInput): Promise<HandleCallbackResult> {
    if (!input.state || !input.code) {
      throw new AccessDeniedError('Missing code or state on callback');
    }
    const found = await store.authorizations.getByState(input.state);
    const record = found && found.status === 'pending' ? found : null;
    // No trusted redirect target without a matching, unexpired record — deny outright.
    if (!record || record.expiresAt.getTime() < nowFn().getTime()) {
      throw new AccessDeniedError('Authorization state is invalid or expired');
    }
    // A login the local form alone answers never went to Google, so nothing comes back for it from there.
    if (record.idp === 'local') {
      throw new AccessDeniedError('Authorization state is invalid or expired');
    }

    const appendError = (uri: string, description?: string): string => {
      const sep = uri.includes('?') ? '&' : '?';
      const params = new URLSearchParams({ error: 'access_denied', ...(description ? { error_description: description } : {}) });
      if (record.consumerState) params.set('state', record.consumerState);
      return `${uri}${sep}${params.toString()}`;
    };

    try {
      // The app this client's people are sent to: a code or a token of another is refused.
      const idp = getGoogleIdp(record.clientId);
      const { idToken } = await idp.exchangeCode(input.code);
      const identity = await idp.verifyIdToken(idToken, { nonce: record.nonce });

      // A new person is made here, or turned away, never at the token exchange: a refusal has a page to show.
      const turnedBack = await admit(record, identity);
      // Not a refusal: the same sign-in, started again, may well get in. The application is told apart by it.
      if (turnedBack === 'try_again') return { redirectTo: appendError(record.consumerRedirectUri, 'signup_try_again') };
      if (turnedBack) {
        return { redirectTo: appendError(record.consumerRedirectUri, `signup_${turnedBack.reason}`), refusal: turnedBack };
      }

      const code = randomToken();
      const authenticated = await store.authorizations.authenticate(record, { idp: 'google', code, email: identity.email, sub: identity.sub, emailVerified: identity.emailVerified });
      if (!authenticated) {
        throw new AccessDeniedError('Authorization state is invalid or expired');
      }

      const sep = record.consumerRedirectUri.includes('?') ? '&' : '?';
      const params = new URLSearchParams({ code });
      if (record.consumerState) params.set('state', record.consumerState);
      const redirectTo = `${record.consumerRedirectUri}${sep}${params.toString()}`;
      deps.logger?.info?.({ clientId: record.clientId }, 'google authentication succeeded');
      return { redirectTo };
    } catch (error) {
      // Google leg failed — redirect back to the (registered, therefore trusted) consumer with a
      // standard OAuth error, minting no token (RQ-0001 AC).
      deps.logger?.error?.({ err: error, clientId: record.clientId }, 'google authentication failed');
      return { redirectTo: appendError(record.consumerRedirectUri) };
    }
  }

  /**
   * Who comes back from Google and is not in yet. An application with a sign-up policy decides by it
   * (services/signup.ts), whatever the realm's registration mode. Without one, a person unknown to the
   * realm is made now where registration is `open`, and denied where it is not (RQ-0013).
   */
  async function admit(
    record: OAuthAuthorizationDocument,
    identity: { email: string; sub: string; emailVerified: boolean }
  ): Promise<HandleCallbackResult['refusal'] | 'try_again'> {
    const client = await store.clients.get(record.clientId);
    const application = client?.applicationId ? await store.applications.get(client.applicationId) : null;
    if (client && application?.signupPolicy) {
      const arrival = await signups.arrive({
        applicationId: application._id,
        client,
        identity: { subject: identity.sub, email: identity.email, emailVerified: identity.emailVerified },
        passHash: record.signupPassHash
      });
      if (arrival.outcome === 'closed') throw new AccessDeniedError('Sign-up is not open');
      if (arrival.outcome === 'try_again') return 'try_again';
      return arrival.outcome === 'refused' ? { application, reason: arrival.reason, message: arrival.message } : undefined;
    }

    const email = identity.email.trim().toLowerCase();
    const existing = (await store.users.getByIdentity('google', identity.sub))
      ?? (await store.users.getByEmail(email))
      ?? (await store.users.getByNamedGoogleEmail(email));
    if (existing) return undefined;
    if (CONFIG.auth.registrationMode !== 'open') throw new AccessDeniedError('Sign-up is not open');
    await createFederatedUser({ provider: 'google', subject: identity.sub, email, emailVerified: identity.emailVerified });
    return undefined;
  }

  async function issueAuthorizationCodeToken(input: AuthorizationCodeInput): Promise<UserTokenResponse> {
    if (!input.code || !input.codeVerifier) {
      throw new InvalidRequestError('code and code_verifier are required');
    }
    const found = await store.authorizations.getByCode(input.code);
    const record = found && found.status === 'authenticated' && found.code === input.code ? found : null;
    if (!record || record.expiresAt.getTime() < nowFn().getTime()) {
      throw new InvalidGrantError('Authorization code is invalid or expired');
    }
    if (record.clientId !== input.clientId) {
      throw new InvalidGrantError('Authorization code was issued to a different client');
    }
    if (record.consumerRedirectUri !== input.redirectUri) {
      throw new InvalidGrantError('redirect_uri does not match the authorization request');
    }
    if (!verifyPkceS256(input.codeVerifier, record.codeChallenge)) {
      throw new InvalidGrantError('PKCE verification failed');
    }
    if (!record.email || !record.sub) {
      throw new InvalidGrantError('Authorization has no established identity');
    }

    const { client } = await loadFlowClient(record.clientId, GRANT_AUTHORIZATION_CODE);

    // RFC 8707: a resource repeated at the exchange must be the one the authorization named. Silently
    // honouring a different one would let the exchange re-target a token the person never approved.
    if (input.resource && input.resource !== (record.resource ?? undefined)) {
      throw new InvalidTargetError('resource does not match the authorization request');
    }

    // Single-use: consume the code before issuing, so a replay cannot mint a second token. The consume
    // is conditional on the code still being unconsumed — two exchanges racing get one token between them.
    if (!(await store.authorizations.consume(record._id))) {
      throw new InvalidGrantError('Authorization code is invalid or expired');
    }

    // Resolve the person behind the login. A local login (RQ-0002) already authenticated a real user
    // record, so there is nothing to provision — only to re-check, since status/lockout may have
    // changed between the login and this exchange. A federated login finds the account or links the
    // Google identity onto it and applies the same status + roles rules (RQ-0011 US-2/US-3/US-4):
    // `provisionFederatedUser` throws if the account is disabled/locked, an unverified email would
    // collide, or there is no account — a new person was made, or turned away, at the callback.
    const user = record.idp === 'local'
      ? await requireLocalUser(record.sub)
      : await provisionFederatedUser({
        provider: 'google',
        subject: record.sub,
        email: record.email,
        emailVerified: record.emailVerified === true
      });

    // Entitlement gate (ADR-0019/0020): even a freshly JIT-provisioned federated user needs an active
    // assignment for this credential's application (created by an invite or an operator) before a token.
    const application = await requireApplication(store, client);
    const assignment = await store.assignments.getActive(user._id, application._id);
    if (!assignment) {
      throw new AccessDeniedError('User is not assigned to this application');
    }

    // The email + stable `sub` the IdP asserted (RQ-0001; the user record is a resolution layer behind the
    // token, ADR-0012) — except where the application asks for the account id as subject (maestro ADR-0101
    // §7), so that a person is one subject whichever way they signed in. The `prn` claim (ADR-0022) is
    // additive: the person's maestro principal id, whichever IdP asserted the `sub`.
    const sub = application.accountSubject ? user._id : record.sub;

    return issueUserTokens({
      client,
      audience: resolveUserAudience(client, application, record.resource),
      email: record.email,
      sub,
      identity: record.idp === 'google' && sub !== record.sub ? record.sub : undefined,
      prn: await principalClaimFor(user),
      name: user.name,
      scope: record.scope ?? [],
      roles: assignment.roles ?? [],
      resource: record.resource
    });
  }

  /** A pending login by its form handle, or null when unknown, expired-by-status, or already used. */
  async function pendingByLoginToken(loginToken: string): Promise<OAuthAuthorizationDocument | null> {
    const found = await store.authorizations.getByLoginToken(loginToken);
    return found && found.status === 'pending' && found.loginToken === loginToken ? found : null;
  }

  /** Re-read the person behind a completed local login. Unlike the federated leg there is nothing to
   *  provision — but status/lockout is re-enforced, so an account disabled between login and exchange
   *  still gets no token (RQ-0011 US-3). */
  async function requireLocalUser(sub: string): Promise<UserDocument> {
    const user = await store.users.get(sub);
    if (!user) {
      throw new InvalidGrantError('User no longer exists');
    }
    assertUserActive(user);
    return user;
  }

  /**
   * Verify an email + password against the local-credential IdP (RQ-0002), enforcing the temporal
   * brute-force lockout and clearing the counters on success. Shared by the non-interactive `password`
   * grant and the interactive login leg, so both get identical lockout behaviour.
   *
   * Failure is uniform — an unknown email, a federated-only account (no `passwordHash`, RQ-0011), and a
   * wrong password are indistinguishable to the caller, so neither path enumerates users.
   */
  async function authenticateLocalUser(username: string, password: string): Promise<UserDocument> {
    const email = username.trim().toLowerCase();
    const user = await store.users.getByEmail(email);
    const now = nowFn();

    const genericDenied = () => new InvalidGrantError('Invalid credentials');

    if (!user || user.status === 'disabled' || !user.passwordHash) {
      throw genericDenied();
    }
    if (user.lockedUntil && user.lockedUntil.getTime() > now.getTime()) {
      throw new InvalidGrantError('Account is temporarily locked');
    }

    if (!verifySecret(password, user.passwordHash)) {
      await countFailedPassword(store, user, now, deps.logger);
      throw genericDenied();
    }

    // Success: clear the brute-force counters.
    if (user.failedAttempts || user.lockedUntil) {
      await store.users.update(user._id, { failedAttempts: 0, lockedUntil: null, updatedAt: now });
      user.failedAttempts = 0;
      user.lockedUntil = null;
    }

    return user;
  }

  async function issuePasswordToken(input: PasswordGrantInput): Promise<UserTokenResponse> {
    if (!input.username || !input.password) {
      throw new InvalidRequestError('username and password are required');
    }
    const { client } = await loadFlowClient(input.clientId, GRANT_PASSWORD);
    // A resource-bound credential signs a person in with a code and a `resource`; this grant names none, so
    // its token would carry the application's audience, which the credential's list never allows. Refused
    // before the password is looked at.
    if (isResourceBound(client)) {
      throw new UnauthorizedClientError('A resource-bound client has no password grant');
    }

    const user = await authenticateLocalUser(input.username, input.password);

    // Entitlement gate (ADR-0019/0020): the user must hold an active assignment for this credential's
    // application; the token's roles are the app-scoped roles from that assignment.
    const application = await requireApplication(store, client);
    const assignment = await store.assignments.getActive(user._id, application._id);
    if (!assignment) {
      throw new AccessDeniedError('User is not assigned to this application');
    }

    return issueUserTokens({
      client,
      audience: effectiveAudience(client, application),
      email: user.email,
      sub: user._id, // the stable subject id
      prn: await principalClaimFor(user),
      name: user.name,
      scope: [],
      roles: assignment.roles ?? []
    });
  }

  async function refreshUserToken(input: RefreshTokenInput): Promise<UserTokenResponse> {
    if (!input.refreshToken) {
      throw new InvalidRequestError('refresh_token is required');
    }
    const hashed = sha256Hex(input.refreshToken);
    const tokenDoc = await store.tokens.getRefreshByHash(hashed);
    const now = nowFn();
    if (!tokenDoc || tokenDoc.status !== 'active' || tokenDoc.expiresAt.getTime() < now.getTime()) {
      throw new InvalidGrantError('Refresh token is invalid, expired, or revoked');
    }
    if (tokenDoc.clientId !== input.clientId) {
      throw new InvalidGrantError('Refresh token was issued to a different client');
    }
    // Refresh is grant-agnostic — the client was already vetted at the original login. Just confirm
    // it still exists (audience needed to re-mint); don't require a specific login grant here.
    const client = await store.clients.get(tokenDoc.clientId);
    if (!client) {
      throw new InvalidGrantError('Client no longer exists');
    }
    // A chain issued to a resource-bound client lasts only as long as the client names its resource
    // (maestro ADR-0086 §5.2): moving a connector's address ends the old sign-ins. `invalid_grant`, which is
    // what tells a client to sign the person in again. `tokenDoc.resourceBound` still tells so after the
    // client names no resource at all. The token is not spent. A chain of an unbound client is not
    // this rule's: its resource is one its application owns, never one the client named.
    if (
      tokenDoc.resource
      && (tokenDoc.resourceBound || isResourceBound(client))
      && !(client.resources ?? []).includes(tokenDoc.resource)
    ) {
      throw new InvalidGrantError('This client is no longer registered for the resource this refresh token was issued for');
    }
    // RFC 8707: a chain stays bound to the resource it was issued for. Naming another at a refresh is
    // refused rather than quietly re-targeting the token.
    if (input.resource && input.resource !== (tokenDoc.resource ?? undefined)) {
      throw new InvalidTargetError('resource does not match the one this refresh token was issued for');
    }

    // A refresh MUST NOT outlive a revoked session (RQ-0001 AC6).
    const session = tokenDoc.sessionId
      ? await store.sessions.get(tokenDoc.sessionId)
      : null;
    if (!session || session.status !== 'active' || session.expiresAt.getTime() < now.getTime()) {
      throw new InvalidGrantError('Session is revoked or expired');
    }

    const email = (session.context as { email?: string } | null)?.email ?? undefined;
    const subject = tokenDoc.subject;
    if (!subject) {
      throw new InvalidGrantError('Refresh token has no subject');
    }

    // A refresh must honour a user disabled/locked since login (RQ-0011 US-3) and re-check the
    // application assignment (ADR-0019) — a suspended/revoked assignment kills further tokens, and the
    // current app-scoped roles are re-read from it.
    const user = await store.users.getBySubject(subject);
    if (!user) {
      throw new InvalidGrantError('User no longer exists');
    }
    assertUserActive(user);
    // A chain signed in with a Google identity ends when the account no longer holds it. Where `sub` is
    // that identity the lookup above says so; where it is the account id, the chain's own note does.
    if (tokenDoc.identity && !(user.identities ?? []).some((i) => i.provider === 'google' && i.subject === tokenDoc.identity)) {
      throw new InvalidGrantError('The identity this sign-in was made with is no longer linked');
    }
    const application = await requireApplication(store, client);
    // An application that asks for the account id gets it at every refresh, on a chain that began with
    // Google's subject before it asked, too.
    const sub = application.accountSubject ? user._id : subject;
    const identity = tokenDoc.identity ?? (sub !== subject ? subject : undefined);
    const assignment = await store.assignments.getActive(user._id, application._id);
    if (!assignment) {
      throw new InvalidGrantError('Access to this application was revoked');
    }

    // Re-mint against the SAME resource the chain was bound to (ADR-0009 Phase 2). Dropping it here
    // would hand back a token audienced at the application instead, which the resource server must
    // reject — and because that only bites at the first refresh, the login itself looks perfectly fine.
    // Resolved before the token is spent: a resource that cannot be granted is refused, not paid for.
    const audience = resolveUserAudience(client, application, tokenDoc.resource);

    // Rotate: the presented refresh token is single-use.
    await store.tokens.setStatus(tokenDoc._id, 'revoked');

    return issueUserTokens({
      client,
      audience,
      email,
      sub,
      prn: await principalClaimFor(user),
      name: user.name,
      scope: tokenDoc.scope ?? [],
      roles: assignment.roles ?? [],
      session,
      resource: tokenDoc.resource,
      identity
    });
  }

  async function revokeUserToken(input: RevokeTokenInput): Promise<void> {
    if (!input.token) return; // RFC 7009: revocation is idempotent; unknown tokens succeed silently.
    const hashed = sha256Hex(input.token);
    const tokenDoc = await store.tokens.getRefreshByHash(hashed);
    if (!tokenDoc) return;

    await store.tokens.setStatus(tokenDoc._id, 'revoked');

    // Cascade to the session so any sibling refresh token is also dead (AC6).
    if (tokenDoc.sessionId) {
      await store.sessions.update(tokenDoc.sessionId, { status: 'revoked', updatedAt: nowFn() });
    }
    deps.logger?.info?.({ clientId: tokenDoc.clientId, sessionId: tokenDoc.sessionId }, 'revoked user session');
  }

  /** Deny issuance for a person an operator has disabled or who is inside a brute-force lockout window.
   *  Enforced on every user grant so the guarantee holds regardless of provider (RQ-0011 US-3). */
  /** The person's `prn` claim (ADR-0022) — minted on first use for a record that predates the registry. */
  async function principalClaimFor(user: { _id: string; principalId?: string; status?: string }): Promise<string | undefined> {
    if (!deps.record) return undefined;
    return (await ensureUserPrincipal(store, user)).id;
  }

  function assertUserActive(user: { status?: string; lockedUntil?: Date | null }): void {
    if (user.status === 'disabled') {
      throw new InvalidGrantError('Account is disabled');
    }
    if (user.lockedUntil && user.lockedUntil.getTime() > nowFn().getTime()) {
      throw new InvalidGrantError('Account is temporarily locked');
    }
  }

  /**
   * The account behind a federated login, at the token exchange (RQ-0011 US-2/US-4). Resolution order:
   *   1. the identity `(provider, subject)` is already linked → returning user (refresh email + login).
   *   2. an operator named this address on an account → join the identity to it, on a verified email only,
   *      and never make a second account (maestro ADR-0101 §7).
   *   3. a user with the same email exists → link this identity onto it, but ONLY if the provider
   *      vouched the email (`email_verified`); an unverified collision is denied, never merged (US-4).
   *   4. otherwise → denied. A new person is made when they come back from Google (`admit`), never here.
   * Enforces `status`/lockout on an existing account before issuing (US-3).
   */
  async function provisionFederatedUser(
    args: { provider: 'google'; subject: string; email: string; emailVerified: boolean }
  ): Promise<UserDocument> {
    const now = nowFn();
    const emailNorm = args.email.trim().toLowerCase();
    const { provider, subject } = args;

    // 1) Identity already linked.
    const linked = await store.users.getByIdentity(provider, subject);
    if (linked) {
      assertUserActive(linked);
      const identities = (linked.identities ?? []).map((i) =>
        i.provider === provider && i.subject === subject ? { ...i, email: emailNorm, emailVerified: args.emailVerified } : i
      );
      await store.users.setIdentities(linked, identities, now, { lastLoginAt: now });
      return { ...linked, identities, lastLoginAt: now };
    }

    // 2) An operator named this address on an account — join it there, on a verified email only.
    const named = await store.users.getByNamedGoogleEmail(emailNorm);
    if (named) {
      if (!args.emailVerified) {
        throw new AccessDeniedError('Cannot link an unverified email to an existing account');
      }
      assertUserActive(named);
      const identity = { provider, subject, email: emailNorm, emailVerified: true, linkedAt: now };
      try {
        await store.users.joinNamedGoogleEmail(named, identity, now);
      } catch (err) {
        if (!(err instanceof ConditionFailed)) throw err;
        // Another request joined it a moment ago, or the operator took the name back.
        const raced = await store.users.getByIdentity(provider, subject);
        if (!raced) throw new AccessDeniedError('The account this address was named on changed; sign in again');
        assertUserActive(raced);
        return raced;
      }
      deps.logger?.info?.({ userId: named._id }, 'google identity joined the account its address was named on');
      const { namedGoogleEmail: _spent, ...joined } = named;
      return { ...joined, identities: [...(named.identities ?? []), identity], lastLoginAt: now };
    }

    // 3) An account with this email exists — link only on a verified email (account-takeover guard).
    const byEmail = await store.users.getByEmail(emailNorm);
    if (byEmail) {
      if (!args.emailVerified) {
        throw new AccessDeniedError('Cannot link an unverified email to an existing account');
      }
      assertUserActive(byEmail);
      const identity = { provider, subject, email: emailNorm, emailVerified: true, linkedAt: now };
      await store.users.linkIdentity(byEmail, identity, now);
      return { ...byEmail, identities: [...(byEmail.identities ?? []), identity], lastLoginAt: now };
    }

    throw new AccessDeniedError('Sign-up is not open');
  }

  /**
   * A first sighting at an application with no sign-up policy, on an `open` realm: a federated-only user
   * (no password) and no access to anything. Idempotent under the concurrent-first-login race via the
   * unique identity item.
   */
  async function createFederatedUser(args: { provider: 'google'; subject: string; email: string; emailVerified: boolean }): Promise<void> {
    const now = nowFn();
    const { provider, subject, email, emailVerified } = args;
    const record = deps.record;
    const userId = randomUUID();
    const principalId = record ? mintPrincipalId('human') : undefined;
    const user: UserDocument = {
      _id: userId,
      email,
      emailVerified,
      status: 'active',
      failedAttempts: 0,
      identities: [{ provider, subject, email, emailVerified, linkedAt: now }],
      lastLoginAt: now,
      createdAt: now,
      updatedAt: now,
      ...(principalId ? { principalId } : {})
    };
    try {
      // A first sighting registers a HUMAN principal on maestro's record (ADR-0022): the person acts for
      // themselves, in the `self` seat, and the event lands in the same transaction as the account.
      await withRecordTransaction(store, async (tx) => {
        store.users.put(tx, user);
        if (record && principalId) {
          store.principals.register(tx, principalRow(principalId, 'human', 'active', 'user', userId, now));
          const recorder = createRecorder({ store, config: record, ...selfContext({ id: principalId, kind: 'human' }), logger: deps.logger, now: () => nowFn().toISOString() });
          await recorder.emit(tx, [{
            type: 'PrincipalRegistered',
            subject: principalId,
            body: { kind: 'human', source: 'google', realm: realmOf(record.workspaceId) }
          }]);
        }
      }, deps.logger);
    } catch (err) {
      // Concurrent first login: the identity was claimed by the other request.
      if (err instanceof ConditionFailed && await store.users.getByIdentity(provider, subject)) return;
      throw err;
    }
  }

  /**
   * Mint an access JWT + a rotating refresh token for a verified user identity, persisting their
   * metadata and (on first issue) the session. Reused by the authorization-code and refresh grants.
   */
  async function issueUserTokens(
    args: {
      client: OAuthClientDocument;
      audience?: string; // resolved from the resource indicator / credential override / application (ADR-0020)
      email?: string;
      sub: string;
      /** The person's maestro principal id — the `prn` claim (ADR-0022). */
      prn?: string;
      /** What the person is called — the `name` claim, when they have set one (maestro ADR-0062 §2). */
      name?: string;
      scope: string[];
      roles?: string[];
      session?: { _id: string; expiresAt: Date };
      /** The resource the audience came from, persisted so a later refresh re-mints the same `aud`. */
      resource?: string;
      /** The Google subject the chain was signed in with, where `sub` is not it: persisted for the refresh. */
      identity?: string;
    }
  ): Promise<UserTokenResponse> {
    if (!args.audience) {
      throw new UnauthorizedClientError('Application has no audience configured for user tokens');
    }
    const issuedAt = nowFn();
    const accessExpiresIn = CONFIG.oauth.accessTokenTtlSec;
    const accessExp = new Date(issuedAt.getTime() + accessExpiresIn * 1000);

    // The session bounds the absolute lifetime; refresh tokens never outlive it.
    let sessionId: string;
    let sessionExpiresAt: Date;
    if (args.session) {
      sessionId = args.session._id;
      sessionExpiresAt = args.session.expiresAt;
    } else {
      sessionId = randomUUID();
      sessionExpiresAt = new Date(issuedAt.getTime() + CONFIG.oauth.refreshTokenTtlSec * 1000);
      await store.sessions.create({
        _id: sessionId,
        contactId: args.sub,
        clientId: args.client._id,
        context: args.email ? { email: args.email } : {},
        status: 'active',
        expiresAt: sessionExpiresAt,
        createdAt: issuedAt,
        updatedAt: issuedAt
      });
    }

    const jti = randomUUID();
    const accessToken = await signUserAccessToken({
      jti,
      audience: args.audience,
      clientId: args.client._id,
      sessionId,
      resourceBound: isResourceBound(args.client),
      email: args.email,
      sub: args.sub,
      prn: args.prn,
      name: args.name,
      scope: args.scope,
      roles: args.roles,
      issuedAt,
      expiresAt: accessExp
    });

    await store.tokens.create({
      _id: jti,
      clientId: args.client._id,
      subject: args.sub,
      sessionId,
      type: 'access',
      scope: args.scope,
      expiresAt: accessExp,
      issuedAt,
      status: 'active',
      resource: args.resource
    });

    // Opaque, high-entropy refresh token — only its hash is stored.
    const refreshTokenValue = randomToken();
    const refreshJti = randomUUID();
    await store.tokens.create({
      _id: refreshJti,
      clientId: args.client._id,
      subject: args.sub,
      sessionId,
      type: 'refresh',
      scope: args.scope,
      expiresAt: sessionExpiresAt,
      issuedAt,
      status: 'active',
      resource: args.resource,
      // Kept with the chain, so a refresh knows its resource came from the client's own list.
      resourceBound: isResourceBound(args.client) || undefined,
      identity: args.identity,
      hashedToken: sha256Hex(refreshTokenValue)
    });

    const refreshExpiresIn = Math.max(0, Math.floor((sessionExpiresAt.getTime() - issuedAt.getTime()) / 1000));
    deps.logger?.info?.({ clientId: args.client._id, sub: args.sub }, 'issued user token');

    return {
      accessToken,
      tokenType: 'Bearer',
      expiresIn: accessExpiresIn,
      refreshToken: refreshTokenValue,
      refreshExpiresIn,
      scope: args.scope
    };
  }

  /** Build the user identity JWT maestro verifies: RS256, `email` + `sub` + `iss` + `aud` + `exp`/`iat`,
   *  plus an optional coarse `roles` array (RQ-0005) — additive; consumers that don't read it ignore it —
   *  and, with the record wired, `prn` + `principal_kind: human` (ADR-0022), additive likewise. A person
   *  who has set a name carries it as `name` (maestro ADR-0062 §2); one who has not carries no claim.
   *  It names the client it was issued to in `azp` (OIDC's authorized party), so a service can tell the
   *  console's token from an MCP bridge's. Never `cid`: that marks a machine token (`resolveCaller`). */
  async function signUserAccessToken(args: {
    jti: string;
    audience: string;
    clientId: string;
    /** The sign-in the token comes from: its `sid` claim names it (`sessionHandle`). */
    sessionId: string;
    /** The client holds `resources`: its token is good at the resource it names and nowhere else, this
     *  service's own routes included (`core/own-token.ts` refuses a token that carries the claim). */
    resourceBound?: boolean;
    email?: string;
    sub: string;
    prn?: string;
    name?: string;
    scope: string[];
    roles?: string[];
    issuedAt: Date;
    expiresAt: Date;
  }): Promise<string> {
    const keyPair = await getActiveKeyPair();
    const privateKey = await importPKCS8(keyPair.privateKeyPem, 'RS256');

    const payload: Record<string, unknown> = { azp: args.clientId, sid: sessionHandle(args.sessionId) };
    if (args.resourceBound) payload.resource_bound = true;
    if (args.email) payload.email = args.email;
    if (args.name) payload.name = args.name;
    if (args.scope.length) payload.scope = args.scope.join(' ');
    if (args.roles && args.roles.length) payload.roles = args.roles;
    if (args.prn) {
      payload.prn = args.prn;
      payload.principal_kind = 'human';
    }

    return new SignJWT(payload)
      .setProtectedHeader({ alg: 'RS256', kid: keyPair.kid, typ: 'JWT' })
      .setIssuer(CONFIG.auth.jwtIssuer)
      .setAudience(args.audience)
      .setSubject(args.sub)
      .setJti(args.jti)
      .setIssuedAt(Math.floor(args.issuedAt.getTime() / 1000))
      .setExpirationTime(Math.floor(args.expiresAt.getTime() / 1000))
      .sign(privateKey);
  }

  return {
    issueClientCredentialsToken,
    startAuthorization,
    completeLocalLogin,
    getLoginContext,
    getLoginLanguage,
    handleGoogleCallback,
    issueAuthorizationCodeToken,
    issuePasswordToken,
    refreshUserToken,
    revokeUserToken
  };
}

/** Resolve the application a credential belongs to (ADR-0020). Required for user grants — it supplies the
 *  entitlement key and the default token audience. */
async function requireApplication(store: Store, client: { applicationId?: string }): Promise<ApplicationDocument> {
  if (!client.applicationId) throw new UnauthorizedClientError('Client is not part of an application');
  const application = await store.applications.get(client.applicationId);
  if (!application) throw new UnauthorizedClientError('Client application not found');
  return application;
}

/** The token `aud`: a credential-level override wins, else the application default, else the
 *  service-wide default (ADR-0020). */
function effectiveAudience(client: { audience?: string }, application: { audience?: string } | null): string | undefined {
  return client.audience ?? application?.audience ?? undefined;
}

async function enforceRateLimit(store: Store, issuedAt: Date, maxPerMinute: number) {
  if (!Number.isFinite(maxPerMinute) || maxPerMinute <= 0) {
    return;
  }
  const windowStart = new Date(issuedAt.getTime() - 60 * 1000);
  const count = await store.tokens.countIssuedSince('access', windowStart);

  if (count >= maxPerMinute) {
    throw new RateLimitExceededError(60);
  }
}
