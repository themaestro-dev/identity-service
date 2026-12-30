export interface ComponentAuthClientOptions {
  baseUrl: string;
  apiKey?: string;
  fetchImpl?: typeof fetch;
  defaultHeaders?: Record<string, string>;
  defaultClientId?: string;
  defaultClientSecret?: string;
}

export interface CreateSessionParams {
  visitorId?: string;
  subject?: string;
  clientMeta?: Record<string, unknown>;
  headers?: Record<string, string>;
}

export interface CreateSessionResponse {
  sessionId: string;
  token: string;
  expiresIn: number;
  expiresAt: string;
  visitorId: string;
}

export interface UpdateSessionParams {
  sessionId: string;
  contactId?: string;
  cookies?: Record<string, unknown>;
  headers?: Record<string, string>;
}

export interface UpdateSessionResponse {
  sessionId: string;
  updated: {
    contactId?: string | null;
    context?: Record<string, unknown> | null;
    updatedAt: string;
  };
}

export interface ClientCredentialsParams {
  clientId?: string;
  clientSecret?: string;
  scope?: string[];
  headers?: Record<string, string>;
}

export interface ClientCredentialsResponse {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  scope: string[];
}

export interface BeginGoogleLoginParams {
  clientId?: string;
  redirectUri: string;
  scope?: string[];
  state?: string;
  headers?: Record<string, string>;
}

export interface BeginGoogleLoginResult {
  /** Navigate the browser here (e.g. `window.location.assign(authorizationUrl)`) to start Google login. */
  authorizationUrl: string;
  /** PKCE verifier — stash it (e.g. sessionStorage) and pass it back to `completeGoogleLogin`. */
  codeVerifier: string;
  /** Opaque CSRF state echoed back on the redirect; compare it before completing. */
  state: string;
}

export interface CompleteGoogleLoginParams {
  code: string;
  codeVerifier: string;
  redirectUri: string;
  clientId?: string;
  headers?: Record<string, string>;
}

export interface RefreshUserTokenParams {
  refreshToken: string;
  clientId?: string;
  headers?: Record<string, string>;
}

export interface RevokeUserTokenParams {
  token: string;
  headers?: Record<string, string>;
}

export interface RegisterWithPasswordParams {
  email: string;
  password: string;
  /** Operator-issued invite code — required when the registration policy is 'invite' (RQ-0013). */
  inviteCode?: string;
  headers?: Record<string, string>;
}

export interface RegisteredUser {
  id: string;
  email: string;
}

export interface LoginWithPasswordParams {
  username: string;
  password: string;
  clientId?: string;
  headers?: Record<string, string>;
}

export interface UserTokenResponse {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  refreshToken: string;
  refreshExpiresIn: number;
  scope: string[];
}

/** A connector client of the token's application on which the person holds an active sign-in (US-0403). */
export interface Connection {
  /** The connector client's id. */
  clientId: string;
  /** The client's name, as the person sees it. */
  name: string;
  /** When the earliest of the person's active sign-ins on it began, ISO 8601. */
  since: string;
}

export interface EndConnectionResult {
  clientId: string;
  /** How many sign-ins ended; 0 when there was none, and then nothing was ended. */
  ended: number;
  /** A token already issued is not recalled; this is how long one can still be good, at most. */
  accessTokenLifetimeMinutes: number;
  message: string;
}

/** A person's ways of signing in (US-0413). */
export interface SignInWays {
  /** Whether they hold a password. */
  password: boolean;
  /** Each linked identity, by an opaque id (never the provider's subject), its provider and the address it gave. */
  identities: Array<{ id: string; provider: 'google'; email: string | null }>;
}

/** An active sign-in of the person's on a client that is not a connector client (US-0414). */
export interface SignIn {
  /** Opaque: what `endSignIn` takes. */
  id: string;
  /** The application's name, or null where it is gone. */
  application: string | null;
  /** The client's name. */
  client: string;
  /** When it began, ISO 8601. */
  since: string;
  /** When it was last refreshed, or when it began where it never was. */
  lastRefreshed: string;
  /** Whether it is the one the token given came from. */
  current: boolean;
}

export interface EndSignInsResult {
  ended: number;
  /** A token already issued is not recalled; this is how long one can still be good, at most. */
  accessTokenLifetimeMinutes: number;
  message: string;
}

/**
 * How the sign-in and set-password pages look for one application's clients (maestro ADR-0088 §3,
 * US-0415). Every field is optional. The service checks each write and each preview and refuses one that
 * breaks a rule with `400 invalid_look` (`409 name_held` for the name), `error.details.field` naming the
 * field (`heading`, `colors.dark.text`, `links[1].url`, or `look`):
 *
 * - texts are plain (no `<` or `>`; no control, invisible or blank characters, zero-width joiners and
 *   variation selectors included; at most four combining marks in a row): `name` at most 60 characters,
 *   `heading` 80, `line` 160, a link's `label` 40;
 * - `logo` is one of `svg` (markup: drawing elements and attributes only — no script, style, class, link,
 *   DOCTYPE or reference outside the file) or `png` (base64), at most 16 KB;
 * - `colors`, if given, has both `light` and `dark`, each three hex colours; `text` on `background`, and
 *   the button's text (the background or the text colour, whichever stands out more) on `accent`, at
 *   least 4.5 to 1;
 * - `font` is one of the fixed list;
 * - at most two `links`, each `https` on a host one of the application's clients names as a redirect
 *   address;
 * - the `name` is not another application's; the whole look is at most 24 KB.
 */
export interface ApplicationLook {
  /** Shown above the form; the application's own name if not set. */
  name?: string;
  logo?: { svg: string } | { png: string };
  colors?: { light: LookColors; dark: LookColors };
  font?: 'system' | 'sans' | 'humanist' | 'rounded' | 'serif' | 'mono';
  heading?: string;
  line?: string;
  links?: Array<{ label: string; url: string }>;
}

export interface LookColors {
  accent: string;
  background: string;
  text: string;
}

interface RequestOptions {
  method: string;
  headers?: Record<string, string>;
  body?: string;
  skipDefaultAuth?: boolean;
}

export class ComponentAuthClient {
  private readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly fetchImpl?: typeof fetch;
  private readonly defaultHeaders: Record<string, string>;
  private readonly defaultClientId?: string;
  private readonly defaultClientSecret?: string;

  constructor(options: ComponentAuthClientOptions) {
    if (!options?.baseUrl) {
      throw new Error('baseUrl is required');
    }
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.apiKey = options.apiKey;
    this.fetchImpl = options.fetchImpl;
    this.defaultHeaders = options.defaultHeaders ? { ...options.defaultHeaders } : {};
    this.defaultClientId = options.defaultClientId;
    this.defaultClientSecret = options.defaultClientSecret;
  }

  async createSession(params: CreateSessionParams): Promise<CreateSessionResponse> {
    const url = `${this.baseUrl}/v1/sessions`;
    const payload: Record<string, unknown> = {};
    if (params.visitorId) payload.visitorId = params.visitorId;
    if (params.subject) payload.subject = params.subject;
    if (params.clientMeta) payload.clientMeta = params.clientMeta;

    const response = await this.request<CreateSessionResponse>(url, {
      method: 'POST',
      headers: params.headers,
      body: JSON.stringify(payload)
    });

    return response;
  }

  async updateSession(params: UpdateSessionParams): Promise<UpdateSessionResponse> {
    if (!params.sessionId) {
      throw new Error('sessionId is required when updating a session');
    }

    const url = `${this.baseUrl}/v1/sessions/${encodeURIComponent(params.sessionId)}`;
    const payload: Record<string, unknown> = { sessionId: params.sessionId };
    if (params.contactId) payload.contactId = params.contactId;
    if (params.cookies) payload.cookies = params.cookies;

    const response = await this.request<UpdateSessionResponse>(url, {
      method: 'PATCH',
      headers: params.headers,
      body: JSON.stringify(payload)
    });

    return response;
  }

  async requestClientCredentialsToken(params: ClientCredentialsParams = {}): Promise<ClientCredentialsResponse> {
    const clientId = params.clientId ?? this.defaultClientId;
    const clientSecret = params.clientSecret ?? this.defaultClientSecret;
    if (!clientId || !clientSecret) {
      throw new Error('clientId and clientSecret are required to request client credentials tokens');
    }

    const url = `${this.baseUrl}/oauth2/token`;
    const body = new URLSearchParams({
      grant_type: 'client_credentials'
    });
    if (params.scope?.length) {
      body.set('scope', params.scope.join(' '));
    }

    const headers: Record<string, string> = {
      ...params.headers,
      'Content-Type': 'application/x-www-form-urlencoded'
    };

    if (!headers.Authorization && !headers.authorization) {
      const bufferCtor = (globalThis as any)?.Buffer;
      if (bufferCtor?.from) {
        headers.Authorization = `Basic ${bufferCtor.from(`${clientId}:${clientSecret}`).toString('base64')}`;
      } else {
        body.set('client_id', clientId);
        body.set('client_secret', clientSecret);
      }
    } else {
      body.set('client_id', clientId);
    }

    const response = await this.request<any>(url, {
      method: 'POST',
      headers,
      body: body.toString(),
      skipDefaultAuth: true
    });

    return {
      accessToken: response.access_token,
      tokenType: response.token_type,
      expiresIn: response.expires_in,
      scope: typeof response.scope === 'string' && response.scope.trim()
        ? response.scope.trim().split(/\s+/)
        : []
    };
  }

  /**
   * Start a Google login (RQ-0001). Generates a PKCE verifier/challenge and returns the
   * `/oauth2/authorize` URL to redirect the browser to, plus the `codeVerifier` and `state` the
   * caller must persist (the redirect comes back to `redirectUri` with `?code&state`).
   */
  async beginGoogleLogin(params: BeginGoogleLoginParams): Promise<BeginGoogleLoginResult> {
    const clientId = params.clientId ?? this.defaultClientId;
    if (!clientId) {
      throw new Error('clientId is required to begin Google login');
    }
    if (!params.redirectUri) {
      throw new Error('redirectUri is required to begin Google login');
    }

    const codeVerifier = generateCodeVerifier();
    const codeChallenge = await deriveCodeChallenge(codeVerifier);
    const state = params.state ?? generateCodeVerifier();

    const query = new URLSearchParams({
      client_id: clientId,
      redirect_uri: params.redirectUri,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      state
    });
    if (params.scope?.length) {
      query.set('scope', params.scope.join(' '));
    }

    return {
      authorizationUrl: `${this.baseUrl}/oauth2/authorize?${query.toString()}`,
      codeVerifier,
      state
    };
  }

  /** Exchange the authorization `code` (with its PKCE `codeVerifier`) for a user token. */
  async completeGoogleLogin(params: CompleteGoogleLoginParams): Promise<UserTokenResponse> {
    const clientId = params.clientId ?? this.defaultClientId;
    if (!clientId) {
      throw new Error('clientId is required to complete Google login');
    }
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: params.code,
      code_verifier: params.codeVerifier,
      client_id: clientId,
      redirect_uri: params.redirectUri
    });
    return this.postUserToken(body, params.headers);
  }

  /** Rotate a refresh token for a fresh access + refresh token pair. */
  async refreshUserToken(params: RefreshUserTokenParams): Promise<UserTokenResponse> {
    const clientId = params.clientId ?? this.defaultClientId;
    if (!clientId) {
      throw new Error('clientId is required to refresh a user token');
    }
    const body = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: params.refreshToken,
      client_id: clientId
    });
    return this.postUserToken(body, params.headers);
  }

  /** Revoke a refresh token and its session (RFC 7009; succeeds even for unknown tokens). */
  async revokeUserToken(params: RevokeUserTokenParams): Promise<void> {
    const body = new URLSearchParams({ token: params.token });
    await this.request(`${this.baseUrl}/oauth2/revoke`, {
      method: 'POST',
      headers: { ...params.headers, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      skipDefaultAuth: true
    });
  }

  /**
   * The person's own assistants' sign-ins on the application their token is for (maestro ADR-0087 §4,
   * US-0403): each connector client (a public client bound to a resource) of that application on which
   * they hold an active sign-in — never another person's, never a client of another application.
   * `token` is the person's own access token from the application's sign-in (not a workload's or an
   * agent's, and not a connector client's own). `GET /v1/me/connections`.
   */
  async listConnections(token: string): Promise<Connection[]> {
    const response = await this.request<{ connections: Array<{ client_id: string; name: string; since: string }> }>(
      `${this.baseUrl}/v1/me/connections`,
      { method: 'GET', headers: this.bearer(token), skipDefaultAuth: true }
    );
    return response.connections.map((c) => ({ clientId: c.client_id, name: c.name, since: c.since }));
  }

  /**
   * End every active sign-in of the person's on one connector client (US-0403): no refresh on it succeeds
   * after. A token already issued is not recalled; the answer says how long it can last at most.
   * `DELETE /v1/me/connections/{clientId}`. Refused (404) for a client that is not a connector client of
   * the token's application.
   */
  async endConnection(token: string, clientId: string): Promise<EndConnectionResult> {
    if (!clientId) throw new Error('clientId is required to end a connection');
    const response = await this.request<{ client_id: string; ended: number; access_token_lifetime_minutes: number; message: string }>(
      `${this.baseUrl}/v1/me/connections/${encodeURIComponent(clientId)}`,
      { method: 'DELETE', headers: this.bearer(token), skipDefaultAuth: true }
    );
    return {
      clientId: response.client_id,
      ended: response.ended,
      accessTokenLifetimeMinutes: response.access_token_lifetime_minutes,
      message: response.message
    };
  }

  /**
   * The person's own ways of signing in (maestro ADR-0088 §4, US-0413). `token` is the person's own access
   * token, from any application of the realm. `GET /v1/me/sign-in`.
   */
  async getSignInWays(token: string): Promise<SignInWays> {
    return this.request<SignInWays>(`${this.baseUrl}/v1/me/sign-in`, { method: 'GET', headers: this.bearer(token), skipDefaultAuth: true });
  }

  /**
   * Change the person's own password with the one they hold; their other sign-ins keep running (US-0413).
   * `PUT /v1/me/password`. A refusal throws with `details.error`: `wrong_password` (counts toward the
   * lockout), `weak_password`, `account_locked`, or `no_password` (a set-password link sets a first one).
   */
  async changePassword(token: string, params: { current: string; next: string }): Promise<void> {
    await this.request(`${this.baseUrl}/v1/me/password`, {
      method: 'PUT',
      headers: this.bearer(token),
      body: JSON.stringify({ current: params.current, next: params.next }),
      skipDefaultAuth: true
    });
  }

  /**
   * Remove a Google identity linked to the person, by the id `getSignInWays` gave, and answer the ways left
   * (US-0413). `DELETE /v1/me/identities/google/{id}`. Every sign-in made with that identity ends with it,
   * the one `token` came from included if it was. Refused with `details.error` `only_way` while it is their
   * only way of signing in. A later verified Google sign-in under the account's own address links it again,
   * as a new sign-in: an ended one does not come back.
   */
  async removeGoogleIdentity(token: string, identityId: string): Promise<SignInWays> {
    if (!identityId) throw new Error('identityId is required to remove an identity');
    return this.request<SignInWays>(
      `${this.baseUrl}/v1/me/identities/google/${encodeURIComponent(identityId)}`,
      { method: 'DELETE', headers: this.bearer(token), skipDefaultAuth: true }
    );
  }

  /**
   * Where the person is signed in (maestro ADR-0088 §4, US-0414): their active sign-ins on every client of
   * the realm that is not a connector client, oldest first. A connector's are `listConnections`'. `token` is
   * the person's own access token, from any application. `GET /v1/me/sign-ins`.
   */
  async listSignIns(token: string): Promise<SignIn[]> {
    const response = await this.request<{ sign_ins: Array<Omit<SignIn, 'lastRefreshed'> & { last_refreshed: string }> }>(
      `${this.baseUrl}/v1/me/sign-ins`,
      { method: 'GET', headers: this.bearer(token), skipDefaultAuth: true }
    );
    return response.sign_ins.map(({ last_refreshed, ...rest }) => ({ ...rest, lastRefreshed: last_refreshed }));
  }

  /**
   * End one of the person's listed sign-ins, the current one included: no refresh on it succeeds after.
   * `DELETE /v1/me/sign-ins/{id}`. 404 for an id that is not one of theirs.
   */
  async endSignIn(token: string, id: string): Promise<EndSignInsResult> {
    if (!id) throw new Error('id is required to end a sign-in');
    return this.ended(`${this.baseUrl}/v1/me/sign-ins/${encodeURIComponent(id)}`, 'DELETE', token);
  }

  /**
   * End every listed sign-in but the one `token` came from. `POST /v1/me/sign-ins/end-others`. 409
   * `no_current_sign_in` for a token that names no sign-in (one issued before tokens carried `sid`).
   */
  async endOtherSignIns(token: string): Promise<EndSignInsResult> {
    return this.ended(`${this.baseUrl}/v1/me/sign-ins/end-others`, 'POST', token);
  }

  private async ended(url: string, method: string, token: string): Promise<EndSignInsResult> {
    const response = await this.request<{ ended: number; access_token_lifetime_minutes: number; message: string }>(
      url, { method, headers: this.bearer(token), skipDefaultAuth: true }
    );
    return { ended: response.ended, accessTokenLifetimeMinutes: response.access_token_lifetime_minutes, message: response.message };
  }

  /**
   * One application's look, or `null` when it has none (`GET /admin/v1/applications/{id}/look`). `token` is
   * an admin token that may read registrations.
   */
  async getApplicationLook(token: string, applicationId: string): Promise<ApplicationLook | null> {
    const response = await this.request<{ look: ApplicationLook | null }>(
      this.lookUrl(applicationId), { method: 'GET', headers: this.bearer(token), skipDefaultAuth: true }
    );
    return response.look;
  }

  /**
   * Save an application's look, or remove it with `null` (`PUT /admin/v1/applications/{id}/look`). `token`
   * is the operator's own access token: a client-credentials token is refused. Answers the look as kept.
   */
  async setApplicationLook(token: string, applicationId: string, look: ApplicationLook | null): Promise<ApplicationLook | null> {
    const response = await this.request<{ look: ApplicationLook | null }>(
      this.lookUrl(applicationId),
      { method: 'PUT', headers: this.bearer(token), body: JSON.stringify({ look }), skipDefaultAuth: true }
    );
    return response.look;
  }

  /**
   * The sign-in page as it would look with a look that is not saved, as HTML, marked as a preview and with
   * a form that submits nowhere (`POST /admin/v1/applications/{id}/look/preview`). Show it in a sandboxed
   * frame (`<iframe sandbox srcdoc>`); such a frame also inherits the embedding page's own
   * Content-Security-Policy, which must allow its inline style and `data:` images. `token` is the
   * operator's own access token.
   */
  async previewApplicationLook(token: string, applicationId: string, look: ApplicationLook): Promise<string> {
    return this.request<string>(
      `${this.lookUrl(applicationId)}/preview`,
      { method: 'POST', headers: this.bearer(token), body: JSON.stringify({ look }), skipDefaultAuth: true, answer: 'text' }
    );
  }

  private lookUrl(applicationId: string): string {
    if (!applicationId) throw new Error('applicationId is required');
    return `${this.baseUrl}/admin/v1/applications/${encodeURIComponent(applicationId)}/look`;
  }

  private bearer(token: string): Record<string, string> {
    if (!token) throw new Error("an access token is required");
    return { Authorization: `Bearer ${token}` };
  }

  /**
   * Self-service local-credential registration (RQ-0002). Login is a separate `loginWithPassword`.
   * On an invite-only deployment (RQ-0013) pass the operator-issued `inviteCode`; the server rejects
   * with `invite_required` / `invalid_invite` (403) otherwise.
   */
  async registerWithPassword(params: RegisterWithPasswordParams): Promise<RegisteredUser> {
    const url = `${this.baseUrl}/v1/register`;
    return this.request<RegisteredUser>(url, {
      method: 'POST',
      headers: params.headers,
      body: JSON.stringify({
        email: params.email,
        password: params.password,
        ...(params.inviteCode ? { inviteCode: params.inviteCode } : {})
      })
    });
  }

  /** Log in with email + password (the `password` grant), returning a user token. */
  async loginWithPassword(params: LoginWithPasswordParams): Promise<UserTokenResponse> {
    const clientId = params.clientId ?? this.defaultClientId;
    if (!clientId) {
      throw new Error('clientId is required to log in with a password');
    }
    const body = new URLSearchParams({
      grant_type: 'password',
      username: params.username,
      password: params.password,
      client_id: clientId
    });
    return this.postUserToken(body, params.headers);
  }

  private async postUserToken(body: URLSearchParams, headers?: Record<string, string>): Promise<UserTokenResponse> {
    const response = await this.request<any>(`${this.baseUrl}/oauth2/token`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      skipDefaultAuth: true
    });
    return {
      accessToken: response.access_token,
      tokenType: response.token_type,
      expiresIn: response.expires_in,
      refreshToken: response.refresh_token,
      refreshExpiresIn: response.refresh_expires_in,
      scope: typeof response.scope === 'string' && response.scope.trim()
        ? response.scope.trim().split(/\s+/)
        : []
    };
  }

  private async request<T>(url: string, init: RequestOptions & { skipDefaultAuth?: boolean; answer?: 'text' }): Promise<T> {
    const fetcher = await this.resolveFetch();
    const headers = this.buildHeaders(init.headers, init.skipDefaultAuth);
    const response = await fetcher(url, {
      method: init.method,
      body: init.body,
      headers
    });

    const text = await response.text();
    // A page is answered as it is; a refusal of one is still JSON.
    if (response.ok && init.answer === 'text') return text as T;
    const data = text ? JSON.parse(text) : null;
    if (!response.ok) {
      const message = data?.message ?? response.statusText;
      const error = new Error(message);
      (error as any).status = response.status;
      (error as any).details = data;
      throw error;
    }
    return data as T;
  }

  private buildHeaders(headers?: Record<string, string>, skipDefaultAuth?: boolean) {
    const result: Record<string, string> = {
      ...this.defaultHeaders,
      ...(headers ?? {})
    };
    if (!result['Content-Type'] && !result['content-type']) {
      result['Content-Type'] = 'application/json';
    }
    if (!skipDefaultAuth && this.apiKey && !result.Authorization && !result.authorization) {
      result.Authorization = `Bearer ${this.apiKey}`;
    }
    return result;
  }

  private async resolveFetch(): Promise<typeof fetch> {
    if (this.fetchImpl) {
      return this.fetchImpl;
    }
    if (typeof fetch === 'function') {
      return fetch;
    }
    throw new Error('No fetch implementation available. Supply fetchImpl option or polyfill global fetch.');
  }
}

// --- PKCE helpers (RFC 7636). Portable across browsers and Node 18+ via WebCrypto. ---

function getCrypto(): Crypto {
  const c = (globalThis as any).crypto as Crypto | undefined;
  if (!c?.subtle || typeof c.getRandomValues !== 'function') {
    throw new Error('WebCrypto is unavailable; PKCE login requires a browser or Node 18+');
  }
  return c;
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  const base64 = typeof btoa === 'function'
    ? btoa(binary)
    : (globalThis as any).Buffer.from(bytes).toString('base64');
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function generateCodeVerifier(): string {
  const random = new Uint8Array(32);
  getCrypto().getRandomValues(random);
  return base64UrlEncode(random);
}

async function deriveCodeChallenge(verifier: string): Promise<string> {
  const data = new TextEncoder().encode(verifier);
  const digest = await getCrypto().subtle.digest('SHA-256', data);
  return base64UrlEncode(new Uint8Array(digest));
}

export default ComponentAuthClient;
