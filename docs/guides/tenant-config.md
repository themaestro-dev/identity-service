---
title: Deployment Configuration Guide
summary: How to configure a deployment of identity-service — the realm-wide env settings, applications (with their role catalogues and default audience), OAuth-client credentials under them, local users, per-user application assignments, Google SSO, registration/invites, and the nested seed config.
status: current
last_updated: 2026-12-30
owners: [architect]
related:
  - docs/reference/api.md
  - docs/design/architecture.md
  - docs/design/decisions/0018-collapse-tenant-into-deployment.md
  - docs/design/decisions/0019-application-assignments-and-app-roles.md
  - docs/design/decisions/0020-application-aggregate.md
  - docs/product/RQ-0001-workspace-user-identity-google-sso.md
---

# Deployment Configuration Guide

Since [ADR-0018](../design/decisions/0018-collapse-tenant-into-deployment.md), **one deployment = one
realm = one shared user pool**. There is no `Tenant` entity, no `tenantId`, and no `tenants` collection.
A deployment (fps4's on AWS, …) has its own DynamoDB table, active signing key, issuer origin, and Google app; **users
are deployment-scoped** (unique by `email`, shared across every application → instance-wide SSO). Since
[ADR-0020](../design/decisions/0020-application-aggregate.md) the first-class per-consumer object is the
**Application** (a product): it owns a `name`, a **default `audience`**, and a **role catalogue**, and it is
what users are assigned to. **OAuth clients are credentials *under* an application** (`applicationId`): a
user-login (web) credential, a machine/runtime credential, etc.

Configuring a deployment therefore has two parts:

1. **Realm-wide settings** — deployment **environment variables** (`CONFIG`), not a per-row document.
2. **Provisioned objects** — applications (with their **role catalogues** and default audience), their
   OAuth-client **credentials**, local users, and per-user **assignments** (ADR-0019), via the nested
   **seed config** (`config/seed.yaml`) or the
   [`/admin/v1` management plane](../reference/api.md#admin-v1-management-plane).

> **Entitlement (ADR-0019 / ADR-0020).** A user is not automatically able to reach every application. To be
> issued a token for an application a user must hold an **active assignment** to it; each application owns a
> **role catalogue**, and the assignment grants a subset of it as the token's app-scoped `roles`. See
> [Application role catalogues & assignments](#application-role-catalogues--assignments-adr-0019).

## Realm-wide settings (deployment env)

What used to live on a per-tenant `oauth` block is now deployment configuration. The mapping:

| Former per-tenant field | New home (deployment env) | Notes |
| --- | --- | --- |
| `allowedOrigins` | `CORS_ORIGINS` | Comma-separated allow-list of browser origins; a single, deployment-wide list. List the **consumers**: the service's own origins (`AUTH_JWT_ISSUER`, `MCP_RESOURCE_URL`) are always allowed, so the first-party login form's same-origin POST works whatever this is set to. |
| `oauth.registration` (`open`\|`invite`\|`closed`) | `AUTH_REGISTRATION_MODE` | Default `open`. Governs self-registration (see [Registration & invites](#registration-policy--invites)). |
| `oauth.idp.provider` (`google`\|`local`) | `AUTH_LOCAL_IDP_ENABLED` + the Google app env | Local IdP is on by default; set `AUTH_LOCAL_IDP_ENABLED=false` to disable it. One Google app per deployment (`GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET`/`GOOGLE_REDIRECT_URI`), or [two](#a-google-app-of-its-own), and configuring it is what makes `/oauth2/authorize` federate — with no Google app that endpoint serves this service's own login form instead. Turning both off leaves no interactive login. |
| `oauth.allowedRoles` | `AUTH_ALLOWED_ROLES` | Legacy deployment-wide role vocabulary. Superseded by per-application **role catalogues** under [ADR-0019](../design/decisions/0019-application-assignments-and-app-roles.md) — the app's catalogue is now the vocabulary an assignment draws from (see [Application role catalogues & assignments](#application-role-catalogues--assignments-adr-0019)). |
| `oauth.limits.tokensPerMinute` | `OAUTH_MAX_TOKENS_PER_MINUTE` | Deployment-wide access-token rate limit (default 200/min). |
| `oauth.limits.refreshTokens` | `OAUTH_MAX_REFRESH_TOKENS` | Deployment-wide refresh-token budget (default 10000). |
| `oauth.limits.clientCap` | `OAUTH_MAX_CLIENTS` | Deployment-wide cap on registered clients (default 50). |
| — (new) | `ADMIN_API_REQUESTS_PER_MINUTE` / `ADMIN_API_REQUESTS_GLOBAL_PER_MINUTE` | Abuse guard on the **management plane** (`/admin/v1` and the MCP HTTP endpoint): per client IP (default 300) and deployment-wide (default 3000). Over budget returns `429 slow_down` with `Retry-After`. It runs **before** the admin-token check, so it bounds the RS256 verification an unauthenticated flood would otherwise buy for free; it is a spend guard, not an authorization control. |
| — (new) | `ADMIN_OPERATOR_CLIENTS` | The clients whose person's tokens carry **operator** authority on the management plane. **Set it**: see [Naming the clients an operator signs in with](#naming-the-clients-an-operator-signs-in-with). |
| — (new) | `PRINCIPAL_EMAIL_REQUESTS_PER_IP_PER_MINUTE` / `…_GLOBAL_PER_MINUTE` / `…_PER_CLIENT_PER_MINUTE` | Abuse guard on [`GET /principals/{prn}/email`](../reference/api.md#get-principalsprnemail--a-persons-email-for-a-service-granted-it): per client IP (default 60) and deployment-wide (default 600) before the token check, and per client (default 30) after it. |
| — (new) | `REALM_TIME_ZONE` | The IANA time zone (e.g. `Europe/Amsterdam`) a [sign-up policy](#sign-up-by-policy)'s week begins in, on Monday 00:00, and whose days its refusals are counted by. Default `UTC`; a name nobody knows stops the start. |
| — (new) | `PRINCIPAL_EMAIL_AUDIENCE` | The audience a token must carry to read `GET /principals/{prn}/email`; default `<AUTH_JWT_ISSUER>/principals`. A token of any other audience is refused `403`. |

The Google app credentials and the issuer are service-level, in the environment and **never** on a client or an
application (a [second Google app](#a-google-app-of-its-own) names the clients it serves there too):

```
GOOGLE_CLIENT_ID=...           # from Google Cloud Console
GOOGLE_CLIENT_SECRET=...
GOOGLE_REDIRECT_URI=https://auth-dev.example.com/oauth2/callback   # register this on the Google app
AUTH_JWT_ISSUER=https://auth-dev.example.com                        # HTTPS issuer; becomes the token `iss`
CORS_ORIGINS=https://app.example.com,https://app.maestro.example.com
AUTH_REGISTRATION_MODE=open                                         # open | invite | closed
AUTH_LOCAL_IDP_ENABLED=true
AUTH_ALLOWED_ROLES=platform_admin,member                           # optional vocabulary
```

### The sign-in page on a domain of its own

The one address of this service a person sees is the sign-in page their browser is sent to. By default it is
on the issuer's host. `PUBLIC_PAGES_BASE_URL` names another origin for it
([maestro ADR-0086](https://github.com/themaestro-dev/maestro) §7.3):

```
AUTH_JWT_ISSUER=https://id.example.com             # unchanged: every token's `iss`
PUBLIC_PAGES_BASE_URL=https://console.example.com  # where a person's browser signs in
```

- Both metadata documents advertise `authorization_endpoint` as
  `https://console.example.com/oauth2/authorize`. `issuer`, `token_endpoint`, `revocation_endpoint`,
  `jwks_uri` and the documents themselves stay at the issuer. Unset (or empty), both are as they were.
- **The deployment routes it:** `GET /oauth2/authorize` and `POST /oauth2/authorize/login` on that host must
  reach this service. The service does not check which host a request arrived on, so the issuer's host goes
  on serving the page to a client that builds its authorize address from the issuer.
- The form posts to a relative address and sets no cookie, and the base is one of the service's own origins
  for CORS, so `CORS_ORIGINS` need not name it for the form to work.
- Federated sign-in is unchanged: a Google client's request on either host is redirected to Google, and
  Google returns to `GOOGLE_REDIRECT_URI`.
- The value is an origin as a browser writes it: `https` (`http` for `localhost` only), lower-case scheme and
  host, no default port, no path, query, fragment, credentials or trailing slash. Anything else stops the
  service at start, and the error names the setting.

### The realm's look

What the sign-in and set-password pages show where the application has no
[look of its own](../reference/api.md#an-applications-look), and where there is no application to take one from:

```
REALM_DISPLAY_NAME=Example                       # above the form, and in the footer of every page with a look
REALM_ACCENT=#2140b0                             # the button; its text is black or white, whichever reads better
REALM_LOGO_SVG=<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8"/></svg>
```

- Each is optional; any one of them gives the realm a look. None set, the pages are as they are without looks.
- They are held to the rules of an application's look (a name of at most 60 characters, a hex colour, a
  sanitised SVG), and a value that breaks one stops the service at start, naming the setting.
- A page with any look, an application's included, names the realm in its footer: `REALM_DISPLAY_NAME`, and the
  host the page is served on. Set the name before giving an application a look.
- **On AWS Lambda all of a function's environment variables together are at most 4 KB**, so the realm's logo has
  to be far smaller than the 16 KB an application's may be: keep it to a kilobyte or two.

### Naming the clients an operator signs in with

A person is an **operator** of the realm when their token's `roles` holds an operator role
(`ADMIN_OPERATOR_ROLES`, default `platform_admin`). Roles come from each application's **own** catalogue, so
the role alone is only as safe as every product's catalogue: a product that names a role of its own
`platform_admin` would make its people the realm's operators, and a person's assistant holding their token
through a connector could act as one. **`ADMIN_OPERATOR_CLIENTS`** closes that (maestro ADR-0088 §2): a list
of client ids, comma-separated, and a person's token is an operator's only when its `azp` — the client it was
issued to — is one of them.

```
ADMIN_OPERATOR_CLIENTS=maestro-web               # the client the tenant's maestro console signs people in with
```

Every console an operator uses must be named: add each one's client id, comma-separated.

**Set it.** Unset, operator tokens are accepted from any client, and the service says so in its log once at
start.

- **List every client an operator really uses**: the maestro console's, and that of any other console that
  calls `/admin/v1` with the operator's own token. A client left out is refused `403`, and the refusal is in the audit log
  (`operator.refused`, with the client).
- **Do not list a client an agent holds tokens of** (a CLI's, an MCP client's, a connector's): that hands the
  operator's authority to the agent. An agent acts with a machine credential of its own that holds an admin scope.
- **`azp` says which client the token was issued to, not who holds it.** A public client is not
  authenticated, so on the `password` grant anyone with an operator's password can name a listed client. A
  client with the `authorization_code` grant only, its redirect URIs on the console's origin, is the strong
  form.
- **Machine tokens** (`client_credentials` with an admin scope) do not read the setting.

## Registering applications & credentials (ADR-0020)

The **application** is the registered per-consumer object: it owns the `name`, the default **`audience`**
stamped as the token `aud`, and the **role catalogue**. **OAuth clients are credentials under it** — the
grants + redirect URIs + scopes that authenticate *as* the application. Provision via the seed config
(below) or the management plane: **create the application first, then add credentials.** A raw insert looks
like:

```js
// 1. the application — owns the audience, role catalogue, and protected-resource registry
db.applications.insertOne({
  _id: "telemetry",
  name: "Telemetry",
  audience: "telemetry-workspace",         // the default token `aud` (ADR-0020)
  roles: [{ key: "reader" }],              // the app's role catalogue (ADR-0019); may be omitted
  resources: ["https://telemetry-mcp.fps4.nl/mcp"]  // resources it owns (ADR-0009 Phase 2); may be omitted
});

// 2. a credential under it — a machine client
db.oauth_clients.insertOne({
  applicationId: "telemetry",              // REQUIRED — which application this credential belongs to
  name: "Telemetry Runtime",
  secretHash: "<hash of plain secret>",    // hashSecret(plainSecret) from service/src/utils/hash.ts
  grantTypes: ["client_credentials"],      // subset of what the deployment allows
  scopes: ["telemetry:read"],
  isConfidential: true
  // audience: "maestro-workspace"         // OPTIONAL override of the application's default (ADR-0020)
});
```

- An application's `_id` auto-generates when omitted; provide your own only for a stable id.
- The application's **role catalogue** — `roles: [{ key, name?, description? }]` — is the app-scoped roles a
  user may be assigned in it (ADR-0019). Omit for no app-roles, seed it, or edit at runtime
  (`GET/PUT /admin/v1/applications/{id}/roles`).
- The application's **protected-resource registry** — `resources: [<absolute URI>]` — is the set of RFC 8707
  `resource` values its credentials may bind a token's `aud` to (ADR-0009 Phase 2). This is what lets a
  product **other than identity-service** put its own MCP endpoint behind this authorization server: list
  the endpoint here, and a client passing `resource=<that URL>` gets a token audienced at it instead of at
  the application's `audience`. An unlisted resource is refused `invalid_target` — at `/oauth2/authorize`,
  so an MCP client sees the failure *before* a browser opens. Edit at runtime with
  `GET/PUT /admin/v1/applications/{id}/resources` or the `set_application_resources` MCP tool.
- <a id="resource-bound-credentials"></a>**Resource-bound credentials.** A credential may name its own
  `resources: [<absolute URI>]` (seed: `resources:` on the credential). It is then **bound**: it may ask for a
  token for one of those resources and **for nothing else**. At `/oauth2/authorize` it is refused without a
  `resource`, or with one it does not name (`invalid_target`, no sign-in page, no code); its tokens carry that
  resource alone as `aud` — never the application's audience — and `azp` is its client id, at the code exchange
  and at every refresh; an exchange or a refresh that names another resource is refused. The credential's list is
  its whole authority: the application's registry and this service's own MCP resource do not apply to it.
  **A sign-in lasts only while the client names its resource:** once the seed moves or drops it, the next
  refresh of a chain issued for it is refused `invalid_grant`, and the person signs in again. This is
  how a client made for one resource server (one workspace's connector, say) can never hold a token good at
  another, although both are in one application.

  A token issued to such a credential carries `resource_bound: true` and is **refused by this service's own
  routes** (`/v1/me`, `/v1/approvals`, `/principals`, `/admin/v1` and the MCP transport), whatever roles it carries.
  Its values must be in canonical form — lowercase scheme and host, no default port, no trailing slash — since
  that is how a connector client sends a `resource`, and the match is exact. A bound credential holds only the
  `authorization_code` (and `refresh_token`) grants; the seed refuses `client_credentials` and `password` on it, and the token endpoint refuses both to a bound credential
  whatever the table holds (`unauthorized_client`).
  Dropping `resources` from the seed unbinds the credential on the next run (a chain issued before the service
  began keeping the binding with the refresh token, and left with no `resources` at all, is the one case that is
  then judged by the application's registry instead). Set through the seed only (the admin
  API's `create_client` does not take `resources`).
- A credential's `_id` (the `client_id`) auto-generates a UUID when omitted; it **requires** an
  `applicationId`. A **machine** (`client_credentials`) credential is confidential and carries a secret +
  scopes; a **user-login** credential (`password` or `authorization_code`) is **public** (PKCE), so
  `isConfidential` may be `false` with no secret.
- The token `aud` is the **application's** `audience`; a credential may set an `audience` **override** (e.g.
  a product runtime reporting to `maestro-workspace`).

### Granting a service the right to read a person's email

[`GET /principals/{prn}/email`](../reference/api.md#get-principalsprnemail--a-persons-email-for-a-service-granted-it)
answers one person's email to a `client_credentials` client whose `scopes` hold **`principals:read_email`**.
The grant is that string on the credential, and it is checked against the client's record on every call, so
removing it from the credential ends the access at once, whatever tokens are still unexpired. Seeding it
changes only the credential that lists it; the seed reconciles `scopes` on every run, so a credential that
should lose the scope loses it from the file.

```yaml
      - id: demo-notifier
        name: Demo Notifier
        grantTypes: [client_credentials]
        scopes: [principals:read_email]   # the one read of a person's email; nothing else about them
        isConfidential: true
```

The route also accepts only a token whose `aud` includes **this service's principals audience**
(`PRINCIPAL_EMAIL_AUDIENCE`, default `<AUTH_JWT_ISSUER>/principals`), so a token minted for another service
cannot be replayed here. Register that value in the `resources` of the application that owns the credential
(`resources: [https://auth.example.com/principals]`), and have the caller ask for it:

```
POST /oauth2/token
grant_type=client_credentials&scope=principals:read_email&resource=https://auth.example.com/principals
```

Without `resource` the token carries the application's own audience and the route answers `403`. Registering a
resource changes no token already issued and no route's rules: it only lets the application's credentials
request that audience, and each still needs the scope to be read. A token carries every scope its client holds
unless the caller asks for fewer, so ask for `principals:read_email` by name, or give the scope to a credential
of its own. `admin` and `admin:users` never stand in for it.

### Onboarding a product, end to end (ADR-0021)

The raw inserts above show the shape; in practice you never hash a secret by hand, because **you never
choose one**. identity-service mints it. The whole flow:

```
# 1. register the product and its credential — over MCP, or POST /admin/v1/{applications,clients}
create_application  { id: "telemetry", name: "Telemetry", audience: "telemetry-workspace",
                      roles: [{ key: "reader" }], resources: ["https://telemetry-mcp.fps4.nl/mcp"] }
create_client       { applicationId: "telemetry", id: "telemetry-runtime", name: "Telemetry Runtime",
                      grantTypes: ["client_credentials"], isConfidential: true }
                    → { clientId: "telemetry-runtime", secret: "<returned ONCE>" }

# 2. store that secret in the CONSUMING repo, never in this one
gh secret set TELEMETRY_RUNTIME_CLIENT_SECRET --repo fps4/telemetry

# 3. record the STRUCTURE (no secret) in config/seed.<product>.yaml by PR, so a rebuilt
#    deployment gets the credential back — inert until you rotate it a value
```

Three rules follow from ADR-0021 and are worth stating plainly:

- **The secret is returned once and cannot be read back.** Lose it before step 2 and the fix is
  `rotate_client_secret`, not recovery.
- **Never write `secret:` into a seed file.** A seed run creates a credential but never overwrites an
  existing one's secret, so a seeded value could only ever be a second copy that drifts — and a re-seed
  used to silently revert rotations that way. Seed files carry structure only.
- **A confidential credential seeded with no secret is inert.** It is inserted with a random hash nobody
  holds; `rotate_client_secret <id>` issues the first usable value. So "the seed ran green" does not mean
  "the consumer can authenticate" — step 2 is what makes it work.

Verify with `POST /oauth2/token`.

## User login via Google SSO (RQ-0001)

Google login is enabled deployment-wide by the Google app env above. To let a consumer authenticate humans
through Google and receive a user identity JWT, add a **public** user-login **credential** (allowing the
`authorization_code` grant, with a redirect URI) under the application that carries the `audience`:

```js
db.applications.insertOne({
  _id: "maestro", name: "maestro", audience: "maestro-workspace"    // → the token `aud` (ADR-0020)
});
db.oauth_clients.insertOne({
  _id: "client-maestro",
  applicationId: "maestro",                                         // REQUIRED (ADR-0020)
  name: "maestro web",
  grantTypes: ["authorization_code"],
  redirectUris: ["https://app.maestro.example.com/auth/callback"],  // exact-match validated
  scopes: [],
  isConfidential: false,
  secretHash: ""                                                    // unused by PKCE
});
```

### Values to give the consumer

The consumer's JWT verifier must match what this service mints. maestro, for example, sets these
(`IDENTITY_SERVICE_*`) — a consuming product picks its own variable names:

| consumer env var | Value | Source |
| --- | --- | --- |
| `IDENTITY_SERVICE_JWKS_URL` | `https://auth-dev.example.com/.well-known/jwks.json` | this service's JWKS endpoint |
| `IDENTITY_SERVICE_ISSUER` | `https://auth-dev.example.com` | `AUTH_JWT_ISSUER` above |
| `IDENTITY_SERVICE_AUDIENCE` | `maestro-workspace` | the application's `audience` (or the credential's override — ADR-0020) |

If `iss` / `aud` / the JWKS URL do not line up exactly, maestro rejects the token as unauthenticated
(401) — there is no fallback.

### Federated users are provisioned on first login (RQ-0011)

The first time a person completes Google login on an `open` realm, or signs up [by policy](#sign-up-by-policy),
identity-service **just-in-time provisions** them, as they come back from Google, as a
manageable user record (visible on the maestro console's Identity pages and `/admin/v1`, assignable a role, disable-able) and links
the Google identity to it — no pre-registration needed. Subsequent logins reuse that record. If a user
with the **same email already exists** in the deployment (e.g. a local-password account), the Google
identity is linked onto it **only when Google reports the email verified**; an unverified-email collision
is **denied**, never merged (account-takeover guard). Operators can link/unlink identities manually via
`POST /admin/v1/users/link-identity` / `unlink-identity`. The issued token is unchanged by any of this —
`sub` stays the Google subject, unless the application asks for the account id (next section). See
[ADR-0012](../design/decisions/0012-federated-identity-and-account-linking.md).

### One subject for Google and a password (maestro ADR-0101 §7)

A product that keeps its records under the token's `sub` loses sight of a person who had a password and starts
using Google, since `sub` is then Google's. An application may ask for the **account id** instead, for every
client and every sign-in:

```yaml
applications:
  - id: demo
    name: Demo
    audience: demo-workspace
    accountSubject: true        # `sub` is the account id, for Google and a password alike
```

or `PUT /admin/v1/applications/{id}/account-subject` with `{ "accountSubject": true }`. A seed file that does
not mention it leaves it as it is; `accountSubject: false` turns it off. **Turning it on changes the `sub` of
people who already sign in with Google to that application**, from their next token or refresh: move the
product's records first. Without it, nothing changes.

> **Warning: settle this before turning `accountSubject` on for an application.** A verified Google sign-in
> joins any account with the same address, without checking that the account's own address was ever verified,
> and the account keeps its password. Someone who registered a person's address first then shares that person's
> subject, and sees what the application keeps under it. This can have happened under registration `open`
> (anyone), and `invite` (the holder of an invite not bound to an address); under `closed` only to accounts an
> operator or the seed made, or made while the realm was in another mode. See
> [the subject](../reference/api.md#the-subject).

A person whose account has another address than their Google one is not recognised by email. Name their Google
address on the account **before** their first Google sign-in (`POST /admin/v1/users/name-google-email` or the
MCP tool `name_google_email`; [API](../reference/api.md#the-subject)); otherwise they keep to their password.

### Google and a password on one page

A client may offer both on the service's sign-in page: the Google button first, the address-and-password form
folded under it, opened without a script. Name it in the deployment's environment:

```bash
GOOGLE_AND_PASSWORD_CLIENTS=demo-web
```

Its application must give one subject per person (`accountSubject`, above), so **set that first**: a listed
client without it stops the start-up. A list in the environment, not the seed, like
`GOOGLE_FEDERATED_CLIENTS`, which keeps its meaning for every client not named here.

The seed is not held to what the admin API refuses: a file that sets `accountSubject: false` on the application,
or moves a listed client to an application without it, is written, and the **next start fails**.

### A Google app of its own

Google shows a person the name of the app they sign in to, and lets in only its listed test users until that app
is published. An application that needs its own name there, or is open to new people while another is not, gets a
second Google app:

```bash
GOOGLE_SECOND_CLIENT_ID=…
GOOGLE_SECOND_APP_CLIENTS=demo-web,demo-assistant
# and GOOGLE_SECOND_CLIENT_SECRET, a secret
```

- Register the same redirect URI on it as on the first (`GOOGLE_REDIRECT_URI`).
- Set all three, or none: the service does not start with a part of them.
- It decides which app, not whether: the clients are still named in `GOOGLE_AND_PASSWORD_CLIENTS` or
  `GOOGLE_FEDERATED_CLIENTS`.
- A client named that is not registered is warned about at start-up: a mistyped one goes on using the first app.
- Name every client of the application, so its people see one name.
- A Google person has the same id at both apps, so moving a client changes nobody's account or subject. A sign-in
  under way while the setting changes is refused, and works when started again.

### The language of the sign-in page

An application may set `language: nl` (seed, `POST /admin/v1/applications`, or
`PUT /admin/v1/applications/{id}/language` with `{ "language": "nl" }`; `null` removes it). The service's own
words on its sign-in page, the errors of a sign-in and the page's frame are then Dutch; with `en` or none they
are English. A look's `heading`, `line`, `name` and links are the application's own words and are shown as
written. A seed file that does not mention it leaves it as it is.

## Local username/password login (RQ-0002)

When `AUTH_LOCAL_IDP_ENABLED` is on (the default), add a user-login credential that allows the `password`
grant under an application carrying an `audience` (which binds the issued token's `aud`):

```js
// reuse the "maestro" application above (it holds audience: "maestro-workspace")
db.oauth_clients.insertOne({
  _id: "client-local", applicationId: "maestro", name: "local web",
  grantTypes: ["password"],
  redirectUris: [], scopes: [], isConfidential: false, secretHash: ""
});
```

Then users **self-register** (`POST /v1/register`) and **log in** via the `password` grant. The issued
token is identical in shape to the Google-SSO token (`email` + stable `sub` + `iss` + `aud` + `exp`), so a
consumer like maestro verifies it the same way.

Operators manage credentials with the CLI (no email channel yet):

```bash
cd service
npm run manage-users -- create        --email=u@x.test --password=...
npm run manage-users -- set-password  --email=u@x.test --password=...
npm run manage-users -- lock|unlock|disable|enable|delete --email=u@x.test
```

## Registration policy & invites

Self-registration is governed **deployment-wide** by **`AUTH_REGISTRATION_MODE`**: `open` (default —
anyone may register), `invite` (a valid operator-issued invite code is required), or `closed` (admin-plane
creation only).

On an `invite` deployment, operators mint codes on the management plane — `POST /admin/v1/invites` (or the
`create_invite` MCP tool / the maestro console's Identity pages) — and send them out-of-band (email, chat); **no mail provider is
needed**. An invite now **requires a target `applicationId`** and may carry `roles` from that application's
catalogue (ADR-0019 / ADR-0020): redeeming it provisions the user **and** creates the `active` assignment,
landing the invitee directly into one application with the intended roles. A code can also be email-bound, allow multiple uses
(cohorts), and expires after 7 days by default. The code is **shown once**; list and revoke via
`GET /admin/v1/invites` and `POST /admin/v1/invites/{id}/revoke`. Invitees pass the code as `inviteCode`
on the register call; an email-bound redemption also marks the address verified (ADR-0013).

Two behaviours to plan for on non-`open` deployments:

- **Google-first sign-in is denied for new people** (except at a client that
  [signs people up by policy](#sign-up-by-policy)) — a federated login only succeeds for an existing
  user; a new Google identity is redirected back with `error=access_denied`. The invitee registers
  locally with their code first; their Google account then auto-links on the verified matching email at
  next login (ADR-0012). Point your login UI's "sign up" path at the invite form.
- Invites are **runtime operational data** — minted via the admin plane, audited (`invite.create` /
  `invite.redeem` / `invite.revoke`), and never part of the seed file.

## Sign-up by policy

An application may take in new people itself, within limits, instead of by invitation (maestro ADR-0101;
[how it behaves](../reference/api.md#sign-up-by-policy)). The seed gives the **first values**:

```yaml
applications:
  - id: demo
    name: Demo
    audience: demo-workspace
    accountSubject: true
    language: nl
    roles: [{ key: member }]
    signupPolicy:
      perWeek: 25
      total: 200
      paused: true          # open it when you are ready, on the management plane
      role: member
      clientId: demo-web    # a client of this application that signs in with Google
    credentials:
      - { id: demo-web, grantTypes: [authorization_code], redirectUris: [https://app.example.com/callback], isConfidential: false }
```

A run of the seed writes `signupPolicy` only where the application has **none**, so a deploy never puts back a
number or lifts a pause; change it on the management plane (`PUT /admin/v1/applications/{id}/signup-policy`, or
the MCP tool `set_signup_policy`). Settle [`accountSubject`](#one-subject-for-google-and-a-password-maestro-adr-0101-7)
and its warning first, publish the Google app for everyone, and set `REALM_TIME_ZONE`.

**A pass for people the application invited** needs one credential of its own, with the one scope and, as any
machine credential, no secret in the file (`rotate_client_secret` issues it):

```yaml
      - id: demo-invitations
        name: Demo Invitations
        grantTypes: [client_credentials]
        scopes: [signup:passes]     # makes passes for this application, and nothing else; no other scope beside it
        isConfidential: true
```

Its service asks [`POST /v1/signup-passes`](../reference/api.md#post-v1signup-passes). The pass travels in the
query of `/oauth2/authorize`: check that nothing in front of the service (a CDN's or a proxy's access log)
records query strings.

## Application role catalogues & assignments (ADR-0019)

Since [ADR-0019](../design/decisions/0019-application-assignments-and-app-roles.md) roles are **app-scoped**,
not deployment-wide: the flat `user.roles` is **removed**. Two objects replace it:

- **Role catalogue** — the set of roles that exist *for one application*, declared on the **application** as
  `roles: [{ key, name?, description? }]` (owned by the application since ADR-0020, not by any credential).
  `key` is the stable token value; `name`/`description` are for the person reading the catalogue. Seed-bootstrapped **and**
  runtime-editable (`GET/PUT /admin/v1/applications/{id}/roles`).
- **Assignment** — a user↔application entitlement (`assignments`), one per `{user, application}`, carrying the
  app-scoped `roles` (a subset of that application's catalogue) and a `status` (`active` | `suspended`). A user
  **needs an active assignment** to be issued a token for the app — a hard, global gate; without one,
  `/oauth2/token` returns `access_denied`. The assignment's roles are stamped into the token's **`roles`**
  claim, re-read on every issuance (including refresh), so a change — or a revoked/suspended assignment,
  which then denies refresh — applies on next refresh.

identity-service **asserts** roles but does **not** enforce them — each consuming product maps its
app-scoped roles to its own permissions
([ADR-0005](../design/decisions/0005-decentralized-authorization.md)).

Assign, update, and revoke on the management plane (or via the `assign_user` / `update_assignment` /
`revoke_assignment` MCP tools):

```bash
# assign alice to the maestro application with a role from that app's catalogue
curl -XPOST https://auth.example.com/admin/v1/assignments -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' -d '{"email":"alice@x.test","applicationId":"maestro","roles":["operator"]}'

# suspend / re-activate, change roles
curl -XPOST https://auth.example.com/admin/v1/assignments/update -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' -d '{"email":"alice@x.test","applicationId":"maestro","status":"suspended"}'

# revoke (denies further tokens for that app)
curl -XPOST https://auth.example.com/admin/v1/assignments/revoke -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' -d '{"email":"alice@x.test","applicationId":"maestro"}'
```

Onboarding is either **operator-assigned** (the admin plane, above) or **invite-based** (an invite pins an
`applicationId` + `roles` and creates the assignment on redemption — see
[Registration policy & invites](#registration-policy--invites)). A consumer reads `roles` from the verified
token and authorizes accordingly; it never calls back to identity-service to check a permission.

## Bulk provisioning via seed config (RQ-0004)

For more than a one-off credential, use the **seed config** instead of hand-running DB inserts. Since
[ADR-0020](../design/decisions/0020-application-aggregate.md) it is a **nested** list of **applications**,
each with its **credentials**, plus local users — **no `tenants:` layer** (ADR-0018). Copy the committed
template to a gitignored real file, fill it in, and run the idempotent loader:

```bash
cp config/seed.example.yaml config/seed.yaml     # gitignored; never committed
# set referenced secrets in the environment / .env, e.g. SEED_DEMO_PASSWORD, SEED_ADMIN_PASSWORD
cd service
npm run seed                                      # validates, then upserts applications + credentials + adds users
```

The file's shape:

```yaml
applications:
  - id: demo                            # the application (a product) — owns audience + role catalogue (ADR-0020)
    name: Demo
    audience: demo-workspace            # the default token `aud` for tokens minted through this app
    roles:                              # ADR-0019: the app's role catalogue
      - { key: member }
      - { key: reviewer, name: Reviewer, description: May approve filings }
    resources:                          # ADR-0009 Phase 2: protected resources this app owns
      - https://demo-mcp.fps4.nl/mcp    # a client may pass this as RFC 8707 `resource`; `aud` binds to it
    credentials:                        # OAuth clients under the application (ADR-0020)
      - id: demo-web
        name: Demo Web
        grantTypes: [password]          # local email/password login (RQ-0002)
        redirectUris: []
        isConfidential: false
        # audience: maestro-workspace   # OPTIONAL per-credential override of the app default
      - id: demo-connector              # a public client bound to ONE resource: its tokens are good there only
        name: Demo connector, for the demo workspace   # shown above the sign-in form
        grantTypes: [authorization_code]
        redirectUris: [https://assistant.example.test/api/mcp/auth_callback]   # exact match, whole string
        resources: [https://api.example.test/v1/workspaces/demo/mcp/connector] # canonical form; its `aud`, alone
        isConfidential: false
      - id: demo-runtime
        name: Demo Runtime
        grantTypes: [client_credentials]
        scopes: [demo:read]
        isConfidential: true
        # NO `secret:` — identity-service mints it (ADR-0021). Seeding creates this credential inert;
        # `rotate_client_secret demo-runtime` issues the value, which you store in the demo repo.

users:
  - email: demo@fps4.nl
    password: ${SEED_DEMO_PASSWORD}     # ${ENV_VAR} references resolved at run time, stored scrypt-hashed
    status: active
    assignments:                        # ADR-0019/0020: entitlement + app-scoped roles (replaces user.roles)
      - { application: demo, roles: [member] }
```

A user with **no** `assignments` can authenticate but is refused a token for any app until one is granted
(global entitlement gate, ADR-0019). Each assignment keys on the **`application`** id, and its `roles` must
be a subset of that application's catalogue.

**Moving a person between deployments keeps their subject.** A user's id is the `sub` of every token they
are issued, and consumers key their data by it, so a person re-created with a fresh id would find their
data gone. A seed user may declare `id:` — the id they hold in the realm they are leaving — and is created
under it. It is checked on every later run and never changed: the seed stops before writing anything if the
user by that email has a different id, or if the id belongs to someone else. `npm run dump-seed --
--include-users` emits each user's `id`, so a dump of the old realm is a seed for the new one. Without
`id:` the id is minted, as before.

**Operator safeguard:** the realm's seed gives its bootstrap operator an assignment carrying `platform_admin` on
the application whose console they sign in to (in a tenant, `maestro`), and every run of the seed puts it back, so
the operator is never accidentally locked out under global enforcement.

**A person or a pipeline.** The seed's acts are recorded on maestro's record as whoever runs it. By hand that
is a person (`--as=<email>`, else the file's first user). A pipeline that applies a seed calls `runSeed`
(`service/scripts/seed.ts`) with `pipeline: <name>` in place of `operatorEmail`, and with
`record.accountable` set to the deployment's `MAESTRO_ACCOUNTABLE`: its acts are then recorded as the
pipeline's (a `workload` principal, the same one for the same name), with that person accountable. Without
such a person, or with one who is not an active person of the realm, the run is refused and writes nothing.
`npm run seed` itself is always a person's.

Re-running upserts applications (and their catalogues) and their credentials' **structure**, and **leaves
existing users untouched** (use `npm run manage-users set-password` to change a password). It also leaves
existing credential **secrets** untouched — the hash is written only on insert (ADR-0021), so a re-seed can
never revert a rotation. The loader is operator-run
against the database — there is **no HTTP seeding endpoint**
([ADR-0003](../design/decisions/0003-seed-config-not-admin-api.md)). It reads `TABLE_NAME` (and
`DYNAMODB_ENDPOINT` for DynamoDB Local), so run it where the table is reachable: with AWS credentials that
may write the deployment's table, or against the compose stack's DynamoDB Local on the published port
(ADR-0023).

## Operational Tips

- Keep client configuration and the deployment env in version control (e.g. the infra repo) to track history.
- Rotate client secrets periodically — `POST /admin/v1/clients/{id}/rotate-secret` or the `rotate_client_secret`
  MCP tool — and redistribute to the consuming repo. The seed is **not** a rotation path (ADR-0021).
- Monitor structured logs for `issued client credentials token` events to validate adoption and spot unexpected grants.

For full architecture context, review [architecture.md](../design/architecture.md). For endpoint contracts, see [api.md](../reference/api.md).
> **Tip:** An application's `_id` and a credential's `_id` (the `client_id`) are each auto-generated as a UUID when omitted. Provide one explicitly only if you need a stable identifier determined outside the service.
