---
title: identity-service API
summary: The identity-service endpoint contract — OAuth 2.0 token issuance, legacy sessions, JWKS, and the authenticated /admin/v1 management plane.
status: current
last_updated: 2026-12-30
owners: [architect]
related:
  - docs/design/architecture.md
  - docs/guides/tenant-config.md
  - docs/design/decisions/0018-collapse-tenant-into-deployment.md
  - docs/design/decisions/0019-application-assignments-and-app-roles.md
  - docs/design/decisions/0020-application-aggregate.md
  - docs/design/decisions/0022-maestro-principal-ids-and-lifecycle-events.md
  - docs/product/RQ-0001-workspace-user-identity-google-sso.md
  - docs/design/decisions/0007-management-api-mcp-and-standalone-identity-service.md
---

# identity-service API

The service exposes OAuth 2.0 endpoints under `/oauth2/*`, legacy session routes under `/v1/*`, one scoped read
of a person's email under `/principals/*`, and an authenticated management plane under `/admin/v1/*` (ADR-0007). Responses are JSON unless noted otherwise.

## Authentication

The **token-issuance and session surfaces** (`/oauth2/*`, `/v1/*`) rely on network-level controls
(private network, API gateway, etc.) plus the per-grant client authentication described below; a
consumer's own `Authorization` header is passed to logging but not verified here.

The **management plane** (`/admin/v1/*`) is authenticated: every request must present an admin-scoped
`client_credentials` bearer token (see [Management plane](#admin-v1-management-plane)). It is also
network-restricted — kept off the public token-issuance surface by default.

## Headers

- `Content-Type: application/json`
- `Origin` – checked against the deployment's `CORS_ORIGINS` allow-list, plus the service's own origins
  (`AUTH_JWT_ISSUER`, `MCP_RESOURCE_URL`), which are always allowed — a browser sends `Origin` on every
  non-GET request, including the same-origin POST from this service's own login form.
- `Sec-Fetch-Site: same-origin` (or `none`) – skips the allow-list check entirely: the browser has stated
  the request is not cross-site, so there is no CORS decision to make. This is what lets a form-submission
  navigation through, since Chromium gives such a POST `Origin: null` when the page carries
  `Referrer-Policy: no-referrer` — as the sign-in page deliberately does. CSRF on that route is defended
  by the single-use `login_token`, not by the origin check.

---

## `POST /oauth2/token`

Issue OAuth 2.0 tokens. Three grants are supported: **`client_credentials`** (machine tokens),
**`authorization_code`** (user login via Google SSO — RQ-0001), and **`refresh_token`** (rotate a
user token).

> **Prerequisite:** the credential (OAuth client) must be registered under an application with the grant
> in its `grantTypes`; the token `aud` is the application's `audience` (or the credential's override — ADR-0020).
> See [Deployment Configuration](../guides/tenant-config.md).

### `grant_type=client_credentials`

- `Content-Type: application/x-www-form-urlencoded`
- Client authentication via HTTP Basic (`Authorization: Basic base64(client_id:client_secret)`) **or** `client_id` and `client_secret` form fields.
- Body parameters:
  - `grant_type=client_credentials`
  - `scope` (optional, space-delimited string; subset of client’s registered scopes)
  - `resource` (optional) — RFC 8707 resource indicator; binds the token's `aud` to it. Accepted values
    are this service's own MCP resource or one in the **application's `resources` registry**
    (ADR-0009 Phase 2); anything else is `400 invalid_target`.

Response (`200`):

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "telemetry:write telemetry:read"
}
```

The `access_token` is an RS256 JWT carrying `cid` (the client id), `scope`, `sub` (the credential's
`subject`, else the client id), `iss`, `aud`, `exp`/`iat`, any additive `claims` the credential declares
([product-runtime-credential.md](./product-runtime-credential.md)) and, for a machine credential, the
credential's **maestro principal** ([ADR-0022](../design/decisions/0022-maestro-principal-ids-and-lifecycle-events.md)):

| Claim | Value |
|---|---|
| `prn` | the credential's maestro principal id — `prn-a-…` for an agent, `prn-w-…` for a workload; minted here, stable for the credential's life, the only identifier of it that reaches maestro's record |
| `principal_kind` | the credential's declared `claims.principal_kind` (`agent`) passed through unchanged; `workload` when it declares none. The `prn` prefix is the authoritative kind |

### `grant_type=authorization_code` (user login — PKCE)

Completes the Google login started at [`GET /oauth2/authorize`](#get-oauth2authorize). The client is
**public** — the PKCE `code_verifier` authenticates the exchange, not a client secret.

- `Content-Type: application/x-www-form-urlencoded`
- Body parameters: `grant_type=authorization_code`, `code`, `code_verifier`, `client_id`, `redirect_uri`.

Response (`200`):

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsImtpZCI6Ii4uLiJ9...",
  "token_type": "Bearer",
  "expires_in": 900,
  "refresh_token": "k7b3...opaque",
  "refresh_expires_in": 2592000,
  "scope": ""
}
```

The `access_token` is an RS256 JWT carrying **`email`**, the stable Google **`sub`** (the JWT
`sub` claim), **`iss`**, the consumer-bound **`aud`** (the application's `audience`, or the credential's
override — ADR-0020), and **`exp`** + `iat` — verifiable via [`/.well-known/jwks.json`](#get-well-knownjwksjson).

On first login, as they come back from Google, the person is **just-in-time provisioned** as a manageable user
record (on an `open` realm, or [by policy](#sign-up-by-policy)) and the Google identity is linked to it; a subsequent login with a verified email that matches an existing account
links onto that account rather than creating a duplicate (RQ-0011). This is issuer-internal — the token
claims above are **unchanged**. Because provisioning yields a real user, a `disabled`/`locked` status
and the user's app assignment now apply to Google logins exactly as to password logins.

<a id="the-subject"></a>**The subject.** By default `sub` is what the sign-in asserted: Google's subject for a
Google sign-in, the account id for a password, so a person with both has two subjects (ADR-0012). An
application with **`accountSubject`** set (seed, or `PUT /admin/v1/applications/{id}/account-subject`) gets the
**account id** as `sub` in every user token of every one of its clients, whichever way the person signed in,
and at every refresh, a refresh of a chain that began before the setting included (maestro ADR-0101 §7).
`email` stays what the sign-in asserted. A Google chain still ends when the account no longer holds that
identity: the refresh is `invalid_grant`.

**Warning: settle this before turning `accountSubject` on.** A Google sign-in that Google has verified joins
**any** account with the same address. It does not check that the account's own address was ever verified, and
the account keeps its password. So someone who registered a person's address first has a password to the same
account, and with this setting the same `sub`: they and that person are one person to the application. Who can
have registered another's address:

- registration `open` (`AUTH_REGISTRATION_MODE`): anyone. They get tokens once the account is assigned to the
  application, and under a [sign-up policy](#sign-up-by-policy) the person's own first Google sign-in is what
  assigns it;
- `invite`: the holder of an invite not bound to an email address, assigned at once by the invite. An invite
  bound to an address admits only that address;
- `closed`: nobody registers; only accounts an operator or the seed made, or ones registered while the realm
  was in another mode.

The mode when the account was made is what counts, and an identity already joined to such an account is
affected the same way.

**A Google address named on an account.** A person whose account has another address than their Google one
cannot be recognised by email. An operator may name the Google address on the account beforehand
(`POST /users/name-google-email`, or the MCP tool `name_google_email`): the first sign-in with it that Google
has verified joins that identity to the account, under every registration mode, and no second account is made;
an address Google has not verified is `access_denied`. The name is then gone, and the identity is linked.
While an address is named, no account can be created with it (`409 email_taken`).

**Entitlement gate (ADR-0019 / ADR-0020).** Every user grant is gated: after the user authenticates, the
gate resolves the credential → its **application** and requires an **active
[assignment](#admin-v1-management-plane)** for `(user, application)`, else `access_denied` ("user is not
assigned to this application"). JIT-provisioning a Google user creates the identity but **not** an
assignment — a new person with no assignment authenticates but is refused a token until one is granted (by an
operator or an invite, or in the same step by a [sign-up policy](#sign-up-by-policy)). This is a hard, global gate; machine (`client_credentials`) tokens have no user and
are unaffected.

The token carries a **`roles`** claim — a JSON array of the user's **app-scoped** roles *in this
application*, sourced from the assignment's `roles` (a subset of the application's role catalogue, ADR-0019),
**omitted** when the assignment grants none. Roles are advisory identity assertions: identity-service does
**not** enforce them — each consuming product maps roles to its own permissions
([ADR-0005](../design/decisions/0005-decentralized-authorization.md)). The claim is additive (a verifier
that ignores it is unaffected) and the assignment is re-read on every issuance (including `refresh_token`),
so a role change — or a revoked/suspended assignment (which then denies refresh) — applies on the next
refresh.

The token also carries the person's **maestro principal**
([ADR-0022](../design/decisions/0022-maestro-principal-ids-and-lifecycle-events.md)), additive likewise:

| Claim | Value |
|---|---|
| `prn` | the user's maestro principal id — `prn-h-…`, minted by identity-service when the user was created (backfilled on first use for older accounts) and stable for life, whichever IdP asserted the `sub`. This is the id maestro's record names; a consumer that keeps a principal registry should key it on `prn`, not on `(iss, sub)` |
| `principal_kind` | always `human` on a user token |
| `sid` | the sign-in the token comes from: an opaque id, the same at every refresh of that sign-in, and the `id` it is listed under on [`GET /v1/me/sign-ins`](#where-a-person-is-signed-in--get-v1mesign-ins-delete-v1mesign-insid-post-v1mesign-insend-others). On every grant that issues a user token |
| `azp` | the id of the client the token was issued to (OIDC's authorized party), on every grant that issues a user token (authorization code, password, refresh). A service can tell the console's token from an MCP bridge's by it: `POST /v1/approvals/{id}/approve` and `…/refuse` answer only a token whose `azp` is one of `APPROVAL_ANSWER_CLIENTS`, and the management plane honours an operator role only from a client in `ADMIN_OPERATOR_CLIENTS`, when that is set. `azp` says which client the token was issued to, not who holds it: on the password grant a public client is not authenticated, so anyone with the person's password can name it and get a token that answers — name in `APPROVAL_ANSWER_CLIENTS` a client only the console can obtain tokens for (`authorization_code`, redirect URIs on the console's origin, is the strong form; a client that allows the password grant narrows the check to "whoever holds the person's password"), and a token issued to another client (a bridge, a CLI) never answers. A user token never carries `cid` (that marks a machine token); a token issued before the claim existed names no client |
| `name` | what the person is called, when they have set one with `PUT /v1/me` (maestro ADR-0062 §2); a person with none has a token with no `name` claim. Carried by every grant that issues a user token, and re-read at every refresh, so a changed name reaches the next token |

Oversight level is **never** a token claim — a consumer reads it from seat occupancy at the act, so a
demotion takes effect on the next act rather than the next token refresh.

### `grant_type=password` (local login — RQ-0002)

Email + password login against identity-service's own credential store, when the deployment enables the
**local** IdP. Issues the same user token shape as the Google flow.

- `Content-Type: application/x-www-form-urlencoded`
- Body parameters: `grant_type=password`, `username` (the email), `password`, `client_id` (a user-login credential under an application; must allow the `password` grant, and its application must have an `audience`).
- Response: same shape as `authorization_code`.
- Bad email and bad password return the **same** `invalid_grant` (no user enumeration); too many failures temporarily **lock** the account.

### `grant_type=refresh_token`

Rotates a user token. The presented refresh token is single-use; a fresh access + refresh pair is
returned. A refresh fails once its session is revoked or expired, or once the user's assignment for the
credential's **application** is **revoked or suspended** (`access_denied` — ADR-0019).

A chain issued for a `resource` keeps it: the new access token carries the same `aud`, and a refresh that names
another is `invalid_target`. A chain issued to a **resource-bound** credential ends when the credential no
longer names that resource (maestro ADR-0086 §5.2): the refresh is `invalid_grant`, whatever it names, no token
is issued and the presented one is not spent. A chain issued with no resource, and a chain of a credential that
names no `resources` (its resource is its application's), are not affected.

- `Content-Type: application/x-www-form-urlencoded`
- Body parameters: `grant_type=refresh_token`, `refresh_token`, `client_id`, and optionally `resource` (the chain's own).
- Response: same shape as `authorization_code`.

### Errors

- `400 invalid_request` – missing/unsupported `grant_type` or required parameter.
- `400 invalid_scope` – requested scope not permitted.
- `400 invalid_grant` – bad/expired/used authorization code, failed PKCE, or invalid/revoked refresh token.
- `403 access_denied` – the authenticated user has no **active assignment** to this application
  ("user is not assigned to this application") — password, authorization-code, and refresh grants (ADR-0019).
- `401 invalid_client` – bad client credentials (client-credentials grant).
- `400 unauthorized_client` – grant not allowed for the credential, or its application has no `audience`.
- `429 slow_down` – token rate limit exceeded.
- `500 server_error` – unexpected failure.

---

## `GET /oauth2/authorize`

Browser entry point for user login (RQ-0001). Validates the client and the registered
`redirect_uri`, then **302-redirects** the browser to Google to authenticate.

### Query parameters

- `client_id` – an OAuth client allowing the `authorization_code` grant.
- `redirect_uri` – must be pre-registered on the client (exact match).
- `code_challenge` – PKCE challenge; `code_challenge_method=S256` (the only supported method).
- `state` (recommended) – opaque CSRF value, echoed back unchanged on the consumer redirect.
- `scope` (optional) – space-delimited subset of the client's scopes.
- `resource` (optional) – RFC 8707 resource indicator: the protected resource (e.g. an MCP endpoint URL)
  the eventual token is for. When named, the token's `aud` binds to it instead of the application's
  `audience`, and the same value must be repeated at the token exchange.

  It must be either **this service's own MCP resource** (`MCP_RESOURCE_URL`) or one listed in the
  **`resources` registry of the application the client belongs to** (ADR-0009 Phase 2, ADR-0020) —
  otherwise `400 invalid_target`, raised *here*, before any login prompt. That is why a resource a
  product has not registered presents to an MCP client as "nothing happened": the browser never opens.

  **A resource-bound credential** (one whose seed entry names `resources`, see
  [tenant-config](../guides/tenant-config.md#resource-bound-credentials)) is held to its own list instead: it must
  name a `resource`, and one of the credential's own, else `400 invalid_target` whose description says which
  (`resource is required …`, or `resource <value> is not one this client is registered for`). The application's
  registry and this service's own MCP resource do not stand in for it.
- `signup_pass` (optional) – a [pass](#a-pass-for-an-invited-person) the application made for this person, where
  it has a [sign-up policy](#sign-up-by-policy). It is kept only as a hash on the login and counts for nothing
  anywhere else.

`redirect_uri` is matched against the client's registered addresses **exactly, whole string** — no pattern, no
loopback rule, no second host — before anything else is shown; a request whose address differs in any character
is `400 invalid_request`, with no page and no redirect.

On success: `302` to Google, or the first-party sign-in page (`200`) where this service authenticates the person
itself — or where the client [offers both](#both-ways-on-one-page). The page says what is being signed in to, so a person does not type a password into a form that does not
say where it leads: with no look, the **name of the client** (the credential's `name`, escaped) above the form;
with one, the **application's** registered name, in the issuer's frame ([an application's look](#an-applications-look)).
On a bad/unregistered request: a JSON OAuth error (no redirect, since an unvalidated `redirect_uri` is never
trusted) — except that an **unknown client** gets a page in the realm's look, with the same `401`, where the realm
has one.

### Both ways on one page

A client named in `GOOGLE_AND_PASSWORD_CLIENTS` gets one page: **Google** first, as a link to Google's
authorize address, and the address-and-password form folded under it (a `<details>`, opened without a script).
Either way finishes the one login started, **once**: the other then gets `403 access_denied`. A wrong password
answers `401` with the page again, the form open, the error above it and Google still to choose. A client that
offers one way behaves as above (maestro ADR-0101 §8).

### Language

The service's own words on the sign-in page, on its preview, in its frame and in the errors of a sign-in are in
the application's `language` (`nl`, or `en`, which is also what none means). `error` codes are the same in every
language; `error_description` is translated on the sign-in page and on a refusal of
`POST /oauth2/authorize/login` or `GET /oauth2/callback` that has a translation. A look's words are never
translated. The sign-in form's `429` is translated too, by the `language` field the form itself posts. The
set-password page, the unknown-client page and the other rate-limit answers are English.

---

## An application's look

The sign-in page and the set-password page (`/password?token=…`) stay this service's own, and take the look of
the application a person is signing in to (maestro ADR-0088 §3, US-0415).

**Whose look a page takes.** The sign-in page: that of the application whose client started the authorize
request. The set-password page: that of the application the link was given for (`applicationId` on
`POST /users/password-link`). Where the application has no look, a link names no application or is not valid, or
the client is unknown: the **realm's look**, from the instance's configuration
(`REALM_DISPLAY_NAME`, `REALM_ACCENT`, `REALM_LOGO_SVG`;
[deployment configuration](../guides/tenant-config.md#the-realms-look)). With neither, the pages are as they are
without looks: the system's colours, no frame.

**The frame.** A page with a look also carries, painted in the system's own colours and type, which no field of
a look reaches: the line *Signing in to …*, written from the application's registered name, and a footer naming
the realm (`REALM_DISPLAY_NAME`) and the host the page is served on. The form, its fields, labels and action, and
whether Google is offered, are never the look's.

**The look.** Every field is optional; a field not listed here is refused.

| Field | What it is | Refused when |
|---|---|---|
| `name` | Shown above the form; the application's own name if not set. | Over 60 characters, or another application's name (its registered name, or its look's): `409 name_held`. Both are compared after Unicode NFKC, without letter case or invisible characters, a run of spaces (the blank Braille pattern included) counting as one. |
| `logo` | `{ "svg": "<svg …>" }` or `{ "png": "<base64>" }`, kept on the record and inlined as a `data:` image. | Over 16 KB; a PNG that is not one; an SVG that is not sanitised (below). |
| `colors` | `{ "light": { "accent", "background", "text" }, "dark": { … } }`, both schemes, all six. | Not `#rgb` or `#rrggbb`; `text` on `background`, or the button's text on `accent`, below 4.5 to 1. The button's text is the scheme's `background` or `text`, whichever stands out more on the accent. |
| `font` | `system`, `sans`, `humanist`, `rounded`, `serif` or `mono`: a stack of fonts a browser already has. | Anything else. |
| `heading` | The sign-in page's heading, instead of *Sign in*. | Over 80 characters. |
| `line` | A line under it. | Over 160 characters. |
| `links` | Up to two `{ "label", "url" }` under the form. | Label over 40 characters; not `https`, or with a user in it, or on a host (with port) that none of the application's clients names as a redirect address. |

Every text (`name`, `heading`, `line`, a link's `label`) is plain and trimmed. It is refused when it holds `<` or
`>`; a control character or line break; a text-direction mark; a character that shows nothing (Unicode's
`Default_Ignorable_Code_Point`, which takes in zero-width spaces and joiners, variation selectors, Hangul fillers
and tags; the blank Braille pattern U+2800; U+13441, U+13442, U+1D159 and U+FFF9–U+FFFB; a private-use or
unassigned code point); more than four combining marks in a row; or no letter, number, punctuation mark or symbol
at all. So an emoji written with a variation selector or a zero-width joiner is refused, and so is a word that
needs a zero-width joiner or non-joiner, as Persian and some Indic writing do. On the page each of these texts is
painted only inside its own box. The whole
look, as kept, is at most 24 KB. The set-password page takes the name, logo, colours, font and links; its
headings stay the issuer's, since `heading` and `line` are words about signing in.

**A sanitised SVG** holds one `<svg>` element that declares `xmlns="http://www.w3.org/2000/svg"`; only drawing
elements (`g`, `defs`, `title`, `desc`, `path`, `rect`, `circle`, `ellipse`, `line`, `polyline`, `polygon`,
`text`, `tspan`, `linearGradient`, `radialGradient`, `stop`, `clipPath`, `mask`) and their geometry and paint
attributes; `url(#id)` references inside the file only. No script, event handler, `style`, `class`, link, image,
`use`, animation, DOCTYPE, CDATA or processing instruction, and no character reference to a character XML does
not allow. It is kept as the service reads it: comments and the
XML declaration are dropped. Export a logo as a *plain* SVG with presentation attributes.

**A write is refused** `400 invalid_look` (`409 name_held`), naming the field, and nothing is saved:

```json
{ "error": "invalid_look", "error_description": "look.heading must be at most 80 characters", "field": "heading" }
```

**Who writes it.** Only an operator: a person's token with an operator role, issued to a client named in
`ADMIN_OPERATOR_CLIENTS`. A client-credentials token — whatever its scopes, one bound to a single application
included — gets `403 forbidden` on the write and on the preview. Reading takes `admin:clients`, as the other
registration reads do. Each save and removal is one audit-log entry, written with it: `action`
`application.setLook`, `principalSubject` the operator, `meta.fields` and `meta.digest`, or `meta.removed`.

| Method & path | What |
|---|---|
| `GET /admin/v1/applications/{id}/look` | `{ "look": { … } }`, or `{ "look": null }`. The application's own reads (`GET /applications`, `/applications/{id}`) do not carry it. |
| `PUT /admin/v1/applications/{id}/look` | Body `{ "look": { … } }` replaces it whole; `{ "look": null }` removes it. A body without `look` is refused. Answers the look as kept. |
| `POST /admin/v1/applications/{id}/look/preview` | Body `{ "look": { … } }`, checked by the same rules. Answers `200 text/html`: the sign-in page with that look, marked as a preview, its form submitting nowhere. Nothing is saved. |

Show a preview in a sandboxed frame from the answered text (`<iframe sandbox srcdoc>`). The page carries its own
Content-Security-Policy in a `<meta>`; a `srcdoc` frame also inherits the embedding page's policy, which must
allow inline style and `data:` images.

**The pages' headers.** `Cache-Control: no-store`, `X-Frame-Options: DENY`, and
`default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action …; frame-ancestors 'none'; base-uri 'none'`
(`img-src` only on a page with a look): no script, no font, nothing fetched. `form-action` is `'self'` — the
page's own origin, so it holds where `PUBLIC_PAGES_BASE_URL` serves the page — and, on the sign-in page, the
client's registered redirect origin.

---

## Sign-up by policy

An application with a **sign-up policy** takes in new people itself: the first Google sign-in is the sign-up
(maestro ADR-0101). Without a policy it is by invitation, and nothing here applies.

```yaml
signupPolicy:
  perWeek: 25          # places in a week, from Monday 00:00 in the realm's time zone (REALM_TIME_ZONE)
  total: 200           # places in all: everyone with access to the application, however they came
  paused: false        # true: nobody new gets in
  role: learner        # the role of the catalogue a new person gets; never one that operates the realm
  clientId: demo-web   # the one client that signs new people up; never a resource-bound one
  messages:            # optional, each at most 200 characters on one line
    weekFull: …
    full: …
    paused: …
```

**Where it applies.** A person who comes back from Google to the policy's `clientId` with no assignment on the
application gets the account (or uses the one they have in the realm), an active assignment with the policy's
`role`, and the place, in one transaction, and is sent on with a code as anybody is. It applies whatever
`AUTH_REGISTRATION_MODE` says. At every other client of the application, and at any application without a
policy, the policy signs nobody up, and at a client of an application with one, nobody new to the realm gets an
account. Passwords never sign anyone up.

- The address must be one **Google verified**; an unverified one signs up nowhere.
- Somebody with an assignment on the application, suspended included, takes no place. A disabled or locked
  account stays refused. Somebody whose assignment was removed may sign up again, and takes a place again.
- **An account that is already in the realm** is found as any Google sign-in finds it: by the linked identity,
  else by a [named Google address](#the-subject), else by the same verified address. The policy then gives that
  account the role. The account's own address need not have been verified
  ([the warning](#the-subject) on `accountSubject`): without a policy an operator had to assign the role; with
  one, the Google sign-in does.
- The week's count holds the people who signed themselves up since Monday; a deleted account does not give its
  place back. The limit in all counts every active assignment, whoever made it, a disabled account's included.
  An operator may assign past it.

**A refusal** is checked in the order paused, full in all, week full. The browser gets a page (`403`) in the
application's [look](#an-applications-look) and [language](#language): the reason (the policy's message, else
the service's own sentence), that no account was made and nothing was kept, and a link back to the
application's `redirect_uri` with

```
error=access_denied&error_description=signup_week_full | signup_full | signup_paused&state=<yours>
```

Nothing about a refused person is written or logged; the only trace is one more on the count of that day and
reason.

**Try again.** Where so many people arrive at one application at once that a sign-up cannot be completed, the
browser goes straight back with `error=access_denied&error_description=signup_try_again&state=<yours>`. It is
no refusal: nothing was written or counted, a pass is not spent, and the same sign-in started again may get in.

**The record.** A sign-up writes `PrincipalRegistered` (a new account) and `SeatOccupancyChanged` to the
outbox, and one audit entry: `action` `signup`, `targetId` the account, `meta.application`, `meta.role`,
`meta.pass`. No name, address or Google subject is in either.

**Who reads and writes it.** Only the realm's operator, as for [a look](#an-applications-look): a person's token
with an operator role, issued to a client named in `ADMIN_OPERATOR_CLIENTS`. A client-credentials token gets
`403`, whatever its scopes. The application's other reads do not carry the policy.

| Method & path | What |
|---|---|
| `GET /admin/v1/applications/{id}/signup-policy` | `{ "policy": {…} \| null, "timeZone", "week": { "from", "signups" }, "members", "refusals": { "week_full", "full", "paused" } }`: the policy, this week's Monday and sign-ups, everyone with access, and this week's refusals by reason. |
| `PUT /admin/v1/applications/{id}/signup-policy` | Body `{ "policy": {…} }` replaces it whole, every number and `paused` said. It holds from the next sign-in. Audited `application.setSignupPolicy` with `meta.before` and `meta.after`. |

A write is refused `400 invalid_signup_policy`, naming the `field`. There is no removal: `paused: true` closes
an application. The role a policy gives cannot be dropped from the catalogue (`409 role_in_signup_policy`).
The MCP tools `get_signup_policy` and `set_signup_policy` are the same two acts, for an operator only. A
[seed](../guides/tenant-config.md#sign-up-by-policy) writes a policy's first values only.

### A pass for an invited person

An application that invited somebody may let them in although the week is full. Its **service** asks for a pass
when the person accepts, while the invitation is valid, and sends the browser to
`/oauth2/authorize?…&signup_pass=<pass>`.

- A pass is for the application of the credential that asked, names nobody, lasts at most 30 minutes and works
  once. Ask again when the person starts again.
- It gets its holder past a **full week** only, never past the limit in all or a pause. Somebody it gets in
  takes a place in all and none of the week's.
- It is spent by the sign-up it is part of, and by nothing else: not by a refusal, nor by somebody who already
  has access.
- A pass that is unknown, expired, spent or another application's is the same as none, with no word about it.

## `POST /v1/signup-passes`

Make one. The token is a `client_credentials` token whose client holds the scope **`signup:passes`**, checked on
the client's record at every call. A credential with that scope makes passes and can do nothing else here: the
management plane, `/principals` and `/v1/approvals` refuse it. **The scope stands alone:** a credential that
names it with any other is refused where scopes are set (`POST /admin/v1/clients` and the MCP tool
`create_client`: `400 invalid_input`; the seed: the run stops before writing).

```http
POST /v1/signup-passes
Authorization: Bearer eyJ…
Content-Type: application/json

{ "expiresIn": 600 }        # optional, seconds; 1800 if absent, and never more

201  { "pass": "…", "expiresIn": 600, "expiresAt": "2027-01-04T09:40:00.000Z" }
```

The pass is shown once and kept only as a hash. Each one is an audit entry (`signup_pass.create`,
`principalClientId` the asking client, `targetId` the application) with neither the pass nor its hash. Every
answer is `Cache-Control: no-store`.

- `400 invalid_request` – anything but `expiresIn` in the body, or an `expiresIn` that is no whole number above 0.
- `401 unauthorized` – no bearer token, or one this service cannot verify.
- `403 forbidden` – a person's token, or a credential without the scope.
- `429 slow_down` – with `Retry-After`: 60 a minute per IP and per client, 600 deployment-wide.

---

## `GET /oauth2/callback`

Where Google redirects back after authentication. The service exchanges Google's `code`, verifies
its `id_token` (signature, `iss`, `aud`, `exp`, `nonce`), then **302-redirects** the browser to the
consumer's `redirect_uri` with a single-use `code` (and the echoed `state`). If Google
authentication fails, it redirects back with `?error=access_denied` and issues **no** token.

---

## `POST /oauth2/revoke`

Revoke a refresh token and its session (RFC 7009). Always `200`, even for an unknown token.

- `Content-Type: application/x-www-form-urlencoded`
- Body: `token` (the refresh token).

Revoking cascades to the session, so any sibling refresh token is also dead. Already-issued access
JWTs remain valid until `exp` (≤ 15 min) — they are stateless and not checked against the store.

---

## `POST /v1/register`

Self-service local-credential registration (RQ-0002). Creates a user when the deployment has the
**local** IdP enabled. Login is the separate `password` grant; registration does not return a token.

Gated by the deployment's **registration mode** (`AUTH_REGISTRATION_MODE`, RQ-0013): `open` (default —
anyone may register, as before), `invite` (a valid operator-issued invite code is required), or
`closed` (no self-registration). Modes other than `open` also stop federated (Google) logins from
JIT-provisioning **new** users — the browser is redirected back with `error=access_denied`; existing
users log in unchanged. The exception is the client a [sign-up policy](#sign-up-by-policy) names.

### Request Body

```json
{ "email": "reviewer@example.com", "password": "at-least-10-chars", "inviteCode": "V7QK-3MHP-XA2D" }
```

`inviteCode` is required when the mode is `invite` and ignored otherwise. Entry is forgiving: case and
dashes don't matter. Redeeming a code creates the user **and** an **assignment** to the invite's target
`applicationId` with the invite's `roles` (ADR-0019 / ADR-0020) — so the invitee lands directly into one
application; an **email-bound** invite additionally requires the matching address and sets
`emailVerified: true` (the operator sent the code there — ADR-0013).

### Response (`201`)

```json
{ "id": "f3ede70f-...", "email": "reviewer@example.com", "principalId": "prn-h-7q3k9mwx2bcd" }
```

`id` is the stable subject id (the token `sub` at login); `principalId` is the person's maestro principal
id (the token `prn`, [ADR-0022](../design/decisions/0022-maestro-principal-ids-and-lifecycle-events.md)).
Registering is the person's own act on maestro's record: it emits `PrincipalRegistered` and, for an
invite's roles, one `SeatOccupancyChanged` per role.

### Errors

- `400 invalid_email` / `400 weak_password` – fails validation (password shorter than the configured minimum).
- `400 local_idp_disabled` – the deployment has not enabled the local IdP (`AUTH_LOCAL_IDP_ENABLED=false`).
- `403 registration_closed` – the deployment does not allow self-registration.
- `403 invite_required` – the deployment is invite-only and no code was presented.
- `403 invalid_invite` – the code is unknown, expired, revoked, exhausted, **or bound to a different
  email** — deliberately one generic answer, so codes cannot be probed for state (ADR-0013).
- `409 email_taken` – an account with this email already exists.
- `429 slow_down` – registration rate limit exceeded (checked before any invite use is consumed).

> **Password reset** has no email channel yet: an operator resets credentials via the
> `service/scripts/manage-users.ts` CLI (`set-password`, `lock`, `unlock`, `disable`).

---

## `POST /v1/sessions`

Create a session and issue a session JWT (legacy path; tokens will align with OAuth responses in a future release).

### Request Body

```json
{
  "visitorId": "optional string",
  "subject": "optional string",
  "clientMeta": {
    "ip": "1.2.3.4",
    "userAgent": "Mozilla/5.0"
  }
}
```

`clientMeta` is optional; headers such as `User-Agent`, `Sec-CH-UA*`, and `X-Forwarded-For` are captured automatically.

### Response (`201`)

```json
{
  "sessionId": "b9c4d3fe-...",
  "token": "jwt string",
  "expiresIn": 899,
  "expiresAt": "2024-04-20T08:30:00.000Z",
  "visitorId": "f3ede70f-..."
}
```

### Errors

- `400` – invalid input (invalid body).
- `500` – service misconfiguration (missing JWT secret) or unexpected error.

---

## `PATCH /v1/sessions/{sessionId}`

Update an existing session with additional identifiers or cookie data.

### Path Parameters

- `sessionId` – the session identifier to update.

### Request Body

```json
{
  "contactId": "optional string",
  "cookies": {
    "analytics_id": "abc123"
  }
}
```

### Response (`200`)

```json
{
  "sessionId": "b9c4d3fe-...",
  "updated": {
    "contactId": "user-123",
    "context": {
      "analytics_id": "abc123"
    },
    "updatedAt": "2024-04-20T08:45:12.000Z"
  }
}
```

### Errors

- `400` – no fields supplied or invalid payload.
- `404` – session not found.
- `500` – unexpected error.

---

## `GET` / `PUT /v1/me`

A person's own profile: their email and the name they set (maestro ADR-0062 §2). The name is carried in every
user token as `name`; maestro's registry renames the principal from it, and every reader sees a name instead
of an email.

- **Authentication**: `Authorization: Bearer <access token>`, as for the preferences routes below — the
  person's own user token, never a machine (`client_credentials`) token.

`GET` answers `{ "email": …, "name": … }`, `name` being `null` when none is set. `PUT` takes
`{ "name": … }` (`Content-Type: application/json`) and answers the same shape with the name as kept. A name is
trimmed, 1 to 80 characters, with at least one letter in it and no control or invisible character. Both answer `Cache-Control: no-store`. A name
change is an act on a user: it is recorded as `PrincipalProfileChanged` (who and when, never the name) in the
same transaction, and a `PUT` of the name already kept records nothing. The new name reaches the person's
next token — on its next refresh.

```http
PUT /v1/me
Authorization: Bearer eyJ…
Content-Type: application/json

{ "name": "Jan Dekker" }
```

### Errors

- `400` – the body is not a JSON object, or `name` is not a string of 1 to 80 characters (code points, once trimmed) with at least one letter and no control, format or invisible character (a newline, a NUL, a bidi override, a zero-width space). Nothing changes.
- `401` – no bearer token, or one this service cannot verify.
- `403` – a machine token, or a token naming no active user of this realm.

---

## `GET` / `PUT /v1/me/preferences/{application}`

A person's preferences for one application ([ADR-0024](../design/decisions/0024-preferences-on-the-persons-profile.md)):
what the application wants to show them first, stored on their profile and read back on any device.

- **Authentication**: `Authorization: Bearer <access token>`. Any user token this service issued, for
  any audience; the person is the token's `sub` (a local login's user id, or a federated login's subject
  resolved through the linked identity). A machine (`client_credentials`) token is refused.
- **`{application}`**: an application id of this realm.

`GET` returns the stored JSON object, or `{}` when nothing is stored. `PUT` takes a JSON object
(`Content-Type: application/json`, at most 8 KB) and replaces the stored one; it returns what it stored.
Both answer `Cache-Control: no-store`.

```http
PUT /v1/me/preferences/maestro
Authorization: Bearer eyJ…
Content-Type: application/json

{ "console": { "owed": { "who": "mine" } } }
```

### Errors

- `400` – the body is not a JSON object.
- `401` – no bearer token, or one this service cannot verify.
- `403` – a machine token, or a token naming no active user of this realm.
- `404` – no such application in this realm.
- `413` – the document is larger than 8 KB.

---

## How a person signs in — `GET /v1/me/sign-in`, `PUT /v1/me/password`, `DELETE /v1/me/identities/google/{id}`

A person looks after their own ways of signing in with their own token (maestro ADR-0088 §4, US-0413). The
operator's routes (`/admin/v1/users/reset-password`, `/users/unlink-identity`) are unchanged.

- **Authentication**: `Authorization: Bearer <access token>` — the person's own user token, of **any**
  application of this realm, as for `GET /v1/me`. No route takes a user id: the account is the token's.
- **Bounded**: a call is counted per IP (`CONNECTIONS_REQUESTS_PER_IP_PER_MINUTE`, 60) and in all
  (`CONNECTIONS_REQUESTS_GLOBAL_PER_MINUTE`, 300) before the token is checked, and per person
  (`CONNECTIONS_REQUESTS_PER_PERSON_PER_MINUTE`, 20) after it. Over a limit: `429 slow_down` with
  `Retry-After`, and nothing was read or changed. The count is apart from the connections routes' own.

`GET /v1/me/sign-in` answers, `Cache-Control: no-store`:

```json
{ "password": true, "identities": [ { "id": "9f2c…", "provider": "google", "email": "person@example.test" } ] }
```

`id` is opaque and names the identity to its person only; the provider's subject is never given. `email` is
the address the provider gave, or `null`.

`PUT /v1/me/password` takes `{ "current": …, "next": … }` and answers `204`. The new password meets the
realm's rules (`AUTH_PASSWORD_MIN_LENGTH`); the old one no longer signs them in; **no sign-in ends**. A wrong
`current` changes nothing and counts toward the lockout exactly as a failed sign-in does.

`DELETE /v1/me/identities/google/{id}` unlinks the identity, as `/users/unlink-identity` does, and answers
the ways left (the shape of the `GET`). Another way of signing in must remain: a second identity, or a
password where `AUTH_LOCAL_IDP_ENABLED` is not `false`.

**Every sign-in made with that identity ends with it**, on every client (a connector's too), whether the
application's `sub` is Google's or the account id; the one the call came from, if it was made with it. Its
refresh token is refused (`invalid_grant`) for good: linking the identity again does not bring it back. An
access token already issued is not recalled and lasts until it expires, though one whose `sub` is Google's
stops naming anybody on `/v1/me`. Sign-ins made with a password or another identity keep running. As
for `revoke_sessions`, one made in the last moment may not be found yet. The operator's
`/users/unlink-identity` ends no sign-in.

A later Google sign-in with a **verified address that is the account's own** links the identity again
([ADR-0012](../design/decisions/0012-federated-identity-and-account-linking.md)), as a new sign-in; one under
another address does not find the account.

**Recorded as the person's own.** A change leaves one audit-log entry — `user.password_changed` or
`user.identity_removed`, `targetType` `user`, `principalSubject` the token's `sub`, `meta.seat` `self` and
`own: true`, no address and no subject — and, with the record wired, one `PrincipalProfileChanged` (`field`
`password` or `google_identity`, never a value) in the `self` seat, both in the change's own transaction.
A removal's entry also holds the count and the clients of the sign-ins it ended (`meta.sessions`,
`meta.clients`), and there is one `SessionsRevoked` (`scope` `client`) in the `self` seat for each of those
clients.

SDK: `getSignInWays(token)`, `changePassword(token, { current, next })` and
`removeGoogleIdentity(token, id)` of `@themaestro-dev/identity-service-sdk`.

### Errors

- `400 invalid_request` – the body is not a JSON object holding `current` and `next`.
- `400 weak_password` – `next` breaks the realm's password rules; `current` was not looked at.
- `400 wrong_password` – the current password is not right.
- `401` – no bearer token, or one this service cannot verify or that has expired.
- `403` – a machine token, or a token naming no active user of this realm.
- `403 account_locked` – too many failed attempts; try again after the lockout.
- `404 not_found` (`DELETE`) – no identity of theirs has this id.
- `409 no_password` (`PUT`) – they hold no password: a set-password link is how a first password is set.
- `409 only_way` (`DELETE`) – it is their only way of signing in; nothing changes.
- `409 user_changed` – the account changed while this was being done; read it and try again.
- `500 sessions_partially_ended` (`DELETE`) – a write failed after some of the identity's sign-ins had ended;
  it is still linked and what ended is recorded: call again.
- `429 slow_down` – over a limit above.

---

## Where a person is signed in — `GET /v1/me/sign-ins`, `DELETE /v1/me/sign-ins/{id}`, `POST /v1/me/sign-ins/end-others`

A person sees their own sign-ins and ends one, or every one but this, with their own token (maestro ADR-0088
§4, US-0414). Authentication and the ceilings are those of [how a person signs in](#how-a-person-signs-in--get-v1mesign-in-put-v1mepassword-delete-v1meidentitiesgoogleid)
above. The assistants' sign-ins on connector clients are the person's [connections](#get-v1meconnections-and-delete-v1meconnectionsclientid--a-persons-own-assistants-sign-ins),
never shown or ended here; `revoke_sessions` is unchanged.

`GET` answers, `Cache-Control: no-store`, oldest first:

```json
{ "sign_ins": [ { "id": "4b1e…", "application": "Ops", "client": "Console",
                  "since": "2026-12-01T10:00:00.000Z", "last_refreshed": "2026-12-02T09:00:00.000Z", "current": true } ] }
```

One entry for each active (not ended, not expired) sign-in of theirs on a client of this realm that is **not a
connector client** (a public client bound to a resource), whichever application the token is for. `application`
and `client` are names (`application` `null` where it is gone); `last_refreshed` is `since` where it was never
refreshed. `current` marks the one the token came from: its `sid` claim is that sign-in's `id`. A token issued
before user tokens carried `sid` marks none.

`DELETE /v1/me/sign-ins/{id}` ends that sign-in, the current one included.
`POST /v1/me/sign-ins/end-others` ends every listed sign-in but the one the token's `sid` names. Both answer:

```json
{ "ended": 2, "access_token_lifetime_minutes": 15, "message": "Ended 2 sign-ins: …" }
```

A refresh checks its session, so **no refresh on an ended sign-in succeeds** (`invalid_grant`). **An access
token already issued is not recalled**: it lasts at most its remaining lifetime, never more than
`access_token_lifetime_minutes`.

- **Audited and recorded as the person's own.** A call leaves one audit-log entry (`sign_in.end` or
  `sign_in.end_others`, `targetType` `user`, `principalSubject` the token's `sub`, `meta.seat` `self`,
  `own: true`, the count and the clients) and, with the record wired, one `SessionsRevoked` event (`scope`
  `client`, in the `self` seat) for each client whose sign-ins ended, written in the transaction that ends
  the last of them. `end-others` with nothing else to end leaves its entry with a count of 0.
- **How the sessions are found**: as for `revoke_sessions` (below), so a sign-in made in the last moment may
  not be listed yet.

SDK: `listSignIns(token)`, `endSignIn(token, id)` and `endOtherSignIns(token)`.

### Errors

- `401` – no bearer token, or one this service cannot verify, has expired, or was issued to a connector client.
- `403` – a machine token, or a token naming no active user of this realm.
- `404 not_found` (`DELETE`) – not one of their listed sign-ins: another person's, a connector's, an ended one
  and one that does not exist answer the same. Nothing ends.
- `409 no_current_sign_in` (`end-others`) – the token names no sign-in; refresh it and call again.
- `429 slow_down` – over a ceiling.
- `500 sessions_partially_ended` – a write failed part way; recorded for what ended: call again.

---

## `GET /v1/me/connections` and `DELETE /v1/me/connections/{clientId}` — a person's own assistants' sign-ins

A person sees which of their own assistants are signed in to an application, and ends one, with the token they
already hold from that application's sign-in (maestro ADR-0087 §4, US-0403). It is the person's own act: no
product holds a right to end anyone else's, and the administrator's `revoke_sessions`
([below](#ending-a-persons-sessions)) is unchanged.

- **Authentication**: `Authorization: Bearer <access token>` — the person's own user token, issued by this realm
  for an application (its `aud` is that application's audience, and its `azp` a client of that application),
  never a workload's or an agent's (`cid`, or a principal that is not a human), and never the token a
  connector client was issued (it is good at its resource and nowhere else, so this service refuses it).
- **Which application**: the one the token's `azp` client belongs to. A *connector client* of it is a public
  client of that application that is bound to a resource (`resources`, US-0381) — what an assistant signs in at.
  Nothing else is listed or ended: not another person's sign-in, not a client of another application, not a
  confidential client, not the application's plain web client.

`GET` answers, `Cache-Control: no-store`:

```json
{ "connections": [ { "client_id": "connector-a", "name": "Claude", "since": "2026-12-01T10:00:00.000Z" } ] }
```

One entry for each connector client on which the person holds an active (not ended, not expired) sign-in:
the client's id, its name, and when the earliest of their active sign-ins on it began; oldest first.

`DELETE /v1/me/connections/{clientId}` ends **every active sign-in of the person on that client**; their
sign-ins on other clients are untouched. A refresh checks its session, so **no refresh on it succeeds after**
(`invalid_grant`). The answer:

```json
{ "client_id": "connector-a", "ended": 2, "access_token_lifetime_minutes": 15, "message": "Ended 2 sign-ins: …" }
```

**An access token already issued is not recalled**: it stays good until it expires, at most
`access_token_lifetime_minutes` (`OAUTH_ACCESS_TOKEN_TTL_SEC`, rounded up). `ended` is `0` when they had none
on that client, and then nothing was ended.

- **Audited and recorded as the person's own.** A call leaves one audit-log entry (`connection.end`,
  `DELETE /v1/me/connections/{clientId}`, `targetType` `user`, `principalSubject` the person's `sub`, no
  `principalClientId`; `meta` the acting principal, the person's principal id, the application, the client, the
  count, and `own: true`) and, with the record wired, one `SessionsRevoked` event (`scope` `client`; the person
  as subject and actor, in the `self` seat), written in the transaction that ends the last of the sessions;
  a call that finds none leaves its entry with a count of 0 and no event. A batch that fails after earlier
  ones ended theirs is recorded for what ended, and the call answers `500 sessions_partially_ended`: call again.
- **How the sessions are found**: as for `revoke_sessions` (below), the sessions' index by person and client,
  and the older-sessions path through the refresh tokens, which `GET` reads for every client of the person.

- **Bounded.** Both routes read the older-sessions path, whose cost grows with the realm, so a call is counted
  before it does anything: per IP (`CONNECTIONS_REQUESTS_PER_IP_PER_MINUTE`, 60) and in all
  (`CONNECTIONS_REQUESTS_GLOBAL_PER_MINUTE`, 300) before the token is checked, and per person, `GET` and `DELETE`
  together (`CONNECTIONS_REQUESTS_PER_PERSON_PER_MINUTE`, 20) after it. Over a limit the answer is
  `429 slow_down` with `Retry-After`, and nothing was read, ended or recorded.

SDK: `listConnections(token)` and `endConnection(token, clientId)` of `@themaestro-dev/identity-service-sdk`.

### Errors

- `401` – no bearer token, or one this service cannot verify, has expired, or was issued to a connector client.
- `403` – a workload's or an agent's token; a token that names no client or whose `aud` is not its client's
  application's audience; a token naming no active user of this realm.
- `404` (`DELETE`) – no connector client `{clientId}` in the token's application — the same answer for a
  client of another application, a client that is not a connector client, and one that does not exist.
- `429 slow_down` – over a limit above.
- `500 sessions_partially_ended` (`DELETE`) – see above.

---

## `GET /principals/{prn}/email` — a person's email, for a service granted it

A service that has been granted it reads one **human principal's email** (`prn-h-…`), and nothing else about
the person: the answer is `{ "email": "…" }` and carries no name, status, user id or assignment. work-service
uses it to find a person in Slack (maestro ADR-0073 §1). It is not part of the management plane.

- **Who may call it**: a `client_credentials` token (it carries `cid`) whose `scope` holds exactly
  **`principals:read_email`**, for a client that still holds that scope on its record — a client that has lost it
  is refused with a token minted earlier. `admin`, `admin:users` and every other scope do **not** stand in for
  it. A person's token is refused, whatever it carries.
- **The audience**: the token's `aud` must include this service's principals audience
  (`PRINCIPAL_EMAIL_AUDIENCE`, default `<AUTH_JWT_ISSUER>/principals`), so a token minted for another service
  cannot be replayed here. A caller asks for it with the `resource` parameter of
  [`grant_type=client_credentials`](#grant_typeclient_credentials), naming that value, and the value must be in
  the `resources` registry of the credential's application.
- **The grant** is the scope on the client: a seeded or created credential lists `principals:read_email` in its
  `scopes` (see [tenant-config](../guides/tenant-config.md#granting-a-service-the-right-to-read-a-persons-email)).
  No other client's scopes change.
- Every answer is `Cache-Control: no-store`; errors are `{ "error", "error_description" }`.

```http
GET /principals/prn-h-0123456789ab/email
Authorization: Bearer eyJ…

200  { "email": "ada@example.com" }
```

### Errors

- `401 unauthorized` – no bearer token, or one this service cannot verify.
- `403 forbidden` – a person's token, or a machine token without the scope (or whose client no longer holds it) or without the audience. The answer names no principal.
- `404` – and no other data. `error` says why: `not_human` (an agent's or a workload's principal), `retired`
  (the person was deleted), `no_email` (the user holds no email — and an id this service never minted, one
  that is not a principal id at all, and a suspended (disabled) person, none of which is told apart from it).
- `429 slow_down` – with `Retry-After`. Per client IP and deployment-wide before the token check
  (`PRINCIPAL_EMAIL_REQUESTS_PER_IP_PER_MINUTE`, default 60; `PRINCIPAL_EMAIL_REQUESTS_GLOBAL_PER_MINUTE`,
  default 600), and per client after it (`PRINCIPAL_EMAIL_REQUESTS_PER_CLIENT_PER_MINUTE`, default 30).
- `500 server_error` – the audit entry could not be written. An email is answered only once the read is recorded.

### Audit

Every answered read (`200` and `404`) is one entry in the audit log before it is answered: `action`
`principal.readEmail`, `principalClientId` the asking client, `meta.askedBy` the asking client's principal id,
`targetType` `principal` and `targetId` the principal asked about, `status`, and for a `404` `meta.reason` — the true one, so a suspended person is recorded `suspended` though answered `no_email`.
The email is never in it. A refused call (`401`, `403`, `429`) writes no entry. The id is put in the entry only
when it has the shape of a principal id, so what a caller typed never reaches the log.

---

## `/v1/approvals` — approval requests

A machine credential asks a named person to authorise acts; the person approves or refuses with their own token
(maestro ADR-0063). The token is one this service issued, of any
audience (verified against its own keys); a `cid` claim makes it a machine's, otherwise it is a person's. Every
answer is `Cache-Control: no-store`; errors are `{ "error", "error_description" }`. The rules, the `params_sha256`
recipe and the record are in the [README](../../README.md#approval-requests).

### `POST /v1/approvals`

- **Who**: a machine token — a registered agent's or workload's `client_credentials` credential.
- **Body** (`Content-Type: application/json`): `approver` (the person's principal id, `prn-h-…`, an active person of the realm), `acts` (1 to 50), and optionally `expires_in` (whole seconds; default 900, at most 86 400).
- **An act**: `audience` (an application's `audience` or one of its `resources`), `action` (a lower-case token), `subject` (a non-empty JSON object, at most 4 KiB as canonical JSON), `params` (JSON, not `null`, at most 64 KiB), `description` (one line, at most 500 characters). Together the acts are at most 256 KiB; `subject` and `params` nest at most 12 levels.
- **`201`**: `{ "id": "apr-…", "state": "pending", "created_at": …, "expires_at": … }`.

```http
POST /v1/approvals
Authorization: Bearer eyJ…
Content-Type: application/json

{ "approver": "prn-h-…", "expires_in": 900, "acts": [ { "audience": "demo-specs", "action": "decide",
  "subject": { "artifact": "art-demo1", "ordinal": 2, "digest": "sha256:abc123" },
  "params": { "outcome": "accept", "reason": "meets the criteria" },
  "description": "Accept version 2 of the demo decision at its Adoption gate" } ] }
```

Errors: `400` any act short of a field, no acts or more than 50, an unknown `audience`, an `approver` who is not an active person, an `expires_in` that is not whole seconds from 1 to 86 400, a body that is not JSON (nothing is kept; the description names every fault); `401` no bearer token or one this service cannot verify; `403` a person's token, a credential that is no machine principal (a user-login credential, or one deleted since the token was issued), or no human configured as answerable for the deployment's automation (`MAESTRO_ACCOUNTABLE`).

### `GET /v1/approvals?state=pending`

- **Who**: a person's own token. Answers `{ "approvals": [ … ] }` — the pending requests that name them as approver, newest first (at most 100), each whole as below, and no one else's. A pending request past its expiry is expired now, recorded once, and left out.
- Errors: `400` a `state` other than `pending`; `401`; `403` a machine token, or a token naming no active user.

### `GET /v1/approvals/{id}`

- **Who**: the requester (its machine token) or the approver (their own token). Answers the whole request:

```json
{
  "id": "apr-…", "state": "pending | approved | refused | expired",
  "created_at": "…", "expires_at": "…",
  "requester": { "principal": "prn-a-…", "client_id": "…", "client_name": "…" },
  "approver": { "principal": "prn-h-…", "user_id": "…" },
  "acts": [ { "audience": "…", "action": "…", "subject": { }, "params": { }, "params_sha256": "…", "description": "…" } ],
  "answered": { "by": "prn-h-…", "at": "…" }
}
```

  `answered` is `null` while pending and once expired. A pending request past its expiry is `expired` in the answer, recorded once.
- Errors: `401`; `403` a token that names no one who may use this (a deleted credential, a disabled user); `404` anyone else, a request that is none, and an id that is not one of ours.

### `POST /v1/approvals/{id}/approve` and `POST /v1/approvals/{id}/refuse`

- **Who**: the approver, with their own token issued to the console's client — its `azp` claim is one of `APPROVAL_ANSWER_CLIENTS`. No body. Answers the whole request as above, `approved` or `refused`, with `answered.by` and `answered.at`. A request is answered once.
- Errors: `401`; `403` (each with an `error_description` saying why, checked before the request is read, so nothing is written and the request stays `pending`): no console client configured (names `APPROVAL_ANSWER_CLIENTS`), a machine token of any client (an agent or a service never answers), a person's token issued to any other client or naming none (a request is answered only from the console), anyone else than the approver, and a token naming no active user; `404` no such request; `409` the request is no longer pending: answered already, or expired (an answer at or after `expires_at` is too late). Nothing changes on a refusal.

---

## `GET /health`

Simple status endpoint returning `{ "status": "ok" }`. Useful for orchestrators and monitoring.

---

## `GET /.well-known/jwks.json`

Returns the JSON Web Key Set (JWKS) for verifying RS256 tokens issued by the service.

### Response

```json
{
  "keys": [
    {
      "kid": "7a2c4a4f-...",
      "kty": "RSA",
      "alg": "RS256",
      "use": "sig",
      "n": "...",
      "e": "AQAB"
    }
  ]
}
```

---

## `GET /.well-known/oauth-authorization-server`

The RFC 8414 authorization server metadata. **Always served**, whether or not this service's own MCP transport
is on (`MCP_HTTP_ENABLED`): a remote MCP client of *another* resource server finds this issuer through it
(RFC 9728's `authorization_servers`) and reads it before the OpenID document.

It is written for a public client that signs a person in with PKCE: `issuer`, `authorization_endpoint`,
`token_endpoint`, `revocation_endpoint`, `jwks_uri`, `response_types_supported: ["code"]`,
`code_challenge_methods_supported: ["S256"]`, `token_endpoint_auth_methods_supported` holding `none` (beside
`client_secret_post` and `client_secret_basic`), `revocation_endpoint_auth_methods_supported: ["none"]` (`/oauth2/revoke`
takes the refresh token and no client authentication), and `resource_indicators_supported: true`. It holds **no
`registration_endpoint`** (there is no dynamic client registration; a client is registered beforehand in the
seed) and **no `client_id_metadata_document_supported`** (the service fetches no address it is handed).
`scopes_supported` (the admin scopes) is listed only where the MCP transport is on.

Every address in it is at the issuer, except that `authorization_endpoint` is on the public base of the
interactive pages where one is set (`PUBLIC_PAGES_BASE_URL`, [deployment
configuration](../guides/tenant-config.md#the-sign-in-page-on-a-domain-of-its-own)).

`GET /.well-known/openid-configuration` carries the same endpoints and is likewise always served.

---

<a id="admin-v1-management-plane"></a>

## `/admin/v1/*` — management plane (ADR-0007)

The authenticated, audited surface for day-2 operations: applications, credentials (OAuth clients), users,
signing keys, and statistics. Mounted at `/admin/v1` (override with `ADMIN_API_BASE_PATH`; disable the whole surface with
`ADMIN_API_ENABLED=false`). The HTTP API and the [MCP server](../design/architecture.md#management-plane-adr-0007) sit on the same service layer, auth, and audit path.

### Authentication & scopes

- Every request must carry `Authorization: Bearer <token>`, an access token minted by this service
  (verified against its own JWKS). The plane accepts **two principal kinds** (ADR-0010):
  - a **machine principal** — a **`client_credentials`** token (`cid`) for a client whose token carries an
    admin scope (agents/MCP + break-glass); or
  - an **operator principal** — a **user identity token** (`sub`, no `cid`) whose `roles` claim contains a
    configured operator role (`ADMIN_OPERATOR_ROLES`, default `platform_admin`), mapped to the `admin`
    superscope. Under [ADR-0019](../design/decisions/0019-application-assignments-and-app-roles.md) that
    claim is app-scoped: `platform_admin` is a role in the catalogue of the **application** whose console the
    operator signs in to (in a tenant, `maestro`), and the operator holds an assignment to it granting that role
    (folding ADR-0010). This is how each action taken on the maestro console's Identity pages is attributed to a
    **human** (the audit `principalSubject` is the operator's `sub`).
    Where **`ADMIN_OPERATOR_CLIENTS`** names client ids (comma-separated), the token's `azp` must also be one of
    them: an operator role in a token issued to any other client, or in one naming none, is `403 forbidden`
    with an `error_description` naming the setting. The refusal is one audit-log entry (`action`
    `operator.refused`, `status` 403, the person as `principalSubject`, the client in `meta.client`). The MCP
    transports apply the same rule; the stdio server, whose token is read at start, does not start. **Set it**
    ([deployment configuration](../guides/tenant-config.md#naming-the-clients-an-operator-signs-in-with)):
    unset, operator tokens are accepted from any client, and the start-up log says so once. Machine
    principals are not affected.
- The superscope **`admin`** (configurable via `ADMIN_API_SCOPE`) satisfies any admin route. For
  least-privilege agents, granular per-area scopes also satisfy their own routes:
  `admin:clients`, `admin:users`, `admin:keys`, `admin:stats`. (Operator principals are
  granted the superscope.)
- Missing/invalid/expired token → `401 unauthorized`; a valid token that is neither an admin-scoped
  machine token nor an operator-role user token, an operator-role token of a client not named in
  `ADMIN_OPERATOR_CLIENTS`, or one lacking the required scope → `403 forbidden`.
- Every **mutation** is written to the append-only `audit_logs` collection (principal, action, method,
  path, target, status).
- The whole plane is **rate-limited** — per client IP (`ADMIN_API_REQUESTS_PER_MINUTE`, default 300) and
  deployment-wide (`ADMIN_API_REQUESTS_GLOBAL_PER_MINUTE`, default 3000). Over budget →
  `429 slow_down` with a `Retry-After` header. The guard runs **before** the token check, so an
  unauthenticated flood cannot spend unbounded RS256 verifications; it bounds cost, and the scope rules
  above remain what decide permission. The same budget applies to the MCP HTTP endpoint.

### Endpoints

| Method & path | Scope | Purpose |
|---|---|---|
| `GET /applications` | `admin:clients` | List applications (each with its `name`, default `audience`, and role catalogue — ADR-0020). |
| `GET /applications/{id}` | `admin:clients` | Read one application. |
| `POST /applications` | `admin:clients` | Create an application (ADR-0020): body `{ id?, name, audience?, roles?, resources?, accountSubject?, language? }` — `roles: AppRole[]` is the app's **role catalogue** (`AppRole = { key, name?, description? }`, ADR-0019); `audience` is the default token `aud`; `resources: string[]` is the **protected-resource registry** (ADR-0009 Phase 2). |
| `DELETE /applications/{id}` | `admin:clients` | Delete an application. |
| `GET /applications/{id}/roles` | `admin:clients` | Read the application's role catalogue (`AppRole[]`, ADR-0019). |
| `PUT /applications/{id}/roles` | `admin:clients` | Replace the application's role catalogue (`{ roles: AppRole[] }`, ADR-0019). A role a member holds cannot be dropped: `409 role_held` ([what the plane refuses](#what-the-plane-refuses)). |
| `GET /applications/{id}/resources` | `admin:clients` | Read the application's protected-resource registry (`string[]`, ADR-0009 Phase 2). |
| `PUT /applications/{id}/resources` | `admin:clients` | Replace it (`{ resources: string[] }`). Each entry must be an absolute, fragment-free URI — a `resource` indicator is exact-string-matched, so anything else could never match what a client sends and is refused `400 invalid_input`. |
| `PUT /applications/{id}/account-subject` | `admin:clients` | Set whether its tokens carry the person's account id as [the subject](#the-subject): `{ accountSubject: true \| false }`; `GET /applications/{id}` shows it. Changing it changes what a Google sign-in is called from the next token on. **Before turning it on, read [the warning](#the-subject)**: whoever registered a person's address first shares their subject. Turning it off is `409 offers_both_ways` while a client of the application is in `GOOGLE_AND_PASSWORD_CLIENTS`, as is registering such a client under an application without it. |
| `PUT /applications/{id}/language` | `admin:clients` | Set the [language](#language) of its sign-in page: `{ language: "en" \| "nl" \| null }`; `null` removes it. |
| `GET /applications/{id}/signup-policy` | `admin:clients`, **operator only** | The [sign-up policy](#sign-up-by-policy) with what it has counted. |
| `PUT /applications/{id}/signup-policy` | `admin:clients`, **operator only** | Replace it (`{ policy }`). |
| `GET /applications/{id}/members` | `admin:clients` | List the users assigned to this application and their app-scoped roles (ADR-0019). |
| `GET /applications/{id}/credentials` | `admin:clients` | List the OAuth-client **credentials** under this application (ADR-0020). |
| `GET /applications/{id}/look` | `admin:clients` | Read the application's look on the sign-in pages: [an application's look](#an-applications-look). |
| `PUT /applications/{id}/look` | `admin:clients`, **operator only** | Save or remove it (`{ look }`). |
| `POST /applications/{id}/look/preview` | `admin:clients`, **operator only** | The sign-in page with an unsaved look, as HTML. |
| `GET /clients` | `admin:clients` | List OAuth-client **credentials**; filter with `?applicationId=` (ADR-0020). Clients no longer carry a role catalogue. |
| `POST /clients` | `admin:clients` | Register a **credential** under an application (ADR-0020): body **requires `applicationId`**; `audience` is an optional **override** of the application's default; **no `roles`** (the catalogue lives on the application). **The client secret is returned once** — only its hash is persisted. |
| `POST /clients/{id}/rotate-secret` | `admin:clients` | Rotate a credential's secret (returns the new secret once). |
| `GET /users` | `admin:users` | List users (local + federated), including each user's linked `identities[]`; never returns `passwordHash`. Users no longer carry a `roles` field (ADR-0019). |
| `POST /users` | `admin:users` | Create a local user — body `{ email, password }` (**no** `roles`; entitlement is granted separately via an assignment — ADR-0019). |
| `POST /users/reset-password` | `admin:users` | Reset a local user's password (`{ email, password }`). |
| `POST /users/password-link` | `admin:users` | A set-password link for an existing user: `{ email \| userId, hours?, applicationId? }`; the URL is returned once. With `applicationId`, the page takes that application's [look](#an-applications-look) (`404 application_not_found` if there is none). |
| `POST /users/status` | `admin:users` | Set user status (`active` \| `disabled`) — enforced on **all** login paths, Google included (RQ-0011). Disabling oneself is `409 own_user`, the last operator `409 last_operator` ([what the plane refuses](#what-the-plane-refuses)). |
| `POST /users/delete` | `admin:users` | Delete a user and their assignments (`{ email }`). Deleting oneself is `409 own_user`, the last operator `409 last_operator` ([what the plane refuses](#what-the-plane-refuses)). |
| `POST /users/sessions/revoke` | `admin:users` | End a person's sign-ins: `{ email, clientId? }` — every session of the person on that client, or on all of theirs when `clientId` is omitted. The MCP tool `revoke_sessions` is the same act. See [Ending a person's sessions](#ending-a-persons-sessions). |
| `POST /users/unlock` | `admin:users` | Clear brute-force lockout counters. |
| `POST /users/name-google-email` | `admin:users` | Name a Google address on an account (`{ email, googleEmail }`), one at a time: [the subject](#the-subject). Refused `409` with the reason when it is an account's own address (`email_taken`), linked to a person (`identity_linked`), named on another account (`google_email_named`), or the account already has another named (`google_email_already_named`). Audited `user.googleEmail.name` with who did it. **Whoever holds that Google address signs in as this person.** |
| `POST /users/take-back-google-email` | `admin:users` | Take a named address back before it is used (`{ email }`); `404 google_email_not_named` if none. Audited `user.googleEmail.takeBack`. An identity that already joined is unlinked with `/users/unlink-identity`, not this. |
| `POST /users/link-identity` | `admin:users` | Link a federated identity onto a user (`{ email, provider:"google", subject, identityEmail?, emailVerified? }`); `409 identity_linked` if already owned (RQ-0011). |
| `POST /users/unlink-identity` | `admin:users` | Remove a linked federated identity (`{ email, provider:"google", subject }`) (RQ-0011). |
| `POST /assignments` | `admin:users` | Assign a user to an application (ADR-0019 / ADR-0020): `{ email, applicationId, roles? }` — creates the `active` assignment (unique per `{user, application}`); `roles` must be a subset of the application's catalogue. |
| `POST /assignments/update` | `admin:users` | Update an existing assignment: `{ email, applicationId, roles?, status? }` (`status`: `active` \| `suspended`). |
| `POST /assignments/revoke` | `admin:users` | Revoke a user's assignment to an application: `{ email, applicationId }` — denies further token issuance for that app. |
| `GET /assignments?email=` | `admin:users` | List a user's assignments (the applications they may reach and their per-app roles). |
| `POST /invites` | `admin:users` | Mint a registration invite (RQ-0013): `{ applicationId, roles?, email?, maxUses?, expiresInHours?, note? }`. **`applicationId` is required** — redeeming creates an assignment to it (ADR-0019 / ADR-0020); `roles` must be a subset of that application's catalogue. **The code is returned once** — only its digest is persisted. Defaults: single-use, 7-day expiry. |
| `GET /invites` | `admin:users` | List invites (each includes its target `applicationId`) with derived `status` (`pending` \| `redeemed` \| `expired` \| `revoked`) and `usedCount`; never the code. |
| `POST /invites/{id}/revoke` | `admin:users` | Revoke an invite so no further redemptions succeed. |
| `POST /keys/rotate` | `admin:keys` | Mint a new active signing key; demote the previous to `inactive`. |
| `GET /keys` | `admin:keys` | Inspect `key_store` status. |
| `GET /stats` | `admin:stats` | Aggregate counts for the dashboards (see below). |
| `GET /audit` | `admin:stats` | Query the audit log. |

#### What the plane refuses

Three acts are refused whoever asks, a machine client with the `admin` scope included, so that a realm is not
left with a member holding a role that does not exist, or with nobody to operate it (maestro ADR-0088 §2). A
refusal is `409` with `error` and an `error_description` written for a person, and **nothing changes**. The MCP
tools refuse alike, with the same sentence as `Error: …` in a result marked `isError` (`set_application_roles`,
`set_user_status`; deleting a user is HTTP only).

| `error` | When | `error_description` |
|---|---|---|
| `role_held` | `PUT /applications/{id}/roles` would drop a role that a member of the application holds, a suspended assignment's roles included. Every other change to a catalogue is saved. | `The catalogue was not saved: role "lead" is held by a@example.test, b@example.test (suspended). Take the role from each of them before removing it.` — each dropped role that is held, with all who hold it |
| `own_user` | An operator disables (`POST /users/status`) or deletes (`POST /users/delete`) their own user. | `You cannot disable your own user. Another operator has to do it.` (or `delete`) |
| `last_operator` | Anyone disables or deletes the only person left who can operate the realm. | `a@example.test is the last person who can operate the realm: nobody else holds an operator role (platform_admin) with an account that is not disabled and a way to sign in. Give another person the role first.` |

**Who can operate the realm** is read as the plane reads an operator's token ([above](#authentication--scopes)).
A person counts when all of these hold:

- their account is not `disabled` (a lockout for failed sign-ins ends by itself and is not counted against them);
- they have an **active** assignment with a role in `ADMIN_OPERATOR_ROLES`, on the application of a client
  whose token can carry an operator: one named in `ADMIN_OPERATOR_CLIENTS` (any client when none is named)
  that has the `password` or `authorization_code` grant and is **not resource-bound**, since the plane refuses
  a resource-bound client's token;
- they can sign in to such a client: a password for the `password` grant or the service's own sign-in form, a
  linked Google identity where that client's sign-in goes to Google.

Of two acts made at the same moment, such as two operators disabling each other, one is carried out and the
other is refused: every disable and every deletion reads and advances one counter in its own transaction. A
deletion is one transaction, so a refused one has removed nothing. The exception is a person with more than 80
assignments and roles together, more than one transaction holds: the surplus is revoked ahead of it, behind
the same check, so only an operator lost while that runs could leave such a deletion half done.

What these refusals do **not** cover:

- taking the operator role or the assignment away (`/assignments/update`, `/assignments/revoke`);
- unlinking the Google identity the last operator signs in with (`/users/unlink-identity`);
- removing or changing the operator's client, or changing `ADMIN_OPERATOR_CLIENTS`;
- the operator CLIs that write the table directly (the seed, `manage-users`);
- the **stdio** MCP server judges by its own environment, not the service's: started without the service's
  `ADMIN_OPERATOR_CLIENTS`, `ADMIN_OPERATOR_ROLES`, `GOOGLE_*` or `AUTH_LOCAL_IDP_ENABLED`, it can decide
  differently. Give it the same;
- a role granted in the very moment it is dropped from its catalogue can slip through; saving the catalogue
  with it again puts that right.

#### Ending a person's sessions

`POST /users/sessions/revoke` (and the MCP tool `revoke_sessions`, with the same `admin:users` authority as
`set_user_status`) ends every sign-in of one person on one client, or on all of theirs. It is how an
administrator ends a sign-in whose refresh token they do not hold — a connector's, say — which
`/oauth2/revoke` cannot do: that needs the session's own refresh token.

```json
{ "email": "person@example.test", "clientId": "connector-a" }
```

- `email` names the person. `clientId` is optional: **omitted (or `null`), every session of the person on every
  client ends**. An empty or blank `clientId` is refused `400 invalid_input`, never read as "every client". An unknown person is `404 user_not_found`, an unknown client `404 client_not_found`.
- Each session found `active` and unexpired is set to `revoked`. A refresh checks its session, so **no
  refresh token of those sign-ins works again** (`invalid_grant`), whatever resource it names; the person's
  sessions on the other clients, and other people's, are untouched.
- The answer: `{ email, clientId (or null), ended, accessTokenLifetimeMinutes, message }`. **Access tokens
  already issued are not recalled**: each stays good until it expires, at most
  `accessTokenLifetimeMinutes` (the deployment's `OAUTH_ACCESS_TOKEN_TTL_SEC`, rounded up to minutes), which
  the `message` says. `ended` is `0` when the call found none, and then nothing was ended.
- **Audited and recorded.** A call that ends sessions leaves one audit-log entry (`session.revoke`,
  `targetType` `user`; `principalClientId` / `principalSubject` the caller; `meta` the acting principal,
  the person's principal id, the client (or `all`) and the count) and one `SessionsRevoked` event through the
  outbox (the person as subject; `scope` `client` or `all`, `client`, `sessions` — tokens and a count, never a
  session id or an email), written in the transaction that ends the last of the sessions. A call that finds
  none leaves its audit entry with a count of 0 and no event. The MCP door does not write its generic
  `mcp:revoke_sessions` entry on top of it.
- **How the sessions are found.** An OAuth session carries the client it was made on and sits on `gsi1`
  under its person and client: one query, as many items as the person has sessions (never a scan). A
  federated person is found by each of their subjects. Sessions made before sessions carried their client
  are found through the refresh tokens issued inside the refresh lifetime (a query of the refresh-token
  partition of `gsi2`, filtered by person and client): they all expire within `OAUTH_REFRESH_TOKEN_TTL_SEC`
  of the release that added the client, after which that second path finds nothing the index does not.
  An index is read eventually consistently: a sign-in made in the last moment may not be found by a call
  made in that moment; call again.
- **Cost of the older-sessions path.** It is a Query of the refresh-token partition of `gsi2` for the whole
  refresh lifetime (30 days by default): every refresh token the deployment issued in that window is read, not
  only the person's, on **every** call, and the person and client are filtered afterwards. The index path costs
  the person's own sessions. The older-sessions path can be removed 30 days (the refresh lifetime) after the
  release that began recording the client on a session is deployed.
- **Batches and a call cut short.** Sessions are ended in transactions of at most 50; the audit entry and the
  event are in the last. If a later batch fails after earlier ones ended their sessions, the call records the
  entry (`meta.cutShort: true`, `meta.of` the number it found) and the event for the sessions ended so far,
  then answers `500 sessions_partially_ended` saying how many of how many ended; calling again ends the rest,
  with entries of its own. If the first batch fails nothing was ended and nothing is recorded.
- A sign-in not yet completed (an authorization code issued and not exchanged) has no session and is not
  reached; it makes a new one when it is exchanged.

`GET /stats` returns rollups for an overview of the realm:

```json
{
  "applications": { "total": 4 },
  "clients":      { "total": 9 },
  "users":        { "total": 120, "locked": 1, "disabled": 2 },
  "assignments":  { "active": 143 },
  "tokens":      { "accessLastHour": 87, "accessLastDay": 1432, "activeRefresh": 64 },
  "keys":        { "active": 1 },
  "at": "2026-06-23T02:30:00.000Z"
}
```
