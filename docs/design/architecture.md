---
title: Architecture
summary: How identity-service is built — an API-only service run once per tenant and its headless SDK; the token-issuance flow; the deployment/application model; and the authenticated management plane.
status: current
last_updated: 2026-12-30
owners: [architect]
related:
  - docs/reference/api.md
  - docs/overview.md
  - docs/design/decisions/0018-collapse-tenant-into-deployment.md
  - docs/design/decisions/0019-application-assignments-and-app-roles.md
  - docs/design/decisions/0022-maestro-principal-ids-and-lifecycle-events.md
  - docs/design/decisions/0020-application-aggregate.md
  - docs/design/decisions/0007-management-api-mcp-and-standalone-identity-service.md
  - docs/design/decisions/0026-api-only-no-console-no-ui-package.md
---

# Architecture

The **identity-service** platform separates authentication responsibilities into a configurable service and lightweight clients so that multiple products can authenticate users and devices in a consistent way. A deployment is one realm with a single shared user pool; users are deployment-scoped and shared across every application (instance-wide SSO — [ADR-0018](decisions/0018-collapse-tenant-into-deployment.md)). The first-class per-consumer object is the **Application** (a product): it owns a `name`, a default `audience`, and a **role catalogue**, and it is the thing users are assigned to. OAuth clients are **credentials** *under* an application (a web-login credential, a machine/runtime credential, …), each carrying its own `applicationId` ([ADR-0020](decisions/0020-application-aggregate.md)). Layered on the shared pool, a user must hold an active **assignment** to an application to be issued a token for it, and the token's `roles` come from that assignment ([ADR-0019](decisions/0019-application-assignments-and-app-roles.md)).

identity-service is **API-only** and **run once per tenant** ([ADR-0026](decisions/0026-api-only-no-console-no-ui-package.md),
maestro's [ADR-0088](https://maestro.fps4.nl/artifacts/art-rbf9w14sg6)): each tenant runs its own instance, the
tenant's realm, and one instance never serves several tenants. It has no console; the only pages a person sees are
the two the protocol needs, sign-in and set-password. The realm's **operator** works in the tenant's maestro
console (the **Identity** pages), and a **product registers** by a change to the tenant's seed (its application and
clients), which the tenant's deploy applies.

## Components

- **Service (`service/`)** – Node.js + Express API hosting OAuth 2.0, legacy session endpoints, and the authenticated `/admin/v1` management plane. It authenticates OAuth clients, persists users, sessions, and token metadata in one DynamoDB table ([ADR-0023](decisions/0023-the-store-is-dynamodb.md)), manages RSA signing keys, issues JWT access tokens for downstream services, and records every management mutation to an append-only audit log.
- **MCP server (`service/src/mcp/`)** – A stdio JSON-RPC server (`npm run mcp`) exposing the management operations as agent tools. A thin protocol adapter over the **same** service layer and the **same** admin-auth + audit path as the HTTP admin API — one authorization model, one audit trail, two transports (ADR-0007).
- **SDK (`sdk/`)** – Headless TypeScript client wrapping the HTTP surface: the OAuth client-credentials helper, the Google login helpers, and the local register/login helpers. No UI; safe server-side.
- **Docs (`docs/`)** – Architecture, API, and configuration references to help consumers integrate quickly.

## High-Level Flow

1. A product backend requests an access token via `POST /oauth2/token` (client credentials). Legacy clients may still call `POST /v1/sessions`.
2. The service authenticates the client and checks its grant and scope registration, then records token/session metadata.
3. JWT access tokens are signed with the active RSA key and embed client (`cid`), optional session (`sid`), and scope claims.
4. Consumers attach the token to downstream API requests. Additional visitor context can be attached later via `PATCH /v1/sessions/{sessionId}`.

```mermaid
flowchart LR
    client["Client / SDK"]
    subgraph svc["identity-service"]
        oauth["OAuth Server"]
        session["Session Core"]
        keys["Key Manager"]
    end
    db[("DynamoDB — one table<br/>application · oauth_client · user · assignment · session<br/>oauth_token · oauth_authorization · key_store · audit_log<br/>principal · outbox · counter · unique")]
    admin["Operator / Agent"]
    subgraph mgmt["Management plane (ADR-0007)"]
        api["/admin/v1 (HTTP)"]
        mcp["MCP server"]
    end
    console["Tenant's maestro console<br/>(Identity pages)"]

    client -->|"POST /oauth2/token"| svc
    svc -->|"Bearer token"| client
    svc --> db
    admin -->|"admin-scoped token"| api
    admin -->|"MCP tools"| mcp
    admin -->|"signs in"| console
    console -->|"operator's own token"| api
    mgmt --> svc
```

## Deployment & Application Model

- A **deployment** (`ds1`, …) is one realm: a single DynamoDB table, one active signing key, one issuer origin, one Google app (or a second, for the clients that need their own: [ADR-0025](decisions/0025-google-can-federate-one-client-at-a-time.md)), and one shared user pool. Users are deployment-scoped, unique by `email`, and can authenticate against any application in the instance (instance-wide SSO). See [ADR-0018](decisions/0018-collapse-tenant-into-deployment.md).
- An **Application** (`application` items) is the first-class per-consumer object — the product ([ADR-0020](decisions/0020-application-aggregate.md)). It owns a `name`, a **default `audience`** (the token `aud` for tokens minted through it), a **role catalogue**, a **protected-resource registry**, and the users **assigned** to it.
- **OAuth clients are credentials under an application** (`applicationId`, required): a user-login (web) credential (`password`/`authorization_code`), a machine/runtime credential (`client_credentials`), a CI credential, etc. A credential carries its own grant types, redirect URIs, scopes, and `isConfidential`; the **role catalogue and default audience live on the application**, not the credential. A credential MAY carry an `audience` **override** (e.g. a product runtime reporting to `maestro-workspace`). Scope policy is per-credential; token rate limits and budgets are deployment-wide (`CONFIG.oauth.limits`) and evaluated on every token issuance.
- The **role catalogue** — `roles: [{ key, name?, description? }]` — is the set of app-scoped roles that exist for the application. Catalogues are seed-bootstrapped (GitOps baseline) **and** runtime-editable through the management plane; the live DB is authoritative ([ADR-0019](decisions/0019-application-assignments-and-app-roles.md)).
- The **protected-resource registry** — `resources: [<absolute URI>]` — is the set of RFC 8707 `resource` indicators the application's credentials may bind a token's `aud` to, e.g. the product's own MCP endpoint ([ADR-0009](decisions/0009-remote-authenticated-mcp-service.md) §5). Scoping it to the application is what lets a product other than identity-service sit behind this authorization server while keeping one product's credential from minting a token another product's resource server would accept. Seed-bootstrapped and runtime-editable, same as the catalogue.
- Session metadata remains available for use cases that rely on `/v1/sessions`, and session IDs continue to flow through access tokens as `sid` when present. A **user** token's `sid` is a handle derived from its sign-in's session, not the session's key: its person lists and ends sign-ins by it (`/v1/me/sign-ins`).
- Allowed browser origins are the deployment's `CORS_ORIGINS` setting — a static, deployment-wide list, not per-consumer documents.

### Entitlement & assignments (ADR-0019 / ADR-0020)

- Layered on the shared user pool, a **user↔application assignment** governs entitlement: an `assignments` document (one per `{userId, applicationId}` pair) records the app-scoped `roles` granted to that user and a `status` (`active` | `suspended`). This does **not** reintroduce Tenant — the realm and user pool stay single and shared.
- **Issuance is gated, globally.** For every user grant (`password`, `authorization_code`, and `refresh_token`), after the user authenticates the issuance gate resolves the **credential → its application**, then requires an `active` assignment for `(user, application)`; otherwise the request fails `access_denied` ("user is not assigned to this application"). A user assigned to an application may log in through **any** of its user-login credentials. Refresh re-reads the assignment, so revoking or suspending it kills further tokens — the same guarantee `assertUserActive` gives for disabled users. Client-credentials (machine) tokens are **unaffected** — they have no user, so assignments do not apply.
- The token's **`aud`** is `credential.audience ?? application.audience` — inherited from the application, with the per-credential override taking precedence. Its **`roles` claim is app-scoped**, sourced from `assignment.roles` (a subset of the application's catalogue), not from a deployment-wide `user.roles` — that field is **removed** (ADR-0019 reworks ADR-0010's global operator role: `platform_admin` is now a role in the catalogue of the **application** whose console the operator signs in to — in a tenant, `maestro` — held via an assignment, and `ADMIN_OPERATOR_ROLES` still maps it to admin authority).
- Assignments are created by operators on the management plane, or by **invites** — an invite now pins a target `applicationId` + `roles`, so redeeming it provisions the user **and** the assignment in one step (ADR-0019 reworks ADR-0013).
- Or by the application's **sign-up policy** (maestro ADR-0101): the first Google sign-in at the policy's client makes the account, the assignment and the place in one transaction, or nothing (`services/signup.ts`). Every sign-up of an application advances one counter on the condition it has not moved, so two people cannot take one last place. An application may vouch for an invited person with a one-time [pass](../reference/api.md#a-pass-for-an-invited-person).

## Deployment

- The service runs as a stateless container driven entirely by environment variables (`service/.env.example` documents all knobs).
- One DynamoDB table is the only persistent dependency ([ADR-0023](decisions/0023-the-store-is-dynamodb.md), maestro ADR-0018): every item keyed `pk`/`sk` under `realm#<kind>` (the realm's own) or `ws#<workspace>#<kind>` (maestro's record), two general indexes, a sparse `pending` index for the relay, TTL on `expires_at`. Every act is one `TransactWriteItems`; uniqueness is a conditional put or a `unique` item in the same transaction. The Terraform module makes the table and grants each function's role; no database credential exists. `docker/compose.yaml` with the dev/prod overlays runs DynamoDB Local, makes the table from the schema in code, and the service, for local development.
- RSA signing keys are stored as `key_store` items. Key rotation utilities mint new keys, demote the previous key to `inactive` in one transaction, and expose the public JWKS at `/.well-known/jwks.json` for verifiers.
- A scheduled backup Lambda pages the whole table to S3 as gzipped canonical JSON lines (optionally encrypted); point-in-time recovery on the table is the second line; seed-as-code (ADR-0006) remains the from-git definition floor. See the [deployment guide](../guides/deployment.md).

## OAuth 2.0 Architecture Highlights

- **Token Endpoint** (`/oauth2/token`) supports the client-credentials grant (machine tokens) and, for user login, the authorization-code (Google SSO via OIDC + PKCE — RQ-0001), refresh-token, and password (local email/password IdP — RQ-0002) grants. The browser legs are `/oauth2/authorize` and `/oauth2/callback`; `/oauth2/revoke` revokes a refresh token and its session; `/v1/register` is local self-service registration. All user grants issue the same `email`+`sub` token, with the person's maestro principal id as `prn` (ADR-0022). Additional grants plug into the OAuth server module. A client may offer Google and a password on one sign-in page (`GOOGLE_AND_PASSWORD_CLIENTS`); an application may ask for the account id as `sub`, whichever way, and say its pages' language (maestro ADR-0101 §7–§8). The two pages a person sees — sign in and set a password — are rendered by one shell (`look/page.ts`) in the application's [look](../reference/api.md#an-applications-look), else the realm's, inside a frame no look can change; every look passes one validator (`look/rules.ts`, `look/logo.ts`) on write, preview, start-up and render (maestro ADR-0088 §3).
- **Key Management** – Active keys are generated automatically; optional AES-256-GCM encryption at rest is available when `OAUTH_KEY_PASSPHRASE` is configured.
- **Data Collections**
  - `applications` – The first-class product objects (ADR-0020): `name`, the default `audience`, the **role catalogue** (`roles: [{ key, name?, description? }]` — ADR-0019), and the **protected-resource registry** (`resources: [<absolute URI>]` — ADR-0009 §5). Users are assigned to an application; its credentials authenticate *as* it.
  - `oauth_clients` – **Credentials** under an application (ADR-0020): each carries `applicationId`, client secret hash, grant types, redirect URIs, scopes, `isConfidential`, and an optional `audience` **override**. The role catalogue and default audience live on the application, not here.
  - `oauth_tokens` – Issued access and refresh token metadata (refresh tokens stored hashed) with rate-limit friendly indexes.
  - `oauth_authorizations` – Short-lived, TTL-swept user-login records (PKCE challenge + state + nonce, then the single-use code and captured identity) for the Google SSO flow.
  - `users` – Local-credential + federated users (RQ-0002): globally-unique email, scrypt password hash, stable subject id, status, and brute-force lockout counters. Users **no longer** carry a `roles` field — roles are app-scoped via assignments (ADR-0019).
  - `assignments` – User↔application entitlements (ADR-0019 / ADR-0020): one record per `{userId, applicationId}` with the app-scoped `roles` granted and a `status` (`active` | `suspended`). Gates token issuance for user grants and sources the token's `roles` claim.
  - `key_store` – RSA key material with status flags for rotation and JWKS publishing.
  - `audit_logs` – Append-only record of every management-plane mutation (who/what/when) — the per-actor accountability the admin plane provides (ADR-0007).
  - `principals` – maestro's **principal registry** (ADR-0022): one row per user (`human`), per machine credential (`agent` / `workload`) and per pipeline that applies the seed (`workload`, bound to its name), keyed by the maestro principal id (`prn-h-…` / `prn-a-…` / `prn-w-…`) that every token carries as `prn`. Retired on deletion, never removed. `users.principalId` / `oauth_clients.principalId` bind to it.
  - `outbox` + `counters` – the transactional **outbox** of maestro **spine** envelopes the registry emits (`PrincipalRegistered`, `PrincipalSuspended`, `PrincipalReinstated`, `PrincipalProfileChanged`, `SeatOccupancyChanged`, `SessionsRevoked`, and an approval request's `ApprovalRequested`, `ApprovalAnswered`, `ApprovalExpired`), written in the same transaction as the change, drained by the relay (`RECORD_SINK`) into maestro's archive; the counters allocate `seq` per workspace and `subject_seq` per principal (ADR-0022).
- **Rate Limiting** – Token throughput (`tokensPerMinute`) and refresh-token budgets are deployment-wide limits (`CONFIG.oauth.limits`, from `OAUTH_MAX_TOKENS_PER_MINUTE` / `OAUTH_MAX_REFRESH_TOKENS` / `OAUTH_MAX_CLIENTS`), applied on every token issuance.

## Management plane (ADR-0007)

Day-2 operations — registering or rotating a client, creating/locking a user,
rotating a signing key — run on an authenticated management plane mounted at `/admin/v1` (toggleable;
network-restricted, kept off the public token-issuance surface by default). Two faces sit on **one**
service layer (`service/src/services/admin.ts`):

- **HTTP admin API** (`service/src/routes/admin-routes.ts`) — idempotent, audited endpoints for **applications** (their role catalogues, members, and credentials), **credentials** (`clients`, each under an `applicationId`), users, **assignments** (assign/update/revoke a user↔app entitlement, keyed on `applicationId`), keys, plus aggregate `stats` and an `audit` query.
- **MCP server** (`service/src/mcp/server.ts`) — the same operations as agent tools over stdio JSON-RPC.

The operator's screens are not here: the tenant's maestro console calls the HTTP API with the operator's own token.

A person can act on the plane too, as an **operator** (ADR-0010): their user token's `roles` holds an operator
role (`ADMIN_OPERATOR_ROLES`). **`ADMIN_OPERATOR_CLIENTS`** adds which clients that authority is honoured
from (maestro ADR-0088 §2): set, the token's `azp` must be one of them, else the call is refused `403` on
every face of the plane and the refusal is written to the audit log. The reason is that a role comes from each
application's own catalogue (ADR-0019) while the plane is the whole realm's: without the list, any
product that names a role `platform_admin`, or a person's assistant through a client of its own, would act as
the realm's operator. The list is also what lets the maestro console carry the operator's own token here. It
is empty by default, which keeps the earlier behaviour and is said in the log at start; a deployment should
set it ([deployment configuration](../guides/tenant-config.md#naming-the-clients-an-operator-signs-in-with)).

The plane reuses the **idempotent service layer** the seed loader already uses, so an API call and a
re-seed converge on the same state. Admin principals authenticate as ordinary `client_credentials`
clients whose token carries an `admin` scope (or a granular `admin:<area>` scope for least-privilege
agents), verified against this service's **own** JWKS (`service/src/core/admin-auth.ts`). Every mutation
is written as `audit_log` items. This is the admin-auth layer whose **absence** ADR-0003 cited
as the reason to keep provisioning off the wire — built first, then the management surface exposed over it.

Seed-as-code (ADR-0003/0006) is retained but **demoted** to the bootstrap and disaster-recovery floor;
the nightly backup to S3 and the table's point-in-time recovery provide recovery of runtime state (issued
tokens, authorizations, lockouts, key history, audit) that re-seeding from git cannot restore — see the
[deployment guide](../guides/deployment.md).

## Extensibility

- Plug additional grant flows into `service/src/oauth/server.ts` and expose them via new routes under `/oauth2`.
- Add custom client validation or logging in `service/src/container.ts` by injecting decorators around the OAuth/session cores.
- Extend the SDK (or wrap it internally) to provide product-specific helpers for registration, consent management, etc.
- Review the [deployment/realm model in ADR-0018](decisions/0018-collapse-tenant-into-deployment.md) when standing up a deployment; client and user provisioning ripples automatically to all grant flows.
