---
title: Deployment
summary: How identity-service is deployed — the Terraform module in terraform/ (one DynamoDB table, the service on Lambda behind an HTTP API, a relay and a backup Lambda), applied by the tenant's pipeline (maestro ADR-0016/0017; nothing here deploys); what a deployment needs, the compose stack for a laptop, seeding, backups & recovery, and provisioning the management-plane admin client + MCP server.
status: current
last_updated: 2026-12-30
owners: [architect]
related:
  - docs/design/architecture.md
  - docs/design/decisions/0023-the-store-is-dynamodb.md
  - docs/guides/tenant-config.md
  - docs/design/decisions/0007-management-api-mcp-and-standalone-identity-service.md
  - docs/design/decisions/0019-application-assignments-and-app-roles.md
  - docs/design/decisions/0020-application-aggregate.md
---

# Deployment

How identity-service is deployed. The service is **stateless**, driven entirely by environment variables,
with **one DynamoDB table** as its only persistent dependency
([ADR-0023](../design/decisions/0023-the-store-is-dynamodb.md), maestro ADR-0018). A deployment is the
Terraform module below; the `docker/` compose stack runs the same container on a laptop against DynamoDB
Local and is the development loop, not a deployment target (maestro ADR-0002).

## The Terraform module, applied by the tenant's pipeline

[`terraform/`](../../terraform/) makes the realm's DynamoDB table and deploys the service as a Lambda
function (Node 22, arm64) behind the [Lambda Web Adapter](https://github.com/awslabs/aws-lambda-web-adapter)
layer and an HTTP API Gateway with one `$default` route, the relay and the backup as scheduled Lambdas,
and the backup bucket; each function's role is granted the table, and no database credential exists. The README's
[Deployments](../../README.md#deployments) section is the reference: the inputs table, a root that
composes the module, the issuer, secrets, seeding and backups. The short form:

- **The code** is `npm run bundle` in `service/` (Node 22): `bundle/service.zip` (the server plus
  `run.sh` for the adapter's zip mode) and `bundle/backup.zip`; `npm run sbom` adds a CycloneDX SBOM per
  bundle. The tenant's pipeline builds them at the tag it deploys.
- **`environment`** is every non-secret variable in [`service/.env.example`](../../service/.env.example)
  (the module sets `TABLE_NAME` itself); **`secrets`** maps `OAUTH_KEY_PASSPHRASE`, `AUTH_JWT_SECRET`,
  `IDENTITY_ADMIN_CLIENT_SECRET` and, when Google federates, `GOOGLE_CLIENT_SECRET` (and `GOOGLE_SECOND_CLIENT_SECRET`) to Secrets Manager
  ARNs. Their values land on the function and in the state — the state bucket protects them (ADR-0017);
  reading them at boot through the Secrets Lambda extension is the follow-up.
- **The table** is the module's (`terraform/table.tf`): on-demand, point-in-time recovery, TTL, encrypted,
  `prevent_destroy`. Its shape is declared once more in [`service/src/db/table.ts`](../../service/src/db/table.ts),
  which the service checks its table against at boot; the two must match.
- **The issuer** (`AUTH_JWT_ISSUER`, the `iss` of every token) is set by the module and output as
  `issuer`: `https://<domain>` with a `domain` + `certificate_arn`, else the API's default endpoint.
  Use a domain: the default endpoint changes if the API is ever recreated, and every consumer's
  verifier with it. `GOOGLE_REDIRECT_URI` is `<issuer>/oauth2/callback` and `MCP_RESOURCE_URL` defaults
  to `<issuer>/mcp`.
- **The signing keys** are generated on first use and stored in the table (`key_store` items), encrypted
  under `OAUTH_KEY_PASSPHRASE` (`src/utils/key-store.ts`) — nothing on disk. Set the passphrase before
  the first request and never change it without re-encrypting.
- **The web adapter layer** is an input (`web_adapter_layer_arn`): its ARN carries AWS's account id,
  which a public repository may not hold.

The tenant's private repository (`fps4/maestro-config-<tenant>` —
[`maestro/docs/tenancy-and-config.md`](https://github.com/themaestro-dev/maestro/blob/main/docs/tenancy-and-config.md)) composes the
module with its own values and **applies it from its own pipeline** (ADR-0016, ADR-0017).
**Nothing in this repository deploys anywhere.** Its CI runs on GitHub-hosted runners and ends at the
gate: [`terraform.yml`](../../.github/workflows/terraform.yml) formats, validates and tests the module
against a mocked provider and builds, boots and SBOMs the bundles; a self-hosted runner on a public
repository would run a fork's code (ADR-0017). The earlier ds1 deploy (`deploy-ds1`), seed
(`seed-ds1`), snapshot (`dump-ds1`) and one-shot migration (`migrate-*-ds1`) workflows, and the
committed `config/ds1/.env.base` they assembled a deploy env from, are gone: the deploy is the module,
the realm's values are the tenant's, and a seed is run from `service/` against the deployment's table by
whoever holds a role that may write it (below).

## What a deployment needs

- The **table** — `TABLE_NAME`, the module's own; the function reaches it by its role, and nothing else
  is configured (no endpoint, no credential). On a laptop the compose stack runs DynamoDB Local and
  makes the table from the schema in code; `DYNAMODB_ENDPOINT` names it.
- A **public HTTPS issuer**: the module's domain (or its default endpoint). HTTPS is required for any
  consumer's verifier configuration (issuer + JWKS URL), and for Google's OAuth redirect URI when the
  deployment federates.
- `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` — the Google OIDC app (one per deployment, and a second for
  the clients that need their own: `GOOGLE_SECOND_…`, below).
  **Optional.** With no Google app configured, the browser login leg at `/oauth2/authorize` is served by
  this service's own local-credential IdP (RQ-0002) instead of redirecting to Google; setting these
  switches the same endpoint over to federation. A deployment needs one or the other — no Google app
  *and* `AUTH_LOCAL_IDP_ENABLED=false` means no interactive login at all, and `/oauth2/authorize` says so.
- `GOOGLE_FEDERATED_CLIENTS` — **optional**, comma-separated client ids whose browser login goes to Google;
  the others keep the local form ([ADR-0025](../design/decisions/0025-google-can-federate-one-client-at-a-time.md)).
  Empty means every client's, as before. The password grant is unaffected either way.
- `REALM_TIME_ZONE` — **optional**, an IANA name (default `UTC`): where a [sign-up policy](tenant-config.md#sign-up-by-policy)'s
  week begins. A deployment with a policy sets it.
- `GOOGLE_AND_PASSWORD_CLIENTS` — **optional**, comma-separated client ids whose sign-in page offers Google
  first and a password beside it ([tenant config](tenant-config.md#google-and-a-password-on-one-page)). A
  client named here gets both whatever `GOOGLE_FEDERATED_CLIENTS` says of it. Its application must have
  `accountSubject` set **first**, or the service does not start and names the client. Without a Google app it
  gets the form alone; with the local IdP off it is served as a client not named here.
- `GOOGLE_SECOND_CLIENT_ID` / `GOOGLE_SECOND_CLIENT_SECRET` / `GOOGLE_SECOND_APP_CLIENTS` — **optional**, a second
  Google app and the comma-separated client ids whose people it signs in
  ([tenant config](tenant-config.md#a-google-app-of-its-own)). All three or none, or the service does not start
  and says what is missing. Which clients go to Google at all stays with the two lists above.
- `PUBLIC_PAGES_BASE_URL` — **optional**, the origin the sign-in page is advertised on when that is not the
  issuer's host. Route `GET /oauth2/authorize` and `POST /oauth2/authorize/login` on it to the service
  ([deployment configuration](tenant-config.md#the-sign-in-page-on-a-domain-of-its-own)). Unset: the issuer.
- `OAUTH_KEY_PASSPHRASE` — encrypts the signing keys at rest (AES-256-GCM). Required in a deployment.
- `AUTH_JWT_SECRET`, `IDENTITY_ADMIN_CLIENT_SECRET` (below), and the rest of the knobs documented in
  `service/.env.example`.

## The compose stack (a laptop)

Secrets live in a **gitignored `docker/.env`** and are **never committed**. Build context (`../service`)
and `${VAR}` interpolation resolve **locally** before the build is sent to a daemon, so the file never
leaves the operator's machine — the stack also runs against a remote Docker daemon over SSH by
pointing `DOCKER_HOST` at the host. If you front it with a shared reverse proxy, create the external
network it attaches to once (`docker network create <network-name>`).

```bash
# Dev overlay
docker compose --env-file docker/.env \
  -f docker/compose.yaml -f docker/compose.dev.yaml up -d --build
docker compose -f docker/compose.yaml -f docker/compose.dev.yaml ps

# Production overlay: swap compose.dev.yaml → compose.prod.yaml
```

The stack is DynamoDB Local (its data on a named volume), a one-shot `table-init` that makes the table
from [`service/src/db/table.ts`](../../service/src/db/table.ts), and the service. The image
build runs `npm run build`; the tests run in the DoD gate against DynamoDB Local (an image build has no
network to it). DynamoDB Local is published on `${DYNAMODB_PORT:-8000}` for a seed run from the host.

Seeding is an operator step whatever runs the service (RQ-0004): provisioning clients/users is
`npm run seed` against the table — see *Seed & recovery* below.

## System of record, seeding & recovery — ADR-0007 / ADR-0008

The **live table is the system of record** for the auth data (clients, users, secrets).
SOPS/seed-as-code is **dropped** (ADR-0008, superseding ADR-0006): there is no encrypted secret file in
git, and no `age` master key.

- **Bootstrap definition** — the realm's seed file, which is the **tenant's** (fps4's is
  `maestro-fps4/identity/seed.yaml`; only `${ENV}` references, no plaintext). This repository commits no
  realm's seed — [`config/seed.example.yaml`](../../config/seed.example.yaml) is the template, and
  `config/seed.yaml` is a gitignored local copy for the compose stack. It stands up a brand-new **empty** deployment; the table is never recreated by a deploy (`prevent_destroy`),
  so steady-state data is never wiped. Day-2 changes go through the **management plane** (`/admin/v1` and
  MCP — ADR-0007; for the operator, the maestro console's Identity pages), not a re-seed.
- **Bootstrap seed** (rare — an empty table only): supply the `${ENV}` values from the environment (an
  operator shell, or the tenant pipeline's secrets), from `service/`, against the deployment's table — a
  tenant's seed file lives in its `maestro-config-<tenant>` repository and its pipeline runs this as a
  step after apply, from the checked-out component at its tag, with the deploy role's credentials and
  the module's `table_name` output. Against the compose stack, DynamoDB Local on port `8000`:

  ```bash
  IDENTITY_ADMIN_CLIENT_SECRET=… MAESTRO_RUNTIME_CLIENT_SECRET=… SEED_ADMIN_PASSWORD=… \
    SEED_FILE=../../maestro-config-<tenant>/identity/seed.yaml \
    TABLE_NAME=identity-service DYNAMODB_ENDPOINT=http://localhost:8000 npm run seed
  ```

  Idempotent: clients are upserted; **existing users are left untouched** — change a password with
  `npm run manage-users -- set-password --email=<e> --password=<p>`. A runtime client secret
  must stay equal to its consumer-repo mirror (`MAESTRO_RUNTIME_CLIENT_SECRET` in the
  gateway/copilot/skills-coach repos, US-0086).

  The seed carries the ADR-0020 nested shape: **applications** (each with its **role catalogue** `roles:` and
  its **credentials**) and each user's **assignments** (`assignments: [{ application, roles? }]`) — see the
  [deployment-configuration guide](./tenant-config.md#application-role-catalogues--assignments-adr-0019).
  **Operator safeguard:** the realm's seed gives its bootstrap operator an assignment carrying `platform_admin`
  on the application whose console they sign in to (in a tenant, `maestro`), and every run of the seed puts it
  back, so with global entitlement enforcement the operator is never accidentally locked out.

### Nightly backups & point-in-time recovery — ADR-0008, ADR-0023

The **primary recovery path is a restore from a nightly backup** (it recovers the full runtime state —
issued tokens, authorizations, lockouts, signing-key history, audit log, the record's outbox and registry
— which a re-seed cannot); the table's **point-in-time recovery**, which the module turns on, is the
second line (any second of the last 35 days, restored by AWS to a new table).

**In a deployment** the module's backup Lambda ([`service/lambda/backup.ts`](../../service/lambda/backup.ts))
runs at 02:30 UTC and pages the whole table to the backup bucket as gzipped canonical JSON lines, one
file per item kind — `<prefix>/<yyyy-mm-dd>/<kind>.jsonl.gz` plus a `manifest.json` — into a versioned,
SSE-encrypted, never-public bucket that a lifecycle rule expires after `backup_retention_days` (35).
A line is the item as the table holds it, keys and all, so a restore is a `PutItem` per line. With
`backup_passphrase_secret_arn` each object is also AES-256-GCM encrypted under that passphrase
(`.jsonl.gz.enc`; `npm run backup:decrypt` undoes it). Two alarms: the backup errored; the backup did
not run. Restore with `npm run backup:restore -- <kind>.jsonl …` under credentials that may write the
table, and with the **same `OAUTH_KEY_PASSPHRASE`** the backed-up `key_store` items were encrypted under
— the README's [Backups and restore](../../README.md#backups-and-restore) has the commands.

**On a laptop** the compose stack's data is DynamoDB Local's file on the `dynamodb_data` volume; a copy of
the volume is a snapshot, and a fresh stack with an empty volume is a re-seed (RQ-0004). The retired ds1
stack's `backup.sh` (a `mongodump` of a container that no longer exists), the rename cutover and the two
one-shot data migrations of ADR-0019/0020 went with the MongoDB they operated on (ADR-0023); their
history is in git.

## Management-plane admin client & MCP server — ADR-0007

An agent, a script or break-glass use of the `/admin/v1` API and the MCP server authenticates with a
`client_credentials` token carrying the `admin` scope; an operator's own token is accepted too (below). The
`client_credentials` principal is seeded as a dedicated client (`identity-admin-mcp`, under the `identity-service`
application) in the realm's seed file.

The **one** secret value lives in **two** places (it must be identical in both — same pattern as
`MAESTRO_RUNTIME_CLIENT_SECRET`):

- the **`IDENTITY_ADMIN_CLIENT_SECRET` environment variable** of the running service (the tenant's
  pipeline supplies it as a secret of the deployment; the compose stack reads it from `docker/.env`), so
  the in-container launcher can **mint** a token;
- the **seeded client in the live DB** → so the stored secret **hash** matches what the mint presents.

Provision it:

1. **Set it in the deployment's environment** (a secret of the tenant's pipeline, never committed).
2. **Seed the client with the same value** so it exists in the table with that secret hashed (against the
   deployment's table with a role that may write it, or the compose stack's DynamoDB Local on port `8000`;
   SOPS dropped per ADR-0008 — pass the value via the env):

   ```bash
   # from service/ (the seed upserts the identity-admin-mcp client):
   IDENTITY_ADMIN_CLIENT_SECRET=<the same value> SEED_FILE=<the realm's seed file> \
     TABLE_NAME=identity-service DYNAMODB_ENDPOINT=http://localhost:8000 npm run seed
   ```

3. **Mint a token** (any caller — `curl`, a script, a test):

   ```bash
   curl -s -XPOST https://<issuer>/oauth2/token -d grant_type=client_credentials \
        -d client_id=identity-admin-mcp -d client_secret=$IDENTITY_ADMIN_CLIENT_SECRET -d scope=admin | jq -r .access_token
   ```

   Tokens are short-lived (15 min) — mint on demand from the client id+secret rather than storing one.

### Driving the MCP server from an MCP client (e.g. Claude Code)

The MCP server talks to the table directly and verifies the admin token against the service's own JWKS.
Over **stdio** (`npm run mcp` in `service/`) it needs the service's own environment — the table,
`OAUTH_KEY_PASSPHRASE`, the issuer — and a freshly minted admin token in `IDENTITY_SERVICE_ADMIN_TOKEN`;
nothing long-lived is stored. It reads `ADMIN_OPERATOR_CLIENTS` from **its own** environment too: give it the
service's value, since started without it, it honours an operator's token from any client and does not warn
([deployment configuration](./tenant-config.md#naming-the-clients-an-operator-signs-in-with)). A Lambda deployment has no container to exec into, so for a deployed realm
the **remote transport** below is the way in, and stdio is for the compose stack or break-glass from a
shell that holds the deployment's credentials. (The ds1 launcher, `docker/mcp-admin.sh`, which ran the
stdio server inside the ds1 container over SSH, went with the ds1 realm.)

#### Remote transport — MCP over HTTP (ADR-0009)

[ADR-0009](../design/decisions/0009-remote-authenticated-mcp-service.md) adds a network-reachable
transport: the same MCP server, over **MCP Streamable HTTP**, as an OAuth-protected resource at
`MCP_RESOURCE_URL` (default `<issuer>/mcp`; a deployment may put it on an origin of its own, isolated from
the token-issuing one) — verified through the same admin-auth + audit path.

1. **Mint an admin token *bound to the MCP resource*** (RFC 8707 audience-binding — the token is accepted
   only at `/mcp`, and a generic admin token is not), then point any MCP client at the endpoint:

   ```bash
   TOKEN=$(curl -s -XPOST https://<issuer>/oauth2/token \
     -d grant_type=client_credentials -d client_id=identity-admin-mcp \
     -d client_secret=$IDENTITY_ADMIN_CLIENT_SECRET -d scope=admin \
     -d resource=<MCP_RESOURCE_URL> | jq -r .access_token)

   claude mcp add --scope user --transport http identity-service-admin <MCP_RESOURCE_URL> \
     --header "Authorization: Bearer $TOKEN"
   ```

   A machine token is 15 minutes long-lived, so a header pasted this way stops working within the hour.
   It is the right shape for a script; for an interactive client, use the browser flow below.

2. **Discovery + browser login** (for MCP clients that run the OAuth flow themselves): the endpoint
   answers an unauthenticated request with `401 WWW-Authenticate: Bearer resource_metadata=…`, and the
   app serves `/.well-known/oauth-protected-resource` (→ the authorization server) and
   `/.well-known/oauth-authorization-server` (authorization + token endpoints, JWKS; this one is served
   whether or not the MCP transport is on). identity-service
   is the authorization server for its own MCP resource, and it logs the operator in **itself** — with no
   Google app configured, `/oauth2/authorize` serves the first-party login form (RQ-0002) and the
   resulting user token is audience-bound to the MCP resource via the client's `resource` parameter.

   The client must be **pre-registered** with the callback URI it listens on — MCP clients register
   anonymously, which gated DCR deliberately refuses (ADR-0009 §7), and a self-registered client would
   hold no `admin:*` scope anyway. The realm's seed declares that credential under the `identity-service`
   application (`identity-admin-mcp-operator`, public, `authorization_code`, a loopback redirect such as
   port `9414`):

   ```bash
   claude mcp add --scope user --transport http identity-service-admin <MCP_RESOURCE_URL> \
     --client-id identity-admin-mcp-operator --callback-port 9414
   ```

   `redirectUris` is exact-match validated, so `--callback-port` must equal the port in the seed file;
   change both together or not at all. The browser opens this service's own login form, and the token
   it returns is bound to the MCP resource because the client passes `resource=` (RFC 8707).

   The operator signing in needs an **active assignment** to that client's application carrying a
   `platform_admin` role (`ADMIN_OPERATOR_ROLES`) — that is what `admin-auth` maps to the `admin`
   superscope, and it, not the credential, is where the authority comes from. The realm's seed is where the
   bootstrap operator is granted it. Without it the login succeeds and the MCP call is still refused, by design.

   Where `ADMIN_OPERATOR_CLIENTS` is set (it should be —
   [deployment configuration](./tenant-config.md#naming-the-clients-an-operator-signs-in-with)), this browser
   sign-in is refused unless `identity-admin-mcp-operator` is in the list. Listing it lets whatever MCP client
   holds that token, an assistant included, act as the operator; left out, an agent uses the machine
   credential of step 1.

Authentication is any admin-plane principal (a machine token with an admin scope, or a `platform_admin`
operator token — ADR-0010) whose `aud` includes the MCP resource; per-tool authorization is enforced
identically to the stdio + HTTP paths. Toggles: `MCP_HTTP_ENABLED` (default on), `MCP_RESOURCE_URL` (the
resource identifier), `MCP_REQUIRE_AUDIENCE` (default on — set `false` to soft-launch before clients pass
`resource`). Remaining Phase 2 hardening (DPoP/mTLS sender-constraint, step-up, dynamic registration) is
tracked in ADR-0009/RQ-0019; stdio stays as break-glass.

`MCP_RESOURCE_URL` names **this service's own** MCP resource and nothing else. A different product
fronting *its* MCP endpoint with this authorization server registers that endpoint in its **application's
`resources` list** (`resources:` in its seed file, or `GET/PUT /admin/v1/applications/{id}/resources`) —
see [deployment configuration](./tenant-config.md). An unregistered resource is refused `invalid_target`
at `/oauth2/authorize`, i.e. **before** the browser opens, so a misconfigured client looks like it did
nothing at all rather than like it failed to log in.

## Verify

- `GET /health` returns `{ "status": "ok" }`.
- `GET /.well-known/jwks.json` serves the RS256 public keys consumers verify against.
- A consumer's verifier env (`*_ISSUER` / `*_AUDIENCE` / `*_JWKS_URL`) must line up **exactly** with
  what this service mints — see [deployment configuration](./tenant-config.md).
