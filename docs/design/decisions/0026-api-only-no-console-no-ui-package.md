---
title: "0026: No console and no React package: identity-service is API-only, run once per tenant"
summary: "The operator console (console/) and the React UI package (react/) are removed. identity-service is an API-only service run once for each tenant: the realm's operator works in the tenant's maestro console, and a product registers by the tenant's seed (maestro ADR-0088)."
status: accepted
last_updated: 2026-12-30
date: 2026-12-30
related:
  - ./0002-optional-react-ui-package.md
  - ./0007-management-api-mcp-and-standalone-identity-service.md
  - ./0010-console-operator-authentication.md
  - ./0018-collapse-tenant-into-deployment.md
  - ../architecture.md
---

## Context

[ADR-0007](0007-management-api-mcp-and-standalone-identity-service.md) gave the management plane three
faces on one service layer: the HTTP API, the MCP server and an operator web console of this repository's
own. [ADR-0002](0002-optional-react-ui-package.md) added an optional React package with a drop-in login
form.

maestro's ADR-0088 (<https://maestro.fps4.nl/artifacts/art-rbf9w14sg6>) decides that a realm is looked
after only in maestro's console: the operator signs in there once, and identity has no second console to
run and keep. The screens of this repository's console are now its **Identity** pages, or were dropped
there with a reason (§2 of that decision). No product was found to install the React package; each writes
its own form. Nothing running is taken away: the Terraform module never deployed the console.

## Decision

1. **identity-service is API-only.** It is the issuer (OAuth 2.0 and OIDC, with the two pages the protocol
   needs: sign-in and set-password), a person's own routes, the admin API, the admin MCP server and the
   headless SDK. It has no console and ships no UI package.
2. **It is run once for each tenant.** A tenant's instance is its realm; one instance never serves several
   tenants ([ADR-0018](0018-collapse-tenant-into-deployment.md)).
3. **`console/` and `react/` are removed**, with the workflow that published the React package, their jobs
   in the Definition of Done and the console's service in the compose stack.
4. **The realm's operator works in the tenant's maestro console**, on its Identity pages, which call the
   admin API with the operator's own token. The service honours that authority only from the clients
   `ADMIN_OPERATOR_CLIENTS` names. This decision changes no route and no rule of authority.
5. **A product registers by a change to the tenant's seed**: its application and clients are declared there
   and applied by the tenant's deploy. A client's secret is never in the file.

## What it supersedes

- **[ADR-0002](0002-optional-react-ui-package.md)**: all of it. The React package was what it decided. The
  headless SDK it left untouched stays.
- **[ADR-0007](0007-management-api-mcp-and-standalone-identity-service.md)**, in part: the web console as a
  face of the management plane (§5, and the console wherever the decision and its consequences count three
  faces) and the React package it renames in §7. The admin-auth layer, the HTTP API, the MCP server, the
  backups and the standalone service stand.

[ADR-0014](0014-console-list-detail-interaction-model.md), [ADR-0015](0015-react-register-drop-in.md) and
[ADR-0016](0016-react-auth-card-opt-in-chrome.md) decided things inside the two removed trees, so there is
nothing left for them to govern. [ADR-0010](0010-console-operator-authentication.md) stands where it says
an operator acts with their own token; the console's login screen it describes is gone.

## Consequences

- The React package's published versions stay on the registry and nothing is unpublished. Its last one,
  `@fps4/identity-service-react` 0.3.0, is to be marked deprecated with a message pointing to
  `@themaestro-dev/identity-service-sdk`. That is an act on the registry, not part of the change that
  removes the code.
- A product that wants a form of its own writes it against the password grant (the SDK's
  `loginWithPassword`), or sends the browser to the issuer's sign-in page.
- A deployment without a maestro console looks after its realm through the admin API and the MCP server.
- A tenant's seed that still declares the console's application and client drops them in the tenant's own
  repository. The seed deletes nothing, so what a running realm already holds is removed by its operator.
- The requirements and prototype that describe the console and the React components
  ([`docs/product/`](../../product), `docs/design/prototypes/`) stay as history.
