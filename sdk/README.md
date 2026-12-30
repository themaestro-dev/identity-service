# identity-service SDK

Minimal TypeScript client for identity-service. Works server-side (Node 18+) and in the browser —
the Google-login helpers use Web Crypto (PKCE) and the token calls are plain `fetch`.

## Installation

```bash
cd sdk
npm install
npm run build
```

Publish or link the generated package as needed. Consumers require a `fetch` implementation (Node.js 18+ includes one; earlier versions can install `undici` or `node-fetch`).

## Usage

```ts
import { ComponentAuthClient } from '@themaestro-dev/identity-service-sdk';

const auth = new ComponentAuthClient({
  baseUrl: process.env.CORE_AUTH_URL!,
  defaultClientId: process.env.CORE_AUTH_CLIENT_ID,
  defaultClientSecret: process.env.CORE_AUTH_CLIENT_SECRET
});

const session = await auth.createSession({
  visitorId: 'visitor-001',
  subject: 'widget-user'
});

await auth.updateSession({
  sessionId: session.sessionId,
  contactId: 'contact-42',
  cookies: { marketing_consent: true }
});

const { accessToken } = await auth.requestClientCredentialsToken({
  scope: ['telemetry:write']
});
console.log(accessToken);
```

## Self-service signup (invite-aware, RQ-0013)

Register a local email/password user, then log in with the `password` grant. When the deployment's
registration policy is `invite`, pass the operator-issued code (typically read from the signup
link's `?invite=` parameter):

```ts
await auth.registerWithPassword({
  email: 'new@acme.com',
  password: 'at-least-10-chars',
  inviteCode: new URLSearchParams(location.search).get('invite') ?? undefined
});
const token = await auth.loginWithPassword({ username: 'new@acme.com', password: '…' });
```

Failure codes to surface in the signup form: `invite_required` (the deployment is invite-only and no
code was given), `invalid_invite` (unknown / expired / revoked / exhausted / wrong email — the
server deliberately does not say which), `registration_closed`, `email_taken`, `weak_password`.

## API

User authentication:

- `registerWithPassword(options)` – `POST /v1/register` (self-service signup; optional `inviteCode`, RQ-0013).
- `loginWithPassword(options)` – `POST /oauth2/token` (`password` grant, RQ-0002).
- `beginGoogleLogin(options)` / `completeGoogleLogin(options)` – Google SSO with PKCE (RQ-0001).
- `refreshUserToken(options)` – `POST /oauth2/token` (`refresh_token` grant, rotating).
- `revokeUserToken(options)` – `POST /oauth2/revoke` (RFC 7009; kills the session).

A person's own connections (US-0403), with their own access token from the application's sign-in:

- `listConnections(token)` – `GET /v1/me/connections`: the connector clients of that application the person is signed in on (`clientId`, `name`, `since`).
- `endConnection(token, clientId)` – `DELETE /v1/me/connections/{clientId}`: ends every sign-in of theirs on that client, so no refresh on it succeeds after; a token already issued lasts at most `accessTokenLifetimeMinutes`.

A person's own account ([how they sign in](../docs/reference/api.md#how-a-person-signs-in--get-v1mesign-in-put-v1mepassword-delete-v1meidentitiesgoogleid) and [where](../docs/reference/api.md#where-a-person-is-signed-in--get-v1mesign-ins-delete-v1mesign-insid-post-v1mesign-insend-others)), with their own access token from any application:

- `getSignInWays(token)` – `GET /v1/me/sign-in`: whether they hold a password, and each linked identity (`id`, `provider`, `email`).
- `changePassword(token, { current, next })` – `PUT /v1/me/password`; ends no sign-in.
- `removeGoogleIdentity(token, id)` – `DELETE /v1/me/identities/google/{id}`: unlinks it and ends every sign-in made with it.
- `listSignIns(token)` – `GET /v1/me/sign-ins`: their sign-ins on clients that are not a connector's (`id`, `application`, `client`, `since`, `lastRefreshed`, `current`).
- `endSignIn(token, id)` – `DELETE /v1/me/sign-ins/{id}`: ends one.
- `endOtherSignIns(token)` – `POST /v1/me/sign-ins/end-others`: ends every one but the token's own.

An application's look on the sign-in pages (US-0415; [rules](../docs/reference/api.md#an-applications-look)), with an admin token:

- `getApplicationLook(token, applicationId)` – `GET /admin/v1/applications/{id}/look`: the look, or `null`.
- `setApplicationLook(token, applicationId, look)` – `PUT` the same: saves it, or removes it with `null`. The operator's own token only.
- `previewApplicationLook(token, applicationId, look)` – `POST …/look/preview`: the sign-in page with the unsaved look, as HTML. The operator's own token only.

A refusal throws with `error.status` and `error.details` (`error`, `error_description`, `field`):

```ts
try {
  await auth.setApplicationLook(operatorToken, 'shop', { heading: 'Welcome', font: 'serif' });
} catch (e: any) {
  console.log(e.details.field, e.details.error_description);
}
```

Machine + legacy:

- `requestClientCredentialsToken(options)` – `POST /oauth2/token` (client credentials grant).
- `createSession(options)` – Wraps `POST /v1/sessions` (legacy, in migration).
- `updateSession(options)` – Wraps `PATCH /v1/sessions/{sessionId}` (legacy, in migration).

Custom headers can be supplied per call (`headers` option) or globally (`defaultHeaders` when constructing the client). If you run the service behind an API gateway, pass credentials using these headers.

## Publishing (maintainers)

Published to **GitHub Packages** (`npm.pkg.github.com`, `fps4` org) by the `publish-sdk` workflow. To
cut a release: bump `version` in `sdk/package.json`, merge to `main`, then push a matching tag:

```bash
git tag sdk-v0.3.0 && git push origin sdk-v0.3.0
```

The workflow verifies the tag matches `package.json`, builds, and publishes (a fresh `dist/` is rebuilt
by `prepublishOnly`), authenticating with the workflow's built-in `GITHUB_TOKEN` (`packages: write`) —
GitHub Packages' npm registry rejects fine-grained PATs. A manual `workflow_dispatch` (with an optional
dry-run) is also available. Consumers install with an `.npmrc` mapping `@fps4` to
`https://npm.pkg.github.com` and a token with `read:packages`.
