/**
 * OpenID Connect discovery (`/.well-known/openid-configuration`) for the user-login flows. A relying
 * party that verifies this service's tokens through a generic OIDC client finds the issuer and the
 * JWKS here — AWS API Gateway's JWT authorizer, for one, reads nothing else. Always served, like the
 * RFC 8414 document below.
 *
 * The service issues access tokens only, no ID tokens: `id_token_signing_alg_values_supported` is
 * required by the discovery format and names the algorithm its tokens are signed with.
 */
import { CONFIG } from '../config.js';
import { ADMIN_SCOPES } from '../core/admin-auth.js';

/**
 * Where a person's browser is sent to sign in: on the public base of the interactive pages where one is set
 * (maestro ADR-0086 §7.3), else at the issuer. The one address either document may name off the issuer: a
 * client calls the others from a server, and `issuer` is every token's `iss`.
 */
function authorizationEndpoint(): string {
  return `${CONFIG.oauth.publicPagesBaseUrl ?? CONFIG.auth.jwtIssuer}/oauth2/authorize`;
}

export function openIdConfiguration() {
  const iss = CONFIG.auth.jwtIssuer;
  return {
    issuer: iss,
    authorization_endpoint: authorizationEndpoint(),
    token_endpoint: `${iss}/oauth2/token`,
    revocation_endpoint: `${iss}/oauth2/revoke`,
    jwks_uri: `${iss}/.well-known/jwks.json`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token', 'password', 'client_credentials'],
    // A public client (a browser app with PKCE) exchanges its code without a secret.
    token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
    code_challenge_methods_supported: ['S256'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256']
  };
}

/**
 * RFC 8414 authorization-server metadata (`/.well-known/oauth-authorization-server`), always served
 * (maestro ADR-0086 §3.4). A remote MCP client — claude.ai's connector, for one — reads this document
 * first and the OpenID one only as a fallback, so it must fit a public client that signs a person in with
 * PKCE: `none` among the token endpoint's methods, `S256`, resource indicators; and it must hold neither a
 * `registration_endpoint` nor `client_id_metadata_document_supported`, since this service has no dynamic
 * client registration and fetches no address it is handed.
 *
 * The admin scopes are listed only where this service's own MCP transport is on: they are what that
 * resource asks of a token, and no other deployment has them to offer.
 */
export function authorizationServerMetadata() {
  const iss = CONFIG.auth.jwtIssuer;
  return {
    issuer: iss,
    // Advertising `authorization_code` without an `authorization_endpoint` leaves a spec-following
    // client nowhere to send the user, so discovery dead-ends before the browser leg starts.
    authorization_endpoint: authorizationEndpoint(),
    token_endpoint: `${iss}/oauth2/token`,
    revocation_endpoint: `${iss}/oauth2/revoke`,
    // `/oauth2/revoke` takes the refresh token and no client authentication (RFC 7009 permits it): without
    // this the RFC 8414 default would tell a client to authenticate as it does at the token endpoint.
    revocation_endpoint_auth_methods_supported: ['none'],
    jwks_uri: `${iss}/.well-known/jwks.json`,
    grant_types_supported: ['client_credentials', 'authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
    response_types_supported: ['code'],
    code_challenge_methods_supported: ['S256'],
    ...(CONFIG.mcp.enabled ? { scopes_supported: [CONFIG.admin.requiredScope, ...Object.values(ADMIN_SCOPES)] } : {}),
    // RFC 8707: the resource indicator is what binds a token to the resource it is for.
    resource_indicators_supported: true
  };
}
