/**
 * An issued token's metadata: an access token by its `jti`, or a refresh token by an internal id with
 * only the hash of its value. Stored as `realm#oauth_token` / `<_id>`; a refresh token is found by its
 * hash through `gsi1`, and the day's issuance is counted per type through `gsi2` (ADR-0023). The table's
 * TTL removes a token a day after it expired.
 */
export interface OAuthTokenDocument {
  _id: string; // access token id (jti) or refresh token id
  clientId: string;
  subject?: string;
  sessionId?: string;
  type: 'access' | 'refresh';
  scope: string[];
  expiresAt: Date;
  issuedAt: Date;
  refreshTokenId?: string;
  status: 'active' | 'revoked' | 'expired';
  hashedToken?: string; // for refresh tokens to avoid storing raw value
  /**
   * The RFC 8707 resource this token chain is bound to (ADR-0009 Phase 2), carried so a REFRESH can
   * re-mint the same `aud`. Without it the refresh silently falls back to the application's audience and
   * the resource server rejects the result — the login looks fine and the connection dies at the first
   * token expiry. Absent for tokens issued without a resource indicator.
   */
  resource?: string;
  /**
   * A refresh token only: its client named `resources` when it was issued, so `resource` was one of them
   * and a refresh is refused once the client no longer names it (maestro ADR-0086 §5.2). Absent on a chain
   * of an unbound client, and on every token issued before this was kept.
   */
  resourceBound?: boolean;
  /**
   * A refresh token only: the Google subject the chain was signed in with, where the token's `sub` is not
   * that subject (an application with `accountSubject`). A refresh is refused once the account no longer
   * holds that identity, as it is for a chain whose `sub` is the identity itself.
   */
  identity?: string;
}
