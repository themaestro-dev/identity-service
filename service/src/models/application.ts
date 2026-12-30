import type { ApplicationLook } from '../look/rules.js';
import type { Language } from '../look/words.js';

/**
 * A role that exists *within* an application (ADR-0019, now app-level per ADR-0020). `key` is the stable
 * value stamped into the token `roles` claim for a user assigned this role; `name`/`description` are
 * console labels. The catalogue is the closed vocabulary an assignment's roles must be drawn from.
 */
export interface AppRole {
  key: string;
  name?: string;
  description?: string;
}

/**
 * How an application takes in new people (maestro ADR-0101 §1, US-0577). Written by an operator, and by the
 * seed only where the application has none. Without one the application is by invitation.
 */
export interface SignupPolicy {
  /** Places in a week, for people who sign themselves up, from Monday 00:00 in the realm's time zone. */
  perWeek: number;
  /** Places in all: everyone with access, however they came. */
  total: number;
  /** Nobody new gets in while true. */
  paused: boolean;
  /** The role of the application's catalogue a new person gets. */
  role: string;
  /** The one client of the application that signs new people up, when they come back from Google. */
  clientId: string;
  /** What a refused person reads, where the operator wrote it; else the service's own sentence. */
  messages?: { weekFull?: string; full?: string; paused?: string };
}

/**
 * An Application (ADR-0020) — a product. The first-class unit: it owns its name, its default token
 * `audience`, and its role catalogue, and it is the thing users are ASSIGNED to. OAuth clients are typed
 * CREDENTIALS *under* an application (`oauth_client.applicationId`) that authenticate as it. This is a
 * grouping over the shared user pool (ADR-0018) — NOT a Tenant: it does not own or partition users.
 *
 * Stored as `realm#application` / `<_id>` (ADR-0023).
 */
export interface ApplicationDocument {
  _id: string;
  name: string;
  // Default token `aud` for tokens minted through this application's credentials. A credential may carry
  // its own `audience` override (e.g. a product runtime aimed at maestro-workspace).
  audience?: string;
  roles: AppRole[]; // the application's role catalogue
  /**
   * The protected resources this application owns (ADR-0009 Phase 2) — canonical RFC 8707 resource
   * identifiers such as an MCP endpoint URL. A token request naming one of these binds the token's `aud`
   * to it instead of the application default; a resource NOT listed here (and not this service's own MCP
   * resource) is refused with `invalid_target`, so an application can never mint a token audienced at a
   * resource it does not own.
   */
  resources: string[];
  /**
   * How the sign-in and set-password pages look for this application's clients (maestro ADR-0088 §3,
   * US-0415). Written only by an operator, checked on every write (look/rules.ts); the seed leaves it be.
   * Absent: the realm's look.
   */
  look?: ApplicationLook;
  /**
   * A token of this application carries the person's account id as `sub`, however they signed in (maestro
   * ADR-0101 §7, US-0575): a password, Google, and every refresh of either. Absent or false: `sub` is the
   * account id for a password and Google's subject for a Google sign-in (ADR-0012).
   */
  accountSubject?: boolean;
  /**
   * The language of the service's own words on the sign-in page, its errors and its frame (maestro
   * ADR-0101 §8, US-0576). Absent: English.
   */
  language?: Language;
  /** Absent: by invitation. Read and written only by an operator (services/signup-policy.ts). */
  signupPolicy?: SignupPolicy;
  createdAt?: Date;
  updatedAt?: Date;
}
