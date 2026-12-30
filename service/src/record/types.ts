/**
 * The event types this service emits (ADR-0022), each with the schema that narrows its body below the
 * spine's floor: tokens only — kinds, statuses, role keys, application ids, oversight levels. Never a
 * name, an email, a subject, a sentence. The spine's relay checks the floor again; these are what make
 * "identity-service's events" a declared set rather than whatever the code happened to write.
 *
 *   PrincipalRegistered@1    a principal now exists: which kind, from which source, in which realm
 *   PrincipalSuspended@1     it can no longer act, and why (disabled by an operator, deleted)
 *   PrincipalReinstated@1    it can act again (enabled, unlocked)
 *   PrincipalProfileChanged@1 a person changed a part of their own profile — which part, never its value
 *   SeatOccupancyChanged@1   a seat was granted to or revoked from a principal on an application
 *   SessionsRevoked@1        a person's sign-ins ended — an administrator's, on one client or on all, or the person's own, on one client: which, and how many
 *   ApprovalRequested@1      a machine asked a named person to authorise acts (maestro ADR-0063)
 *   ApprovalAnswered@1       the person approved or refused the request
 *   ApprovalExpired@1        the request lapsed unanswered
 *
 * `SeatOccupancyChanged` is where identity-service's own model meets maestro's vocabulary: an
 * application's ROLE (its catalogue key, stamped into the token's `roles` claim) is the SEAT, and a user's
 * ASSIGNMENT to that application is the OCCUPANCY. One event per role that changed hands, so a reader
 * replaying a principal sees each seat come and go rather than diffing arrays.
 */
import { z } from 'zod';
import { typeKey, type TypeSchemas } from '@fps4/maestro-spine';

/** A body leaf that reads as an identifier, never as prose — the spine's own floor, restated per field. */
const TOKEN = /^[A-Za-z0-9][A-Za-z0-9._:@/+=#-]{0,255}$/;
const token = z.string().regex(TOKEN, 'must be a token — an id, a key, an enum value; never free text');

export const PRINCIPAL_KINDS = ['human', 'agent', 'workload'] as const;
export const REGISTRATION_SOURCES = ['local', 'google', 'client_credentials', 'seed'] as const;
export const SUSPENSION_REASONS = ['disabled', 'locked', 'deleted'] as const;
export const REINSTATEMENT_REASONS = ['enabled', 'unlocked'] as const;
export const SEAT_CHANGES = ['granted', 'revoked'] as const;
export const PROFILE_FIELDS = ['name', 'password', 'google_identity'] as const;
export const OVERSIGHT_LEVELS = ['O0', 'O1', 'O2', 'O3', 'O4'] as const;

export type RegistrationSource = (typeof REGISTRATION_SOURCES)[number];
export type SuspensionReason = (typeof SUSPENSION_REASONS)[number];
export type ReinstatementReason = (typeof REINSTATEMENT_REASONS)[number];
export type SeatChange = (typeof SEAT_CHANGES)[number];

/**
 * What every approval event says, and no more: the request's id, the two principals, the actions asked
 * for, and — once there is one — the outcome. An act's sentence and parameters stay in identity-service
 * (maestro ADR-0063 §7); an action is a token, which is why a request refuses one that is not.
 */
const approval = {
  approval: token,                         // apr-…
  requester: token,                        // the machine's principal id
  approver: token,                         // the person's principal id
  actions: z.array(token).min(1).max(50)   // one per act, in order
};

const bodies = {
  PrincipalRegistered: z.object({
    kind: z.enum(PRINCIPAL_KINDS),
    source: z.enum(REGISTRATION_SOURCES),
    realm: token
  }).strict(),
  PrincipalSuspended: z.object({
    reason: z.enum(SUSPENSION_REASONS)
  }).strict(),
  PrincipalReinstated: z.object({
    reason: z.enum(REINSTATEMENT_REASONS)
  }).strict(),
  // Which part changed, never what it became: a name is free text and stays off the record (the floor).
  PrincipalProfileChanged: z.object({
    field: z.enum(PROFILE_FIELDS)
  }).strict(),
  SeatOccupancyChanged: z.object({
    seat: token,             // the application's role key
    application: token,      // the application id
    change: z.enum(SEAT_CHANGES),
    oversight_level: z.enum(OVERSIGHT_LEVELS)
  }).strict(),
  // The act's subject is the person; the body says whose sign-ins on which client and how many, never a session id.
  SessionsRevoked: z.discriminatedUnion('scope', [
    z.object({ scope: z.literal('client'), client: token, sessions: z.number().int().positive() }).strict(),
    z.object({ scope: z.literal('all'), sessions: z.number().int().positive() }).strict()
  ]),
  ApprovalRequested: z.object({ ...approval }).strict(),
  ApprovalAnswered: z.object({ ...approval, outcome: z.enum(['approved', 'refused']) }).strict(),
  ApprovalExpired: z.object({ ...approval, outcome: z.literal('expired') }).strict()
} as const;

export type RecordType = keyof typeof bodies;

export const RECORD_TYPES: TypeSchemas = new Map(
  Object.entries(bodies).map(([type, schema]) => [typeKey(type, 1), schema])
);

export const RECORD_TYPE_NAMES = Object.keys(bodies) as RecordType[];

/** True if a value can be a body token — what `seat` and `application` must be for an act to be recordable. */
export const isBodyToken = (value: unknown): value is string => typeof value === 'string' && TOKEN.test(value);
