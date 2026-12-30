/**
 * The rules of a sign-up policy that need no I/O (maestro ADR-0101, US-0577): what a policy may hold, and
 * where a week and a day begin in the realm's time zone.
 */
import type { SignupPolicy } from '../models/application.js';

/** The scope that makes sign-up passes, for the credential's own application and nothing else (§6). */
export const SIGNUP_PASS_SCOPE = 'signup:passes';

/**
 * What is wrong with a credential's scopes, if anything: `signup:passes` stands alone (maestro ADR-0101 §6),
 * since a token carries every scope its client holds. Asked wherever a client's scopes are set.
 */
export function passScopeProblem(scopes: readonly unknown[]): string | undefined {
  const words = scopes.flatMap((s) => String(s).split(/\s+/)).filter(Boolean);
  const others = [...new Set(words.filter((w) => w !== SIGNUP_PASS_SCOPE))];
  if (!words.includes(SIGNUP_PASS_SCOPE) || others.length === 0) return undefined;
  return `the scope ${SIGNUP_PASS_SCOPE} stands alone: a credential that makes sign-up passes holds no other (${others.join(', ')}). Register a second credential for the rest.`;
}

/** Why somebody new was turned away. The counts and the way back to the application are by these. */
export const REFUSALS = ['week_full', 'full', 'paused'] as const;
export type Refusal = (typeof REFUSALS)[number];

/** The sentence the operator may write for each refusal. */
export const MESSAGE_OF: Record<Refusal, 'weekFull' | 'full' | 'paused'> = { week_full: 'weekFull', full: 'full', paused: 'paused' };

const MAX_PLACES = 1_000_000;
const MAX_MESSAGE = 200;

/** A policy refused for what one of its fields holds. */
export class SignupPolicyRefused extends Error {
  readonly status = 400;
  readonly code = 'invalid_signup_policy';
  constructor(public readonly field: string, problem: string) {
    super(`${field} ${problem}`);
    this.name = new.target.name;
  }
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function onlyFields(raw: Record<string, unknown>, known: readonly string[], where: string): void {
  const stray = Object.keys(raw).find((key) => !known.includes(key));
  if (stray !== undefined) throw new SignupPolicyRefused(`${where}.${stray}`, `is not a field; ${where} holds ${known.join(', ')}`);
}

function places(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > MAX_PLACES) {
    throw new SignupPolicyRefused(field, `must be a whole number from 0 to ${MAX_PLACES}`);
  }
  return value;
}

function word(value: unknown, field: string): string {
  if (typeof value !== 'string' || !value.trim()) throw new SignupPolicyRefused(field, 'is required');
  return value.trim();
}

/**
 * A policy as it is kept. Every number and the pause are said each time: a write that left one out would
 * otherwise change it, a pause among them.
 */
export function parseSignupPolicy(raw: unknown): SignupPolicy {
  if (!isObject(raw)) throw new SignupPolicyRefused('policy', 'must be an object');
  onlyFields(raw, ['perWeek', 'total', 'paused', 'role', 'clientId', 'messages'], 'policy');
  if (typeof raw.paused !== 'boolean') throw new SignupPolicyRefused('policy.paused', 'must be true or false');
  const messages: NonNullable<SignupPolicy['messages']> = {};
  if (raw.messages !== undefined && raw.messages !== null) {
    if (!isObject(raw.messages)) throw new SignupPolicyRefused('policy.messages', 'must be an object');
    onlyFields(raw.messages, ['weekFull', 'full', 'paused'], 'policy.messages');
    for (const key of ['weekFull', 'full', 'paused'] as const) {
      const value = raw.messages[key];
      if (value === undefined || value === null) continue;
      const text = typeof value === 'string' ? value.trim() : '';
      if (!text || [...text].length > MAX_MESSAGE || /\p{C}/u.test(text)) {
        throw new SignupPolicyRefused(`policy.messages.${key}`, `must be 1 to ${MAX_MESSAGE} characters on one line`);
      }
      messages[key] = text;
    }
  }
  return {
    perWeek: places(raw.perWeek, 'policy.perWeek'),
    total: places(raw.total, 'policy.total'),
    paused: raw.paused,
    role: word(raw.role, 'policy.role'),
    clientId: word(raw.clientId, 'policy.clientId'),
    ...(Object.keys(messages).length ? { messages } : {})
  };
}

/** The realm's time zone (`REALM_TIME_ZONE`, an IANA name; UTC when unset). A name nobody knows stops the start. */
export function parseTimeZone(value: string | undefined): string {
  const zone = value?.trim() || 'UTC';
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: zone });
  } catch {
    throw new Error(`REALM_TIME_ZONE must be an IANA time zone, such as Europe/Amsterdam; got "${zone}"`);
  }
  return zone;
}

/** The calendar date at a moment, as the realm's clocks have it: `YYYY-MM-DD`. */
export function dateIn(at: Date, timeZone: string): string {
  const parts = new Intl.DateTimeFormat('en-US', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(at);
  const of = (type: Intl.DateTimeFormatPartTypes) => parts.find((p) => p.type === type)!.value;
  return `${of('year')}-${of('month')}-${of('day')}`;
}

/** A calendar date so many days on. */
export function daysAfter(date: string, days: number): string {
  const day = new Date(`${date}T00:00:00Z`);
  day.setUTCDate(day.getUTCDate() + days);
  return day.toISOString().slice(0, 10);
}

/** The Monday of the week a moment falls in: a week begins on Monday 00:00 in the realm's time zone. */
export function weekStart(at: Date, timeZone: string): string {
  const date = dateIn(at, timeZone);
  return daysAfter(date, -((new Date(`${date}T00:00:00Z`).getUTCDay() + 6) % 7));
}
