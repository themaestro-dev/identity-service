/**
 * A pass an application makes for a person it invited (maestro ADR-0101 §6, US-0578). It names nobody,
 * lasts at most 30 minutes, works once (`signup.ts` spends it) and is kept only as a hash. The audit entry
 * says that one was made and for which application, never the pass or its hash.
 */
import { randomBytes } from 'crypto';
import { uuidv7 } from '@fps4/maestro-spine';
import { Transaction, type Store } from '../db/index.js';
import { sha256Hex } from '../utils/hash.js';

/** The scope that makes passes, for the credential's own application and nothing else. */
export const SIGNUP_PASS_SCOPE = 'signup:passes';

/** The longest a pass lasts, and how long it lasts when nothing shorter is asked. */
export const SIGNUP_PASS_MAX_SECONDS = 30 * 60;

export interface SignupPass {
  pass: string;
  expiresIn: number;
  expiresAt: Date;
}

export async function createSignupPass(store: Store, input: {
  applicationId: string;
  /** The asking credential and its principal, for the audit entry. */
  clientId: string;
  prn?: string;
  seconds?: number;
  method: string;
  path: string;
  now?: Date;
}): Promise<SignupPass> {
  const at = input.now ?? new Date();
  const expiresIn = Math.min(input.seconds ?? SIGNUP_PASS_MAX_SECONDS, SIGNUP_PASS_MAX_SECONDS);
  const expiresAt = new Date(at.getTime() + expiresIn * 1000);
  const pass = randomBytes(32).toString('base64url');
  const tx = new Transaction();
  store.signupPasses.put(tx, { _id: sha256Hex(pass), applicationId: input.applicationId, expiresAt, createdAt: at });
  store.audit.put(tx, {
    _id: uuidv7(), at, principalClientId: input.clientId, action: 'signup_pass.create', method: input.method, path: input.path,
    targetType: 'application', targetId: input.applicationId, status: 201,
    meta: { ...(input.prn ? { principal: input.prn } : {}), expiresAt: expiresAt.toISOString() }
  });
  await store.commit(tx);
  return { pass, expiresIn, expiresAt };
}
