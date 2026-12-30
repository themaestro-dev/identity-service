/**
 * The brute-force lockout's counting (RQ-0002), for everywhere a person's password is checked and can be
 * wrong: the sign-in (`oauth/server.ts`) and a person's change of their own password (`services/users.ts`),
 * so that a guess counts the same wherever it is made.
 */
import { CONFIG } from '../config.js';
import type { Store } from '../db/index.js';
import type { UserDocument } from '../models/index.js';
import type { Logger } from '../utils/logger.js';

/** Count one wrong password against the account, locking it for a while once there have been too many. */
export async function countFailedPassword(store: Store, user: UserDocument, now: Date, logger?: Logger): Promise<void> {
  let failedAttempts = (user.failedAttempts ?? 0) + 1;
  let lockedUntil = user.lockedUntil ?? null;
  if (failedAttempts >= CONFIG.auth.password.maxFailedAttempts) {
    lockedUntil = new Date(now.getTime() + CONFIG.auth.password.lockoutMinutes * 60 * 1000);
    failedAttempts = 0;
    logger?.info?.({ userId: user._id }, 'user locked after failed logins');
  }
  await store.users.update(user._id, { failedAttempts, lockedUntil, updatedAt: now });
}
