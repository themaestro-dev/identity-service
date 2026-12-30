/**
 * Sign-up passes (maestro ADR-0101 §6, US-0578): `realm#signup_pass` / `<SHA-256 of the pass>`. The pass
 * itself is never kept. The item is deleted by the sign-up that uses it, and swept by the TTL otherwise.
 */
import type { SignupPassDocument } from '../models/index.js';
import { epochSeconds, toAttributes } from './codec.js';
import { realm, type Key } from './keys.js';
import { getItem, type Db } from './ops.js';
import type { Transaction } from './transaction.js';

const KIND = 'signup_pass';
export const signupPassKey = (digest: string): Key => realm(KIND, digest);

export function signupPasses(db: Db) {
  return {
    get: (digest: string) => getItem<SignupPassDocument>(db, signupPassKey(digest)),

    put(tx: Transaction, doc: SignupPassDocument): void {
      tx.put({ ...signupPassKey(doc._id), kind: KIND, expires_at: epochSeconds(doc.expiresAt), ...(toAttributes(doc) as object) }, {
        condition: 'attribute_not_exists(#pk)', names: { '#pk': 'pk' }, label: 'signup_pass'
      });
    },

    /** Spend it inside the sign-up's transaction: it works once, so the second to try finds nothing to delete. */
    spend(tx: Transaction, digest: string): void {
      tx.delete(signupPassKey(digest), { condition: 'attribute_exists(#pk)', names: { '#pk': 'pk' }, label: 'signup_pass' });
    }
  };
}
