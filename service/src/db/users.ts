/**
 * The user pool (RQ-0002, RQ-0011): `realm#user` / `<id>`. The email is unique through
 * `realm#unique#email` / `<email>` → the user; each linked identity through `realm#unique#identity` /
 * `<provider>#<subject>` → the user. Both are written in the user's transaction and are how a login
 * finds the person (strongly consistent). A Google address an operator named on an account is claimed
 * the same way, through `realm#unique#named_google_email` / `<email>`, and no new account may be made
 * with that address while it is claimed. `gsi2` orders users by `createdAt` for the registration
 * rate limit's "how many in the last minute".
 */
import type { FederatedIdentity, UserDocument } from '../models/index.js';
import { toAttributes } from './codec.js';
import { realm, realmPartition, unique, uniqueItem, type Key } from './keys.js';
import { batchGet, commit, count, getItem, queryAll, updateItem, type Db } from './ops.js';
import { Transaction } from './transaction.js';

const KIND = 'user';
export const userKey = (id: string): Key => realm(KIND, id);
const emailKey = (email: string): Key => unique('email', email);
const identityKey = (provider: string, subject: string): Key => unique('identity', `${provider}#${subject}`);
const namedGoogleKey = (email: string): Key => unique('named_google_email', email);

/** The upstream providers a subject may come from — what a `sub` lookup tries (RQ-0001: Google only). */
const PROVIDERS = ['google'] as const;

/** What a listing returns: never the password hash. */
export type PublicUser = Omit<UserDocument, 'passwordHash'>;

const NOT_EXISTS = { condition: 'attribute_not_exists(#pk)', names: { '#pk': 'pk' } };
/** The claim on a named address is still this account's. */
const claimedBy = (id: string) => ({ condition: '#ref = :ref', names: { '#ref': 'ref' }, values: { ':ref': id } });
/** The account still names the address the caller read. */
const stillNames = (email: string) => ({ condition: '#named = :named', names: { '#named': 'namedGoogleEmail' }, values: { ':named': email } });
const EXISTS = { condition: 'attribute_exists(#pk)', names: { '#pk': 'pk' } };
/**
 * The account is there and nobody disabled it since it was read. `<>` alone holds for an item that is not
 * there, and the update would then write a deleted account again, so its existence is asked for too.
 */
const NOT_DISABLED = {
  condition: 'attribute_exists(#pk) AND #status <> :disabled', names: { '#pk': 'pk', '#status': 'status' }, values: { ':disabled': 'disabled' }
};

/**
 * An identity claimed for the account and appended to what the caller read of it. The account must still be
 * there, and not disabled unless `evenIfDisabled` says an operator is linking it.
 */
function addIdentity(tx: Transaction, user: UserDocument, identity: FederatedIdentity, now: Date, opts: { evenIfDisabled?: boolean } = {}): void {
  tx.put(uniqueItem(identityKey(identity.provider, identity.subject), user._id), { ...NOT_EXISTS, label: 'identity' });
  tx.update(userKey(user._id), { set: { identities: toAttributes([...(user.identities ?? []), identity]), lastLoginAt: now, updatedAt: now } }, {
    ...(opts.evenIfDisabled ? EXISTS : NOT_DISABLED), label: 'user'
  });
}

/** The identity of a named address joins the account, and the name is spent. */
function joinNamed(tx: Transaction, user: UserDocument, identity: FederatedIdentity, now: Date): void {
  const email = user.namedGoogleEmail!;
  tx.put(uniqueItem(identityKey(identity.provider, identity.subject), user._id), { ...NOT_EXISTS, label: 'identity' });
  tx.delete(namedGoogleKey(email), { ...claimedBy(user._id), label: 'named_google_email' });
  tx.update(userKey(user._id), {
    set: { identities: toAttributes([...(user.identities ?? []), identity]), lastLoginAt: now, updatedAt: now },
    remove: ['namedGoogleEmail']
  }, {
    condition: `${stillNames(email).condition} AND ${NOT_DISABLED.condition}`,
    names: { ...stillNames(email).names, ...NOT_DISABLED.names },
    values: { ...stillNames(email).values, ...NOT_DISABLED.values },
    label: 'user'
  });
}

export function users(db: Db) {
  const item = (doc: UserDocument) => {
    const createdAt = doc.createdAt ?? new Date();
    return {
      ...userKey(doc._id),
      kind: KIND,
      gsi2pk: realmPartition(KIND),
      gsi2sk: createdAt.toISOString(),
      ...(toAttributes({ ...doc, createdAt }) as object)
    };
  };

  async function byUnique(key: Key): Promise<UserDocument | null> {
    const ref = await getItem<{ ref: string }>(db, key);
    return ref ? getItem<UserDocument>(db, userKey(ref.ref)) : null;
  }

  return {
    get: (id: string) => getItem<UserDocument>(db, userKey(id)),

    getByEmail: (email: string) => byUnique(emailKey(email)),

    getByIdentity: (provider: string, subject: string) => byUnique(identityKey(provider, subject)),

    /** The account an operator named this Google address on (maestro ADR-0101 §7), until it is used or taken back. */
    async getByNamedGoogleEmail(email: string): Promise<UserDocument | null> {
      const user = await byUnique(namedGoogleKey(email));
      return user && user.namedGoogleEmail === email ? user : null;
    },

    /** The person behind a token `sub`: a local login's is the user id, a federated login's the provider subject (ADR-0012). */
    async getBySubject(sub: string): Promise<UserDocument | null> {
      const local = await getItem<UserDocument>(db, userKey(sub));
      if (local) return local;
      for (const provider of PROVIDERS) {
        const linked = await byUnique(identityKey(provider, sub));
        if (linked) return linked;
      }
      return null;
    },

    async list(): Promise<PublicUser[]> {
      const rows = await queryAll<UserDocument>(db, { keyCondition: '#pk = :pk', values: { ':pk': realmPartition(KIND) } });
      return rows.map(({ passwordHash: _passwordHash, ...rest }) => rest);
    },

    getMany: (ids: string[]) => batchGet<UserDocument>(db, [...new Set(ids)].map(userKey)),

    count: () => count(db, { keyCondition: '#pk = :pk', values: { ':pk': realmPartition(KIND) } }),

    countLocked: (now: Date) => count(db, {
      keyCondition: '#pk = :pk', filter: '#lockedUntil > :now',
      names: { '#lockedUntil': 'lockedUntil' }, values: { ':pk': realmPartition(KIND), ':now': now.toISOString() }
    }),

    countByStatus: (status: UserDocument['status']) => count(db, {
      keyCondition: '#pk = :pk', filter: '#status = :status',
      names: { '#status': 'status' }, values: { ':pk': realmPartition(KIND), ':status': status }
    }),

    countCreatedSince: (since: Date) => count(db, {
      index: 'gsi2', keyCondition: '#pk = :pk AND #sk >= :since',
      values: { ':pk': realmPartition(KIND), ':since': since.toISOString() }
    }),

    /**
     * Insert inside the act's transaction, claiming the email and every linked identity. A taken email —
     * an account's own, or a Google address named on an account — is `ConditionFailed('email')`; a linked
     * identity already on another user, `ConditionFailed('identity')`.
     */
    put(tx: Transaction, doc: UserDocument): void {
      tx.put(item(doc), { ...NOT_EXISTS, label: 'user' });
      tx.put(uniqueItem(emailKey(doc.email), doc._id), { ...NOT_EXISTS, label: 'email' });
      tx.check(namedGoogleKey(doc.email), { ...NOT_EXISTS, label: 'email' });
      for (const identity of doc.identities ?? []) {
        tx.put(uniqueItem(identityKey(identity.provider, identity.subject), doc._id), { ...NOT_EXISTS, label: 'identity' });
      }
    },

    /** Set fields on an existing user; null if there is none. The email itself never changes. */
    update: (id: string, set: Partial<Omit<UserDocument, '_id' | 'email' | 'identities'>>) =>
      updateItem<UserDocument>(db, userKey(id), { set }),

    /** Set fields on an existing user inside the act's transaction. */
    updateIn(tx: Transaction, id: string, set: Partial<Omit<UserDocument, '_id' | 'email' | 'identities'>>): void {
      tx.update(userKey(id), { set }, { condition: 'attribute_exists(#pk)', names: { '#pk': 'pk' }, label: 'user' });
    },

    /** The lazy backfill (ADR-0022): set the principal id only where there is none yet. */
    setPrincipalIdIfAbsent: (id: string, principalId: string, now = new Date()) =>
      updateItem<UserDocument>(db, userKey(id), { set: { principalId, updatedAt: now } }, {
        condition: 'attribute_exists(#pk) AND attribute_not_exists(#principalId)',
        names: { '#principalId': 'principalId' }
      }),

    /**
     * Link an identity (RQ-0011): the identity claimed for this user (`ConditionFailed('identity')` if
     * another has it) and appended, as one transaction. `identities` is replaced from what the caller
     * read, so the write is conditioned on that read still being current.
     */
    async linkIdentity(user: UserDocument, identity: FederatedIdentity, now: Date, opts: { evenIfDisabled?: boolean } = {}): Promise<void> {
      const tx = new Transaction();
      addIdentity(tx, user, identity, now, opts);
      await commit(db, tx);
    },

    /** The same, inside the act's transaction. */
    addIdentity,

    /** The same as `joinNamedGoogleEmail`, inside the act's transaction. */
    joinNamed,

    /** Inside the act's transaction, for one that writes nothing on the account: it is still there and not disabled. */
    checkNotDisabled(tx: Transaction, id: string): void {
      tx.check(userKey(id), { ...NOT_DISABLED, label: 'user' });
    },

    /** Replace a user's identities with the given list (and set what else changed), releasing what was dropped. */
    async setIdentities(user: UserDocument, identities: FederatedIdentity[], now: Date, set: Partial<Pick<UserDocument, 'lastLoginAt'>> = {}): Promise<void> {
      const tx = new Transaction();
      const keep = new Set(identities.map((i) => `${i.provider}#${i.subject}`));
      for (const old of user.identities ?? []) {
        if (!keep.has(`${old.provider}#${old.subject}`)) tx.delete(identityKey(old.provider, old.subject));
      }
      tx.update(userKey(user._id), { set: { ...set, identities: toAttributes(identities), updatedAt: now } }, {
        condition: 'attribute_exists(#pk)', names: { '#pk': 'pk' }, label: 'user'
      });
      await commit(db, tx);
    },

    /**
     * Name a Google address on an account, inside the act's transaction. `ConditionFailed`: `named_google_email`
     * when an account already has the address named, `email` when it is an account's own, `user` when this
     * account is gone or names another already.
     */
    nameGoogleEmail(tx: Transaction, userId: string, email: string, now: Date): void {
      tx.put(uniqueItem(namedGoogleKey(email), userId), { ...NOT_EXISTS, label: 'named_google_email' });
      tx.check(emailKey(email), { ...NOT_EXISTS, label: 'email' });
      tx.update(userKey(userId), { set: { namedGoogleEmail: email, updatedAt: now } }, {
        condition: 'attribute_exists(#pk) AND attribute_not_exists(#named)', names: { '#pk': 'pk', '#named': 'namedGoogleEmail' }, label: 'user'
      });
    },

    /** Take a named address back, inside the act's transaction. */
    takeBackGoogleEmail(tx: Transaction, userId: string, email: string, now: Date): void {
      tx.delete(namedGoogleKey(email), { ...claimedBy(userId), label: 'named_google_email' });
      tx.update(userKey(userId), { set: { updatedAt: now }, remove: ['namedGoogleEmail'] }, { ...stillNames(email), label: 'user' });
    },

    /**
     * The first sign-in from a named address: its identity joins the account and the name is spent, as one
     * transaction. A name taken back, or an identity claimed, a moment ago is a `ConditionFailed`.
     */
    async joinNamedGoogleEmail(user: UserDocument, identity: FederatedIdentity, now: Date): Promise<void> {
      const tx = new Transaction();
      joinNamed(tx, user, identity, now);
      await commit(db, tx);
    },

    /** Delete inside the act's transaction, releasing the email, every identity and a named address. */
    delete(tx: Transaction, user: Pick<UserDocument, '_id' | 'email' | 'identities' | 'namedGoogleEmail'>): void {
      tx.delete(userKey(user._id), { condition: 'attribute_exists(#pk)', names: { '#pk': 'pk' }, label: 'user' });
      tx.delete(emailKey(user.email));
      for (const identity of user.identities ?? []) tx.delete(identityKey(identity.provider, identity.subject));
      if (user.namedGoogleEmail) tx.delete(namedGoogleKey(user.namedGoogleEmail));
    },

    /**
     * A person's own change of password, inside the act's transaction: `ConditionFailed('user')` unless the
     * password is still the one they proved and nobody disabled the account since.
     */
    changePasswordIn(tx: Transaction, id: string, provedHash: string, set: Pick<UserDocument, 'passwordHash' | 'passwordUpdatedAt' | 'failedAttempts' | 'lockedUntil' | 'updatedAt'>): void {
      tx.update(userKey(id), { set: toAttributes(set) as Record<string, unknown> }, {
        condition: '#proved = :proved AND #state <> :disabled',
        names: { '#proved': 'passwordHash', '#state': 'status' },
        values: { ':proved': provedHash, ':disabled': 'disabled' },
        label: 'user'
      });
    },

    /**
     * What `setIdentities` writes when one identity goes, inside the act's transaction and on the condition
     * that the account is as the caller read it: the same identities, not disabled and, where the password
     * is what remains, still holding one. So two removals at once cannot together leave no way in.
     */
    removeIdentityIn(tx: Transaction, user: UserDocument, identity: FederatedIdentity, now: Date, opts: { passwordRemains: boolean }): void {
      tx.delete(identityKey(identity.provider, identity.subject), {
        condition: 'attribute_not_exists(#pk) OR #ref = :ref', names: { '#pk': 'pk', '#ref': 'ref' }, values: { ':ref': user._id }, label: 'identity'
      });
      const left = user.identities.filter((i) => !(i.provider === identity.provider && i.subject === identity.subject));
      tx.update(userKey(user._id), { set: { identities: toAttributes(left), updatedAt: now } }, {
        condition: `#read = :read AND #state <> :disabled${opts.passwordRemains ? ' AND attribute_exists(#proved)' : ''}`,
        names: { '#read': 'identities', '#state': 'status', ...(opts.passwordRemains ? { '#proved': 'passwordHash' } : {}) },
        values: { ':read': toAttributes(user.identities), ':disabled': 'disabled' },
        label: 'user'
      });
    }
  };
}
