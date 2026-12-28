/**
 * Who can operate the realm (maestro ADR-0088 §2), as the realm stands — what the admin service asks before
 * it disables or deletes a person (US-0581).
 *
 * A person operates the realm as the admin plane recognises them (core/admin-auth.ts): their token's
 * `roles` carry one of `ADMIN_OPERATOR_ROLES` and, where `ADMIN_OPERATOR_CLIENTS` names clients, it was
 * issued to one of those. A token's roles come from the person's active assignment to its client's
 * application, so an operator is a person who is not disabled, holds such a role on the application of such
 * a client, and has a way to sign in to it. Unnamed, any client will do that signs a person in and whose
 * token this service accepts: never a resource-bound one, named or not (core/own-token.ts).
 *
 * A lockout for failed sign-ins ends by itself and counts against nobody.
 */
import { CONFIG } from '../config.js';
import type { Store } from '../db/index.js';
import type { AssignmentDocument, OAuthClientDocument, UserDocument } from '../models/index.js';

type SignInClient = Pick<OAuthClientDocument, '_id' | 'applicationId' | 'grantTypes' | 'resources'>;

/** The counter every act that takes an operator out of the realm reads and advances in its transaction. */
export const OPERATOR_GUARD = 'operator-guard';

/** Whether this client's browser sign-in goes to Google rather than this service's own form (ADR-0025). */
function goesToGoogle(clientId: string): boolean {
  const { clientId: appId, clientSecret, redirectUri, federatedClients } = CONFIG.google;
  return Boolean(appId && clientSecret && redirectUri) && (federatedClients.length === 0 || federatedClients.includes(clientId));
}

/** Whether the person has what this client's sign-in asks for. */
function canSignIn(user: UserDocument, client: SignInClient): boolean {
  if (client.grantTypes.includes('password') && user.passwordHash) return true;
  if (!client.grantTypes.includes('authorization_code')) return false;
  if (goesToGoogle(client._id)) return (user.identities ?? []).length > 0;
  return CONFIG.auth.localIdpEnabled && Boolean(user.passwordHash);
}

/**
 * Whether a person's token from this client could carry an operator's authority. A resource-bound client's
 * token is refused by every route of this service, and a client with neither grant issues none to a person.
 */
function carriesAPerson(client: SignInClient): boolean {
  return !client.resources?.length && client.grantTypes.some((grant) => grant === 'password' || grant === 'authorization_code');
}

/** The clients whose tokens can carry an operator's authority: of those named, else of all. */
async function operatorClients(store: Store): Promise<SignInClient[]> {
  const named = CONFIG.admin.operatorClients;
  const found = named.length === 0
    ? await store.clients.list()
    : await Promise.all(named.map((id) => store.clients.get(id)));
  return found.filter((client) => client !== null).filter(carriesAPerson);
}

export async function operatorStanding(store: Store) {
  const clients = await operatorClients(store);
  const applications = [...new Set(clients.map((c) => c.applicationId))];

  /** Whether the assignment gives its person an operator's authority (the person's own state aside). */
  const confers = (a: AssignmentDocument): boolean =>
    a.status === 'active' &&
    applications.includes(a.applicationId) &&
    (a.roles ?? []).some((role) => CONFIG.admin.operatorRoles.includes(role));

  /** Whether anyone but this person can operate the realm. */
  async function hasAnother(userId: string): Promise<boolean> {
    for (const applicationId of applications) {
      const holders = (await store.assignments.listByApplicationConsistently(applicationId)).filter((a) => a.userId !== userId && confers(a));
      if (holders.length === 0) continue;
      const users = await store.users.getMany(holders.map((a) => a.userId));
      const ofApplication = clients.filter((c) => c.applicationId === applicationId);
      if (users.some((user) => user.status !== 'disabled' && ofApplication.some((client) => canSignIn(user, client)))) return true;
    }
    return false;
  }

  return { confers, hasAnother };
}
