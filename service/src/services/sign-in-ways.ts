/**
 * The clients that offer both Google and a password on one page (`GOOGLE_AND_PASSWORD_CLIENTS`, maestro
 * ADR-0101 §8, US-0576). Either way may be the one a person takes, so their application has to ask for
 * the account id as subject: without it a person would be one of two subjects by the button they pressed.
 */
import type { Store } from '../db/index.js';
import type { Logger } from '../utils/logger.js';

/**
 * Refuse to start where such a client's application does not ask for the account id. A listed client that
 * is not registered yet is only warned about: it offers nothing, and a sign-in checks its application
 * again when it starts.
 */
export async function assertBothWaysClients(store: Store, clientIds: readonly string[], logger?: Pick<Logger, 'warn'>): Promise<void> {
  const refused: string[] = [];
  for (const id of clientIds) {
    const client = await store.clients.get(id);
    if (!client) {
      logger?.warn({ clientId: id }, 'GOOGLE_AND_PASSWORD_CLIENTS names a client that is not registered');
      continue;
    }
    const application = client.applicationId ? await store.applications.get(client.applicationId) : null;
    if (!application?.accountSubject) refused.push(`${id} (application ${client.applicationId ?? 'none'})`);
  }
  if (refused.length > 0) {
    throw new Error(
      `GOOGLE_AND_PASSWORD_CLIENTS: ${refused.join(', ')} would offer Google and a password, but the application does not ask for the account id as subject. ` +
      'Set accountSubject on the application (seed, or PUT /admin/v1/applications/{id}/account-subject), or take the client out of the list.'
    );
  }
}
