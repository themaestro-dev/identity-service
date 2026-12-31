/**
 * Which Google app signs a client's people in (maestro US-0596). A deployment has one, and may have a second
 * with the clients it serves: Google shows a person the app's own name, and publishes each app by itself. The
 * endpoints and the address Google sends the browser back to are the deployment's, the same for both.
 */
import { CONFIG } from '../config.js';
import type { GoogleConfig } from './google.js';

type GoogleSettings = typeof CONFIG.google;

/** Whether the client's people go to the second app. */
export const usesSecondApp = (clientId: string, google: GoogleSettings = CONFIG.google): boolean =>
  google.second.clients.includes(clientId);

/** The Google app of a client, or null when the one it would use is not configured. */
export function googleAppOf(clientId: string, google: GoogleSettings = CONFIG.google): GoogleConfig | null {
  const app = usesSecondApp(clientId, google) ? google.second : google;
  if (!app.clientId || !app.clientSecret || !google.redirectUri) return null;
  return { ...google, clientId: app.clientId, clientSecret: app.clientSecret };
}

/**
 * Refuse to start with half of a second app: its clients would silently get the password form alone, or the
 * first app's name.
 */
export function assertSecondGoogleApp(google: GoogleSettings = CONFIG.google): void {
  const { clientId, clientSecret, clients } = google.second;
  if (!clientId && !clientSecret && clients.length === 0) return;
  const missing = [
    !clientId && 'GOOGLE_SECOND_CLIENT_ID',
    !clientSecret && 'GOOGLE_SECOND_CLIENT_SECRET',
    clients.length === 0 && 'GOOGLE_SECOND_APP_CLIENTS',
    !google.redirectUri && 'GOOGLE_REDIRECT_URI'
  ].filter(Boolean);
  if (missing.length > 0) {
    throw new Error(`A second Google app is configured without ${missing.join(', ')}. Set all of it, or none.`);
  }
}
