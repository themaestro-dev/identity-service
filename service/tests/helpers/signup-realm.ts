/**
 * The realm the sign-up tests run in (US-0577, US-0578): an application `shop` with a catalogue, the web
 * client its policy names, another of its clients, an assistant's client, and an application `plain` with no
 * policy. The test file mocks the key store and Google; this holds what a browser and an operator do over
 * the real routes. Every name and address is made up.
 */
import { createHash } from 'crypto';
import type { Store } from '../../src/db/index.js';
import type { SignupPolicy } from '../../src/models/index.js';
import { fixtures } from './fixtures.js';

export const VERIFIER = 'test-code-verifier-0123456789-abcdefghijklmnop';
export const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
export const REDIRECT = 'https://shop.example.test/callback';

export const policy = (over: Partial<SignupPolicy> = {}): SignupPolicy =>
  ({ perWeek: 10, total: 50, paused: false, role: 'learner', clientId: 'shop-web', ...over });

export async function seedRealm(store: Store): Promise<void> {
  await fixtures.application(store, {
    _id: 'shop', name: 'The Shop', audience: 'shop-ws', roles: [{ key: 'learner' }, { key: 'teacher' }], accountSubject: true,
    resources: ['https://shop.example.test/mcp']
  });
  await fixtures.application(store, { _id: 'plain', name: 'The Plain', audience: 'plain-ws', roles: [{ key: 'member' }] });
  const web = (_id: string, applicationId: string, over: Record<string, unknown> = {}) => fixtures.client(store, {
    _id, name: `Client ${_id}`, applicationId, grantTypes: ['authorization_code'], redirectUris: [REDIRECT], ...over
  });
  await web('shop-web', 'shop');
  await web('shop-other', 'shop');
  await web('shop-assistant', 'shop', { resources: ['https://shop.example.test/mcp'] });
  await web('plain-web', 'plain');
}

export const setPolicy = (store: Store, value: SignupPolicy) => store.applications.update('shop', { signupPolicy: value });

export interface Browser {
  /** Start a sign-in at a client; the query of `extra` goes along. */
  authorize(clientId: string, extra?: Record<string, string>): Promise<Response>;
  /** The whole leg: authorize, then Google sending the browser back. */
  signIn(clientId: string, extra?: Record<string, string>): Promise<Response>;
  /** The token exchange for where the browser was sent. */
  token(clientId: string, location: string): Promise<Response>;
}

export function browser(base: () => string): Browser {
  const authorize = (clientId: string, extra: Record<string, string> = {}) =>
    fetch(`${base()}/oauth2/authorize?${new URLSearchParams({
      client_id: clientId, redirect_uri: REDIRECT, code_challenge: CHALLENGE, state: 'consumer-state', ...extra
    })}`, { redirect: 'manual' });
  return {
    authorize,
    async signIn(clientId, extra) {
      const started = await authorize(clientId, extra);
      // A redirect to Google, or the Google link of a page that offers a password beside it.
      const location = started.headers.get('location')
        ?? /href="(https:\/\/accounts\.google\.test[^"]+)"/.exec(await started.text())?.[1].replace(/&amp;/g, '&');
      if (!location) throw new Error(`no Google leg: ${started.status}`);
      const state = new URL(location).searchParams.get('state')!;
      return fetch(`${base()}/oauth2/callback?${new URLSearchParams({ code: 'g', state })}`, { redirect: 'manual' });
    },
    token: (clientId, location) => fetch(`${base()}/oauth2/token`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code', client_id: clientId, code: new URL(location).searchParams.get('code') ?? '',
        code_verifier: VERIFIER, redirect_uri: REDIRECT
      }).toString()
    })
  };
}

/** Where a redirect goes, as the application reads it. */
export const answered = (res: Response) => new URL(res.headers.get('location')!).searchParams;

/** Every item of the table, as text: what a search for something that must not be there reads. */
export async function everyItem(store: Store): Promise<Record<string, unknown>[]> {
  const items: Record<string, unknown>[] = [];
  for await (const page of store.scan()) items.push(...page);
  return items;
}
