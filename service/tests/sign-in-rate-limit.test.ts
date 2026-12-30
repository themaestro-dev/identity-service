/**
 * US-0576: the sign-in form's refusal for too many submissions is one of the service's own words, so a
 * Dutch page has it in Dutch. The real routes, with a budget of one a minute.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';

vi.hoisted(() => { process.env.AUTH_LOGIN_ATTEMPTS_PER_MINUTE = '1'; });
vi.mock('../src/db/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/db/index.js')>();
  // Nothing here gets as far as a read of the table that finds something.
  const store = { authorizations: { getByLoginToken: async () => null } };
  return { ...actual, getStore: () => store };
});

import oauthRoutes from '../src/routes/oauth-routes.js';

let server: Server;
let base: string;

beforeAll(async () => {
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use('/oauth2', oauthRoutes);
  await new Promise<void>((done) => { server = app.listen(0, '127.0.0.1', () => done()); });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => { server.close(); });

const submit = (fields: Record<string, string>) => fetch(`${base}/oauth2/authorize/login`, {
  method: 'POST', redirect: 'manual',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ login_token: 't', email: 'learner@example.test', password: 'x', ...fields }).toString()
});

describe('POST /oauth2/authorize/login past its budget', () => {
  it('is refused in the language the form says, and in English when it says none it knows', async () => {
    await submit({});
    for (const [fields, sentence] of [
      [{ language: 'nl' }, 'Te veel pogingen. Probeer het zo meteen opnieuw.'],
      [{}, 'Too many requests, retry shortly'],
      [{ language: 'fr' }, 'Too many requests, retry shortly']
    ] as const) {
      const res = await submit(fields);
      expect(res.status).toBe(429);
      expect(res.headers.get('retry-after')).toBeTruthy();
      expect(await res.json()).toEqual({ error: 'slow_down', error_description: sentence });
    }
  });
});
