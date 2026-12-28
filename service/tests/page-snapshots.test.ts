/**
 * The sign-in and set-password pages as a browser receives them, whole: status, headers and markup
 * (maestro US-0415). The `none` snapshots were written from the pages as they stood before a page could
 * take a look, and hold AC-2: with no look and no realm look configured, they are exactly as they were.
 * A change to one of them is a change to every realm that has configured nothing.
 *
 * The OAuth server and the password-link service are stubs: what is under test is what gets rendered.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import express from 'express';
import type { Server } from 'http';
import type { AddressInfo } from 'net';
import { InvalidClientError, InvalidGrantError } from '../src/oauth/errors.js';

const stub = vi.hoisted(() => ({
  startAuthorization: undefined as any,
  completeLocalLogin: undefined as any,
  getLoginContext: undefined as any,
  peek: undefined as any,
  redeem: undefined as any
}));

vi.mock('../src/container.js', () => ({
  oauthServer: {
    startAuthorization: (...a: unknown[]) => stub.startAuthorization(...a),
    completeLocalLogin: (...a: unknown[]) => stub.completeLocalLogin(...a),
    getLoginContext: (...a: unknown[]) => stub.getLoginContext(...a)
  },
  passwordLinkService: {
    peek: (...a: unknown[]) => stub.peek(...a),
    redeem: (...a: unknown[]) => stub.redeem(...a)
  }
}));

const { CONFIG } = await import('../src/config.js');
const { parseRealmLook } = await import('../src/look/rules.js');
const { default: oauthRoutes } = await import('../src/routes/oauth-routes.js');
const { default: passwordRoutes } = await import('../src/routes/password-routes.js');

let server: Server;
let base: string;

beforeAll(async () => {
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use('/oauth2', oauthRoutes);
  app.use(passwordRoutes);
  await new Promise<void>((resolve) => { server = app.listen(0, '127.0.0.1', () => resolve()); });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => { server?.close(); });

const SHOWN_HEADERS = ['content-type', 'cache-control', 'x-frame-options', 'referrer-policy', 'content-security-policy', 'www-authenticate'];

async function received(path: string, form?: Record<string, string>): Promise<string> {
  const res = await fetch(`${base}${path}`, {
    redirect: 'manual',
    ...(form ? { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(form).toString() } : {})
  });
  const headers = SHOWN_HEADERS.flatMap((name) => (res.headers.has(name) ? [`${name}: ${res.headers.get(name)}`] : []));
  return [`HTTP ${res.status}`, ...headers, '', await res.text(), ''].join('\n');
}

const AUTHORIZE = '/oauth2/authorize?client_id=example-web&redirect_uri=https%3A%2F%2Fapp.example.test%2Fcb&code_challenge=abc';
const LOGIN = { login_token: 'tok-snapshot', email: 'person@example.test', password: 'wrong' };
const CONTEXT = { redirectUri: 'https://app.example.test/cb', clientName: 'Example Web', application: { id: 'example', name: 'Example' } };
const snapshot = (name: string) => `./snapshots/pages/${name}.txt`;

describe('with no look and no realm look, the pages are as they were (US-0415 AC-2)', () => {
  it('the sign-in page', async () => {
    stub.startAuthorization = vi.fn(async () => ({ mode: 'login', loginToken: 'tok-snapshot', ...CONTEXT }));
    await expect(await received(AUTHORIZE)).toMatchFileSnapshot(snapshot('none-sign-in'));
  });

  it('the sign-in page asking again', async () => {
    stub.completeLocalLogin = vi.fn(async () => { throw new InvalidGrantError('Invalid credentials'); });
    stub.getLoginContext = vi.fn(async () => CONTEXT);
    await expect(await received('/oauth2/authorize/login', LOGIN)).toMatchFileSnapshot(snapshot('none-sign-in-again'));
  });

  it('an unknown client', async () => {
    stub.startAuthorization = vi.fn(async () => { throw new InvalidClientError('Client not found'); });
    await expect(await received(AUTHORIZE)).toMatchFileSnapshot(snapshot('none-unknown-client'));
  });

  it('the set-password form, asking again, done, and a link that is not valid', async () => {
    stub.peek = vi.fn(async () => ({ email: 'person@example.test' }));
    stub.redeem = vi.fn(async () => ({ email: 'person@example.test' }));
    await expect(await received('/password?token=tok-snapshot')).toMatchFileSnapshot(snapshot('none-password-form'));
    await expect(await received('/password', { token: 'tok-snapshot', password: 'a-fresh-password-1', password_confirm: 'another-password-1' }))
      .toMatchFileSnapshot(snapshot('none-password-again'));
    await expect(await received('/password', { token: 'tok-snapshot', password: 'a-fresh-password-1', password_confirm: 'a-fresh-password-1' }))
      .toMatchFileSnapshot(snapshot('none-password-done'));
    stub.peek = vi.fn(async () => null);
    await expect(await received('/password?token=gone')).toMatchFileSnapshot(snapshot('none-password-invalid'));
  });
});

const MARK = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8" fill="#123456"/></svg>';
const LOOK = {
  name: 'Acme',
  logo: { svg: MARK },
  colors: {
    light: { accent: '#2140b0', background: '#ffffff', text: '#111111' },
    dark: { accent: '#9db4ff', background: '#101218', text: '#f2f2f2' }
  },
  font: 'humanist',
  heading: 'Welcome to Acme',
  line: "Sign in to your shop's account.",
  links: [{ label: 'Privacy', url: 'https://app.example.test/privacy' }]
};

describe.each([
  ['an application\'s look', 'app', { _id: 'example', name: 'Example', look: LOOK }],
  ['the realm\'s look', 'realm', { _id: 'example', name: 'Example' }]
])('each page with %s', (_case, kind, application) => {
  const config = CONFIG as any;
  const before = { issuer: CONFIG.auth.jwtIssuer };
  beforeAll(() => {
    config.auth.jwtIssuer = 'https://id.example.test';
    config.realmLook = parseRealmLook({ REALM_DISPLAY_NAME: 'Example Realm', REALM_ACCENT: '#f4731f', REALM_LOGO_SVG: MARK });
  });
  afterAll(() => {
    config.auth.jwtIssuer = before.issuer;
    config.realmLook = undefined;
  });

  it('the sign-in page', async () => {
    stub.startAuthorization = vi.fn(async () => ({ mode: 'login', loginToken: 'tok-snapshot', ...CONTEXT, application }));
    await expect(await received(AUTHORIZE)).toMatchFileSnapshot(snapshot(`${kind}-sign-in`));
  });

  it('the set-password form', async () => {
    stub.peek = vi.fn(async () => ({ email: 'person@example.test', application }));
    await expect(await received('/password?token=tok-snapshot')).toMatchFileSnapshot(snapshot(`${kind}-password-form`));
  });
});
