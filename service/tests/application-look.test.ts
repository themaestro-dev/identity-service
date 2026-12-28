/**
 * US-0415 (maestro ADR-0088 §3): the sign-in and set-password pages take the look of the application a
 * person signs in to, with the realm's look as the fallback and a frame that names the realm. The real
 * admin, OAuth and password routes over a table of the test's own: a look written by an operator, then
 * the pages a browser would get. The names and addresses are made up.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { generateKeyPairSync, createPublicKey, createPrivateKey, createHash, randomBytes } from 'crypto';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import express from 'express';
import { SignJWT } from 'jose';

const { privateKey: testPrivateKeyPem, publicKey: testPublicKeyPem } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const testJwk = createPublicKey(testPublicKeyPem).export({ format: 'jwk' }) as Record<string, string>;

vi.mock('../src/utils/key-store.js', () => ({
  listPublicKeys: vi.fn(async () => [{ kid: 'test-kid', kty: 'RSA', alg: 'RS256', use: 'sig', n: testJwk.n, e: testJwk.e }])
}));

// The process's store (the routes', the services' and the admin layer's) is the test's own table.
const holder = vi.hoisted(() => ({ store: undefined as any }));
vi.mock('../src/db/index.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/db/index.js')>();
  const store = new Proxy({}, { get: (_target, key) => holder.store[key] });
  return { ...actual, getStore: () => store };
});

import { CONFIG } from '../src/config.js';
import { comparableName, contrast, parseLook, parseRealmLook, LookRefused } from '../src/look/rules.js';
import { signInPage } from '../src/look/page.js';
import { sanitiseSvg } from '../src/look/logo.js';
import adminRoutes from '../src/routes/admin-routes.js';
import oauthRoutes from '../src/routes/oauth-routes.js';
import passwordRoutes from '../src/routes/password-routes.js';
import { hashSecret } from '../src/utils/hash.js';
import { fixtures } from './helpers/fixtures.js';
import { testStore, type TestStore } from './helpers/store.js';

const ISSUER = 'https://id.example.test';
const CONSOLE = 'ops-console';
const config = CONFIG as any;

const SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8" fill="#123456"/></svg>';
/** A 1×1 PNG. */
const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==';

const LOOK = {
  name: 'Acme',
  logo: { svg: SVG },
  colors: {
    light: { accent: '#2140b0', background: '#ffffff', text: '#111111' },
    dark: { accent: '#9db4ff', background: '#101218', text: '#f2f2f2' }
  },
  font: 'serif',
  heading: 'Welcome to Acme & "friends"',
  line: "Sign in to your shop's account.",
  links: [{ label: 'Privacy', url: 'https://shop.example.test/privacy' }, { label: 'Help', url: 'https://help.example.test/sign-in' }]
};

const sign = (claims: Record<string, unknown>) =>
  new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: 'test-kid', typ: 'JWT' })
    .setIssuer(CONFIG.auth.jwtIssuer).setAudience('admin').setIssuedAt().setExpirationTime('5m')
    .sign(createPrivateKey(testPrivateKeyPem));
const operator = (azp = CONSOLE) => sign({ sub: 'user-op', roles: [CONFIG.admin.operatorRoles[0]], azp });
const machine = (scope = 'admin') => sign({ cid: 'svc-bound-to-shop', sub: 'svc-bound-to-shop', scope });

let db: TestStore;
let server: Server;
let base: string;
const issuerBefore = CONFIG.auth.jwtIssuer;

beforeAll(async () => {
  config.auth.jwtIssuer = ISSUER;
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(express.json({ limit: '512kb' }));
  app.use('/admin/v1', adminRoutes);
  app.use('/oauth2', oauthRoutes);
  app.use(passwordRoutes);
  await new Promise<void>((resolve) => { server = app.listen(0, '127.0.0.1', () => resolve()); });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  config.auth.jwtIssuer = issuerBefore;
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

beforeEach(async () => {
  db = await testStore();
  holder.store = db.store;
  CONFIG.admin.operatorClients.push(CONSOLE);
  await fixtures.application(db.store, { _id: 'shop', name: 'Acme Shop', audience: 'shop' });
  await fixtures.client(db.store, { _id: 'shop-web', applicationId: 'shop', grantTypes: ['authorization_code'], redirectUris: ['https://shop.example.test/cb'] });
  await fixtures.client(db.store, { _id: 'shop-help', applicationId: 'shop', grantTypes: ['authorization_code'], redirectUris: ['https://help.example.test/cb'] });
  await fixtures.application(db.store, { _id: 'tool', name: 'Other Tool', audience: 'tool' });
  await fixtures.client(db.store, { _id: 'tool-web', applicationId: 'tool', grantTypes: ['authorization_code'], redirectUris: ['https://tool.example.test/cb'] });
});
afterEach(async () => {
  CONFIG.admin.operatorClients.length = 0;
  config.realmLook = undefined;
  await db.drop();
});

const api = async (method: string, path: string, body?: unknown, token?: string) =>
  fetch(`${base}/admin/v1${path}`, {
    method,
    headers: { authorization: `Bearer ${token ?? await operator()}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
const save = (look: unknown, id = 'shop', token?: string) => api('PUT', `/applications/${id}/look`, { look }, token);
const stored = async (id = 'shop') => (await db.store.applications.get(id))?.look;

const authorizeUrl = (client: string, redirect: string) =>
  `${base}/oauth2/authorize?${new URLSearchParams({ client_id: client, redirect_uri: redirect, code_challenge: 'abc' })}`;
const signInOf = async (client: 'shop-web' | 'tool-web') => {
  const res = await fetch(authorizeUrl(client, `https://${client.split('-')[0]}.example.test/cb`), { redirect: 'manual' });
  expect(res.status).toBe(200);
  return { res, html: await res.text() };
};

const realm = () => parseRealmLook({
  REALM_DISPLAY_NAME: 'Example Realm', REALM_ACCENT: '#f4731f',
  REALM_LOGO_SVG: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2 2"><circle cx="1" cy="1" r="1"/></svg>'
});

const logoIn = (html: string): string => {
  const data = /<img src="data:image\/svg\+xml;base64,([^"]+)"/.exec(html)?.[1];
  return data ? Buffer.from(data, 'base64').toString('utf8') : '';
};

async function passwordLink(applicationId?: string): Promise<string> {
  await fixtures.user(db.store, { _id: 'user-p', email: 'person@example.test', passwordHash: hashSecret('temporary-password-1') });
  const res = await api('POST', '/users/password-link', { email: 'person@example.test', ...(applicationId ? { applicationId } : {}) });
  expect(res.status).toBe(201);
  return new URL((await res.json()).url).search;
}

describe("the sign-in page takes the application's look (AC-1)", () => {
  it('shows every part of it to its own client, and none of it to another application\'s', async () => {
    expect((await save(LOOK)).status).toBe(200);
    const { html } = await signInOf('shop-web');
    expect(html).toContain('<span>Acme</span>');
    expect(logoIn(html)).toBe(SVG);
    expect(html).toContain('body { background: #ffffff; color: #111111; }');
    expect(html).toContain('button { background: #2140b0; color: #ffffff; }');
    expect(html).toMatch(/@media \(prefers-color-scheme: dark\) \{\n {2}body \{ background: #101218; color: #f2f2f2; \}\n {2}button \{ background: #9db4ff; color: #101218; \}/);
    expect(html).toContain('font-family: Charter,');
    expect(html).toContain('<h1>Welcome to Acme &amp; &quot;friends&quot;</h1>');
    expect(html).toContain('<p class="line">Sign in to your shop&#39;s account.</p>');
    expect(html).toContain('<a href="https://shop.example.test/privacy" target="_blank" rel="noopener noreferrer">Privacy</a>');
    expect(html).toContain('<a href="https://help.example.test/sign-in" target="_blank" rel="noopener noreferrer">Help</a>');

    const other = (await signInOf('tool-web')).html;
    for (const part of ['Acme', '#2140b0', 'Charter', '<img', 'shop.example.test/privacy', 'class="brand"']) expect(other).not.toContain(part);
  });

  it("gives another application the realm's look, never this one's", async () => {
    await save(LOOK);
    config.realmLook = realm();
    const { html } = await signInOf('tool-web');
    expect(html).toContain('<span>Example Realm</span>');
    expect(logoIn(html)).toContain('<circle');
    expect(html).toContain('button { background: #f4731f; color: #000000; }');
    expect(html).toContain('Signing in to <strong>Other Tool</strong>');
    expect(html).not.toContain('Acme');
    // And the application with a look keeps its own, the realm's accent and logo nowhere in it.
    const own = (await signInOf('shop-web')).html;
    expect(own).not.toContain('#f4731f');
    expect(logoIn(own)).toBe(SVG);
  });

  it("calls a look with no name by the application's own", async () => {
    await save({ heading: 'Come in' });
    expect((await signInOf('shop-web')).html).toContain('<div class="brand"><span>Acme Shop</span></div>');
  });

  it('keeps the look on the page that asks again after a wrong password', async () => {
    await save(LOOK);
    const first = (await signInOf('shop-web')).html;
    const token = /name="login_token" value="([^"]+)"/.exec(first)![1];
    const again = await fetch(`${base}/oauth2/authorize/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ login_token: token, email: 'nobody@example.test', password: 'wrong-password' })
    });
    const html = await again.text();
    expect(again.status).toBe(401);
    expect(html).toContain('Invalid credentials');
    expect(logoIn(html)).toBe(SVG);
    expect(html).toContain('Signing in to <strong>Acme Shop</strong>');
    expect(again.headers.get('content-security-policy')).toContain("form-action 'self' https://shop.example.test;");
  });

  it('a stored look that no longer passes its rules is not shown', async () => {
    await db.store.applications.update('shop', { look: { heading: '<script>alert(1)</script>' } });
    const { html } = await signInOf('shop-web');
    expect(html).not.toContain('<script');
    expect(html).not.toContain('class="brand"');
  });

  it('a save of an application\'s other parts, or a reseed of them, leaves the look', async () => {
    await save(LOOK);
    await api('PUT', '/applications/shop/roles', { roles: [{ key: 'admin' }] });
    await db.store.applications.upsert('shop', { name: 'Acme Shop', audience: 'shop', roles: [], resources: [] });
    expect((await stored())?.name).toBe('Acme');
  });
});

describe("the set-password page, and the realm's look as the fallback (AC-2)", () => {
  it('a link given for an application opens in its look, through to the password being set', async () => {
    await save(LOOK);
    config.realmLook = realm();
    const query = await passwordLink('shop');
    const form = await (await fetch(`${base}/password${query}`)).text();
    expect(logoIn(form)).toBe(SVG);
    expect(form).toContain('<h1>Set your password</h1>'); // the look's heading is about signing in
    expect(form).not.toContain('Welcome to Acme');
    expect(form).toContain('Signing in to <strong>Acme Shop</strong>');
    expect(form).toContain('>Privacy</a>');
    expect(form).toContain('.who, .hint { color: #111111; }');

    const done = await fetch(`${base}/password`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: new URLSearchParams(query).get('token')!, password: 'a-fresh-password-1', password_confirm: 'a-fresh-password-1' })
    });
    const html = await done.text();
    expect(html).toContain('<h1>Password set</h1>');
    expect(logoIn(html)).toBe(SVG);
  });

  it.each([
    ['given for no application', undefined],
    ['given for an application with no look', 'tool']
  ])("a link %s opens in the realm's look", async (_case, applicationId) => {
    await save(LOOK);
    config.realmLook = realm();
    const html = await (await fetch(`${base}/password${await passwordLink(applicationId)}`)).text();
    expect(html).toContain('<span>Example Realm</span>');
    expect(html).not.toContain('Acme');
    expect(html).toContain('<footer class="realm">');
  });

  it('a link that is not valid opens in the realm\'s look', async () => {
    config.realmLook = realm();
    const res = await fetch(`${base}/password?token=gone`);
    expect(res.status).toBe(404);
    expect(await res.text()).toContain('<span>Example Realm</span>');
  });

  it('a link for an application that is not there is refused', async () => {
    await fixtures.user(db.store, { _id: 'user-p', email: 'person@example.test' });
    const res = await api('POST', '/users/password-link', { email: 'person@example.test', applicationId: 'nothing' });
    expect(res.status).toBe(404);
    expect((await res.json()).error).toBe('application_not_found');
  });

  it("an unknown client is refused on a page in the realm's look, and without one by the OAuth error as before", async () => {
    const url = authorizeUrl('nobody', 'https://shop.example.test/cb');
    const bare = await fetch(url, { redirect: 'manual' });
    expect(bare.status).toBe(401);
    expect((await bare.json()).error).toBe('invalid_client');

    config.realmLook = realm();
    const res = await fetch(url, { redirect: 'manual' });
    const html = await res.text();
    expect(res.status).toBe(401);
    expect(res.headers.get('content-type')).toContain('text/html');
    expect(html).toContain('This application is not known');
    expect(html).toContain('<span>Example Realm</span>');
    expect(html).not.toContain('<form');
  });

  it('REALM_DISPLAY_NAME, REALM_ACCENT and REALM_LOGO_SVG are held to the same rules, and a bad one stops the start', () => {
    expect(parseRealmLook({})).toBeUndefined();
    expect(parseRealmLook({ REALM_DISPLAY_NAME: ' ', REALM_ACCENT: '', REALM_LOGO_SVG: '' })).toBeUndefined();
    expect(parseRealmLook({ REALM_ACCENT: '#ABC' })).toEqual({ accent: '#aabbcc' });
    expect(() => parseRealmLook({ REALM_DISPLAY_NAME: 'x'.repeat(61) })).toThrow(/^REALM_DISPLAY_NAME is refused: it must be at most 60/);
    expect(() => parseRealmLook({ REALM_DISPLAY_NAME: '<b>x</b>' })).toThrow(/^REALM_DISPLAY_NAME/);
    expect(() => parseRealmLook({ REALM_ACCENT: 'orange' })).toThrow(/^REALM_ACCENT is refused: it must be a hex colour/);
    expect(() => parseRealmLook({ REALM_LOGO_SVG: '<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>' })).toThrow(/^REALM_LOGO_SVG is refused: the element <script>/);
  });
});

describe('the frame is the issuer\'s, whatever the look (AC-3)', () => {
  it("writes the registered name, keeps the form, and names the realm and its host below it", async () => {
    await save(LOOK);
    config.realmLook = realm();
    const { html } = await signInOf('shop-web');
    expect(html).toContain('<p class="client">Signing in to <strong>Acme Shop</strong></p>');
    expect(html).toContain('<footer class="realm">Sign-in is provided by <strong>Example Realm</strong> at <strong>id.example.test</strong></footer>');
    expect(html).toContain('<form method="post" action="/oauth2/authorize/login" autocomplete="on">');
    expect(html).toContain('<label for="email">Email</label>');
    expect(html).toContain('<label for="password">Password</label>');
    expect(html).toContain('<button type="submit">Sign in</button>');
    // The line and the footer are painted in the system's own colours and type, after every rule of the look.
    const frameRule = html.indexOf('.client, .realm, .preview { background: Canvas; color: CanvasText;');
    expect(frameRule).toBeGreaterThan(html.lastIndexOf('#9db4ff'));
  });

  it('names the host alone where the realm has no name, and the public pages\' host where the page is served on it', async () => {
    await save(LOOK);
    expect((await signInOf('shop-web')).html).toContain('Sign-in is provided by <strong>id.example.test</strong></footer>');
    config.oauth.publicPagesBaseUrl = 'https://app.example.test';
    try {
      expect((await signInOf('shop-web')).html).toContain('Sign-in is provided by <strong>app.example.test</strong></footer>');
    } finally {
      config.oauth.publicPagesBaseUrl = undefined;
    }
  });

  it.each(['css', 'style', 'script', 'html', 'action', 'fields', 'footer', 'signingInTo', 'google', 'backgroundImage', 'fontUrl'])(
    'a look has no field %s', async (field) => {
      const res = await save({ name: 'Acme', [field]: 'x' });
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ error: 'invalid_look', field });
      expect(await stored()).toBeUndefined();
    });
});

describe("a look's words stay words: none shows nothing, stacks or draws outside its box (AC-3)", () => {
  /** What shows nothing, put in or after another application's name. */
  const UNSEEN: [string, string][] = [
    ['a variation selector after', 'Other Tool\uFE0F'],
    ['a grapheme joiner inside', 'Other To\u034Fol'],
    ['a Hangul filler after', 'Other Tool\u3164'],
    ['a Mongolian selector inside', 'Other To\u180Bol'],
    ['a supplementary selector after', 'Other Tool\u{E0100}'],
    ['a blank Braille pattern after', 'Other Tool\u2800']
  ];

  it.each(UNSEEN)("a name with %s does not pass for the other's", async (_case, name) => {
    const res = await save({ name });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'invalid_look', field: 'name' });
    expect(await stored()).toBeUndefined();
    // The second line: were one let in, the comparison would still read the two names as one.
    expect(comparableName(name)).toBe(comparableName('Other Tool'));
  });

  it.each([
    ['only a Hangul filler', '\u3164'],
    ['only a blank Braille pattern', '\u2800'],
    ['only combining marks', '\u0301'],
    ['a zero-width joiner', 'Ac\u200Dme'],
    ['a private-use character', 'Acme \uE000'],
    ['an unassigned character', 'Acme \u{0378}']
  ])('every text refuses %s, naming its field', async (_case, value) => {
    for (const [look, field] of [
      [{ name: value }, 'name'], [{ heading: value }, 'heading'], [{ line: value }, 'line'],
      [{ links: [{ label: value, url: 'https://shop.example.test/p' }] }, 'links[0].label']
    ] as const) {
      const res = await save(look);
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ error: 'invalid_look', field });
    }
  });

  it.each([
    ['ten letters each under fifteen marks', { line: `W${'\u0333'.repeat(15)}`.repeat(10) }, 'line'],
    ['one letter under 159 marks', { line: `W${'\u0301'.repeat(159)}` }, 'line'],
    ['a label with marks above it', { links: [{ label: `Help${'\u030D'.repeat(20)}`, url: 'https://shop.example.test/p' }] }, 'links[0].label'],
    ['five marks on one letter', { heading: `a${'\u0301'.repeat(5)}` }, 'heading']
  ])('refuses %s', async (_case, look, field) => {
    const res = await save(look);
    expect(res.status).toBe(400);
    expect((await res.json()).field).toBe(field);
  });

  it.each([
    ['Vietnamese, decomposed', 'Đăng nhập tiếng Việt để tiếp tục'.normalize('NFD')],
    ['Arabic with its vowel marks', 'مَرْحَبًا بِكُمْ، مُحَمَّدٌ'],
    ['Hebrew with points and cantillation', 'בְּרֵאשִׁ֖ית בָּרָ֣א אֱלֹהִ֑ים'],
    ['Devanagari', 'हिन्दी में साइन इन करें'],
    ['Thai', 'เข้าสู่ระบบที่นี่ ผู้ใช้ใหม่'],
    ['four marks on one letter', `a${'\u0301'.repeat(4)}`],
    ['an emoji with no selector', 'Welcome 🙂']
  ])('takes %s as it is', (_case, line) => {
    expect(parseLook({ line })).toEqual({ line });
  });

  it("holds the realm's name from the environment to the same", () => {
    for (const name of ['Realm\uFE0F', '\u3164', 'Realm\u2800', `R${'\u0333'.repeat(5)}`]) {
      expect(() => parseRealmLook({ REALM_DISPLAY_NAME: name })).toThrow(/^REALM_DISPLAY_NAME is refused/);
    }
  });

  it("paints the look's words, and the frame's, only inside their own boxes", () => {
    const html = signInPage({ frame: { look: { heading: 'H', line: 'L' }, applicationName: 'A', realm: { host: 'id.example.test' } } });
    expect(html).toContain('.brand, h1, .line, .links a, .client, .realm { overflow: hidden; overflow: clip; }');
  });
});

describe('a write of a look is refused, naming the field (AC-4)', () => {
  const light = LOOK.colors.light;
  const colors = (scheme: 'light' | 'dark', change: Record<string, string>) =>
    ({ colors: { ...LOOK.colors, [scheme]: { ...LOOK.colors[scheme], ...change } } });
  const svg = (inner: string, rootAttributes = '') => ({ logo: { svg: `<svg xmlns="http://www.w3.org/2000/svg"${rootAttributes}>${inner}</svg>` } });
  const link = (url: string, label = 'Privacy') => ({ links: [{ label, url }] });
  /** A PNG with one more chunk of `size` bytes before its end. */
  const bigPng = (size: number) => {
    const bytes = Buffer.from(PNG, 'base64');
    const chunk = Buffer.alloc(size + 12);
    chunk.writeUInt32BE(size, 0);
    chunk.write('tEXt', 4, 'latin1');
    return Buffer.concat([bytes.subarray(0, -12), chunk, bytes.subarray(-12)]).toString('base64');
  };

  const REFUSED: [string, unknown, string][] = [
    ['a name of 61 characters', { name: 'x'.repeat(61) }, 'name'],
    ['a heading of 81', { heading: 'x'.repeat(81) }, 'heading'],
    ['a line of 161', { line: 'x'.repeat(161) }, 'line'],
    ['a link label of 41', link('https://shop.example.test/p', 'x'.repeat(41)), 'links[0].label'],
    ['markup in the name', { name: '<b>Acme</b>' }, 'name'],
    ['markup in the heading', { heading: 'Hello <img src=x onerror=alert(1)>' }, 'heading'],
    ['markup in the line', { line: 'a > b' }, 'line'],
    ['markup in a label', link('https://shop.example.test/p', '<i>x</i>'), 'links[0].label'],
    ['a text-direction mark', { name: 'Acme\u202Egnp.exe' }, 'name'],
    ['a line break', { heading: 'one\ntwo' }, 'heading'],
    ['an empty heading', { heading: '  ' }, 'heading'],
    ['a text that is not one', { heading: ['x'] }, 'heading'],
    ['a named colour', colors('light', { accent: 'red' }), 'colors.light.accent'],
    ['a colour with alpha', colors('light', { background: '#ffffff80' }), 'colors.light.background'],
    ['CSS in a colour', colors('dark', { text: '#fff; } body { display: none' }), 'colors.dark.text'],
    ['a url() as a colour', colors('dark', { accent: 'url(https://evil.example.test/x)' }), 'colors.dark.accent'],
    ['text too close to the background', colors('light', { text: '#888888' }), 'colors.light.text'],
    ["an accent too close to the button's text", colors('light', { accent: '#7a7a7a' }), 'colors.light.accent'],
    ['the same in the dark', colors('dark', { accent: '#75757a' }), 'colors.dark.accent'],
    ['only the light colours', { colors: { light } }, 'colors.dark'],
    ['a fourth colour', colors('light', { border: '#000000' }), 'colors.light.border'],
    ['a font that is not on the list', { font: 'Comic Sans MS' }, 'font'],
    ["a font's address", { font: 'https://fonts.example.test/x.woff2' }, 'font'],
    ['a font that is a property of every object', { font: 'toString' }, 'font'],
    ['a script in the logo', svg('<script>alert(1)</script>'), 'logo'],
    ['a handler on the logo', svg('<rect onload="alert(1)"/>'), 'logo'],
    ['a handler on its root', svg('', ' onload="alert(1)"'), 'logo'],
    ['a stylesheet', svg('<style>body{display:none}</style>'), 'logo'],
    ['a style attribute', svg('<rect style="fill:red"/>'), 'logo'],
    ['HTML inside it', svg('<foreignObject><body xmlns="http://www.w3.org/1999/xhtml"/></foreignObject>'), 'logo'],
    ['an image from elsewhere', svg('<image href="https://evil.example.test/x.png"/>'), 'logo'],
    ['a link', svg('<a href="javascript:alert(1)"><rect/></a>'), 'logo'],
    ['an href', svg('<rect href="#a"/>'), 'logo'],
    ['a use of another file', svg('<use href="https://evil.example.test/x.svg#a"/>'), 'logo'],
    ['an animation', svg('<rect><set attributeName="fill" to="red"/></rect>'), 'logo'],
    ['a fill from elsewhere', svg('<rect fill="url(https://evil.example.test/x.svg#a)"/>'), 'logo'],
    ['the same written with a CSS escape', svg('<rect fill="u\\72l(https://evil.example.test/x)"/>'), 'logo'],
    ['the same written as an entity', svg('<rect fill="&#117;rl(https://evil.example.test/x)"/>'), 'logo'],
    ['the same split by a CSS comment', svg('<rect fill="url/**/(https://evil.example.test/x)"/>'), 'logo'],
    ['another CSS function', svg('<rect fill="image-set(\'https://evil.example.test/x\' 1x)"/>'), 'logo'],
    ['a DOCTYPE with an entity', { logo: { svg: `<!DOCTYPE svg [<!ENTITY a "b">]>${SVG}` } }, 'logo'],
    ['a CDATA section', svg('<title><![CDATA[<script/>]]></title>'), 'logo'],
    ['a processing instruction', { logo: { svg: `<?xml-stylesheet href="https://evil.example.test/x.css"?>${SVG}` } }, 'logo'],
    ['an element of another namespace', svg('<h:script xmlns:h="http://www.w3.org/1999/xhtml"/>'), 'logo'],
    ['another default namespace', svg('<g xmlns="http://www.w3.org/1999/xhtml"/>'), 'logo'],
    ['no namespace', { logo: { svg: '<svg><rect/></svg>' } }, 'logo'],
    ['markup after the drawing', { logo: { svg: `${SVG}<script/>` } }, 'logo'],
    ['tags that do not match', svg('<g></rect>'), 'logo'],
    ['an HTML page', { logo: { svg: '<html><body/></html>' } }, 'logo'],
    ['an SVG over 16 KB', svg(`<title>${'x'.repeat(16 * 1024)}</title>`), 'logo'],
    ['a PNG that is not one', { logo: { png: Buffer.from('<svg/>'.repeat(20)).toString('base64') } }, 'logo'],
    ['a PNG with bytes after its end', { logo: { png: Buffer.concat([Buffer.from(PNG, 'base64'), Buffer.from('<script>')]).toString('base64') } }, 'logo'],
    ['a PNG over 16 KB', { logo: { png: bigPng(16 * 1024) } }, 'logo'],
    ['a logo by address', { logo: { url: 'https://evil.example.test/x.png' } }, 'logo.url'],
    ['both kinds of logo', { logo: { svg: SVG, png: PNG } }, 'logo'],
    ['three links', { links: [0, 1, 2].map(() => ({ label: 'x', url: 'https://shop.example.test/p' })) }, 'links'],
    ['a link over plain http', link('http://shop.example.test/p'), 'links[0].url'],
    ['a javascript: link', link('javascript:alert(1)'), 'links[0].url'],
    ['a link on a host no client of the application names', link('https://evil.example.test/p'), 'links[0].url'],
    ["a link on another application's host", link('https://tool.example.test/p'), 'links[0].url'],
    ['a link on a subdomain', link('https://a.shop.example.test/p'), 'links[0].url'],
    ['a link on another port', link('https://shop.example.test:8443/p'), 'links[0].url'],
    ['a link with a user in it', link('https://shop.example.test@evil.example.test/p'), 'links[0].url'],
    ['a whole look over 24 KB', {
      logo: { png: bigPng(15 * 1024) },
      links: [0, 1].map(() => ({ label: 'x', url: `https://shop.example.test/${'p'.repeat(2000)}` }))
    }, 'look'],
    ['a look that is not an object', 'Acme', 'look']
  ];

  it.each(REFUSED)('%s', async (_case, look, field) => {
    await save({ heading: 'As it was' });
    const res = await save(look);
    const answer = await res.json();
    expect(answer).toMatchObject({ error: 'invalid_look', field });
    expect(res.status).toBe(400);
    expect(answer.error_description).toContain(field === 'look' ? 'the look' : `look.${field}`);
    expect(await stored()).toEqual({ heading: 'As it was' });
  });

  it('takes each value at its limit, and a link on any of the application\'s own hosts', async () => {
    const look = {
      name: 'é'.repeat(60), heading: '🙂'.repeat(80), line: 'x'.repeat(160),
      links: [{ label: 'x'.repeat(40), url: 'https://help.example.test/p' }]
    };
    expect((await save(look)).status).toBe(200);
    expect((await save({ logo: { png: PNG }, colors: LOOK.colors, font: 'mono' })).status).toBe(200);
    expect((await signInOf('shop-web')).html).toContain(`<img src="data:image/png;base64,${PNG}" alt="">`);
  });

  it("draws the button's text in the background or the text colour, whichever stands out more", async () => {
    // White on this orange is 2.9 to 1; the look's dark text on it is over 6, so it is what the button gets.
    expect((await save(colors('light', { accent: '#f4731f' }))).status).toBe(200);
    expect((await signInOf('shop-web')).html).toContain('button { background: #f4731f; color: #111111; }');
  });

  it('checks contrast as WCAG counts it', () => {
    expect(contrast('#000000', '#ffffff')).toBeCloseTo(21, 5);
    expect(contrast('#767676', '#ffffff')).toBeGreaterThanOrEqual(4.5);
    expect(contrast('#777777', '#ffffff')).toBeLessThan(4.5);
  });

  it.each([
    ["another application's name", 'Other Tool'],
    ['the same in another case and spacing', '  other   TOOL '],
    ['the same in full-width letters', 'Ｏｔｈｅｒ Ｔｏｏｌ']
  ])('a name that is %s', async (_case, name) => {
    const res = await save({ name });
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ error: 'name_held', field: 'name' });
    expect(await stored()).toBeUndefined();
  });

  it("another application's name even where its registered name holds an invisible joiner or a blank", async () => {
    for (const registered of ['Other To\u200Dol', 'Other\u2800Tool', 'Other Tool\u3164']) {
      expect(comparableName(registered)).toBe(comparableName('Other Tool'));
    }
  });

  it("a name another application's look already holds; an application keeps its own", async () => {
    expect((await save({ name: 'Acme Shop' })).status).toBe(200);
    expect((await save({ name: 'Acme' })).status).toBe(200);
    expect((await save({ name: 'acme' }, 'tool')).status).toBe(409);
    expect((await save({ name: 'Acme' })).status).toBe(200);
  });

  it('two writes at once do not both take one name', async () => {
    const answers = await Promise.all([save({ name: 'Harbour' }, 'shop'), save({ name: 'Harbour' }, 'tool')]);
    expect(answers.map((a) => a.status).sort()).toEqual([200, 409]);
  });

  it.each([
    ['a client-credentials token with the admin scope', () => machine()],
    ['one with the applications scope', () => machine('admin:clients')]
  ])('%s writes and previews no look', async (_case, token) => {
    for (const res of [await save(LOOK, 'shop', await token()), await api('POST', '/applications/shop/look/preview', { look: LOOK }, await token())]) {
      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe('forbidden');
    }
    expect(await stored()).toBeUndefined();
    // Reading stays with the other registration reads.
    expect((await api('GET', '/applications/shop/look', undefined, await token())).status).toBe(200);
  });

  it("an operator's token from a client that is not named writes no look", async () => {
    const res = await save(LOOK, 'shop', await operator('shop-web'));
    expect(res.status).toBe(403);
    expect(await stored()).toBeUndefined();
  });

  it('no token, no application, and no look in the body are refused', async () => {
    expect((await fetch(`${base}/admin/v1/applications/shop/look`)).status).toBe(401);
    expect((await save(LOOK, 'nothing')).status).toBe(404);
    expect((await api('GET', '/applications/nothing/look')).status).toBe(404);
    await save({ heading: 'As it was' });
    const empty = await api('PUT', '/applications/shop/look', {});
    expect(await empty.json()).toMatchObject({ field: 'look' });
    expect(await stored()).toEqual({ heading: 'As it was' });
  });
});

describe('the headers of a page with a look (AC-5)', () => {
  const directives = (res: Response) => Object.fromEntries(
    (res.headers.get('content-security-policy') ?? '').split(';').map((d) => d.trim().split(' ')).map(([name, ...values]) => [name, values.join(' ')]));

  it('the sign-in page: nothing fetched, no script, data: images, the form to itself and the client\'s origin', async () => {
    await save(LOOK);
    const { res, html } = await signInOf('shop-web');
    expect(directives(res)).toEqual({
      'default-src': "'none'", 'style-src': "'unsafe-inline'", 'img-src': 'data:',
      'form-action': "'self' https://shop.example.test", 'frame-ancestors': "'none'", 'base-uri': "'none'"
    });
    expect(html).not.toContain('<script');
    expect(html).not.toContain('<link');
    expect(html).not.toContain('@import');
    expect(html).not.toContain('@font-face');
    expect(html).not.toMatch(/url\(/);
    expect([...html.matchAll(/\ssrc="([^"]*)"/g)].every(([, src]) => src.startsWith('data:'))).toBe(true);
  });

  it('the set-password page: form-action its own origin alone', async () => {
    await save(LOOK);
    const res = await fetch(`${base}/password${await passwordLink('shop')}`);
    expect(directives(res)).toEqual({
      'default-src': "'none'", 'style-src': "'unsafe-inline'", 'img-src': 'data:',
      'form-action': "'self'", 'frame-ancestors': "'none'", 'base-uri': "'none'"
    });
    expect(res.headers.get('cache-control')).toBe('no-store');
  });
});

describe('a preview, and the audit (AC-6)', () => {
  const audited = async () => (await db.store.audit.latest(50)).filter((e) => e.action === 'application.setLook');

  it('answers the sign-in page with the unsaved look, marked, posting nowhere, and saves nothing', async () => {
    const res = await api('POST', '/applications/shop/look/preview', { look: LOOK });
    const html = await res.text();
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/html');
    expect(res.headers.get('content-security-policy')).toContain("form-action 'none'");
    expect(html).toContain('http-equiv="Content-Security-Policy"');
    expect(html).toContain('Preview: nobody can sign in here, and nothing is saved.');
    expect(html).toContain('<form method="dialog" autocomplete="off">');
    expect(html).not.toContain('action="');
    expect(html).not.toContain('login_token');
    expect(html).not.toContain('autofocus');
    expect(logoIn(html)).toBe(SVG);
    expect(html).toContain('Signing in to <strong>Acme Shop</strong>');
    expect(await stored()).toBeUndefined();
    expect(await audited()).toEqual([]);
  });

  it('is refused by the rules a save is', async () => {
    const res = await api('POST', '/applications/shop/look/preview', { look: { name: 'Other Tool' } });
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ field: 'name' });
  });

  it('records each write of a look and who made it; a refused one writes nothing', async () => {
    await save(LOOK);
    await save({ heading: '<x>' });
    await save(null);
    const entries = (await audited()).reverse();
    expect(entries).toMatchObject([
      { principalSubject: 'user-op', targetType: 'application', targetId: 'shop', method: 'PUT', status: 200, meta: { fields: ['name', 'logo', 'colors', 'font', 'heading', 'line', 'links'] } },
      { principalSubject: 'user-op', targetId: 'shop', meta: { removed: true } }
    ]);
    expect(entries[0].meta!.digest).toBe(createHash('sha256').update(JSON.stringify(parseLook(LOOK))).digest('hex'));
    expect(await stored()).toBeUndefined();
    expect((await (await api('GET', '/applications/shop/look')).json())).toEqual({ look: null });
  });

  it('reads the look as it is kept, and leaves it off the application\'s own reads', async () => {
    await save(LOOK);
    expect((await (await api('GET', '/applications/shop/look')).json()).look).toEqual(parseLook(LOOK));
    expect((await (await api('GET', '/applications/shop')).json()).look).toBeUndefined();
    const listed = (await (await api('GET', '/applications')).json()).applications;
    expect(listed.every((a: object) => !('look' in a))).toBe(true);
  });
});

describe('what is kept of a logo', () => {
  it('is the drawing itself, written one way, which reads back as itself', () => {
    const exported = `﻿<?xml version="1.0" encoding="UTF-8"?>
<!-- Generator: a drawing tool -->
<svg version="1.1" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 100 40" aria-label="Logo (mark)">
  <title>Acme &amp; co > all</title>
  <defs><linearGradient id="a" x1="0" x2="1"><stop offset="0" stop-color="rgb(1, 2, 3)"/><stop offset="1" stop-color='#fff' /></linearGradient></defs>
  <g transform="translate(2 2) scale(.5)"><path fill="url(#a)" d="M0 0L10
    10z"/><text x="12" y="30" font-family='"Some Face", sans-serif'>Acme</text></g >
</svg>
`;
    const kept = sanitiseSvg(exported);
    expect(kept.startsWith('<svg version="1.1" xmlns="http://www.w3.org/2000/svg"')).toBe(true);
    expect(kept).not.toContain('<!--');
    expect(kept).not.toContain('<?xml');
    expect(kept).toContain('<title>Acme &amp; co &gt; all</title>');
    expect(kept).toContain("font-family=\"'Some Face', sans-serif\"");
    expect(kept).toContain('fill="url(#a)"');
    expect(sanitiseSvg(kept)).toBe(kept);
    expect(parseLook(parseLook({ logo: { svg: exported } }))).toEqual({ logo: { svg: kept } });
  });

  it.each(['&#0;', '&#x0;', '&#8;', '&#xB;', '&#31;', '&#xD800;', '&#xFFFE;', '&#1114112;', '&#x110000;'])(
    'refuses a reference to a character XML does not allow, %s', (reference) => {
      expect(() => sanitiseSvg(`<svg xmlns="http://www.w3.org/2000/svg"><title>a${reference}b</title></svg>`)).toThrow(/XML does not allow|entity/);
    });

  it('keeps a reference to a character XML allows', () => {
    const svg = '<svg xmlns="http://www.w3.org/2000/svg"><title>&#9;&#x41;&#65;&#x10FFFF;&amp;</title></svg>';
    expect(sanitiseSvg(svg)).toBe(svg);
  });

  it('refuses with the rules of a look, as a LookRefused', () => {
    expect(() => parseLook({ logo: { svg: '<svg/>' } })).toThrow(LookRefused);
    expect(() => sanitiseSvg(`<svg xmlns="http://www.w3.org/2000/svg">${'<g>'.repeat(40)}${'</g>'.repeat(40)}</svg>`)).toThrow(/nested too deeply/);
    // Random bytes are refused, never a crash.
    for (let i = 0; i < 50; i += 1) expect(() => sanitiseSvg(`<svg ${randomBytes(40).toString('latin1')}`)).toThrow();
  });
});
