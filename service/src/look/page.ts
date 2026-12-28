/**
 * The pages a person sees at this issuer — sign in, set a password, and the refusal of an unknown client —
 * hand-rendered: the service ships no view engine, no script and no stylesheet but the page's own. Every
 * interpolated value is escaped.
 *
 * A page takes a look where there is one (maestro ADR-0088 §3, US-0415): the application's, else the
 * realm's. A look's words are painted only inside their own boxes, so none is drawn over the form or the
 * frame. With a look it also carries the issuer's frame, which no field of a look reaches: the line
 * *Signing in to …*, written from the application's registered name, and a footer naming the realm and
 * its host, both in the system's own colours and type. With neither look there is no frame and nothing is
 * added: the page is what it was before looks, byte for byte (tests/page-snapshots.test.ts).
 */
import type { ApplicationDocument } from '../models/index.js';
import logger from '../utils/logger.js';
import {
  buttonText, FONT_STACKS, parseLook, standsOutOn,
  type ApplicationLook, type LookColors, type LookLogo, type RealmLook
} from './rules.js';

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** What a framed page is made of: the look it takes, and what the issuer says whatever the look says. */
export interface Frame {
  look: Omit<ApplicationLook, 'logo'> & { logo?: LookLogo; accent?: string };
  /** The application's registered name, where the page knows the application. */
  applicationName?: string;
  realm: { name?: string; host: string };
}

export type FramedApplication = Pick<ApplicationDocument, '_id' | 'name' | 'look'>;

/** A stored look is checked again before it is put on a page; one that no longer passes is not shown. */
function kept(application: FramedApplication): ApplicationLook | undefined {
  if (!application.look) return undefined;
  try {
    return parseLook(application.look);
  } catch (error) {
    logger.warn({ applicationId: application._id, err: error }, 'look: the stored look does not pass its rules; the realm\'s is shown');
    return undefined;
  }
}

const hostOf = (base: string): string => (URL.canParse(base) ? new URL(base).host : '') || base;

/**
 * Whose look a page takes (§3.2): the application's own, else the realm's, else none — and then no frame.
 * `pageBase` is where the page is served from, whose host the footer names.
 */
export function frameFor(input: { application?: FramedApplication; realmLook?: RealmLook; pageBase: string }): Frame | undefined {
  const { application, realmLook } = input;
  const own = application ? kept(application) : undefined;
  if (!own && !realmLook) return undefined;
  return {
    look: own ? { ...own, name: own.name ?? application!.name } : { name: realmLook!.name, accent: realmLook!.accent, logo: realmLook!.logo },
    applicationName: application?.name,
    realm: { name: realmLook?.name, host: hostOf(input.pageBase) }
  };
}

/** The headers of every page: never cached, never framed, no script, nothing fetched. */
export function pageHeaders(frame: Frame | undefined, formAction = "'self'"): Record<string, string> {
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy':
      `default-src 'none'; style-src 'unsafe-inline';${frame ? ' img-src data:;' : ''} form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`
  };
}

const SYSTEM_FONT = 'system-ui, -apple-system, "Segoe UI", sans-serif';

function frameCss({ look }: Frame): string {
  const paint = (c: LookColors) => `  body { background: ${c.background}; color: ${c.text}; }
  button { background: ${c.accent}; color: ${buttonText(c)}; }
  .who, .hint { color: ${c.text}; }`;
  const colours = look.colors
    ? `\n${paint(look.colors.light)}\n  @media (prefers-color-scheme: dark) {\n${paint(look.colors.dark)}\n  }`
    : look.accent
      ? `\n  button { background: ${look.accent}; color: ${standsOutOn(look.accent, '#ffffff', '#000000')}; }`
      : '';
  return `
  body { display: flex; flex-direction: column; align-items: center;${look.font ? ` font-family: ${FONT_STACKS[look.font]};` : ''} }
  main { margin: auto 0; }
  .brand { display: flex; align-items: center; gap: .6rem; margin: 0 0 1rem; font-size: 1.1rem; font-weight: 600; }
  .brand img { height: 2.5rem; width: auto; max-width: 10rem; object-fit: contain; }
  .brand, h1, .line, .links { overflow-wrap: anywhere; }
  .brand, h1, .line, .links a, .client, .realm { overflow: hidden; overflow: clip; }
  h1:has(+ .line) { margin-bottom: .5rem; }
  .line { margin: 0 0 1.5rem; }
  .links { display: flex; flex-wrap: wrap; gap: .5rem 1.25rem; margin: 1.25rem 0 0; font-size: .9rem; }
  a { color: inherit; }${colours}
  .error { color: CanvasText; }
  .client, .realm, .preview { background: Canvas; color: CanvasText; font-family: ${SYSTEM_FONT}; overflow-wrap: anywhere; }
  .client, .preview { padding: .4rem .6rem; border: 1px solid GrayText; border-radius: .375rem; font-size: .9rem; }
  .preview { margin: 0 0 1.25rem; font-weight: 600; }
  .realm { align-self: stretch; padding: .8rem 1rem; border-top: 1px solid GrayText; text-align: center; font-size: .8rem; }`;
}

function brand(frame: Frame | undefined): string {
  if (!frame) return '';
  const { logo, name } = frame.look;
  const source = !logo ? undefined
    : 'svg' in logo ? `data:image/svg+xml;base64,${Buffer.from(logo.svg, 'utf8').toString('base64')}`
      : `data:image/png;base64,${logo.png}`;
  const image = source ? `<img src="${escapeHtml(source)}" alt="">` : '';
  const shown = name ? `<span>${escapeHtml(name)}</span>` : '';
  return image || shown ? `<div class="brand">${image}${shown}</div>\n  ` : '';
}

function links(frame: Frame | undefined): string {
  const list = (frame?.look.links ?? [])
    .map((entry) => `<a href="${escapeHtml(entry.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(entry.label)}</a>`);
  return list.length ? `\n  <p class="links">${list.join(' ')}</p>` : '';
}

function footer(frame: Frame | undefined): string {
  if (!frame) return '';
  const { name, host } = frame.realm;
  const who = name ? `<strong>${escapeHtml(name)}</strong> at <strong>${escapeHtml(host)}</strong>` : `<strong>${escapeHtml(host)}</strong>`;
  return `\n<footer class="realm">Sign-in is provided by ${who}</footer>`;
}

const signingInTo = (name: string | undefined): string =>
  name ? `<p class="client">Signing in to <strong>${escapeHtml(name)}</strong></p>` : '';

function document(page: { title: string; css: string; main: string; frame?: Frame; head?: string }): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
${page.head ?? ''}<title>${page.title}</title>
<style>
${page.css}${page.frame ? frameCss(page.frame) : ''}
</style>
</head>
<body>
<main>
  ${page.main}
</main>${footer(page.frame)}
</body>
</html>`;
}

const SIGN_IN_CSS = `  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center;
         font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
         background: Canvas; color: CanvasText; }
  main { width: min(22rem, calc(100vw - 3rem)); padding: 2rem 0; }
  h1 { font-size: 1.25rem; margin: 0 0 1.5rem; }
  label { display: block; margin: 0 0 .35rem; font-weight: 500; }
  input { width: 100%; box-sizing: border-box; padding: .55rem .65rem; margin: 0 0 1rem;
          font: inherit; border: 1px solid GrayText; border-radius: .375rem;
          background: Field; color: FieldText; }
  button { width: 100%; padding: .6rem; font: inherit; font-weight: 600; cursor: pointer;
           border: 0; border-radius: .375rem; background: Highlight; color: HighlightText; }
  .client { margin: 0 0 1.25rem; overflow-wrap: anywhere; }
  .error { padding: .6rem .75rem; margin: 0 0 1rem; border-radius: .375rem;
           background: color-mix(in srgb, Mark 40%, Canvas); font-size: .9rem; }`;

/**
 * A preview's own policy, in the page: it is shown from a string (a sandboxed frame), where the response's
 * headers no longer apply.
 */
const PREVIEW_HEAD = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'">\n`;

/**
 * The sign-in form. `preview` renders the same page with a look that is not saved: marked as a preview,
 * with no login behind it and a form that submits nowhere (`method="dialog"`, outside any dialog).
 */
export function signInPage(opts: { frame?: Frame; clientName?: string; loginToken?: string; error?: string; preview?: boolean }): string {
  const { frame, preview } = opts;
  const banner = opts.error
    ? `<p class="error" role="alert">${escapeHtml(opts.error)}</p>`
    : '';
  // Where the password leads, above the form. Unframed, the client's name as the seed has it; framed, the
  // application's registered name, which a look cannot write. No name shows no line rather than an empty one.
  const where = signingInTo(frame ? frame.applicationName : opts.clientName);
  const note = preview ? '<p class="preview" role="status">Preview: nobody can sign in here, and nothing is saved.</p>\n  ' : '';
  const line = frame?.look.line ? `\n  <p class="line">${escapeHtml(frame.look.line)}</p>` : '';
  const form = preview
    ? '<form method="dialog" autocomplete="off">'
    : `<form method="post" action="/oauth2/authorize/login" autocomplete="on">
    <input type="hidden" name="login_token" value="${escapeHtml(opts.loginToken ?? '')}">`;
  const main = `${note}${brand(frame)}<h1>${frame?.look.heading ? escapeHtml(frame.look.heading) : 'Sign in'}</h1>${line}
  ${where}
  ${banner}
  ${form}
    <label for="email">Email</label>
    <input id="email" name="email" type="email" autocomplete="username" required${preview ? '' : ' autofocus'}>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">Sign in</button>
  </form>${links(frame)}`;
  return document({ title: 'Sign in', css: SIGN_IN_CSS, main, frame, head: preview ? PREVIEW_HEAD : undefined });
}

/** What an unknown client gets where the realm has a look; without one, the OAuth error as before. */
export function unknownClientPage(frame: Frame): string {
  const main = `${brand(frame)}<h1>This application is not known</h1>
  <p>The link that brought you here names no application this sign-in service knows, so nobody can sign in with it. Go back to the application and try again.</p>`;
  return document({ title: 'Sign in', css: SIGN_IN_CSS, main, frame });
}

const PASSWORD_CSS = `  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center;
         font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
         background: Canvas; color: CanvasText; }
  main { width: min(22rem, calc(100vw - 3rem)); padding: 2rem 0; }
  h1 { font-size: 1.25rem; margin: 0 0 .5rem; }
  .who { margin: 0 0 1.5rem; color: GrayText; }
  .hint { margin: 1rem 0 0; color: GrayText; font-size: .85rem; }
  label { display: block; margin: 0 0 .35rem; font-weight: 500; }
  input { width: 100%; box-sizing: border-box; padding: .55rem .65rem; margin: 0 0 1rem;
          font: inherit; border: 1px solid GrayText; border-radius: .375rem;
          background: Field; color: FieldText; }
  button { width: 100%; padding: .6rem; font: inherit; font-weight: 600; cursor: pointer;
           border: 0; border-radius: .375rem; background: Highlight; color: HighlightText; }
  .error { padding: .6rem .75rem; margin: 0 0 1rem; border-radius: .375rem;
           background: color-mix(in srgb, Mark 40%, Canvas); font-size: .9rem; }`;

export type PasswordPage =
  | { kind: 'form'; token: string; email: string; error?: string; status?: number }
  | { kind: 'done'; email: string }
  | { kind: 'invalid'; status?: number };

/**
 * The set-password page. It takes a look's name, logo, colours, type and links; the look's heading and
 * line are words about signing in, so the page keeps the issuer's own headings.
 */
export function passwordPage(page: PasswordPage, opts: { frame?: Frame; minLength: number }): string {
  const { frame, minLength } = opts;
  const where = frame?.applicationName ? `\n  ${signingInTo(frame.applicationName)}` : '';
  const title = page.kind === 'form' ? 'Set your password' : page.kind === 'done' ? 'Password set' : 'This link is not valid';
  const body =
    page.kind === 'form'
      ? `<h1>Set your password</h1>
  <p class="who">for <strong>${escapeHtml(page.email)}</strong></p>${where}
  ${page.error ? `<p class="error" role="alert">${escapeHtml(page.error)}</p>` : ''}
  <form method="post" action="/password" autocomplete="on">
    <input type="hidden" name="token" value="${escapeHtml(page.token)}">
    <label for="password">New password</label>
    <input id="password" name="password" type="password" autocomplete="new-password" minlength="${minLength}" required autofocus>
    <label for="password_confirm">Once more</label>
    <input id="password_confirm" name="password_confirm" type="password" autocomplete="new-password" minlength="${minLength}" required>
    <button type="submit">Set password</button>
  </form>
  <p class="hint">At least ${minLength} characters. This link works once and then expires.</p>`
      : page.kind === 'done'
        ? `<h1>Password set</h1>
  <p>The password for <strong>${escapeHtml(page.email)}</strong> is set. You can sign in with it now; this link no longer works.</p>${where}`
        : `<h1>This link is not valid</h1>
  <p>It was used, it expired, or it never was one. Ask the person who sent it for a new link.</p>`;
  return document({ title, css: PASSWORD_CSS, main: `${brand(frame)}${body}${links(frame)}`, frame });
}
