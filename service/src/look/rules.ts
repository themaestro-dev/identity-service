/**
 * What a look may hold (maestro ADR-0088 §3.3, §3.4, §3.7; US-0415): the one validator of every write and
 * preview of an application's look, of the look read back before it is put on a page, and of the realm's
 * look in configuration. Pure: no store, no configuration.
 *
 * A look is untrusted input shown on a sign-in page. Every field is one of a closed set of kinds — a short
 * plain text, a hex colour, a key of a fixed list, a logo (logo.ts), an https address — and nothing of it
 * is ever markup, script, CSS of its own or something fetched from elsewhere. A field not listed here is
 * refused, not ignored.
 */
import { checkPng, LogoRefused, sanitiseSvg } from './logo.js';

export const LOOK_LIMITS = { name: 60, heading: 80, line: 160, linkLabel: 40, linkUrl: 2048, links: 2, bytes: 24 * 1024 } as const;
export const CONTRAST_MIN = 4.5;

/** The fixed list of system font stacks: what a browser already has, never a font that is fetched. */
export const FONT_STACKS = {
  system: 'system-ui, -apple-system, "Segoe UI", sans-serif',
  sans: '"Helvetica Neue", Helvetica, Arial, sans-serif',
  humanist: 'Seravek, "Gill Sans Nova", Ubuntu, Calibri, "DejaVu Sans", sans-serif',
  rounded: 'ui-rounded, "SF Pro Rounded", Nunito, Quicksand, Manjari, Calibri, sans-serif',
  serif: 'Charter, "Bitstream Charter", "Sitka Text", Cambria, serif',
  mono: 'ui-monospace, "Cascadia Code", "Source Code Pro", Menlo, Consolas, "DejaVu Sans Mono", monospace'
} as const;
export type LookFont = keyof typeof FONT_STACKS;

export type LookLogo = { svg: string } | { png: string };
export interface LookColors { accent: string; background: string; text: string }
export interface LookLink { label: string; url: string }

/** An application's look, as its record keeps it. Every field is optional. */
export interface ApplicationLook {
  name?: string;
  logo?: LookLogo;
  colors?: { light: LookColors; dark: LookColors };
  font?: LookFont;
  heading?: string;
  line?: string;
  links?: LookLink[];
}

/** The realm's look, the fallback, from the instance's configuration. */
export interface RealmLook {
  name?: string;
  accent?: string;
  logo?: { svg: string };
}

/** A look refused, naming the field (`name`, `colors.dark.text`, `links[1].url`, or `look` as a whole). */
export class LookRefused extends Error {
  readonly code: string = 'invalid_look';
  readonly status: number = 400;
  constructor(public readonly field: string, reason: string) {
    super(`${field === 'look' ? 'the look' : `look.${field}`} ${reason}`);
    this.name = new.target.name;
  }
}

/** The one refusal that is a conflict with another record rather than a bad value. */
export class LookNameHeld extends LookRefused {
  override readonly code = 'name_held';
  override readonly status = 409;
}

type Fields = Record<string, unknown>;

function object(value: unknown, field: string, allowed: readonly string[]): Fields {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new LookRefused(field, 'must be an object');
  const stray = Object.keys(value).find((key) => !allowed.includes(key));
  if (stray !== undefined) {
    const path = field === 'look' ? stray.slice(0, 40) : `${field}.${stray.slice(0, 40)}`;
    throw new LookRefused(path, `is not a field of a look; ${field === 'look' ? 'a look' : field} holds ${allowed.join(', ')}`);
  }
  return value as Fields;
}

const absent = (value: unknown): boolean => value === undefined || value === null;

const CONTROL = /[\p{Cc}\u2028\u2029]/u;
/** The marks that reorder text on a screen. */
const DIRECTION = /\p{Bidi_Control}/u;
/**
 * What shows nothing, so that a text could be empty to the eye or read as another: the code points Unicode
 * says to ignore when a font has no glyph for them (zero-width spaces and joiners, variation selectors,
 * Hangul fillers, tags), the blanks that are not among them (Braille U+2800, the Egyptian blanks, the null
 * notehead, the annotation marks), and private-use, unassigned and lone surrogate code points, which show
 * whatever a font makes of them.
 */
const INVISIBLE = /[\p{Default_Ignorable_Code_Point}\p{Co}\p{Cn}\p{Cs}\u2800\uFFF9-\uFFFB\u{13441}\u{13442}\u{1D159}]/u;
/**
 * The most combining marks in a row: what Vietnamese, Arabic, Hebrew with its cantillation, Devanagari
 * and Thai write stays at or under it, and a taller stack draws over what is around it.
 */
export const MARKS_MAX = 4;
const STACKED = new RegExp(`\\p{M}{${MARKS_MAX + 1}}`, 'u');
/** A letter, a number, a punctuation mark or a symbol. */
const VISIBLE = /[\p{L}\p{N}\p{P}\p{S}]/u;

const codePoint = (character: string): string => `U+${character.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`;

/** A line of plain text, trimmed, at most `limit` characters (code points). */
function text(value: unknown, field: string, limit: number): string {
  if (typeof value !== 'string') throw new LookRefused(field, 'must be a text');
  const trimmed = value.trim();
  if (!trimmed) throw new LookRefused(field, 'must not be empty; leave it out instead');
  if (/[<>]/.test(trimmed)) throw new LookRefused(field, 'is plain text: it may not hold markup (< or >)');
  if (CONTROL.test(trimmed)) throw new LookRefused(field, 'may not hold control characters or line breaks');
  if (DIRECTION.test(trimmed)) throw new LookRefused(field, 'may not hold text-direction marks');
  const unseen = INVISIBLE.exec(trimmed)?.[0];
  if (unseen !== undefined) throw new LookRefused(field, `may not hold a character that shows nothing (${codePoint(unseen)})`);
  if ([...trimmed].length > limit) throw new LookRefused(field, `must be at most ${limit} characters`);
  if (STACKED.test(trimmed)) throw new LookRefused(field, `may not stack more than ${MARKS_MAX} combining marks on a character`);
  if (!VISIBLE.test(trimmed)) throw new LookRefused(field, 'must hold at least one visible character');
  return trimmed;
}

/** `#rgb` or `#rrggbb`, kept as lower-case `#rrggbb`. No alpha: a contrast cannot be read through it. */
function colour(value: unknown, field: string): string {
  const found = typeof value === 'string' ? /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(value) : null;
  if (!found) throw new LookRefused(field, 'must be a hex colour, #rgb or #rrggbb');
  const hex = found[1].toLowerCase();
  return `#${hex.length === 3 ? [...hex].map((c) => c + c).join('') : hex}`;
}

/** WCAG relative luminance of a `#rrggbb` colour. */
function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const channel = parseInt(hex.slice(i, i + 2), 16) / 255;
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrast(one: string, other: string): number {
  const [light, dark] = [luminance(one), luminance(other)].sort((a, b) => b - a);
  return (light + 0.05) / (dark + 0.05);
}

/** Of two candidate colours, the one that stands out more on `ground`. */
export const standsOutOn = (ground: string, one: string, other: string): string =>
  contrast(one, ground) >= contrast(other, ground) ? one : other;

/** The colour of the button's text: the look's background or its text colour, whichever stands out more on the accent. */
export const buttonText = (scheme: LookColors): string => standsOutOn(scheme.accent, scheme.background, scheme.text);

/** A ratio as a person reads it, rounded down: one that falls short never reads as the minimum. */
const shown = (ratio: number): string => (Math.floor(ratio * 100) / 100).toFixed(2);

function scheme(value: unknown, field: string): LookColors {
  const given = object(value, field, ['accent', 'background', 'text']);
  const read = {
    accent: colour(given.accent, `${field}.accent`),
    background: colour(given.background, `${field}.background`),
    text: colour(given.text, `${field}.text`)
  };
  if (contrast(read.text, read.background) < CONTRAST_MIN) {
    throw new LookRefused(`${field}.text`, `on the background has a contrast of ${shown(contrast(read.text, read.background))} to 1; at least ${CONTRAST_MIN} to 1 is needed`);
  }
  const ratio = contrast(buttonText(read), read.accent);
  if (ratio < CONTRAST_MIN) {
    throw new LookRefused(`${field}.accent`, `is too close to the button's text (the background or the text colour, whichever stands out more): ${shown(ratio)} to 1, where at least ${CONTRAST_MIN} to 1 is needed`);
  }
  return read;
}

function logo(value: unknown): LookLogo {
  const given = object(value, 'logo', ['svg', 'png']);
  const kinds = (['svg', 'png'] as const).filter((kind) => !absent(given[kind]));
  if (kinds.length !== 1 || typeof given[kinds[0]] !== 'string') throw new LookRefused('logo', 'holds one of svg (the markup) or png (base64), as a text');
  const source = given[kinds[0]] as string;
  try {
    return kinds[0] === 'svg' ? { svg: sanitiseSvg(source) } : { png: checkPng(source) };
  } catch (error) {
    if (error instanceof LogoRefused) throw new LookRefused('logo', `is refused: ${error.message}`);
    throw error;
  }
}

function link(value: unknown, field: string): LookLink {
  const given = object(value, field, ['label', 'url']);
  const label = text(given.label, `${field}.label`, LOOK_LIMITS.linkLabel);
  const source = given.url;
  if (typeof source !== 'string' || source.length > LOOK_LIMITS.linkUrl || !URL.canParse(source)) {
    throw new LookRefused(`${field}.url`, 'must be an https address');
  }
  const url = new URL(source);
  if (url.protocol !== 'https:' || url.username || url.password) throw new LookRefused(`${field}.url`, 'must be an https address, with no user or password in it');
  return { label, url: url.href };
}

/**
 * A look as it may be kept: each value checked and written in one form, the whole at most 24 KB. What
 * needs the realm to be read — that a link's host is the application's own, and that no other application
 * holds the name — is `assertLinkHosts` and `assertNameFree`.
 */
export function parseLook(raw: unknown): ApplicationLook {
  const given = object(raw, 'look', ['name', 'logo', 'colors', 'font', 'heading', 'line', 'links']);
  const look: ApplicationLook = {};
  if (!absent(given.name)) look.name = text(given.name, 'name', LOOK_LIMITS.name);
  if (!absent(given.logo)) look.logo = logo(given.logo);
  if (!absent(given.colors)) {
    const colors = object(given.colors, 'colors', ['light', 'dark']);
    look.colors = { light: scheme(colors.light, 'colors.light'), dark: scheme(colors.dark, 'colors.dark') };
  }
  if (!absent(given.font)) {
    if (typeof given.font !== 'string' || !Object.hasOwn(FONT_STACKS, given.font)) {
      throw new LookRefused('font', `must be one of ${Object.keys(FONT_STACKS).join(', ')}`);
    }
    look.font = given.font as LookFont;
  }
  if (!absent(given.heading)) look.heading = text(given.heading, 'heading', LOOK_LIMITS.heading);
  if (!absent(given.line)) look.line = text(given.line, 'line', LOOK_LIMITS.line);
  if (!absent(given.links)) {
    if (!Array.isArray(given.links) || given.links.length > LOOK_LIMITS.links) {
      throw new LookRefused('links', `is a list of at most ${LOOK_LIMITS.links} links`);
    }
    if (given.links.length > 0) look.links = given.links.map((entry, i) => link(entry, `links[${i}]`));
  }
  if (Buffer.byteLength(JSON.stringify(look), 'utf8') > LOOK_LIMITS.bytes) throw new LookRefused('look', 'is over 24 KB');
  return look;
}

/** The hosts (with port) that the application's own clients name as redirect addresses. */
export function redirectHosts(clients: readonly { redirectUris?: string[] }[]): Set<string> {
  const hosts = clients.flatMap((client) => client.redirectUris ?? [])
    .filter((uri) => URL.canParse(uri) && /^https?:/i.test(uri))
    .map((uri) => new URL(uri).host);
  return new Set(hosts);
}

export function assertLinkHosts(look: ApplicationLook, hosts: ReadonlySet<string>): void {
  (look.links ?? []).forEach((entry, i) => {
    if (!hosts.has(new URL(entry.url).host)) {
      throw new LookRefused(`links[${i}].url`, `must be on a host one of this application's clients names as a redirect address${hosts.size ? ` (${[...hosts].sort().join(', ')})` : '; none of them names one'}`);
    }
  });
}

/**
 * A name as a person reads it: the same for another letter case, width, spacing or an invisible character.
 * A look's own texts are refused one (`text`); a registered name is not held to that, so it is taken out
 * here too.
 */
export const comparableName = (name: string): string =>
  name.normalize('NFKC').replace(/\u2800/g, ' ').replace(/[\p{Default_Ignorable_Code_Point}\p{Cf}]/gu, '')
    .replace(/\s+/g, ' ').trim().toLowerCase();

/** `others` are the names the other applications of the realm hold: registered, and their looks'. */
export function assertNameFree(look: ApplicationLook, others: readonly string[]): void {
  if (look.name === undefined) return;
  const wanted = comparableName(look.name);
  if (others.some((name) => comparableName(name) === wanted)) {
    throw new LookNameHeld('name', 'is already the name of another application of this realm');
  }
}

/**
 * The realm's look from `REALM_DISPLAY_NAME`, `REALM_ACCENT` and `REALM_LOGO_SVG`, held to the same rules
 * as an application's, so a bad value stops the start. None set: no realm look, and the pages are as they
 * were.
 */
export function parseRealmLook(env: Record<string, string | undefined>): RealmLook | undefined {
  const setting = <T>(key: string, read: (value: string) => T): T | undefined => {
    const value = env[key]?.trim();
    if (!value) return undefined;
    try {
      return read(value);
    } catch (error) {
      if (error instanceof LookRefused || error instanceof LogoRefused) throw new Error(`${key} is refused: ${error.message.replace(/^look\.\S+ /, 'it ')}`);
      throw error;
    }
  };
  const name = setting('REALM_DISPLAY_NAME', (value) => text(value, 'name', LOOK_LIMITS.name));
  const accent = setting('REALM_ACCENT', (value) => colour(value, 'accent'));
  const svg = setting('REALM_LOGO_SVG', sanitiseSvg);
  if (name === undefined && accent === undefined && svg === undefined) return undefined;
  return {
    ...(name !== undefined ? { name } : {}),
    ...(accent !== undefined ? { accent } : {}),
    ...(svg !== undefined ? { logo: { svg } } : {})
  };
}
