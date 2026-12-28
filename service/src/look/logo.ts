/**
 * A look's logo (maestro ADR-0088 §3.3, US-0415): an SVG or a PNG of at most 16 KB, untrusted input that
 * ends up on a sign-in page. Pure: bytes in, the bytes to keep out, or a `LogoRefused`.
 *
 * The page shows a logo only as the `src` of an `<img>` holding a data URI, where a browser runs no script
 * and fetches nothing. The SVG rules here are the second wall, and they refuse rather than repair: the
 * file is read by a small parser that knows only what a drawing needs — a list of elements and of
 * attributes, no stylesheet, no reference outside the file, no DOCTYPE, CDATA or processing instruction —
 * and what is kept is that parser's own writing of what it read, so no other reader can see in the file
 * something this one did not.
 */

export const LOGO_MAX_BYTES = 16 * 1024;

export class LogoRefused extends Error {
  constructor(reason: string) {
    super(reason);
    this.name = 'LogoRefused';
  }
}

const SVG_NS = 'http://www.w3.org/2000/svg';
const XLINK_NS = 'http://www.w3.org/1999/xlink';

const ELEMENTS = new Set([
  'svg', 'g', 'defs', 'title', 'desc', 'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon',
  'text', 'tspan', 'linearGradient', 'radialGradient', 'stop', 'clipPath', 'mask'
]);
/** Where text is part of the drawing; anywhere else only white space. */
const TEXT_ELEMENTS = new Set(['title', 'desc', 'text', 'tspan']);

const ATTRIBUTES = new Set([
  'id', 'version', 'role', 'viewBox', 'preserveAspectRatio', 'width', 'height',
  'x', 'y', 'x1', 'y1', 'x2', 'y2', 'dx', 'dy', 'cx', 'cy', 'r', 'rx', 'ry', 'fx', 'fy', 'd', 'points', 'pathLength',
  'fill', 'fill-opacity', 'fill-rule', 'stroke', 'stroke-width', 'stroke-linecap', 'stroke-linejoin',
  'stroke-miterlimit', 'stroke-dasharray', 'stroke-dashoffset', 'stroke-opacity', 'opacity', 'color',
  'transform', 'paint-order', 'vector-effect', 'shape-rendering',
  'gradientUnits', 'gradientTransform', 'spreadMethod', 'offset', 'stop-color', 'stop-opacity',
  'clip-path', 'clip-rule', 'clipPathUnits', 'mask', 'maskUnits', 'maskContentUnits',
  'font-family', 'font-size', 'font-weight', 'font-style', 'text-anchor', 'dominant-baseline', 'letter-spacing'
]);
/** Words and names, never a paint or a length: not read for CSS functions. */
const PLAIN_ATTRIBUTES = new Set(['aria-label', 'aria-hidden', 'xml:space']);

/** The CSS functions a presentation attribute may call. `url` is held to a reference inside the file. */
const FUNCTIONS = new Set(['rgb', 'rgba', 'hsl', 'hsla', 'matrix', 'translate', 'scale', 'rotate', 'skewx', 'skewy', 'url']);
const URL_ATTRIBUTES = new Set(['fill', 'stroke', 'clip-path', 'mask']);
const LOCAL_URL = /url\(\s*#[A-Za-z_][A-Za-z0-9_.-]*\s*\)/g;

const NAME = /^[A-Za-z_][A-Za-z0-9_.-]*(?::[A-Za-z_][A-Za-z0-9_.-]*)?/;
const ENTITY = /^&(?:amp|lt|gt|quot|apos|#[0-9]{1,7}|#x[0-9A-Fa-f]{1,6});/;
const SPACE = /^[ \t\r\n]+/;
const DEPTH_MAX = 32;

/**
 * The name before each `(` of a value, empty where there is none. Walked back from the bracket, so a long
 * value costs its length once (a pattern searching forward would start again at every character of a name).
 */
function calls(value: string): string[] {
  const names: string[] = [];
  for (let bracket = value.indexOf('('); bracket !== -1; bracket = value.indexOf('(', bracket + 1)) {
    let end = bracket;
    while (end > 0 && value[end - 1] === ' ') end -= 1;
    let start = end;
    while (start > 0 && /[A-Za-z0-9_-]/.test(value[start - 1])) start -= 1;
    names.push(value.slice(start, end));
  }
  return names;
}

function checkAttribute(element: string, name: string, value: string): void {
  if (/[&<\\]/.test(value) || value.includes('/*')) {
    throw new LogoRefused(`the attribute ${name} of <${element}> may not hold &, <, a backslash or a CSS comment`);
  }
  if (name === 'xmlns' || name === 'xmlns:xlink') {
    const expected = name === 'xmlns' ? SVG_NS : XLINK_NS;
    if (element !== 'svg' || value !== expected) throw new LogoRefused(`${name} may only be ${expected}, on <svg>`);
    return;
  }
  if (PLAIN_ATTRIBUTES.has(name)) return;
  if (!ATTRIBUTES.has(name)) throw new LogoRefused(`the attribute ${name} is not allowed (no script, style, class or link)`);
  const rest = URL_ATTRIBUTES.has(name) ? value.replace(LOCAL_URL, '') : value;
  for (const called of calls(rest)) {
    const fn = called.toLowerCase();
    if (fn === 'url') throw new LogoRefused(`the attribute ${name} may only refer to something inside the file, as url(#id)`);
    if (!FUNCTIONS.has(fn)) throw new LogoRefused(`the attribute ${name} may not call ${fn || 'a function'}()`);
  }
  if (/javascript:|data:|@/i.test(value)) throw new LogoRefused(`the attribute ${name} may not hold an address`);
}

/** The characters an XML document may hold: a numeric reference to any other makes it not XML. */
const isXmlCharacter = (code: number): boolean =>
  code === 0x9 || code === 0xa || code === 0xd || (code >= 0x20 && code <= 0xd7ff)
  || (code >= 0xe000 && code <= 0xfffd) || (code >= 0x10000 && code <= 0x10ffff);

function checkText(text: string): string {
  for (let at = text.indexOf('&'); at !== -1; at = text.indexOf('&', at + 1)) {
    const entity = ENTITY.exec(text.slice(at, at + 12))?.[0];
    if (!entity) throw new LogoRefused('an entity other than the predefined ones is not allowed');
    if (entity[1] !== '#') continue;
    const code = entity[2] === 'x' ? parseInt(entity.slice(3, -1), 16) : parseInt(entity.slice(2, -1), 10);
    if (!isXmlCharacter(code)) throw new LogoRefused(`it refers to a character XML does not allow (${entity})`);
  }
  return text.replace(/>/g, '&gt;');
}

/** The SVG as it is kept, or a `LogoRefused` saying what in it is not allowed. */
export function sanitiseSvg(source: string): string {
  if (Buffer.byteLength(source, 'utf8') > LOGO_MAX_BYTES) throw new LogoRefused('it is over 16 KB');
  const input = source.replace(/^\uFEFF/, '');
  // Characters XML itself does not allow.
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/.test(input)) throw new LogoRefused('it holds control characters');

  let at = 0;
  let out = '';
  let rooted = false;
  const open: string[] = [];
  const rest = () => input.slice(at);
  const skip = (pattern: RegExp): string => {
    const found = pattern.exec(rest())?.[0] ?? '';
    at += found.length;
    return found;
  };

  if (/^<\?xml[ \t\r\n]/.test(input)) {
    const end = input.indexOf('?>');
    if (end === -1) throw new LogoRefused('it is not well-formed');
    at = end + 2;
  }

  while (at < input.length) {
    if (input.startsWith('<!--', at)) {
      const end = input.indexOf('-->', at + 4);
      if (end === -1) throw new LogoRefused('a comment is not closed');
      at = end + 3;
    } else if (input.startsWith('<!', at) || input.startsWith('<?', at)) {
      throw new LogoRefused('a DOCTYPE, CDATA section or processing instruction is not allowed');
    } else if (input.startsWith('</', at)) {
      at += 2;
      const name = skip(NAME);
      skip(SPACE);
      if (!name || input[at] !== '>' || open.pop() !== name) throw new LogoRefused('its tags do not match');
      at += 1;
      out += `</${name}>`;
    } else if (input[at] === '<') {
      at += 1;
      const element = skip(NAME);
      if (!ELEMENTS.has(element)) throw new LogoRefused(`the element <${element.slice(0, 40)}> is not allowed`);
      if (!rooted && element !== 'svg') throw new LogoRefused('it does not start with <svg>');
      if (rooted && (open.length === 0 || element === 'svg')) throw new LogoRefused('it must be one <svg> element');
      const seen = new Set<string>();
      let written = `<${element}`;
      for (;;) {
        const gap = skip(SPACE);
        if (input[at] === '>' || input.startsWith('/>', at)) break;
        const name = gap ? skip(NAME) : '';
        skip(SPACE);
        if (!name || input[at] !== '=') throw new LogoRefused('it is not well-formed');
        at += 1;
        skip(SPACE);
        const quote = input[at];
        const end = quote === '"' || quote === "'" ? input.indexOf(quote, at + 1) : -1;
        if (end === -1) throw new LogoRefused('an attribute value is not quoted');
        const value = input.slice(at + 1, end).replace(/[\t\r\n]/g, ' ');
        at = end + 1;
        if (seen.has(name)) throw new LogoRefused(`the attribute ${name} appears twice`);
        seen.add(name);
        checkAttribute(element, name, value);
        // A value holds no `&`, so a double quote is written as a single one: what is kept reads back as itself.
        written += ` ${name}="${value.replace(/"/g, "'")}"`;
      }
      if (!rooted && !seen.has('xmlns')) throw new LogoRefused(`<svg> must declare xmlns="${SVG_NS}"`);
      rooted = true;
      if (input.startsWith('/>', at)) {
        at += 2;
        out += `${written}/>`;
      } else {
        at += 1;
        open.push(element);
        if (open.length > DEPTH_MAX) throw new LogoRefused('it is nested too deeply');
        out += `${written}>`;
      }
    } else {
      const next = input.indexOf('<', at);
      const text = input.slice(at, next === -1 ? input.length : next);
      at += text.length;
      if (/^[ \t\r\n]*$/.test(text)) {
        if (TEXT_ELEMENTS.has(open[open.length - 1] ?? '')) out += text;
      } else {
        if (!TEXT_ELEMENTS.has(open[open.length - 1] ?? '')) throw new LogoRefused('it holds text outside a title, desc or text element');
        out += checkText(text);
      }
    }
  }
  if (!rooted || open.length > 0) throw new LogoRefused('it is not one complete <svg> element');
  if (Buffer.byteLength(out, 'utf8') > LOGO_MAX_BYTES) throw new LogoRefused('it is over 16 KB');
  return out;
}

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/** A PNG given as base64, as it is kept: the signature, an IHDR first, an IEND last and nothing after it. */
export function checkPng(source: string): string {
  const compact = source.replace(/[ \t\r\n]/g, '');
  if (compact.length > LOGO_MAX_BYTES * 2 || !/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
    throw new LogoRefused(compact.length > LOGO_MAX_BYTES * 2 ? 'it is over 16 KB' : 'it is not base64');
  }
  const bytes = Buffer.from(compact, 'base64');
  if (bytes.length > LOGO_MAX_BYTES) throw new LogoRefused('it is over 16 KB');
  const notPng = () => new LogoRefused('it is not a PNG');
  if (bytes.length < 8 + 25 + 12 || !bytes.subarray(0, 8).equals(PNG_SIGNATURE)) throw notPng();
  let at = 8;
  let first = true;
  while (at + 12 <= bytes.length) {
    const length = bytes.readUInt32BE(at);
    const type = bytes.toString('latin1', at + 4, at + 8);
    const next = at + 12 + length;
    if (next > bytes.length || (first && (type !== 'IHDR' || length !== 13))) throw notPng();
    if (type === 'IEND') {
      if (next !== bytes.length) throw notPng();
      return bytes.toString('base64');
    }
    first = false;
    at = next;
  }
  throw notPng();
}
