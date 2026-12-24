// guard.js: the defenses, in one place.
//
// Each function exists because of a real CVE, named in its comment. The rest of the
// site may only change the page, follow links or read saved data through these.

// ---------------------------------------------------------------------------
// Input size. CVE-2022-25883 (semver): one long, crafted string kept a program
// busy until it hung. Everything a visitor types is cut to a fixed length first.
// ---------------------------------------------------------------------------
export function clip(text, max) {
  return typeof text === 'string' ? text.slice(0, max) : '';
}

// ---------------------------------------------------------------------------
// Links. CVE-2021-23648 (sanitize-url) chased bad links and missed some.
// CVE-2025-4123 (Grafana) followed a redirect to an attacker's site.
// So this lists what is allowed: https, on these hosts, with no login or port
// hidden in the address. Everything else is refused.
// ---------------------------------------------------------------------------
export const HOSTS = new Set([
  'www.cve.org',
  'nvd.nist.gov',
  'pages.nist.gov',
  'www.cisa.gov',
  'www.first.org',
  'www.nomoreransom.org',
  'www.ic3.gov',
  'www.identitytheft.gov',
  'www.reportfraud.police.uk',
  'antifraudcentre-centreantifraude.ca',
  'www.cyber.gov.au',
]);

export function safeLink(text) {
  let url;
  try {
    url = new URL(clip(text, 2000));
  } catch {
    return null;
  }
  const allowed = url.protocol === 'https:' && HOSTS.has(url.hostname);
  const disguised = url.username || url.password || url.port;
  return allowed && !disguised ? url.href : null;
}

// ---------------------------------------------------------------------------
// Text on the page. CVE-2020-11023 (jQuery) and CVE-2024-47875 (DOMPurify): text
// was parsed as HTML, and a script came with it. Nothing here parses HTML.
// Elements are made one at a time from short lists of allowed tags and
// attributes, and strings are always added as plain text.
// ---------------------------------------------------------------------------
const TAGS = new Set([
  'a', 'button', 'code', 'dd', 'details', 'div', 'dt', 'fieldset', 'h3', 'h4', 'i', 'input',
  'label', 'legend', 'li', 'mark', 'optgroup', 'option', 'p', 'pre', 'small', 'span', 'strong',
  'summary',
]);
const DRAWING_TAGS = new Set(['g', 'line', 'path', 'polygon', 'rect', 'text', 'title']);
const ATTRIBUTES = new Set([
  'class', 'd', 'for', 'height', 'id', 'label', 'name', 'open', 'points', 'role', 'rx', 'type',
  'value', 'width', 'x', 'x1', 'x2', 'y', 'y1', 'y2',
]);

export function el(tag, attributes, ...children) {
  if (!TAGS.has(tag)) throw new TypeError(`Tag not allowed: ${tag}`);
  return fill(document.createElement(tag), attributes, children);
}

export function draw(tag, attributes, ...children) {
  if (!DRAWING_TAGS.has(tag)) throw new TypeError(`Tag not allowed: ${tag}`);
  return fill(document.createElementNS('http://www.w3.org/2000/svg', tag), attributes, children);
}

function fill(node, attributes, children) {
  for (const [name, value] of Object.entries(attributes ?? {})) {
    if (name === 'href') {
      const link = value.startsWith('#') ? value : safeLink(value);
      if (link === null) continue;
      node.setAttribute('href', link);
      node.setAttribute('rel', 'noopener noreferrer');
    } else if (ATTRIBUTES.has(name) || name.startsWith('aria-')) {
      node.setAttribute(name, value);
    } else {
      throw new TypeError(`Attribute not allowed: ${name}`); // stops onclick, onerror, style, src...
    }
  }
  node.append(...children.flat()); // append() turns a string into text, never into markup
  return node;
}

// ---------------------------------------------------------------------------
// Hidden characters. CVE-2021-42574 (Trojan Source): invisible characters made
// text read differently from what a computer saw. This splits text into plain
// strings and { hidden: 'U+202E' } markers, so the page can label each one.
// ---------------------------------------------------------------------------
const HIDDEN =
  /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\u{e0000}-\u{e007f}]/u;

export function reveal(text) {
  const parts = [];
  let plain = '';
  for (const character of text) {
    if (!HIDDEN.test(character)) {
      plain += character;
      continue;
    }
    if (plain) parts.push(plain);
    plain = '';
    const code = character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
    parts.push({ hidden: `U+${code}` });
  }
  if (plain) parts.push(plain);
  return parts;
}

// ---------------------------------------------------------------------------
// Lookups. CVE-2025-55182 (React2Shell): visitors chose which property the code
// read, and picked built-in ones such as "constructor". A Map holds only what was
// put in it, so those names find nothing. Search compares plain words and never
// builds a pattern out of what the visitor typed (CVE-2022-25883 again).
// ---------------------------------------------------------------------------
export function makeLibrary(cves) {
  const simple = (text) => text.toLowerCase().replaceAll('’', "'");
  const byId = new Map(cves.map((cve) => [cve.id, cve]));
  const wordsIn = new Map(
    cves.map((cve) => [cve.id, simple([cve.id, cve.name, cve.kind, cve.cwe, cve.what, cve.lesson].join(' '))]),
  );

  function find(text) {
    const id = clip(text, 20).trim().toUpperCase();
    return /^CVE-\d{4}-\d{4,9}$/.test(id) ? (byId.get(id) ?? null) : null;
  }

  function search(text) {
    const wanted = simple(clip(text, 80)).split(' ').filter(Boolean);
    return cves.filter((cve) => wanted.every((word) => wordsIn.get(cve.id).includes(word)));
  }

  return { find, search };
}

// ---------------------------------------------------------------------------
// Saved data. CVE-2019-10744 (lodash) and CVE-2026-34621 (Acrobat Reader): merging
// unknown keys changed every object in the program. Nothing is merged here. Each
// expected field is asked for by name, checked by its own rule, and copied into a
// new object that inherits nothing.
// ---------------------------------------------------------------------------
export function readSaved(input, rules) {
  const clean = Object.create(null);
  if (input === null || typeof input !== 'object') return clean;
  for (const [key, check] of Object.entries(rules)) {
    if (!Object.hasOwn(input, key)) continue;
    const value = check(input[key]);
    if (value !== undefined) clean[key] = value;
  }
  return clean;
}
