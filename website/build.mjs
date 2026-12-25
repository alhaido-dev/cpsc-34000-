// build.mjs: joins the files in src/ into one page, docs/index.html.
//
//   node website/build.mjs
//
// It uses only what comes with Node.js. There are no packages to install, so there are
// none to poison (CVE-2026-45321, TanStack).
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';

const here = dirname(fileURLToPath(import.meta.url));
export const SOURCE = join(here, 'src');
export const OUTPUT = join(here, '..', 'docs', 'index.html');

const SCRIPTS = ['guard.js', 'cvss.js', 'attacks.js', 'app.js'];
const read = (name) => readFileSync(join(SOURCE, name), 'utf8');

// Pictures and typefaces become part of the page, so that it never asks another site for one.
// src/art/salon.webp fills {{art_salon}}, and src/fonts/bodoni-moda.woff2 fills {{font_bodoni_moda}}.
function embed(folder, prefix, extension, type) {
  const names = readdirSync(join(SOURCE, folder)).filter((name) => name.endsWith(extension)).sort();
  return names.map((name) => [
    `${prefix}_${name.slice(0, -extension.length).replaceAll('-', '_')}`,
    `data:${type};base64,${readFileSync(join(SOURCE, folder, name)).toString('base64')}`,
  ]);
}

// The browser runs a script or style only if its text matches this fingerprint exactly.
export const fingerprint = (text) => `'sha256-${createHash('sha256').update(text).digest('base64')}'`;

// Each line is explained on the page itself, under "What protects this page".
// script-src also has 'self' because claude.ai, where the page is published, loads its
// comment tool from the page's own address.
const makePolicy = (script, ...styles) => [
  "default-src 'none'",
  `script-src 'self' ${fingerprint(script)}`,
  `style-src ${styles.map(fingerprint).join(' ')}`,
  'font-src data:',
  'img-src data:',
  "connect-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
].join('; ');

// Puts the modules in one function, so that nothing in them can be reached from outside.
function joinScripts(data) {
  const json = JSON.stringify(data)
    .replaceAll('<', '\\u003c') // so the data can never close the script tag
    .replaceAll('\u2028', '\\u2028')
    .replaceAll('\u2029', '\\u2029');
  const code = SCRIPTS.map((name) => read(name).replace(/^import .+;\n/gm, '').replace(/^export /gm, '')).join('\n');
  if (/^(import|export)\b/m.test(code)) throw new Error('An import or export was left in the script.');
  return `\n(() => {\n'use strict';\nconst DATA = ${json};\n\n${code}})();\n`;
}

const number = (value) => value.toLocaleString('en-US');
const longDate = (iso) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString('en-US', { dateStyle: 'long', timeZone: 'UTC' });
const escapeHtml = (text) =>
  String(text).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');

export function build() {
  const data = JSON.parse(read('cves.json'));
  const { catalog, cves } = data;
  const script = joinScripts(data);
  const files = new Map([...embed('art', 'art', '.webp', 'image/webp'), ...embed('fonts', 'font', '.woff2', 'font/woff2')]);
  const used = new Set();
  const place = (name) => {
    used.add(name);
    return files.get(name);
  };
  const dress = (name) => `\n${read(name).replace(/\{\{(\w+)\}\}/g, (_, file) => {
    if (files.has(file)) return place(file);
    throw new Error(`Nothing to put in {{${file}}}.`);
  })}`;
  const style = dress('style.css');
  const pictures = dress('pictures.css');
  new Script(script); // stops the build on a syntax error, or a name used by two files. It runs nothing.
  if (/<\/script|<!--/i.test(script)) throw new Error('The script contains text that would end its own tag.');
  if (/<\/style|<!--/i.test(style + pictures)) throw new Error('The style contains text that would end its own tag.');

  const dates = cves.map((cve) => cve.date).sort();
  const raw = new Map([['script', script], ['style', style], ['pictures', pictures]]);
  const text = new Map(Object.entries({
    policy: makePolicy(script, style, pictures),
    count: cves.length,
    onScale: cves.filter((cve) => cve.version.startsWith('3')).length,
    oldest: dates[0].slice(0, 4),
    newest: longDate(dates.at(-1)).replace(/ \d+,/, ''),
    records: number(catalog.records),
    listed: number(catalog.listed),
    ransomware: number(catalog.ransomware),
    oneInRansom: Math.round(catalog.listed / catalog.ransomware),
    oneIn: Math.round(catalog.records / catalog.listed),
    topShare: number(catalog.topShare),
    topPercent: Math.round((catalog.topShare / catalog.listed) * 100),
    catalogVersion: catalog.version,
    read: longDate(data.read),
  }));

  const page = read('index.html').replace(/\{\{(\w+)\}\}/g, (_, name) => {
    if (raw.has(name)) return raw.get(name);
    if (files.has(name)) return place(name);
    if (text.has(name)) return escapeHtml(text.get(name));
    throw new Error(`Nothing to put in {{${name}}}.`);
  });
  const unused = [...files.keys()].filter((name) => !used.has(name));
  if (unused.length) throw new Error(`The page does not use ${unused.join(', ')}.`);
  return page;
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const page = build();
  mkdirSync(dirname(OUTPUT), { recursive: true });
  writeFileSync(OUTPUT, page);
  console.log(`Wrote ${OUTPUT} (${Math.round(Buffer.byteLength(page) / 1024)} KB)`);
}
