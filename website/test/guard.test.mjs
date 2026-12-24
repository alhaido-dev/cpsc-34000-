// Checks that need no browser: the guards, the score formula, the data and the built page.
//
//   cd website && node --test
//
// Each fixed flaw keeps a test, so that a later change cannot quietly bring it back
// (CVE-2024-6387, regreSSHion).
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { OUTPUT, SOURCE, build, fingerprint } from '../build.mjs';
import { makeAttacks } from '../src/attacks.js';
import { METRICS, baseScore, explain, parseVector, severity, toVector } from '../src/cvss.js';
import { HOSTS, clip, draw, el, makeLibrary, readSaved, reveal, safeLink } from '../src/guard.js';

const { cves, catalog } = JSON.parse(readFileSync(join(SOURCE, 'cves.json'), 'utf8'));
const library = makeLibrary(cves);
const page = readFileSync(OUTPUT, 'utf8');
const HUGE = 'a'.repeat(5_000_000);
const took = (action) => {
  const start = performance.now();
  action();
  return performance.now() - start;
};

// --- The guards -------------------------------------------------------------------

test('clip limits length and ignores anything that is not text', () => {
  assert.equal(clip('abcdef', 3), 'abc');
  for (const value of [undefined, null, 5, {}, ['a'], { toString: () => 'x' }]) assert.equal(clip(value, 3), '');
});

test('safeLink accepts the listed sites over https', () => {
  for (const host of HOSTS) assert.equal(safeLink(`https://${host}/a?b=c#d`), `https://${host}/a?b=c#d`);
  assert.equal(safeLink('HTTPS://WWW.CVE.ORG/'), 'https://www.cve.org/');
});

test('safeLink refuses everything else (CVE-2021-23648, CVE-2025-4123)', () => {
  const bad = [
    'javascript:alert(1)', 'JaVa\tScRiPt:alert(1)', 'java\nscript:alert(1)', '\u0000javascript:alert(1)',
    ' \u0001javascript:alert(1)', 'javascript://www.cve.org/%0aalert(1)', 'vbscript:msgbox(1)',
    'data:text/html,<script>alert(1)</script>', 'blob:https://www.cve.org/x', 'filesystem:https://www.cve.org/x',
    'view-source:https://www.cve.org/', 'about:blank', 'file:///etc/passwd', 'ftp://www.cve.org/', 'http://www.cve.org/',
    '//evil.example/', '/\\evil.example', '\\\\evil.example', 'evil.example', '/relative', '', ' ', '#',
    'https://evil.example/', 'https://www.cve.org.evil.example/', 'https://evil.example/www.cve.org',
    'https://evil.example#www.cve.org', 'https://evil.example?https://www.cve.org/', 'https://www.cve.org@evil.example/',
    'https://user@www.cve.org/', 'https://user:password@www.cve.org/', 'https://www.cve.org:8443/', 'https://www.cve.org./',
    'https://www.\u0441ve.org/', 'https://xn--www-cve.org/', 'https://sub.www.cve.org/', 'https://cve.org/',
    'https://www.cve.org%2f.evil.example/', 'https://www.cve.org%00.evil.example/', 'https://[::1]/', 'https://127.0.0.1/',
    null, undefined, 5, {}, ['https://www.cve.org/'],
  ];
  for (const link of bad) assert.equal(safeLink(link), null, JSON.stringify(link));
});

test('safeLink always returns an address on a listed host', () => {
  // The backslash makes some parsers see evil.example. The answer has to be unambiguous.
  assert.equal(safeLink('https://www.cve.org\\@evil.example/'), 'https://www.cve.org/@evil.example/');
  assert.ok(took(() => safeLink(`https://www.cve.org/${HUGE}`)) < 50);
});

test('el and draw refuse tags and attributes that can run code or load files (CVE-2020-11023)', (t) => {
  // Just enough of a document to see what would have been set.
  const node = () => ({ set: {}, children: [], setAttribute(name, value) { this.set[name] = value; }, append(...items) { this.children.push(...items); } });
  globalThis.document = { createElement: node, createElementNS: node };
  t.after(() => delete globalThis.document);

  const tags = ['script', 'iframe', 'img', 'object', 'embed', 'base', 'link', 'meta', 'form', 'style', 'svg', 'template', 'use', 'animate', 'foreignObject', 'SCRIPT', ''];
  for (const tag of tags) for (const make of [el, draw]) assert.throws(() => make(tag), /Tag not allowed/, tag);
  const attributes = ['onclick', 'onerror', 'onload', 'ONCLICK', 'style', 'src', 'srcdoc', 'srcset', 'action', 'formaction', 'xlink:href', 'HREF', 'http-equiv', 'is', '__proto__x'];
  for (const name of attributes) {
    assert.throws(() => el('a', { [name]: 'x' }), /Attribute not allowed/, name);
    assert.throws(() => draw('g', { [name]: 'x' }), /Attribute not allowed/, name);
  }
  assert.deepEqual(el('a', { href: 'javascript:alert(1)' }, 'text').set, {}, 'a bad link becomes plain text');
  assert.deepEqual(el('a', { href: 'https://www.cve.org/' }).set, { href: 'https://www.cve.org/', rel: 'noopener noreferrer' });
  assert.deepEqual(el('p', { class: 'a' }, '<b>', ['c']).children, ['<b>', 'c'], 'strings are added as strings');
});

test('reveal labels every hidden character and keeps the rest (CVE-2021-42574)', () => {
  const hidden = '\u0000\u0008\u001b\u007f\u0085\u00ad\u061c\u180e\u200b\u200d\u200e\u200f\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u2060\u2066\u2067\u2068\u2069\ufeff\u{e0041}';
  for (const character of hidden) {
    const code = `U+${character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;
    assert.deepEqual(reveal(`a${character}b`), ['a', { hidden: code }, 'b']);
  }
  const ordinary = 'Tab\tand\nnew line, café, 漢字, עברית, العربية, 😀 <b>"&\'';
  assert.deepEqual(reveal(ordinary), [ordinary]);
  assert.deepEqual(reveal(''), []);
});

test('find returns listed flaws only, never something built in (CVE-2025-55182)', () => {
  for (const cve of cves) {
    assert.equal(library.find(cve.id), cve);
    assert.equal(library.find(` ${cve.id.toLowerCase()} `), cve);
  }
  const names = [...Object.getOwnPropertyNames(Object.prototype), ...Object.getOwnPropertyNames(Map.prototype), 'prototype'];
  for (const name of [...names, 'CVE-0000-0000', 'CVE-2021-44228/../x', 'CVE-2021-44228x', '', null, undefined, {}, ['CVE-2021-44228']]) {
    assert.equal(library.find(name), null, String(name));
  }
});

test('search finds plain words and treats symbols as text', () => {
  assert.equal(library.search('').length, cves.length);
  assert.deepEqual(library.search('HEARTBLEED').map((cve) => cve.id), ['CVE-2014-0160']);
  assert.deepEqual(library.search('  logging   java ').map((cve) => cve.name), ['Log4Shell']);
  assert.ok(library.search("don't").length > 0, 'a straight apostrophe finds a curly one');
  for (const text of ['(((((', '[a-', '\\', '.*', '(a+)+$', '$&', '^', '__proto__x']) assert.deepEqual(library.search(text), []);
});

test('huge input is answered at once (CVE-2022-25883)', () => {
  assert.ok(took(() => library.search(HUGE)) < 50);
  assert.ok(took(() => library.find(HUGE)) < 50);
  assert.ok(took(() => parseVector(`CVSS:3.1/${'/'.repeat(5_000_000)}`)) < 50);
  assert.ok(took(() => parseVector(`CVSS:3.1/${'AV:N/'.repeat(1_000_000)}`)) < 50);
});

test('readSaved keeps expected fields only and changes no other object (CVE-2019-10744, CVE-2026-34621)', () => {
  const rules = { sort: (value) => (value === 'new' ? value : undefined), count: (value) => (Number.isInteger(value) ? value : undefined) };
  const attack = '{"__proto__":{"a":1},"constructor":{"prototype":{"a":1}},"prototype":{"a":1},"sort":"new","count":"9","extra":1}';
  const clean = readSaved(JSON.parse(attack), rules);
  assert.deepEqual(Object.keys(clean), ['sort']);
  assert.equal(Object.getPrototypeOf(clean), null);
  assert.equal({}.a, undefined);
  assert.deepEqual(Object.keys(readSaved(Object.create({ sort: 'new' }), rules)), [], 'inherited values do not count');
  for (const value of [null, undefined, 'text', 5, true, []]) assert.deepEqual(Object.keys(readSaved(value, rules)), []);
});

// --- The score formula ------------------------------------------------------------

test('scores match the examples published by FIRST', () => {
  const examples = {
    'AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N': 6.1, // CVE-2013-1937
    'AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N': 6.4, // CVE-2013-0375
    'AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N': 3.1, // CVE-2014-3566
    'AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H': 9.9, // CVE-2012-1516
    'AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L': 4.2, // CVE-2009-0783
    'AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H': 8.8, // CVE-2012-0384
    'AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N': 4.6, // CVE-2014-2019
  };
  for (const [vector, score] of Object.entries(examples)) assert.equal(baseScore(parseVector(`CVSS:3.1/${vector}`)), score, vector);
});

test('every flaw’s score can be recomputed from its vector', () => {
  for (const cve of cves.filter((c) => c.version.startsWith('3'))) {
    assert.equal(baseScore(parseVector(cve.vector)), cve.score, cve.id);
    assert.equal(toVector(parseVector(cve.vector)).slice(8), cve.vector.slice(8), cve.id);
  }
});

// The same formula, written a second time from the standard with its own copy of the weights
// and with whole numbers (60 digits after the point), so it shares no mistake with cvss.js.
function exactScore({ AV, AC, PR, UI, S, C, I, A }) {
  const one = 10n ** 60n;
  const lost = { H: 56n, L: 22n, N: 0n };
  const harm = one - ((100n - lost[C]) * (100n - lost[I]) * (100n - lost[A]) * one) / 10n ** 6n;
  let impact = (642n * harm) / 100n;
  if (S === 'C') {
    let power = one;
    for (let i = 0; i < 15; i++) power = (power * (harm - one / 50n)) / one;
    impact = (752n * (harm - (29n * one) / 1000n)) / 100n - (325n * power) / 100n;
  }
  if (impact <= 0n) return 0;
  const account = S === 'C' ? { N: 85n, L: 68n, H: 50n } : { N: 85n, L: 62n, H: 27n };
  const ease = (822n * { N: 85n, A: 62n, L: 55n, P: 20n }[AV] * { L: 77n, H: 44n }[AC] * account[PR] * { N: 85n, R: 62n }[UI] * one) / 10n ** 10n;
  const total = S === 'C' ? (108n * (impact + ease)) / 100n : impact + ease;
  const rounded = ((total < 10n * one ? total : 10n * one) * 10n ** 5n + one / 2n) / one;
  return Number((rounded + 9999n) / 10n ** 4n) / 10;
}

test('all 2,592 combinations give the exact score and a full sentence', () => {
  let combinations = [{}];
  for (const { key, options } of METRICS) combinations = combinations.flatMap((c) => options.map(([code]) => ({ ...c, [key]: code })));
  assert.equal(combinations.length, 2592);
  for (const chosen of combinations) {
    const score = baseScore(chosen);
    assert.equal(score, exactScore(chosen), toVector(chosen));
    assert.deepEqual(parseVector(toVector(chosen)), chosen);
    assert.doesNotMatch(explain(chosen), /undefined|null|\s\s| ,|\.\./);
    assert.match(severity(score), /^(None|Low|Medium|High|Critical)$/);
  }
});

test('parseVector refuses broken vectors', () => {
  const good = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
  assert.ok(parseVector(` ${good.toLowerCase()} `));
  assert.ok(parseVector(`${good}/E:F/RL:O`), 'extra official parts are fine');
  const bad = [
    '', 'CVSS:3.1', good.slice(0, -4), `${good}/AV:N`, `${good}/XX:Y`, `${good}/__proto__:N`, `${good}/constructor:N`, `${good}/`,
    good.replace('AV:N', 'AV:X'), good.replace('AV:N', 'AV:N:N'), good.replace('AV:N', 'AV'), good.replace('3.1', '2.0'), null, {}, 5,
  ];
  for (const vector of bad) assert.equal(parseVector(vector), null, String(vector));
});

// --- The data ---------------------------------------------------------------------

test('the data is complete and consistent', () => {
  assert.equal(new Set(cves.map((cve) => cve.id)).size, cves.length);
  const attacks = new Map(makeAttacks(library, {}).map((attack) => [attack.id, attack]));
  assert.equal(attacks.size, 10);
  for (const cve of cves) {
    assert.match(cve.id, /^CVE-\d{4}-\d{4,}$/);
    assert.match(cve.date, /^\d{4}-\d\d-\d\d$/);
    if (cve.exploited) assert.match(cve.exploited, /^\d{4}-\d\d-\d\d$/);
    if (cve.ransomware) assert.ok(cve.exploited, `${cve.id} is used by ransomware, so it is exploited`);
    if (cve.cwe) assert.match(cve.cwe, /^CWE-\d+$/);
    if (cve.attack) assert.ok(attacks.get(cve.attack).cves.includes(cve.id), `${cve.id} is named by attack ${cve.attack}`);
    for (const field of ['name', 'kind', 'what', 'lesson']) assert.ok(cve[field].length > 3 && !cve[field].includes("'"), `${cve.id} ${field}`);
  }
  for (const attack of attacks.values()) {
    for (const id of attack.cves) assert.equal(library.find(id)?.attack, attack.id, `${id} links back to ${attack.id}`);
  }
  assert.ok(catalog.listed < catalog.records && catalog.ransomware < catalog.listed && catalog.topShare < catalog.listed);
});

// --- The sources and the built page -------------------------------------------------

const sources = readdirSync(SOURCE).filter((name) => /\.(js|css|html|json)$/.test(name));

test('no source file hides a character (CVE-2021-42574)', () => {
  const files = [...sources.map((name) => join(SOURCE, name)), join(SOURCE, '..', 'build.mjs'), OUTPUT];
  for (const file of files) assert.deepEqual(reveal(readFileSync(file, 'utf8')).filter((part) => part.hidden), [], file);
});

test('only attacks.js touches features that turn text into HTML or code (CVE-2020-11023, CVE-2024-47875)', () => {
  const dangerous = /innerHTML|outerHTML|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser|setHTMLUnsafe|srcdoc|\beval\s*\(|new Function|set(Timeout|Interval)\(\s*['"`]|\.src\s*=|location(\.href)?\s*=[^=]|javascript:/;
  for (const name of sources.filter((file) => file.endsWith('.js') && file !== 'attacks.js')) {
    const code = readFileSync(join(SOURCE, name), 'utf8').replace(/^\s*\/\/.*$/gm, '');
    assert.doesNotMatch(code, dangerous, name);
  }
  assert.doesNotMatch(readFileSync(join(SOURCE, 'index.html'), 'utf8'), /\son\w+\s*=|\sstyle\s*=|\ssrc\s*=|javascript:|<(iframe|object|embed|base|form|link)\b/i);
});

test('the published page matches the sources', () => {
  assert.ok(build() === page, 'docs/index.html is out of date. Run: node website/build.mjs');
  assert.doesNotMatch(page, /\{\{\w+\}\}/);
});

const policy = page.match(/Content-Security-Policy" content="([^"]+)"/)[1];

test('the policy holds the fingerprints of exactly this script and style', () => {
  const [script, ...moreScripts] = [...page.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((match) => match[1]);
  const [style, ...moreStyles] = [...page.matchAll(/<style>([\s\S]*?)<\/style>/g)].map((match) => match[1]);
  assert.equal(moreScripts.length + moreStyles.length, 0);
  assert.ok(policy.includes(`script-src 'self' ${fingerprint(script)};`));
  assert.ok(policy.includes(`style-src ${fingerprint(style)};`));
});

test('the policy has no holes', () => {
  assert.match(policy, /^default-src 'none';/);
  assert.doesNotMatch(policy, /unsafe|\*|https?:|blob:|strict-dynamic|nonce/);
  for (const line of ["connect-src 'none'", "img-src 'none'", "base-uri 'none'", "form-action 'none'", "require-trusted-types-for 'script'", "trusted-types 'none'"]) {
    assert.ok(policy.split('; ').includes(line), line);
  }
});

test('every link stays on the page or goes to a listed site', () => {
  const markup = page.replace(/<(script|style)>[\s\S]*?<\/\1>/g, '');
  const links = [...markup.matchAll(/<a\s[^>]*>/g)].map(([tag]) => ({ tag, href: tag.match(/href="([^"]*)"/)[1] }));
  assert.ok(links.length > 20);
  for (const { tag, href } of links) {
    if (href.startsWith('#')) assert.ok(markup.includes(`id="${href.slice(1)}"`), `${href} has a target`);
    else assert.ok(safeLink(href) === href && tag.includes('rel="noopener noreferrer"'), href);
  }
});
