// Checks that need no browser: the guards, the score formula, the data and the built page.
//
//   cd website && node --test
//
// Each fixed flaw keeps a test, so that a later change cannot quietly bring it back
// (CVE-2024-6387, regreSSHion).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { OUTPUT, SOURCE, build, fingerprint } from '../build.mjs';
import { makeAttacks } from '../src/attacks.js';
import { METRICS, baseScore, explain, parseVector, severity, toVector } from '../src/cvss.js';
import { ATTRIBUTES, DRAWING_TAGS, HOSTS, TAGS, clip, draw, el, fairPick, fits, makeLibrary, readSaved, reveal, safeLink } from '../src/guard.js';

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

test('the lists of what is allowed change only on purpose', () => {
  assert.equal([...TAGS].join(' '), 'a button code dd details div dt fieldset h3 h4 i input label legend li mark p pre small span strong summary wbr');
  assert.equal([...DRAWING_TAGS].join(' '), 'g path text');
  assert.equal([...ATTRIBUTES].join(' '), 'class d for id name open role type value x y');
  assert.equal([...HOSTS].join(' '), 'www.cve.org nvd.nist.gov pages.nist.gov www.cisa.gov www.first.org www.nomoreransom.org www.ic3.gov www.identitytheft.gov www.reportfraud.police.uk antifraudcentre-centreantifraude.ca www.cyber.gov.au www.europol.europa.eu www.metmuseum.org www.gutenberg.org pubmed.ncbi.nlm.nih.gov en.wikipedia.org');
});

test('clip and fits limit length and ignore anything that is not text', () => {
  assert.equal(clip('abcdef', 3), 'abc');
  assert.ok(fits('abc', 3) && !fits('abcd', 3));
  for (const value of [undefined, null, 5, {}, ['a'], { toString: () => 'x' }]) {
    assert.equal(clip(value, 3), '');
    assert.equal(fits(value, 3), false);
  }
});

test('text that is checked is never shortened first', () => {
  // Browsers ignore U+FE00, so this opens www.cve.org.evil.example. Cut short, it looks like www.cve.org.
  assert.equal(safeLink(`https://www.cve.org${'\ufe00'.repeat(3000)}.evil.example/`), null);
  assert.equal(library.find('CVE-2021-44228      and more'), null);
  const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H';
  assert.ok(parseVector(vector));
  assert.equal(parseVector(`${vector}${' '.repeat(200)}/and more`), null);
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
  for (const href of ['javascript:alert(1)', '//evil.example/', '/\\evil.example', '/page', '?x', 'page.html', ' #x', '', 'https://evil.example/']) {
    assert.deepEqual(el('a', { href }, 'text').set, {}, `${href} becomes plain text`);
  }
  assert.deepEqual(el('a', { href: 'https://www.cve.org/' }).set, { href: 'https://www.cve.org/', rel: 'noopener noreferrer' });
  assert.deepEqual(el('p', { class: 'a' }, '<b>', ['c']).children, ['<b>', 'c'], 'strings are added as strings');
});

test('reveal labels every hidden character and keeps the rest (CVE-2021-42574)', () => {
  const hidden = '\u0000\u0008\u001b\u007f\u0085\u00ad\u061c\u180e\u200b\u200d\u200e\u200f\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u2060\u2066\u2067\u2068\u2069\ufeff\u{e0041}'
    + '\u034f\u115f\u1160\u17b4\u17b5\u180b\u180f\u2800\u3164\ufe00\ufe0f\uffa0\ufff0\ufff9\ufffa\ufffb\ufffc\u{1bca0}\u{1d159}\u{1d173}\u{e0080}\u{e0100}\u{e01ef}\u{e0fff}';
  for (const character of hidden) {
    const code = `U+${character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;
    assert.deepEqual(reveal(`a${character}b`), ['a', { hidden: code }, 'b']);
  }
  const ordinary = 'Tab\tand\nnew line, café, 漢字, עברית, العربية, 😀 <b>"&\'';
  assert.deepEqual(reveal(ordinary), [ordinary]);
  assert.deepEqual(reveal(''), []);
});

test('reveal keeps emoji whole, but not text hidden behind one', () => {
  for (const emoji of ['❤\ufe0f', '☺\ufe0e', '1\ufe0f\u20e3', '👩🏽\u200d💻', '👨\u200d👩\u200d👧', '🏳\ufe0f\u200d🌈', '🧑🏿\u200d🤝\u200d🧑🏻']) {
    assert.deepEqual(reveal(`a ${emoji} b`), [`a ${emoji} b`]);
  }
  assert.deepEqual(reveal('😀\u{e0158}\u{e0159}'), ['😀', { hidden: 'U+E0158' }, { hidden: 'U+E0159' }]);
  assert.deepEqual(reveal('❤\ufe0f\ufe0f'), ['❤\ufe0f', { hidden: 'U+FE0F' }]);
  assert.deepEqual(reveal('漢\u{e0100}'), ['漢', { hidden: 'U+E0100' }]);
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
  assert.equal(library.search(`${' '.repeat(80)}heartbleed`).length, cves.length, 'only the first 80 characters count');
  for (const cve of cves) assert.ok(library.search(cve.id).includes(cve), cve.id);
  for (const text of ['(((((', '[a-', '\\', '.*', '(a+)+$', '$&', '^', '__proto__x']) assert.deepEqual(library.search(text), []);
});

test('search finds what the list and the search box promise', () => {
  assert.deepEqual(library.search('ransomware').filter((cve) => cve.ransomware), cves.filter((cve) => cve.ransomware));
  assert.deepEqual(library.search('exploited').filter((cve) => cve.exploited), cves.filter((cve) => cve.exploited));
  const examples = page.match(/id="query"[^>]* placeholder="([^"]+)"/)[1].split(', ');
  for (const example of examples) assert.ok(library.search(example).length > 0, example);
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

test('the wheel favors no number (CVE-2024-31497)', () => {
  const pockets = cves.length + 1;
  const hits = Array(pockets).fill(0);
  for (let byte = 0; byte < 256; byte++) {
    let draws = 0;
    // The first draw is this byte. A byte that would favor some numbers has to be thrown away.
    const number = fairPick(pockets, () => (draws++ ? 0 : byte));
    if (draws === 1) hits[number] += 1;
    assert.equal(draws, byte < 256 - (256 % pockets) ? 1 : 2, `byte ${byte}`);
  }
  assert.deepEqual(new Set(hits), new Set([Math.floor(256 / pockets)]), 'every number has the same chance');
  const seen = new Set(Array.from({ length: 5000 }, () => fairPick(pockets)));
  assert.equal(seen.size, pockets, 'and with real random numbers, every number comes up');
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

test('the words for scores and answers are the right ones', () => {
  const words = [[0, 'None'], [0.1, 'Low'], [3.9, 'Low'], [4, 'Medium'], [6.9, 'Medium'], [7, 'High'], [8.9, 'High'], [9, 'Critical'], [10, 'Critical']];
  for (const [score, word] of words) assert.equal(severity(score), word, String(score));
  const answers = METRICS.map(({ key, options }) => `${key} ${options.map(([code, label]) => `${code}=${label}`).join(' ')}`);
  assert.deepEqual(answers, [
    'AV N=Internet A=Nearby L=Device P=Touch', 'AC L=Easy H=Hard', 'PR N=None L=User H=Admin', 'UI N=No R=Yes', 'S U=No C=Yes',
    'C N=None L=Some H=All', 'I N=None L=Some H=All', 'A N=None L=Some H=All',
  ]);
  assert.equal(
    explain(parseVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')),
    'Anyone on the internet can attack it. It works every time, needs no account, and nobody has to click anything. If it succeeds, all data can be read, anything can be changed and the service can be shut down. The damage reaches beyond the flawed program.',
  );
  assert.equal(
    explain(parseVector('CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:L')),
    'An attacker has to touch the device. It takes luck or preparation, needs an administrator account, and a victim has to do something first, such as open a page or file. If it succeeds, some data can be read and the service can be slowed.',
  );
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

test('the wheel and the deck have a place for every flaw', () => {
  const code = readFileSync(join(SOURCE, 'app.js'), 'utf8');
  const numbers = (name) => JSON.parse(code.match(new RegExp(`const ${name} = (?:new Set\\()?(\\[[\\d, ]+\\])`))[1]);
  const [ring, red] = [numbers('RING'), new Set(numbers('RED'))];
  assert.deepEqual([...ring].sort((a, b) => a - b), Array.from({ length: cves.length + 1 }, (_, i) => i), 'each number once, and zero');
  assert.equal(ring[0], 0);
  for (let i = 1; i < ring.length - 1; i++) assert.notEqual(red.has(ring[i]), red.has(ring[i + 1]), `${ring[i]} and ${ring[i + 1]} take turns in color`);
  const suits = Map.groupBy(cves, (cve) => cve.suit);
  assert.deepEqual([...suits.keys()].sort(), ['collars', 'horns', 'nooses', 'tethers']);
  for (const [suit, held] of suits) assert.ok(held.length <= 13, `a suit has 13 cards, and ${suit} needs ${held.length}`);
});

test('sentences written by hand still agree with the data', () => {
  const named = (name) => cves.find((cve) => cve.name.startsWith(name));
  const text = page.replace(/<(script|style)>[\s\S]*?<\/\1>/g, '');
  const says = (sentence, fact) => { assert.ok(text.includes(sentence), sentence); assert.ok(fact, `no longer true: ${sentence}`); };
  says('The jQuery flaw scored only 6.9 and is on the list.', named('jQuery').score === 6.9 && named('jQuery').exploited);
  says('The xz backdoor scored 10.0 and is not', named('xz backdoor').score === 10 && !named('xz backdoor').exploited);
  says('Ten kinds of mistake cause nearly half of them', catalog.top.length === 10 && catalog.topShare / catalog.listed > 0.42 && catalog.topShare / catalog.listed < 0.5);
  says('is from 2008, and CISA listed it as exploited in 2026', named('Conficker').date.startsWith('2008') && named('Conficker').exploited.startsWith('2026'));
  // The formula above does not cover CVSS 4.0, so these were compared with the official records.
  const newer = cves.filter((cve) => !cve.version.startsWith('3')).map((cve) => `${cve.id} ${cve.version} ${cve.score}`);
  assert.deepEqual(newer, ['CVE-2026-140097 4.0 9.1', 'CVE-2026-132224 4.0 7.1']);
});

// --- The sources and the built page -------------------------------------------------

const sources = readdirSync(SOURCE).filter((name) => /\.(js|css|html|json)$/.test(name));

test('the sources hold plain characters only, so nothing can hide in them (CVE-2021-42574)', () => {
  const files = [...sources.map((name) => join(SOURCE, name)), join(SOURCE, '..', 'build.mjs'), OUTPUT];
  for (const file of files) assert.deepEqual(readFileSync(file, 'utf8').match(/[^\n\x20-\x7e’]/gu), null, file);
});

test('only attacks.js touches features that turn text into HTML or code (CVE-2020-11023, CVE-2024-47875)', () => {
  const dangerous = /innerHTML|outerHTML|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser|setHTMLUnsafe|srcdoc|\beval\s*\(|new Function|set(Timeout|Interval)\(\s*['"`]|\.src\s*=|location(\.href)?\s*=[^=]|javascript:/;
  for (const name of sources.filter((file) => file.endsWith('.js') && file !== 'attacks.js')) {
    const code = readFileSync(join(SOURCE, name), 'utf8').replace(/^\s*\/\/.*$/gm, '');
    assert.doesNotMatch(code, dangerous, name);
  }
  // The only "src" allowed is a picture that the build stores in the page.
  const markup = readFileSync(join(SOURCE, 'index.html'), 'utf8').replace(/ src="\{\{art_\w+\}\}"/g, '');
  assert.doesNotMatch(markup, /\son\w+\s*=|\sstyle\s*=|\ssrc\s*=|\ssrcset\s*=|javascript:|<(iframe|object|embed|base|form|link)\b/i);
});

// The width and height written in a WebP file
function sizeOf(webp) {
  const kind = webp.toString('latin1', 12, 16);
  if (kind === 'VP8X') return [webp.readUIntLE(24, 3) + 1, webp.readUIntLE(27, 3) + 1];
  assert.equal(kind, 'VP8 ', 'a picture in a form this test can read');
  return [webp.readUInt16LE(26) & 0x3fff, webp.readUInt16LE(28) & 0x3fff];
}

test('every picture and typeface is stored in the page, and every picture is described', () => {
  const markup = page.replace(/<(script|style)>[\s\S]*?<\/\1>/g, '');
  const pictures = [...markup.matchAll(/<img\s[^>]*>/g)].map(([tag]) => Object.fromEntries([...tag.matchAll(/ ([a-z]+)="([^"]*)"/g)].map(([, name, value]) => [name, value])));
  assert.equal(pictures.length, 7);
  for (const { src, alt, width, height } of pictures) {
    const [type, data] = src.split(',');
    assert.equal(type, 'data:image/webp;base64');
    assert.deepEqual(sizeOf(Buffer.from(data, 'base64')).map(String), [width, height], 'its size is known before it is drawn');
    assert.ok(alt.length > 40, alt);
  }
  const styles = [...page.matchAll(/<style>([\s\S]*?)<\/style>/g)].map((match) => match[1]).join('\n');
  const kinds = [...styles.matchAll(/url\(("[^"]*"|[^)]*)\)/g)].map(([, target]) => target.match(/^"data:([\w/+]+)[;,]/)?.[1] ?? target.slice(0, 60));
  assert.deepEqual([...new Set(kinds)].sort(), ['font/woff2', 'image/svg+xml', 'image/webp']);
  assert.doesNotMatch(styles, /@import|image-set|expression\(/);
  // The browser reads a picture kept in a variable again for every element that shows it. With
  // the deck of cards that once took longer than everything else on the page together.
  assert.doesNotMatch(styles, /--[\w-]+:[^;]{0,40}url\(/, 'no picture is kept in a variable');
  assert.ok(page.indexOf('<script>') < page.lastIndexOf('<style>'), 'the wheel does not wait for the pictures on the walls');
});

test('the published page matches the sources', () => {
  assert.ok(build() === page, 'docs/index.html is out of date. Run: node website/build.mjs');
  assert.doesNotMatch(page, /\{\{\w+\}\}/);
});

test('the build stops on a mistake, and works through a symbolic link', (t) => {
  const copy = mkdtempSync(join(tmpdir(), 'field-guide-'));
  t.after(() => rmSync(copy, { recursive: true }));
  const website = join(copy, 'website');
  cpSync(join(SOURCE, '..'), website, { recursive: true, filter: (path) => !path.includes('node_modules') });
  symlinkSync(website, join(copy, 'link'));
  const run = () => spawnSync(process.execPath, [join(copy, 'link', 'build.mjs')], { encoding: 'utf8' });
  assert.equal(run().status, 0);
  assert.equal(readFileSync(join(copy, 'docs', 'index.html'), 'utf8'), page);
  rmSync(join(copy, 'docs'), { recursive: true });
  const [lock, key] = ['lock.webp', 'key.webp'].map((name) => join(website, 'src', 'art', name));
  const mistakes = [
    ['a missing picture', () => renameSync(lock, `${lock}.old`), () => renameSync(`${lock}.old`, lock)],
    ['a picture nobody uses', () => cpSync(lock, key), () => rmSync(key)],
    ['a typing error in the script', () => appendFileSync(join(website, 'src', 'app.js'), 'const = 1;\n'), () => {}],
  ];
  for (const [mistake, make, undo] of mistakes) {
    make();
    assert.notEqual(run().status, 0, mistake);
    assert.ok(!existsSync(join(copy, 'docs')), `${mistake}: a broken page is never written`);
    undo();
  }
});

const policy = page.match(/Content-Security-Policy" content="([^"]+)"/)[1];

test('the policy holds the fingerprints of exactly this script and these styles', () => {
  const [script, ...moreScripts] = [...page.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((match) => match[1]);
  const styles = [...page.matchAll(/<style>([\s\S]*?)<\/style>/g)].map((match) => match[1]);
  assert.deepEqual([moreScripts.length, styles.length], [0, 2]);
  assert.ok(policy.includes(`script-src 'self' ${fingerprint(script)};`));
  assert.ok(policy.includes(`; style-src ${styles.map(fingerprint).join(' ')};`));
});

test('the policy is exactly this, and linked sites learn nothing about a visit', () => {
  assert.deepEqual(policy.replace(/sha256-[\w+/=]+/g, 'FINGERPRINT').split('; '), [
    "default-src 'none'", "script-src 'self' 'FINGERPRINT'", "style-src 'FINGERPRINT' 'FINGERPRINT'", 'font-src data:', 'img-src data:', "connect-src 'none'",
    "base-uri 'none'", "form-action 'none'", "require-trusted-types-for 'script'", "trusted-types 'none'",
  ]);
  assert.ok(page.includes('<meta name="referrer" content="no-referrer">'));
  // Without this, Firefox looks up the address of every linked site when the page opens over http.
  assert.ok(page.includes('<meta http-equiv="x-dns-prefetch-control" content="off">'));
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
