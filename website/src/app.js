// app.js: draws the page and answers clicks. DATA is cves.json, added by build.mjs.
//
// Text from outside reaches this page in five ways: the search box, the vector box, the
// "try your own" box, the address bar, and data saved by an earlier visit. All five go
// through guard.js before they are used.
import { HOSTS, clip, draw, el, makeLibrary, readSaved, reveal, safeLink } from './guard.js';
import { METRICS, baseScore, explain, parseVector, severity, toVector } from './cvss.js';
import { makeAttacks } from './attacks.js';

const $ = (id) => document.getElementById(id);
const library = makeLibrary(DATA.cves);
const onScale = DATA.cves
  .filter((cve) => cve.version.startsWith('3'))
  .sort((a, b) => a.score - b.score || a.date.localeCompare(b.date));

// ---------------------------------------------------------------------------
// State, and the rule each saved field must pass before it is used again
// ---------------------------------------------------------------------------
const SHOW = new Map([
  ['all', () => true],
  ['exploited', (cve) => cve.exploited],
  ['ransomware', (cve) => cve.ransomware],
  ['page', (cve) => cve.attack],
]);
const SORT = new Map([
  ['new', (a, b) => b.date.localeCompare(a.date)],
  ['score', (a, b) => b.score - a.score],
  ['old', (a, b) => a.date.localeCompare(b.date)],
]);
const ticks = new Map([...document.querySelectorAll('#protect input')].map((box) => [box.id, box]));
const DRAFT_SIZE = 400;

const RULES = {
  cve: (value) => (onScale.includes(library.find(value)) ? library.find(value).id : undefined),
  vector: (value) => (parseVector(value) ? toVector(parseVector(value)) : undefined),
  query: (value) => (typeof value === 'string' ? clip(value, 80) : undefined),
  show: (value) => (SHOW.has(value) ? value : undefined),
  sort: (value) => (SORT.has(value) ? value : undefined),
  draft: (value) => (typeof value === 'string' ? clip(value, DRAFT_SIZE) : undefined),
  done: (value) => (Array.isArray(value) ? [...ticks.keys()].filter((id) => value.slice(0, 100).includes(id)) : undefined),
};

const state = {
  cve: 'CVE-2021-44228',
  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
  query: '',
  show: 'all',
  sort: 'new',
  draft: '<b onclick="steal()">Free prize</b>',
  done: [],
};

// Only the ticked checklist items are kept between visits, on this device.
const STORE = 'cve-field-guide';
function loadTicks() {
  try {
    return readSaved(JSON.parse(localStorage.getItem(STORE)), { done: RULES.done });
  } catch {
    return {};
  }
}
function saveTicks() {
  try {
    localStorage.setItem(STORE, JSON.stringify({ done: state.done }));
  } catch {
    // Storage can be switched off. The list still works for this visit.
  }
}

// ---------------------------------------------------------------------------
// The severity scale
// ---------------------------------------------------------------------------
const slider = { node: null, line: null, at: () => 0, over: () => 0 };
const switches = new Map(); // 'AV:N' -> its radio button

function buildScale() {
  const best = [...onScale].reverse();
  $('pick').append(...['Critical', 'High', 'Medium', 'Low'].flatMap((level) => {
    const flaws = best.filter((cve) => severity(cve.score) === level);
    return flaws.length ? [el('optgroup', { label: level }, flaws.map((cve) => el('option', { value: cve.id }, cve.name)))] : [];
  }));
  $('metrics').append(...METRICS.map(({ key, label, term, options }) =>
    el('fieldset', null,
      el('legend', null, label, ' ', el('small', null, term)),
      el('div', { class: 'choices' }, options.map(([code, text]) => {
        const button = el('input', { type: 'radio', name: key, value: code });
        switches.set(`${key}:${code}`, button);
        return el('label', null, button, el('span', null, text));
      })))));

  $('pick').addEventListener('change', () => choose($('pick').value));
  $('lower').addEventListener('click', () => step(-1));
  $('higher').addEventListener('click', () => step(1));
  $('reset').addEventListener('click', () => choose(state.cve));
  $('metrics').addEventListener('change', () => {
    const on = [...switches.keys()].filter((name) => switches.get(name).checked);
    state.vector = ['CVSS:3.1', ...on].join('/');
    showScore();
  });
  $('vector').addEventListener('input', () => {
    const chosen = parseVector($('vector').value);
    $('vectorNote').textContent = chosen ? '' : 'Not a complete CVSS 3.1 vector yet.';
    $('reset').disabled = false;
    if (!chosen) return;
    state.vector = toVector(chosen);
    showScore();
  });
  $('ruler').addEventListener('click', (event) => {
    const box = $('ruler').getBoundingClientRect();
    const distance = (block) => Math.hypot(block.x - (event.clientX - box.left), (block.y - (event.clientY - box.top)) / 3);
    const nearest = blocks.reduce((best, block) => (distance(block) < distance(best) ? block : best));
    // While the scale sticks to the top, its blocks are out of sight. A tap must not pick one then.
    const visible = document.elementFromPoint(box.left + nearest.x, box.top + nearest.y);
    if ($('ruler').contains(visible)) choose(nearest.id);
  });
  new ResizeObserver(drawRuler).observe($('ruler'));
}

function choose(id) {
  const cve = library.find(id);
  if (!onScale.includes(cve)) return;
  state.cve = cve.id;
  state.vector = cve.vector;
  showScore();
}

function step(by) {
  const next = onScale.findIndex((cve) => cve.id === state.cve) + by;
  choose(onScale[(next + onScale.length) % onScale.length].id);
}

function showScore() {
  const cve = library.find(state.cve);
  const chosen = parseVector(state.vector);
  const score = baseScore(chosen);
  const changed = state.vector !== cve.vector;

  $('score').textContent = score.toFixed(1);
  $('level').textContent = severity(score);
  $('flawId').textContent = cve.id;
  $('flawId').setAttribute('href', `#${cve.id.toLowerCase()}`);
  $('flawText').textContent = changed
    ? `You changed the settings. The real flaw scores ${cve.score.toFixed(1)}, ${severity(cve.score).toLowerCase()}.`
    : cve.what;
  $('reading').replaceChildren(el('strong', null, `${score.toFixed(1)} ${severity(score)}.`), ' ', explain(chosen));
  $('pick').value = cve.id;
  $('reset').disabled = !changed;
  for (const { key } of METRICS) switches.get(`${key}:${chosen[key]}`).checked = true;
  if (document.activeElement !== $('vector')) {
    $('vector').value = state.vector;
    $('vectorNote').textContent = '';
  }
  for (const block of blocks) block.node.classList.toggle('on', block.id === cve.id);
  moveSlider(score);
}

function moveSlider(score) {
  if (!slider.node) return;
  slider.node.style.transform = `translateX(${slider.at(score)}px)`;
  slider.line.setAttribute('y1', slider.over(score));
}

// A steel rule from 0 to 10. Each block standing on it is one flaw from the library.
let blocks = [];
function drawRuler() {
  const box = $('ruler').getBoundingClientRect();
  if (!box.width) return;
  const edge = $('readout').getBoundingClientRect().left - box.left;
  const at = (score) => edge + (score / 10) * (box.width - 2 * edge);
  const small = box.width < 640;
  const blockWidth = Math.min(Math.max((at(1) - at(0)) * 0.076, 2.5), 10);
  const blockHeight = small ? 9 : 14;
  const gap = small ? 2 : 3;

  const stacks = new Map();
  for (const cve of onScale) stacks.set(cve.score, [...(stacks.get(cve.score) ?? []), cve]);
  const tallest = Math.max(...[...stacks.values()].map((stack) => stack.length));
  const top = tallest * (blockHeight + gap) + 14;
  const body = small ? 82 : 98;
  const height = top + body + 10;
  const tick = (i) => (i % 10 === 0 ? 30 : i % 5 === 0 ? 20 : 12);
  const marks = (wanted) =>
    Array.from({ length: 101 }, (_, i) => i).filter(wanted).map((i) => `M${at(i / 10).toFixed(2)} ${top}v${tick(i)}`).join('');

  blocks = [];
  const standing = [...stacks].flatMap(([score, stack]) =>
    stack.map((cve, level) => {
      const y = top - (level + 1) * (blockHeight + gap) + gap;
      const node = draw('rect', { class: 'block', x: at(score) - blockWidth / 2, y, width: blockWidth, height: blockHeight, rx: 1 },
        draw('title', null, `${cve.name}, ${cve.score.toFixed(1)}`));
      blocks.push({ id: cve.id, x: at(score), y: y + blockHeight / 2, node });
      return node;
    }));

  const zones = [['Low', 0, 4], ['Medium', 4, 7], ['High', 7, 9], ['Critical', 9, 10]];
  const w = small ? 9 : 13;
  slider.at = at;
  slider.over = (score) => top - (stacks.get(score)?.length ?? 0) * (blockHeight + gap) - 12;
  slider.line = draw('line', { x1: 0, x2: 0, y1: 0, y2: top });
  slider.node = draw('g', { class: 'slider' },
    slider.line,
    draw('polygon', { class: 'lit', points: `0,${top} 0,${top + 40} ${-w},${top + 40} ${-w},${top + 14}` }),
    draw('polygon', { class: 'shade', points: `0,${top} 0,${top + 40} ${w},${top + 40} ${w},${top + 14}` }));

  $('ruler').setAttribute('height', height);
  $('ruler').style.setProperty('--stack', `${top}px`); // how much slides away when the rule sticks to the top
  $('ruler').replaceChildren(
    draw('rect', { class: 'cast', x: 0, y: top + body, width: box.width, height: 10 }),
    draw('rect', { class: 'steel', x: 0, y: top, width: box.width, height: body }),
    draw('rect', { class: 'steelLow', x: 0, y: top + body * 0.62, width: box.width, height: body * 0.38 }),
    draw('line', { class: 'glint', x1: 0, x2: box.width, y1: top + 0.75, y2: top + 0.75 }),
    draw('path', { class: 'fine', d: marks((i) => i % 10 !== 0) }),
    draw('path', { class: 'bold', d: marks((i) => i % 10 === 0) }),
    ...Array.from({ length: 11 }, (_, i) => draw('text', { class: 'number', x: at(i), y: top + (small ? 57 : 60) }, String(i))),
    ...zones.flatMap(([name, from, to]) => [
      draw('text', { class: 'zone', x: at((from + to) / 2), y: top + (small ? 73 : 82) }, name),
      draw('rect', { class: `band ${name.toLowerCase()}`, x: at(from) + 1.5, y: top + body - 5, width: at(to) - at(from) - 3, height: 5 }),
    ]),
    ...standing,
    slider.node,
  );
  showScore();
}

// ---------------------------------------------------------------------------
// The attacks
// ---------------------------------------------------------------------------
// Browsers obey the policy only in <head>. If a host puts anything visible in front of it, it
// ends up in <body> and is ignored, so the page must not present it as active.
const policy = new Map(
  (document.head.querySelector('meta[http-equiv="Content-Security-Policy"]')?.content ?? '')
    .split('; ').filter(Boolean).map((line) => [line.split(' ')[0], line]),
);
const attacks = makeAttacks(library, RULES);
const verdicts = new Map();

const flawLink = (id) => el('a', { href: `#${id.toLowerCase()}` }, library.find(id).name);
const labeled = (text) => reveal(text).map((part) => (typeof part === 'string' ? part : el('mark', null, part.hidden)));

function buildAttacks() {
  $('attacks').append(...attacks.map((attack) => {
    const verdict = el('p', { class: 'verdict' }, 'Running');
    verdicts.set(attack.id, verdict);
    const defense = attack.code
      ? attack.code.map(String).join('\n\n')
      : attack.policy.map((name) => policy.get(name) ?? `${name}: not active`).join(';\n');
    return el('li', { id: `attack-${attack.id}` },
      el('div', { class: 'tried' },
        el('h3', null, attack.title),
        el('p', null, attack.about, ' From ', attack.cves.flatMap((id, i) => (i ? [' and ', flawLink(id)] : [flawLink(id)])), '.'),
        el('pre', { class: 'payload' }, el('code', null, labeled(attack.payload)))),
      el('div', { class: 'result' },
        verdict,
        el('details', null,
          el('summary', null, attack.code ? 'See the code' : 'See the rules'),
          codeBlock(defense))));
  }));
  $('again').addEventListener('click', runAttacks);
}

async function runAttacks() {
  $('again').disabled = true;
  const results = await Promise.all(attacks.map(async (attack) => {
    let result;
    try {
      result = await attack.run();
    } catch (error) {
      result = { stopped: false, how: `The test itself failed: ${error.message}` };
    }
    verdicts.get(attack.id).replaceChildren(el('strong', null, result.stopped ? 'Stopped.' : 'Not confirmed.'), ' ', result.how);
    return result.stopped;
  }));
  $('stopped').textContent = `${results.filter(Boolean).length} of ${results.length} stopped`;
  $('again').disabled = false;
}

function codeBlock(text) {
  const button = el('button', { type: 'button', class: 'copy' }, 'Copy');
  copyFrom(button, () => text);
  return el('div', { class: 'code' }, button, el('pre', null, el('code', null, text)));
}

function copyFrom(button, getText) {
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(getText());
      button.textContent = 'Copied';
    } catch {
      button.textContent = 'Select and copy by hand';
    }
    setTimeout(() => { button.textContent = 'Copy'; }, 1800);
  });
}

// The visitor's own text, put through the same checks
function buildTry() {
  $('draft').addEventListener('input', () => {
    state.draft = clip($('draft').value, DRAFT_SIZE);
    showTry();
  });
}

function showTry() {
  const text = state.draft;
  if ($('draft').value !== text) $('draft').value = text;
  const trimmed = text.trim();
  const shown = el('p', { class: 'echo' }, labeled(text));
  const hidden = shown.querySelectorAll('mark').length;
  const made = shown.querySelectorAll('*').length - hidden;
  const known = library.find(trimmed);
  const link = text.length === DRAFT_SIZE
    ? 'Not checked. The box is full, so the end of the link may be missing.'
    : safeLink(trimmed)
      ? `Allowed: https, and on the list of ${HOSTS.size} trusted sites.`
      : `Refused. Links must use https and go to one of ${HOSTS.size} listed sites.`;

  $('tried').replaceChildren(
    ...reading('As text on the page', [shown, `${[...text].length} characters, ${hidden} hidden, ${made} elements created.`]),
    ...reading('As a link', [link]),
    ...reading('As a CVE number', [known ? el('span', null, 'Found: ', flawLink(known.id), '.') : 'No match in this library.']),
    ...reading('As saved settings', [readSettings(text)]),
  );
}

const reading = (name, content) => [el('dt', null, name), el('dd', null, content)];

function readSettings(text) {
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return 'Ignored. It is not valid JSON.';
  }
  const kept = Object.keys(readSaved(data, RULES));
  return kept.length ? `Kept only: ${kept.join(', ')}. Any other keys were dropped.` : 'Ignored. It has no setting this page uses.';
}

// ---------------------------------------------------------------------------
// What gets exploited
// ---------------------------------------------------------------------------
function buildExploited() {
  const { records, listed, top } = DATA.catalog;
  $('dots').append(...Array.from({ length: Math.round(records / listed) }, (_, i) => el('i', i === 128 ? { class: 'on' } : null)));
  $('bars').append(...top.map(({ cwe, label, count }) => {
    const bar = el('span', { class: 'bar' });
    bar.style.width = `${(count / top[0].count) * 100}%`;
    return el('li', null, el('span', { class: 'what' }, label, ' ', el('small', null, cwe)), el('span', { class: 'track' }, bar, el('span', { class: 'count' }, String(count))));
  }));
}

// ---------------------------------------------------------------------------
// The library
// ---------------------------------------------------------------------------
const rows = new Map();
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const monthOf = (date) => MONTHS[Number(date.slice(5, 7)) - 1];
const yearOf = (date) => date.slice(0, 4);

function buildLibrary() {
  for (const cve of DATA.cves) rows.set(cve.id, flawRow(cve));
  $('query').addEventListener('input', () => { state.query = clip($('query').value, 80); showLibrary(); });
  $('show').addEventListener('change', () => { state.show = $('show').value; showLibrary(); });
  $('sort').addEventListener('change', () => { state.sort = $('sort').value; showLibrary(); });
  $('clear').addEventListener('click', () => { clearFilters(); $('query').focus(); });
  rows.get(DATA.cves[0].id).open = true;
}

function flawRow(cve) {
  const status = cve.ransomware ? 'Used by ransomware' : cve.exploited ? 'Exploited' : 'Not on CISA’s list';
  const facts = [
    `Scored ${cve.score.toFixed(1)} with CVSS ${cve.version} (${cve.scoredBy === 'CVE record' ? 'from the CVE record' : `by ${cve.scoredBy}`}).`,
    cve.note ?? '',
    cve.exploited
      ? `CISA listed it as exploited in ${monthOf(cve.exploited)} ${yearOf(cve.exploited)}${cve.ransomware ? ', with known use by ransomware' : ''}.`
      : 'CISA does not list it as exploited.',
  ].filter(Boolean).join(' ');

  const links = [
    el('a', { href: `https://www.cve.org/CVERecord?id=${cve.id}` }, `${cve.id} official record`),
    el('a', { href: `https://nvd.nist.gov/vuln/detail/${cve.id}` }, 'US vulnerability database'),
  ];
  if (cve.attack) links.push(el('a', { href: `#attack-${cve.attack}` }, 'See it tried on this page'));
  if (onScale.includes(cve)) {
    const button = el('button', { type: 'button', class: 'quiet' }, 'Show on the scale');
    button.addEventListener('click', () => {
      choose(cve.id);
      $('severity').scrollIntoView();
      $('pick').focus({ preventScroll: true });
    });
    links.push(button);
  }

  return el('details', { id: cve.id.toLowerCase(), class: 'flaw' },
    el('summary', null,
      el('span', { class: 'points' }, cve.score.toFixed(1)),
      el('span', { class: 'title' }, el('strong', null, cve.name), ' ', el('small', null, cve.id)),
      el('span', { class: 'kind' }, cve.kind),
      el('span', { class: 'when' }, `${monthOf(cve.date).slice(0, 3)} ${yearOf(cve.date)}`),
      el('span', { class: cve.exploited ? 'status hit' : 'status' }, status)),
    el('div', { class: 'more' },
      el('div', null, el('h4', null, 'What happened'), el('p', null, cve.what)),
      el('div', null, el('h4', null, 'What to learn from it'), el('p', { class: 'lesson' }, cve.lesson)),
      el('div', { class: 'facts' }, el('p', null, facts), el('p', null, el('code', null, cve.vector), cve.cwe ? ` ${cve.cwe}` : ''), el('p', { class: 'links' }, links))));
}

function showLibrary() {
  const found = library.search(state.query).filter(SHOW.get(state.show)).sort(SORT.get(state.sort));
  const list = found.map((cve) => rows.get(cve.id));
  // Moving a row takes the keyboard focus away from it, so a list that is already right stays put.
  if (list.length !== $('flaws').childElementCount || list.some((row, i) => row !== $('flaws').children[i])) $('flaws').replaceChildren(...list);
  $('found').textContent = found.length === 1 ? '1 flaw' : `${found.length} flaws`;
  $('none').hidden = found.length > 0;
  if ($('query').value !== state.query) $('query').value = state.query;
  $('show').value = state.show;
  $('sort').value = state.sort;
}

function clearFilters() {
  Object.assign(state, { query: '', show: 'all' });
  showLibrary();
}

// The address bar is outside input too. Only a CVE number that is in the library opens
// anything; any other text after the # is ignored here.
function followAddress() {
  const cve = library.find(location.hash.slice(1));
  if (!cve) return;
  const row = rows.get(cve.id);
  if (!row.isConnected) clearFilters();
  row.open = true;
  row.scrollIntoView();
  row.querySelector('summary').focus({ preventScroll: true });
}

// ---------------------------------------------------------------------------
// The checklist, and the policy in plain words
// ---------------------------------------------------------------------------
function buildChecklist() {
  $('protect').addEventListener('change', ({ target }) => {
    Object.assign(state, loadTicks()); // another tab may have saved some since
    state.done = [...ticks.keys()].filter((id) => (id === target.id ? target.checked : state.done.includes(id)));
    showChecklist();
    saveTicks();
  });
}

function showChecklist() {
  for (const [id, box] of ticks) box.checked = state.done.includes(id);
  $('progress').textContent = state.done.length
    ? `${state.done.length} of ${ticks.size} done. Your ticks stay on this device.`
    : `${ticks.size} steps. Tick them off as you go; your ticks stay on this device.`;
}

const MEANINGS = new Map([
  ['default-src', 'Nothing loads unless a line below allows it.'],
  ['script-src', 'Runs the one script whose fingerprint matches, plus files from this page’s own address. Change a single character of the script and it stops running.'],
  ['style-src', 'The same fingerprint rule for the page’s styles.'],
  ['font-src', 'The typeface is stored inside the page, so no font service learns about your visit.'],
  ['img-src', 'No pictures from anywhere. The page draws its own.'],
  ['connect-src', 'The script cannot fetch or send data. WebRTC, made for video calls, is not covered.'],
  ['base-uri', 'No injected tag can redirect the page’s links.'],
  ['form-action', 'Forms cannot be sent anywhere.'],
  ['require-trusted-types-for', 'Text cannot be turned into HTML or code.'],
  ['trusted-types', 'No exceptions to the line above.'],
]);

function buildPolicy() {
  if (policy.size === 0) $('policy').replaceWith(el('p', { class: 'prose' }, 'None are active on this copy of the page. Something was added in front of them, so your browser ignores them.'));
  else $('policy').append(...[...policy].flatMap(([name, line]) => [
    el('dt', null, el('code', null, line)),
    el('dd', null, MEANINGS.get(name) ?? ''),
  ]));
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------
function showAll() {
  showScore();
  showTry();
  showLibrary();
  showChecklist();
}

Object.assign(state, loadTicks());
buildScale();
buildExploited();
buildLibrary();
buildChecklist();
buildPolicy();
buildAttacks();
buildTry();
copyFrom($('copyVector'), () => $('vector').value);
document.addEventListener('submit', (event) => event.preventDefault());
showAll();
followAddress();
addEventListener('hashchange', followAddress);
// A link to the address that is already open does not count as a change.
document.addEventListener('click', ({ target }) => {
  if (target.closest('a')?.hash === location.hash) setTimeout(followAddress);
});
// When you come back to a page, browsers empty some of its boxes or refill them with old choices.
addEventListener('pageshow', () => setTimeout(() => {
  Object.assign(state, loadTicks());
  showAll();
}));
runAttacks();

// On claude.ai a new version of the page reloads it for people who have it open. This
// hands their current choices to the new copy, which checks them like any saved data.
const hot = window.claude?.hot;
hot?.snapshot?.(() => ({ ...state }));
hot?.ready?.((saved) => {
  Object.assign(state, readSaved(saved, RULES));
  showAll();
});
