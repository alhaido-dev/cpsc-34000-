// app.js: draws the page and answers clicks. DATA is cves.json, added by build.mjs.
//
// Text from outside reaches this page in five ways: the search box, the vector box, the
// "try your own" box, the address bar, and data saved by an earlier visit. All five go
// through guard.js before they are used.
import { HOSTS, clip, draw, el, fairPick, makeLibrary, readSaved, reveal, safeLink } from './guard.js';
import { METRICS, baseScore, explain, parseVector, severity, toVector } from './cvss.js';
import { makeAttacks } from './attacks.js';

const $ = (id) => document.getElementById(id);
const library = makeLibrary(DATA.cves);
const onScale = DATA.cves.filter((cve) => cve.version.startsWith('3'));

// The number of a flaw on the gaming table is its rank by score. Among equals, the oldest is first.
// Zero stands for the flaws nobody knows about yet.
const ranked = [...DATA.cves].sort((a, b) => b.score - a.score || a.date.localeCompare(b.date));
const numberOf = (pick) => ranked.findIndex((cve) => cve.id === pick) + 1;
const ZERO = 'zero';

// The four suits of the Cloisters deck, in the order of the rows in deck.webp
const SUITS = new Map([
  ['horns', { name: 'Horns', means: 'Text taken as an order' }],
  ['collars', { name: 'Collars', means: 'Doors and secrets left open' }],
  ['nooses', { name: 'Nooses', means: 'Traps in things people trust' }],
  ['tethers', { name: 'Tethers', means: 'Programs pushed past their limits' }],
]);
const RANKS = ['King', 'Queen', 'Knave', '10', '9', '8', '7', '6', '5', '4', '3', '2', '1'];
// A long word such as PrintNightmare may break before the second capital, but only where it does not fit on one line
const name = (cve) => cve.name.split(' ').flatMap((word, i) => {
  const [first, ...rest] = word.replace(/([a-z\d])([A-Z])/g, '$1|$2').split('|');
  const whole = rest.length ? el('span', { class: 'word' }, first, rest.flatMap((part) => [el('wbr'), part])) : word;
  return i ? [' ', whole] : [whole];
});
// A vector may break after a slash, but not inside a part such as AC:L
const parts = (vector) => vector.split('/').flatMap((part, i) => (i ? ['/', el('wbr'), part] : [part]));
const cardOf = (cve) => ({ row: [...SUITS.keys()].indexOf(cve.suit), column: ranked.filter((other) => other.suit === cve.suit).indexOf(cve) });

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
  pick: (value) => (value === ZERO ? ZERO : library.find(value)?.id),
  cve: (value) => (onScale.includes(library.find(value)) ? library.find(value).id : undefined),
  vector: (value) => (parseVector(value) ? toVector(parseVector(value)) : undefined),
  query: (value) => (typeof value === 'string' ? clip(value, 80) : undefined),
  suit: (value) => (value === 'all' || SUITS.has(value) ? value : undefined),
  show: (value) => (SHOW.has(value) ? value : undefined),
  sort: (value) => (SORT.has(value) ? value : undefined),
  draft: (value) => (typeof value === 'string' ? clip(value, DRAFT_SIZE) : undefined),
  done: (value) => (Array.isArray(value) ? [...ticks.keys()].filter((id) => value.slice(0, 100).includes(id)) : undefined),
};

const state = {
  pick: 'CVE-2021-44228', // the number the ball is on
  cve: 'CVE-2021-44228', // the flaw whose eight answers are on the table
  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
  query: '',
  suit: 'all',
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
// The gaming table
// ---------------------------------------------------------------------------
// The order of the numbers round a European wheel. Without 34, 35 and 36 a few neighbors trade
// places, so that red and black still take turns.
const RING = [0, 15, 32, 4, 19, 2, 21, 17, 25, 6, 27, 13, 30, 11, 23, 8, 5, 10, 16, 24, 1, 33, 14, 20, 9, 31, 18, 22, 7, 29, 12, 28, 3, 26];
const RED = new Set([1, 3, 5, 7, 9, 12, 14, 16, 18, 19, 21, 23, 25, 27, 30, 32]);
const colorOf = (number) => (number === 0 ? 'green' : RED.has(number) ? 'red' : 'black');
const angleOf = (number) => (RING.indexOf(number) * 360) / RING.length;
const pickOf = (number) => (number === 0 ? ZERO : ranked[number - 1].id);
const bets = new Map(); // 'CVE-2021-44228' -> its radio button on the table

function buildTable() {
  $('ring').append(...RING.map(drawPocket));
  $('numbers').append(...[0, ...ranked.keys()].map((_, number) => {
    const cve = ranked[number - 1];
    const pick = pickOf(number);
    const button = el('input', { type: 'radio', name: 'number', value: pick });
    bets.set(pick, button);
    return el('label', { class: colorOf(number) }, button,
      el('span', null, el('strong', null, String(number)), ' ', el('span', { class: 'name' }, cve ? name(cve) : 'Zero-day'), ' ', el('small', null, cve ? cve.score.toFixed(1) : '')));
  }));
  $('numbers').addEventListener('change', ({ target }) => choose(target.value));
  $('spin').addEventListener('click', () => (wheel.landing ? land() : spin(RING[fairPick(RING.length)])));
}

// One pocket, drawn at the top of the wheel and then turned to its place
function drawPocket(number) {
  const half = Math.PI / RING.length;
  const at = (radius, side) => `${(side * radius * Math.sin(half)).toFixed(1)} ${(-radius * Math.cos(half)).toFixed(1)}`;
  const wedge = (inner, outer) => `M${at(outer, -1)}A${outer} ${outer} 0 0 1 ${at(outer, 1)}L${at(inner, 1)}A${inner} ${inner} 0 0 0 ${at(inner, -1)}Z`;
  const pocket = draw('g', { class: colorOf(number) },
    draw('path', { d: wedge(326, 393) }),
    draw('path', { class: 'pit', d: wedge(262, 326) }),
    draw('text', { x: 0, y: -346 }, String(number)));
  pocket.style.transform = `rotate(${angleOf(number)}deg)`;
  return pocket;
}

// The winning pocket always comes to rest at the top. "turned" is the angle of the wheel in
// degrees, and "landing" is the timer of a ball that is still running.
const wheel = { number: 0, turned: 0, moves: [], landing: 0 };
const calm = matchMedia('(prefers-reduced-motion: reduce)');
// The ball: its size, how far out it runs, and where it rests, in hundredths of the wheel
const [BALL, RIM, POCKET] = [4.6, 42, 29.5];

function turnTo(number, extra) {
  for (const move of wheel.moves) move.cancel();
  wheel.moves = [];
  const short = (((-angleOf(number) - wheel.turned) % 360) + 360) % 360;
  $('head').style.transition = wheel.turned === 0 ? 'none' : ''; // no turning while the page loads
  wheel.turned += extra + (extra === 0 && short > 180 ? short - 360 : short);
  wheel.number = number;
  $('head').style.transform = `rotate(${wheel.turned}deg)`;
}

function spin(number) {
  const from = wheel.turned;
  turnTo(number, 720);
  if (calm.matches) return land();
  $('call').textContent = 'Rien ne va plus';

  // The wheel turns one way and the ball runs the other way. From DROP on, the wheel carries the ball.
  const DROP = 0.72;
  const head = (t) => from + (wheel.turned - from) * (1 - (1 - t) ** 2.4);
  const meet = head(DROP) + angleOf(number);
  const run = 1800 - (((meet % 360) + 360) % 360);
  const ball = (t) => (t < DROP ? meet + run * (1 - t / DROP) ** 1.7 : head(t) + angleOf(number));
  const out = (t) => {
    if (t < 0.07) return POCKET + (RIM - POCKET) * Math.sin((t / 0.07) * (Math.PI / 2));
    if (t < 0.46) return RIM;
    if (t >= DROP) return POCKET;
    const fall = (t - 0.46) / (DROP - 0.46);
    return POCKET + (RIM - POCKET) * Math.abs(Math.cos(fall * Math.PI * 2.5)) * (1 - fall) ** 1.6;
  };
  const steps = Array.from({ length: 121 }, (_, i) => i / 120);
  const move = (id, transform) => $(id).animate(steps.map((t) => ({ transform: transform(t) })), 4600);
  wheel.moves = [
    move('head', (t) => `rotate(${head(t)}deg)`),
    move('orbit', (t) => `rotate(${ball(t)}deg)`),
    move('ball', (t) => `translateY(${(-out(t) / BALL) * 100}%)`),
  ];
  wheel.landing = setTimeout(land, 4600 * DROP);
}

// The ball is in its pocket. A second click on the button gets here early.
const land = () => choose(pickOf(wheel.number));

function choose(pick) {
  const cve = library.find(pick);
  if (!cve && pick !== ZERO) return;
  state.pick = pick;
  if (onScale.includes(cve)) Object.assign(state, { cve: cve.id, vector: cve.vector });
  showPick();
  showScore();
}

function showPick() {
  const cve = library.find(state.pick);
  const number = numberOf(state.pick);
  clearTimeout(wheel.landing);
  wheel.landing = 0;
  if (wheel.number !== number) turnTo(number, 0);
  $('plaque').setAttribute('class', `plaque ${cve ? severity(cve.score).toLowerCase() : 'zero'}`);
  $('points').textContent = cve ? cve.score.toFixed(1) : '0';
  $('rating').textContent = cve ? severity(cve.score) : 'No score yet';
  $('flawName').textContent = cve ? cve.name : 'Zero-day';
  $('flawText').textContent = cve
    ? cve.what
    : 'The house number. A zero-day is a flaw that attackers use before its maker has a fix, so there is no patch to install. You can still limit the damage: keep backups, give every account only the access it needs, and leave automatic updates on.';
  $('flawLink').textContent = cve ? 'What to learn from it' : 'Get ready for one';
  $('flawLink').setAttribute('href', cve ? `#${cve.id.toLowerCase()}` : '#protect');
  // Said the way a croupier does
  $('call').textContent = number
    ? `${number}, ${RED.has(number) ? 'rouge' : 'noir'}, ${number % 2 ? 'impair' : 'pair'} et ${number < 19 ? 'manque' : 'passe'}`
    : 'Z\u00e9ro';
  bets.get(state.pick).checked = true;
}

// ---------------------------------------------------------------------------
// The eight answers behind a score
// ---------------------------------------------------------------------------
const switches = new Map(); // 'AV:N' -> its radio button

function buildScore() {
  $('metrics').append(...METRICS.map(({ key, label, term, options }) =>
    el('fieldset', null,
      el('legend', null, label, ' ', el('small', null, term)),
      el('div', { class: 'choices' }, options.map(([code, text]) => {
        const button = el('input', { type: 'radio', name: key, value: code });
        switches.set(`${key}:${code}`, button);
        return el('label', null, button, el('span', null, text));
      })))));

  $('reset').addEventListener('click', () => {
    state.vector = library.find(state.cve).vector;
    showScore();
  });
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
}

function showScore() {
  const cve = library.find(state.cve);
  const chosen = parseVector(state.vector);
  const score = baseScore(chosen);
  const changed = state.vector !== cve.vector;

  $('score').textContent = score.toFixed(1);
  $('level').textContent = severity(score);
  $('total').setAttribute('class', `plaque ${severity(score).toLowerCase()}`);
  $('marker').style.left = `${score * 10}%`;
  $('origin').textContent = changed
    ? `You changed the answers. The real flaw, ${cve.name}, scores ${cve.score.toFixed(1)}, ${severity(cve.score).toLowerCase()}.`
    : state.pick === ZERO
      ? `Nobody can answer for a flaw they do not know, so these are still the answers for ${cve.name}.`
      : onScale.includes(library.find(state.pick))
        ? `These are the answers for ${cve.name}.`
        : `${library.find(state.pick).name} was scored with the newer CVSS 4.0, which asks other questions, so these are still the answers for ${cve.name}.`;
  $('reading').replaceChildren(el('strong', null, `${score.toFixed(1)} ${severity(score)}.`), ' ', explain(chosen));
  $('reset').disabled = !changed;
  for (const { key } of METRICS) switches.get(`${key}:${chosen[key]}`).checked = true;
  if (document.activeElement !== $('vector')) {
    $('vector').value = state.vector;
    $('vectorNote').textContent = '';
  }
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
    const verdict = verdicts.get(attack.id);
    verdict.setAttribute('class', result.stopped ? 'verdict sealed' : 'verdict');
    verdict.replaceChildren(el('strong', null, result.stopped ? 'Stopped.' : 'Not confirmed.'), ' ', result.how);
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

// A card from the picture of the whole deck, which has 13 columns and 4 rows
function face(className, column, row) {
  const picture = el('i');
  picture.style.backgroundPosition = `${(column / 12) * 100}% ${(row / 3) * 100}%`;
  return el('span', { class: className }, picture);
}

function buildLibrary() {
  for (const cve of DATA.cves) rows.set(cve.id, flawRow(cve));
  const suit = (value, ...content) => el('label', null, el('input', { type: 'radio', name: 'suit', value }), el('span', null, content));
  $('suits').append(
    suit('all', el('strong', null, 'The whole deck'), ' ', el('span', { class: 'means' }, `${DATA.cves.length} flaws`)),
    ...[...SUITS].map(([value, { name, means }], row) =>
      suit(value, face('emblem', 12, row), el('strong', null, name), ' ', el('span', { class: 'means' }, means))),
  );
  $('suits').addEventListener('change', ({ target }) => { state.suit = target.value; showLibrary(); });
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
  const button = el('button', { type: 'button', class: 'quiet' }, `See number ${numberOf(cve.id)} on the wheel`);
  button.addEventListener('click', () => {
    choose(cve.id);
    $('table').scrollIntoView();
    bets.get(cve.id).focus({ preventScroll: true });
  });
  links.push(button);

  const { row, column } = cardOf(cve);
  const suit = SUITS.get(cve.suit);
  return el('details', { id: cve.id.toLowerCase(), class: 'flaw' },
    el('summary', null,
      face('face', column, row),
      el('span', { class: 'title' }, el('strong', null, name(cve)), ' ', el('small', null, cve.id)),
      ' ',
      el('span', { class: `points ${severity(cve.score).toLowerCase()}` }, cve.score.toFixed(1), ' ', el('small', null, severity(cve.score))),
      ' ',
      el('span', { class: 'meta' },
        el('span', { class: 'kind' }, cve.kind), ' ',
        el('span', { class: 'when' }, `${monthOf(cve.date).slice(0, 3)} ${yearOf(cve.date)}`), ' ',
        el('span', { class: cve.exploited ? 'status hit' : 'status' }, status))),
    el('div', { class: 'more' },
      el('p', { class: 'rank' }, `${RANKS[column]} of ${suit.name}: ${suit.means.toLowerCase()}`),
      el('div', null, el('h4', null, 'What happened'), el('p', null, cve.what)),
      el('div', null, el('h4', null, 'What to learn from it'), el('p', { class: 'lesson' }, cve.lesson)),
      el('div', { class: 'facts' }, el('p', null, facts), el('p', null, el('code', null, parts(cve.vector)), cve.cwe ? ` ${cve.cwe}` : ''), el('p', { class: 'links' }, links))));
}

function showLibrary() {
  const found = library.search(state.query)
    .filter((cve) => state.suit === 'all' || cve.suit === state.suit)
    .filter(SHOW.get(state.show))
    .sort(SORT.get(state.sort));
  const list = found.map((cve) => rows.get(cve.id));
  // Moving a row takes the keyboard focus away from it, so a list that is already right stays put.
  if (list.length !== $('flaws').childElementCount || list.some((row, i) => row !== $('flaws').children[i])) $('flaws').replaceChildren(...list);
  $('found').textContent = found.length === 1 ? '1 flaw' : `${found.length} flaws`;
  $('none').hidden = found.length > 0;
  if ($('query').value !== state.query) $('query').value = state.query;
  $('show').value = state.show;
  $('sort').value = state.sort;
  for (const button of $('suits').querySelectorAll('input')) button.checked = button.value === state.suit;
}

function clearFilters() {
  Object.assign(state, { query: '', suit: 'all', show: 'all' });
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
  ['style-src', 'The same fingerprint rule for the page’s two style sheets.'],
  ['font-src', 'The typefaces are stored inside the page, so no font service learns about your visit.'],
  ['img-src', 'Only pictures stored inside the page itself. No address on the internet is allowed, so a hidden image cannot carry data away.'],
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
  showPick();
  showScore();
  showTry();
  showLibrary();
  showChecklist();
}

Object.assign(state, loadTicks());
buildTable();
buildScore();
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
  const kept = readSaved(saved, RULES);
  Object.assign(state, { pick: kept.cve ?? state.pick }, kept); // an older version of the page saved no "pick"
  showAll();
});
