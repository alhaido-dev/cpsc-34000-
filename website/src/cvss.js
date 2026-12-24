// cvss.js: the CVSS 3.1 base score, following the formula FIRST publishes at
// https://www.first.org/cvss/v3.1/specification-document
import { fits } from './guard.js';

// Each option is [code, label, weight]. Scope has no weight: it changes the formula.
export const METRICS = [
  { key: 'AV', label: 'Where the attack comes from', term: 'Attack vector',
    options: [['N', 'Internet', 0.85], ['A', 'Nearby', 0.62], ['L', 'Device', 0.55], ['P', 'Touch', 0.2]] },
  { key: 'AC', label: 'How hard the attack is', term: 'Attack complexity',
    options: [['L', 'Easy', 0.77], ['H', 'Hard', 0.44]] },
  { key: 'PR', label: 'Account needed', term: 'Privileges required',
    options: [['N', 'None', 0.85], ['L', 'User', 0.62], ['H', 'Admin', 0.27]] },
  { key: 'UI', label: 'Victim must do something', term: 'User interaction',
    options: [['N', 'No', 0.85], ['R', 'Yes', 0.62]] },
  { key: 'S', label: 'Damage reaches other systems', term: 'Scope',
    options: [['U', 'No'], ['C', 'Yes']] },
  { key: 'C', label: 'Data exposed', term: 'Confidentiality',
    options: [['N', 'None', 0], ['L', 'Some', 0.22], ['H', 'All', 0.56]] },
  { key: 'I', label: 'Data changed', term: 'Integrity',
    options: [['N', 'None', 0], ['L', 'Some', 0.22], ['H', 'All', 0.56]] },
  { key: 'A', label: 'Service lost', term: 'Availability',
    options: [['N', 'None', 0], ['L', 'Some', 0.22], ['H', 'All', 0.56]] },
];

// Parts a real vector may carry after the base ones. They are accepted and ignored.
const EXTRAS = new Set(['E', 'RL', 'RC', 'CR', 'IR', 'AR', 'MAV', 'MAC', 'MPR', 'MUI', 'MS', 'MC', 'MI', 'MA']);

// Reads "CVSS:3.1/AV:N/AC:L/..." and returns { AV: 'N', ... }, or null if any part is
// unknown, repeated or missing. The text is split, never matched against a pattern.
export function parseVector(text) {
  if (!fits(text, 200)) return null;
  const [version, ...parts] = text.trim().toUpperCase().split('/');
  if (version !== 'CVSS:3.1' && version !== 'CVSS:3.0') return null;
  const found = new Map();
  for (const part of parts) {
    const [key, code, more] = part.split(':');
    if (more !== undefined || code === undefined || found.has(key)) return null;
    if (EXTRAS.has(key)) continue;
    const metric = METRICS.find((m) => m.key === key);
    if (!metric || !metric.options.some(([allowed]) => allowed === code)) return null;
    found.set(key, code);
  }
  return found.size === METRICS.length ? Object.fromEntries(found) : null;
}

export function toVector(chosen) {
  return ['CVSS:3.1', ...METRICS.map(({ key }) => `${key}:${chosen[key]}`)].join('/');
}

export function baseScore(chosen) {
  const weight = (key) =>
    METRICS.find((m) => m.key === key).options.find(([code]) => code === chosen[key])[2];
  const spreads = chosen.S === 'C';
  let account = weight('PR');
  if (spreads && chosen.PR === 'L') account = 0.68;
  if (spreads && chosen.PR === 'H') account = 0.5;

  const harm = 1 - (1 - weight('C')) * (1 - weight('I')) * (1 - weight('A'));
  const impact = spreads ? 7.52 * (harm - 0.029) - 3.25 * (harm - 0.02) ** 15 : 6.42 * harm;
  if (impact <= 0) return 0;
  const ease = 8.22 * weight('AV') * weight('AC') * account * weight('UI');
  return roundUp(Math.min((spreads ? 1.08 : 1) * (impact + ease), 10));
}

// FIRST's own rounding rule: up to one decimal, avoiding floating-point surprises.
function roundUp(value) {
  const whole = Math.round(value * 100000);
  return whole % 10000 === 0 ? whole / 100000 : (Math.floor(whole / 10000) + 1) / 10;
}

export function severity(score) {
  if (score === 0) return 'None';
  if (score < 4) return 'Low';
  if (score < 7) return 'Medium';
  return score < 9 ? 'High' : 'Critical';
}

// The same eight choices, as sentences.
export function explain(chosen) {
  const pick = (key, texts) => texts[METRICS.find((m) => m.key === key).options.findIndex(([code]) => code === chosen[key])];
  const place = pick('AV', [
    'Anyone on the internet can attack it.',
    'An attacker has to be on the same network.',
    'An attacker has to be on the device already, or get a file opened there.',
    'An attacker has to touch the device.',
  ]);
  const effort = pick('AC', ['It works every time', 'It takes luck or preparation']);
  const account = pick('PR', ['needs no account', 'needs an ordinary account', 'needs an administrator account']);
  const victim = pick('UI', ['nobody has to click anything', 'a victim has to do something first, such as open a page or file']);
  const harms = [
    pick('C', [null, 'some data can be read', 'all data can be read']),
    pick('I', [null, 'some data can be changed', 'anything can be changed']),
    pick('A', [null, 'the service can be slowed', 'the service can be shut down']),
  ].filter(Boolean);
  const last = harms.pop();
  const result = last ? `If it succeeds, ${harms.length ? `${harms.join(', ')} and ` : ''}${last}.` : 'It does no harm by itself, so it scores 0.';
  const spread = last && chosen.S === 'C' ? ' The damage reaches beyond the flawed program.' : '';
  return `${place} ${effort}, ${account}, and ${victim}. ${result}${spread}`;
}
