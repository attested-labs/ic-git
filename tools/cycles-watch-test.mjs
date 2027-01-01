#!/usr/bin/env node
// Holds tools/check-cycles.mjs to its alerts (LOW, DRAIN, RUNWAY, FROZEN)
// and its history, from fixed readings and a set clock; offline.
//
//   node tools/cycles-watch-test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const record = JSON.parse(readFileSync(new URL('../verified.json', import.meta.url), 'utf8'));
const AUTH = record.canister, GOV = record.governor.id, GIT = record.git_canister.id, GITGOV = record.git_canister.governor.id;
const G = 1_000_000_000;
const H = 3_600_000;
const T0 = Date.UTC(2026, 11, 7, 12, 0, 0);
const dir = mkdtempSync(join(tmpdir(), 'cycles-watch-'));
const hist = join(dir, 'history.json');
const readings = join(dir, 'readings.json');
const script = new URL('./check-cycles.mjs', import.meta.url).pathname;

// The four balances, in G, with any overrides.
const base = { [AUTH]: 700, [GOV]: 1400, [GIT]: 900, [GITGOV]: 1480 };
function run(at, over = {}, env = {}) {
  const r = Object.fromEntries(Object.entries({ ...base, ...over }).map(([k, v]) => [k, typeof v === 'number' ? String(BigInt(Math.round(v * 1000)) * 1_000_000n) : v]));
  writeFileSync(readings, JSON.stringify(r));
  const p = spawnSync('node', [script, '--history', hist, '--readings', readings, '--now', String(at)],
    { encoding: 'utf8', env: { ...process.env, ...env } });
  return { code: p.status, out: p.stdout + p.stderr };
}
const fresh = () => rmSync(hist, { force: true });
const history = () => JSON.parse(readFileSync(hist, 'utf8')).readings;

let failed = 0;
const step = (name, fn) => {
  try { fresh(); fn(); console.log('PASS  ' + name); } catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + e.message.split('\n').slice(0, 3).join('\n      ')); }
};

step('a first run, with no history, reads all four and keeps them', () => {
  const r = run(T0);
  assert.equal(r.code, 0, r.out);
  for (const id of [AUTH, GOV, GIT, GITGOV]) assert.match(r.out, new RegExp(`OK -- .*${id}`));
  const h = history();
  assert.equal(h.length, 1);
  assert.equal(h[0].balances[GOV], String(1400n * BigInt(G)));
});

step('a governor that falls faster than 30 G an hour is a DRAIN', () => {
  run(T0);
  const r = run(T0 + H, { [GOV]: 1360 });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`DRAIN -- governor ${GOV} fell 40\\.0 G in 1\\.0 h`));
  assert.match(r.out, new RegExp(`dfx cycles top-up --network ic ${GOV}`));
  assert.match(r.out, new RegExp(`OK -- git governor ${GITGOV}`));
});

step('...and one that falls by an upgrade\'s worth is not', () => {
  run(T0);
  assert.equal(run(T0 + H, { [GOV]: 1375 }).code, 0);
});

step('a run soon after the last is held to an hour\'s worth, not to its minutes', () => {
  run(T0);
  assert.equal(run(T0 + 10 * 60_000, { [GOV]: 1375 }).code, 0, 'a 25 G fall in ten minutes is an upgrade');
  const r = run(T0 + 20 * 60_000, { [GOV]: 1330 });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /DRAIN -- governor .* fell 45\.0 G/);
});

step('a canister is held to 100 G an hour: an install passes, a drain does not', () => {
  run(T0);
  assert.equal(run(T0 + H, { [AUTH]: 640 }).code, 0);
  const r = run(T0 + 2 * H, { [AUTH]: 520 });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`DRAIN -- canister ${AUTH} fell 120\\.0 G`));
});

step('the limit runs on the hours since the last reading kept', () => {
  run(T0);
  // Six hours at 25 G an hour: 150 G, under 6 x 30.
  assert.equal(run(T0 + 6 * H, { [GOV]: 1250 }).code, 0);
});

step('under the floor is LOW', () => {
  const r = run(T0, { [GIT]: 499.9 });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`LOW -- git canister ${GIT}`));
  assert.match(r.out, new RegExp(`dfx cycles top-up --network ic ${GIT}`));
});

step('a balance that reaches the floor within three days is a RUNWAY', () => {
  run(T0);
  for (let h = 1; h <= 24; h++) run(T0 + h * H, { [AUTH]: 700 - h * 4 });
  // 96 G a day from 604 G: the floor in about a day.
  const r = run(T0 + 25 * H, { [AUTH]: 600 });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /falls 9[0-9]\.[0-9] G a day: the floor in 1\.[0-9] days/);
  assert.match(r.out, new RegExp(`RUNWAY -- canister ${AUTH} reaches the floor in 1\\.[0-9] days, under 3`));
});

step('...measured over a day or more: the first day gives no runway', () => {
  run(T0);
  const r = run(T0 + 12 * H, { [AUTH]: 640 });
  assert.equal(r.code, 0, r.out);
  assert.doesNotMatch(r.out, /falls .* a day/);
});

step('...and a deposit since is no fall', () => {
  run(T0, { [AUTH]: 600 });
  const r = run(T0 + 25 * H, { [AUTH]: 1600 });
  assert.equal(r.code, 0, r.out);
  assert.doesNotMatch(r.out, /RUNWAY|DRAIN/);
});

step('RUNWAY_DAYS sets the horizon', () => {
  run(T0);
  // 40 G a day from 660 G: four days.
  const r = run(T0 + 24 * H, { [AUTH]: 660 }, { RUNWAY_DAYS: '5' });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /RUNWAY -- .* reaches the floor in 4\.0 days, under 5/);
  assert.equal(run(T0 + 48 * H, { [AUTH]: 620 }).code, 0);
});

step('a frozen canister is FROZEN, with the deposit that wakes it', () => {
  const r = run(T0, { [GITGOV]: 'frozen' });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`FROZEN -- git governor ${GITGOV} answers that it is out of cycles`));
  assert.match(r.out, new RegExp(`dfx cycles top-up --network ic ${GITGOV}`));
});

step('an uninstalled canister is EMPTY', () => {
  const r = run(T0, { [GOV]: 'empty' });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`EMPTY -- governor ${GOV} answers that it holds no module`));
});

step('an unreadable balance is exit 3, not an alert; with an alert it is 1', () => {
  let r = run(T0, { [GIT]: 'unreadable' });
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /<unreadable> -- not an alert/);
  fresh();
  r = run(T0, { [GIT]: 'unreadable', [GOV]: 400 });
  assert.equal(r.code, 1, r.out);
});

step('an unreadable balance is compared later against its last reading', () => {
  run(T0);
  run(T0 + H, { [GOV]: 'unreadable' });
  const r = run(T0 + 2 * H, { [GOV]: 1320 });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /DRAIN -- governor .* fell 80\.0 G in 2\.0 h/);
});

step('history older than eight days is dropped', () => {
  run(T0);
  run(T0 + 9 * 24 * H);
  const h = history();
  assert.equal(h.length, 1);
  assert.equal(h[0].at, T0 + 9 * 24 * H);
});

step('a history that does not parse starts over', () => {
  writeFileSync(hist, 'not json');
  const r = run(T0);
  assert.equal(r.code, 0, r.out);
  assert.equal(history().length, 1);
});

rmSync(dir, { recursive: true, force: true });
if (failed) { console.log(`\n${failed} failed`); process.exit(1); }
console.log('\nall passed');
