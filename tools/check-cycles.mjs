#!/usr/bin/env node
// The cycles watch, hourly (.github/workflows/cycles-watch.yml): the
// cycles of the two canisters and their two governors, the four ids
// verified.json names, read through each one's public `cycle_balance`
// query.
//
// tools/check-module-hash.sh asks the same balances every six hours and
// holds them to a floor, but a governor can lose what it holds faster than
// that: any caller may send one of its reads as an update, which the
// governor pays for (docs/GOVERNOR.md, "Its cycles"), and enough of them
// empty 1.4 T in under an hour. The governors of 2026-12-09 refuse those,
// but no filter reaches a call from another canister, which the governor
// still pays to answer, so this watch is how a drain is seen: it keeps the
// balances it read (--history, kept between runs in the Actions cache) and
// fails on
//
//   LOW     a balance under its floor (CYCLES_FLOOR, 500 G by default);
//   DRAIN   a fall since the last reading faster than the hourly limit
//           (GOVERNOR_DRAIN_PER_HOUR, 30 G by default; CANISTER_DRAIN_PER_HOUR,
//           100 G: an upgrade costs a canister some tens of G at once);
//   RUNWAY  a balance that reaches its floor within RUNWAY_DAYS (3 by
//           default) at the rate it fell over the last day or more;
//   FROZEN  a canister that answers that it is out of cycles;
//   EMPTY   one that answers that it holds no module: uninstalled.
//
// A frozen governor is not lost: it answers nothing until someone deposits
// cycles (anyone may), and is uninstalled only when its freezing reserve
// runs out, about a month on. So each failure names the deposit.
//
//   node tools/check-cycles.mjs [--history <file>]
//
// Exit codes: 0 all well, 1 an alert above, 3 a balance unreadable for
// another reason (no alert, but no reading either). The reads are queries
// through dfx; the watch decides nothing, so a replica's answer is enough.
// For tests: --readings <file> takes the balances from a JSON object
// {id: balance | "frozen" | "empty" | "unreadable"} in place of dfx, and --now <ms>
// the clock.
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const G = 1_000_000_000n;
const HOUR = 3_600_000;
const num = (name, dflt) => {
  const v = process.env[name];
  if (v === undefined || v === '') return dflt;
  if (!/^\d+$/.test(v)) { console.error(`${name} must be a whole number: ${v}`); process.exit(2); }
  return BigInt(v);
};
const FLOOR = num('CYCLES_FLOOR', 500n * G);
const DRAIN = { governor: num('GOVERNOR_DRAIN_PER_HOUR', 30n * G), canister: num('CANISTER_DRAIN_PER_HOUR', 100n * G) };
const RUNWAY_DAYS = Number(num('RUNWAY_DAYS', 3n));
// History older than this is dropped; the runway rate reads back a day.
const KEEP_MS = 8 * 24 * HOUR;
const RATE_MIN_MS = 20 * HOUR;

const argv = process.argv.slice(2);
const arg = name => { const i = argv.indexOf(name); return i === -1 ? undefined : argv[i + 1]; };
const historyPath = arg('--history');
const readingsPath = arg('--readings');
const now = arg('--now') ? Number(arg('--now')) : Date.now();
const root = new URL('../', import.meta.url);

// The four ids, from verified.json: what the clients pin is what is watched.
const record = JSON.parse(readFileSync(new URL('verified.json', root), 'utf8'));
const watched = [
  { id: record.canister, kind: 'canister', label: 'canister', did: 'canisters/authority/authority.did' },
  record.governor && { id: record.governor.id, kind: 'governor', label: 'governor', did: 'canisters/governor/governor.did' },
  record.git_canister && { id: record.git_canister.id, kind: 'canister', label: 'git canister', did: 'canisters/git/git.did' },
  record.git_canister && record.git_canister.governor && { id: record.git_canister.governor.id, kind: 'governor', label: 'git governor', did: 'canisters/governor/governor.did' },
].filter(w => w && w.id);

// One balance: a BigInt, 'frozen', 'empty', or { unreadable: why }. The
// errors are told apart as check-module-hash.sh tells them apart.
const fixed = readingsPath ? JSON.parse(readFileSync(readingsPath, 'utf8')) : null;
function read(w) {
  if (fixed) {
    const v = fixed[w.id];
    if (v === 'frozen' || v === 'empty') return v;
    if (v === undefined || v === 'unreadable') return { unreadable: 'no reading given' };
    return BigInt(v);
  }
  let out = '', err = '';
  try {
    out = execFileSync('dfx', ['canister', '--network', 'ic', '--identity', process.env.DFX_IDENTITY || 'anonymous',
      'call', w.id, 'cycle_balance', '()', '--candid', new URL(w.did, root).pathname, '--query'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 120_000 });
  } catch (e) { err = String(e.stderr || e.message); }
  const m = /^\(([\d_]+) : nat64\)$/m.exec(out);
  if (m) return BigInt(m[1].replace(/_/g, ''));
  if (/out of cycles|IC0207|frozen/i.test(err)) return 'frozen';
  if (/no wasm module|IC0537/i.test(err)) return 'empty';
  return { unreadable: err.trim().split('\n').slice(-3).join(' / ') || out.trim() || 'no answer' };
}

// The history: { readings: [{ at, balances: { id: "<decimal>" } }] }, oldest first.
let history = { readings: [] };
if (historyPath && existsSync(historyPath)) {
  try { history = JSON.parse(readFileSync(historyPath, 'utf8')); } catch (_) { history = { readings: [] }; }
  if (!Array.isArray(history.readings)) history = { readings: [] };
}
const past = history.readings.filter(r => r && typeof r.at === 'number' && r.at < now && now - r.at <= KEEP_MS);

const g = c => {
  const whole = c / G, tenth = (c % G) * 10n / G;
  return `${whole}.${tenth} G`;
};
const deposit = id => `  dfx cycles top-up --network ic ${id} <cycles>    (any identity holding cycles on the cycles ledger)`;

let status = 0;
const alert = () => { status = 1; };
const unread = () => { if (status !== 1) status = 3; };
const balances = {};

for (const w of watched) {
  const name = `${w.label} ${w.id}`;
  const b = read(w);
  if (b === 'frozen') {
    console.log(`FROZEN -- ${name} answers that it is out of cycles. Deposit, and it answers again:`);
    console.log(deposit(w.id));
    alert();
    continue;
  }
  if (b === 'empty') {
    console.log(`EMPTY -- ${name} answers that it holds no module: it was uninstalled, and what it held is gone.`);
    alert();
    continue;
  }
  if (typeof b !== 'bigint') {
    console.log(`${name}: <unreadable> -- not an alert, but no reading either: ${b.unreadable}`);
    unread();
    continue;
  }
  balances[w.id] = b.toString();
  console.log(`${name}: ${g(b)} (floor ${g(FLOOR)})`);
  let wrong = false;
  if (b < FLOOR) {
    console.log(`LOW -- ${name} holds fewer cycles than the floor.`);
    wrong = true;
  }
  // The fall since the last reading, held to the hourly limit; a run less
  // than an hour after the last is held to an hour's worth.
  const last = [...past].reverse().find(r => r.balances && r.balances[w.id] !== undefined);
  if (last) {
    const was = BigInt(last.balances[w.id]);
    const ms = BigInt(Math.max(now - last.at, HOUR));
    const allowed = DRAIN[w.kind] * ms / BigInt(HOUR);
    if (was - b > allowed) {
      console.log(`DRAIN -- ${name} fell ${g(was - b)} in ${((now - last.at) / HOUR).toFixed(1)} h, more than ${g(DRAIN[w.kind])} an hour.`);
      if (w.kind === 'governor') console.log('  Any caller can make a governor pay for its reads sent as updates; a drain freezes it.');
      wrong = true;
    }
  }
  // The runway: the rate over the oldest reading in the last day or more.
  const old = past.find(r => r.balances && r.balances[w.id] !== undefined && now - r.at >= RATE_MIN_MS);
  if (old && b >= FLOOR) {
    const fell = BigInt(old.balances[w.id]) - b;
    if (fell > 0n) {
      const perDay = fell * BigInt(24 * HOUR) / BigInt(now - old.at);
      const days = perDay > 0n ? Number((b - FLOOR) * 10n / perDay) / 10 : Infinity;
      console.log(`  falls ${g(perDay)} a day: the floor in ${days.toFixed(1)} days`);
      if (days < RUNWAY_DAYS) {
        console.log(`RUNWAY -- ${name} reaches the floor in ${days.toFixed(1)} days, under ${RUNWAY_DAYS}.`);
        wrong = true;
      }
    }
  }
  if (wrong) {
    console.log(deposit(w.id));
    alert();
  } else {
    console.log(`OK -- ${name}`);
  }
}

if (historyPath) {
  const readings = past.concat(Object.keys(balances).length ? [{ at: now, balances }] : []);
  writeFileSync(historyPath, JSON.stringify({ readings }) + '\n');
}
process.exit(status);
