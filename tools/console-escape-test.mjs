#!/usr/bin/env node
// Holds the repo browser and the console (browser/index.html, the
// "browser" and "console" blocks) to what a hostile answer can make them
// write. Their /api JSON and their query replies carry no certificate, so a
// lying boundary node or replica can put anything in a field the page
// expects to be a number: it must reach the page as text, never as markup.
// And the console approves a spender on a gas ledger only if it pins that
// ledger, and reads its amounts in the units it pins, not in the decimals
// a query answers.
//
// Offline: the two blocks run against stand-ins for the DOM, fetch, the
// routes and the canisters. Every case runs, and each failure is named.
//
//   node tools/console-escape-test.mjs
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const html = readFileSync(new URL('../browser/index.html', import.meta.url), 'utf8');
const block = (a, b) => {
  const i = html.indexOf(a), j = html.indexOf(b);
  assert.ok(i >= 0 && j > i, 'browser/index.html has no ' + a + ' block');
  return html.slice(i, j);
};
const BROWSER = block('// === browser ===', '// === end browser ===');
// The browser reads git objects and checks them (the "objects" block;
// tools/console-objects-test.mjs holds that). Here the canister has none
// to give: what changed is said to be unverified, and nothing else of the
// page depends on it.
const Objects = new Function(block('// === objects ===', '// === end objects ===') + '\nreturn Objects;')();
const NO_OBJECTS = { query: async () => [null] };
const CONSOLE = block('// === console ===', '// === end console ===');

let passed = 0, failed = 0;
async function check(what, fn) {
  try { await fn(); passed++; console.log('PASS  ' + what); }
  catch (e) { failed++; console.log('FAIL  ' + what + '\n      ' + String(e.message).split('\n')[0]); }
}
const rejections = [];
process.on('unhandledRejection', e => rejections.push(e));

const BAD = '<img src=x onerror=alert(1)>';
const AUTH = 'umobs-yiaaa-aaaab-agyrq-cai', GIT = '34koz-uqaaa-aaaab-agyra-cai';
const ME = '3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe';
const CKSEPOLIAETH = 'apia6-jaaaa-aaaar-qabma-cai';
const settle = () => new Promise(r => setTimeout(r, 30));
const quiet = { log() {}, warn() {}, error() {} };

// A DOM of elements by id, each keeping what was written into it.
function dom() {
  const els = new Map();
  const mk = id => ({
    id, innerHTML: '', textContent: '', className: '', hidden: false, isConnected: true, disabled: false, dataset: {},
    insertAdjacentHTML(_, h) { this.innerHTML += h; },
    addEventListener() {}, querySelectorAll() { return []; }, querySelector() { return mk('?'); }, focus() {},
  });
  const getElementById = id => { if (!els.has(id)) els.set(id, mk(id)); return els.get(id); };
  // Everything any element was given as markup.
  const written = () => [...els.values()].map(e => e.innerHTML).join('\n');
  return { document: { getElementById, querySelectorAll: () => [], baseURI: 'https://ic-git.com/' }, written, el: getElementById };
}

// fetch, answering by the first pattern the URL matches.
const fetcher = answers => async url => {
  for (const [re, body, status = 200] of answers) {
    if (re.test(url)) {
      return {
        ok: status < 300, status, statusText: status < 300 ? 'OK' : 'Not Found',
        headers: { get: k => k === 'content-type' ? 'application/json' : null },
        json: async () => body, text: async () => JSON.stringify(body),
      };
    }
  }
  return { ok: true, status: 200, statusText: 'OK', headers: { get: () => null }, json: async () => ({}), text: async () => '' };
};

const Routes = {
  HOME: 'https://ic-git.com', PINNED: new Set(),
  hostOf: () => GIT, originOf: (_, id) => 'https://' + id + '.raw.icp0.io',
  authorityOf: async () => AUTH, canisterFor: (_, authority) => authority,
  signs: () => true, onCanister: () => false, nowhere: () => null,
};
const win = { addEventListener() {} };
win.top = win; win.self = win;

// --- the repo browser: compare ---------------------------------------------

async function compare(d) {
  const page = dom();
  const location = { hash: '#/r/compare/main/dev', pathname: '/', origin: 'https://ic-git.com' };
  const fetch = fetcher([
    [/\/api\/r\/compare\//, d],
    [/\/api\/r\/refs$/, [{ name: 'refs/heads/main', oid: 'a'.repeat(40) }, { name: 'refs/heads/dev', oid: 'c'.repeat(40) }]],
    [/\/api\/r\/diff\//, { error: 'not found' }, 404],
  ]);
  const Diff = { hunks: () => [], header: () => '' };
  new Function('document', 'window', 'location', 'fetch', 'Routes', 'Console', 'Diff', 'Objects', 'IC', 'console', BROWSER)(
    page.document, win, location, fetch, Routes, { mount() {} }, Diff, Objects, NO_OBJECTS, quiet);
  await settle();
  return page;
}

const parted = { merge_base: 'a'.repeat(40), head: 'b'.repeat(40), base: 'c'.repeat(40), commits: [], truncated: false };
await check('compare: counts that are not numbers are written as ?, not as markup; numbers as they are', async () => {
  let page = await compare({ ...parted, ahead: BAD, behind: BAD });
  assert.ok(!page.written().includes('<img'), 'compare wrote the answer\'s markup');
  assert.match(page.el('main').innerHTML, /\? commits ahead of dev, \? commits behind it/);
  page = await compare({ ...parted, ahead: 2, behind: 0 });
  assert.match(page.el('main').innerHTML, /2 commits ahead of dev, 0 commits behind it/);
});

// --- the repo browser: pull requests ------------------------------------------

// The browser at `hash`, with `answers` for its /api reads; what the console
// was asked to mount is kept.
async function browse(hash, answers) {
  const page = dom();
  const mounted = [];
  const location = { hash, pathname: '/', origin: 'https://ic-git.com' };
  const Diff = { hunks: () => [], header: () => '' };
  // A commit is mounted with the browser's check of it, a function: the
  // first three arguments are what is compared here.
  new Function('document', 'window', 'location', 'fetch', 'Routes', 'Console', 'Diff', 'Objects', 'IC', 'console', BROWSER)(
    page.document, win, location, fetcher(answers), Routes, { mount: async (...a) => { mounted.push(a.slice(0, 3)); } }, Diff, Objects, NO_OBJECTS, quiet);
  await settle();
  return { page, mounted };
}

const pull = {
  id: 3, head: 'topic', base: 'main', title: 'Add the topic', description: 'why\nand how', author: ME, opened_ns: 1.7e18,
  head_at_open: 'b'.repeat(40), state: 'open', merged: null, closed: null,
  head_tip: 'b'.repeat(40), base_tip: 'c'.repeat(40), head_seen: 'b'.repeat(40), head_in_base: false,
};
await check('pull requests, the list: every field of a request is written as text', async () => {
  const hostile = { ...pull, id: BAD, title: BAD, head: BAD, base: BAD, author: BAD, opened_ns: BAD, state: BAD };
  let b = await browse('#/r/pulls', [[/\/api\/r\/pulls$/, { pulls: [hostile], next: BAD, total: BAD }]]);
  assert.ok(!b.page.written().includes('<img'), 'the list wrote the answer\'s markup');
  assert.match(b.page.el('main').innerHTML, /class="pstate open">open</, 'a state the page has no word for is shown as open, by its own word');
  b = await browse('#/r/pulls', [[/\/api\/r\/pulls$/, { pulls: [pull], next: null, total: 1 }]]);
  assert.match(b.page.el('main').innerHTML, /<b>Add the topic<\/b>.*#3 &middot; topic into main/s);
  assert.deepEqual(b.mounted, [['pulls', 'r']], 'the form to open one is the console\'s');
  b = await browse('#/r/pulls/done', [[/\/api\/r\/pulls\?state=done$/, { pulls: [{ ...pull, state: 'merged' }], next: 50, total: 60 }]]);
  assert.match(b.page.el('main').innerHTML, /class="pstate merged">merged<.*href="#\/r\/pulls\/done\/50">older</s);
  assert.deepEqual(b.mounted, []);
  // A canister from before pull requests: said, and no form offered.
  b = await browse('#/r/pulls', [[/\/api\/r\/pulls$/, { error: 'not found' }, 404]]);
  assert.match(b.page.el('main').innerHTML, /could not be read here: not found/);
  assert.deepEqual(b.mounted, []);
});

await check('pull requests, one request: its text, its oids and its counts are written as text or not at all', async () => {
  const hostile = { ...pull, id: BAD, title: BAD, description: BAD, head: BAD, base: BAD, author: BAD, opened_ns: BAD };
  let b = await browse('#/r/pull/3', [
    [/\/api\/r\/pull\/3$/, hostile],
    [/\/api\/r\/compare\//, { merge_base: BAD, head: BAD, base: BAD, ahead: BAD, behind: BAD, commits: BAD, truncated: BAD }],
  ]);
  assert.ok(!b.page.written().includes('<img'), 'the request wrote the answer\'s markup');
  assert.match(b.page.el('pull-cmp').innerHTML, /is \? commits ahead of .* and \? commits behind it; the two share no history/);
  // Oids that are not oids reach no URL and no page.
  b = await browse('#/r/pull/3', [[/\/api\/r\/pull\/3$/, { ...pull, head_seen: BAD, base_tip: BAD, head_tip: BAD }]]);
  assert.ok(!b.page.written().includes('<img'), 'the request wrote a tip that is no oid');
  assert.deepEqual(b.mounted.map(m => m[0]), ['pull'], 'no approvals are asked for a tip that is no oid');
  // As it is: the description as text, the compare of the head's tip
  // against the base's, the approvals of the head's tip.
  b = await browse('#/r/pull/3', [
    [/\/api\/r\/pull\/3$/, pull],
    [/\/api\/r\/compare\/b{40}\?base=c{40}$/, { merge_base: 'a'.repeat(40), head: 'b'.repeat(40), base: 'c'.repeat(40), ahead: 2, behind: 1, commits: [], truncated: false }],
    [/\/api\/r\/diff\//, { error: 'not found' }, 404],
  ]);
  assert.match(b.page.el('main').innerHTML, /<pre class="desc">why\nand how<\/pre>/);
  assert.match(b.page.el('pull-cmp').innerHTML, /is 2 commits ahead of main .* and 1 commit behind it; they part at/);
  assert.deepEqual(b.mounted, [['commit', 'r', 'b'.repeat(40)], ['pull', 'r', { id: 3, author: ME, open: true }]]);
  // Merged and closed: where it stands, and nothing to vote on.
  b = await browse('#/r/pull/3', [[/\/api\/r\/pull\/3$/, { ...pull, state: 'merged', merged: { commit: 'd'.repeat(40), head: 'b'.repeat(40), at_ns: 1.7e18 } }]]);
  assert.match(b.page.el('main').innerHTML, /Merged 2023-11-14 22:13 UTC: main at .*dddddddd/);
  assert.deepEqual(b.mounted, [['pull', 'r', { id: 3, author: ME, open: false }]]);
  b = await browse('#/r/pull/3', [[/\/api\/r\/pull\/3$/, { ...pull, state: 'closed', closed: { by: BAD, at_ns: BAD } }]]);
  assert.ok(!b.page.written().includes('<img'));
  assert.match(b.page.el('main').innerHTML, /Closed  by /);
});

// --- the console ---------------------------------------------------------------

// The console at home, signed in, against stand-in canisters. `api` answers
// its /api reads; `replies` its queries, by method.
async function consoleAt(view, args, api, replies = {}) {
  const page = dom();
  const asked = [];
  const IC = {
    query: async (canister, method) => {
      asked.push(method);
      const r = replies[method];
      if (r instanceof Error) throw r;
      return r === undefined ? [null] : r;
    },
  };
  const localStorage = { getItem: () => ME, setItem() {}, removeItem() {} };
  const location = { href: 'https://ic-git.com/', origin: 'https://ic-git.com', hash: '', reload() {} };
  const Console = new Function('document', 'window', 'location', 'localStorage', 'fetch', 'IC', 'Routes', 'console', CONSOLE + '\nreturn Console;')(
    page.document, win, location, localStorage, fetcher(api), IC, Routes, quiet);
  await Console.mount(view, ...args);
  await settle();
  return { page, asked };
}

const pricing = { create_repo: 1e12, push_base: 1e9, push_per_byte: 1000, rent_per_byte_year: 10, evm_action: 1e10, ic_deploy: 1e11, gas_markup_bps: 100 };
// No chain configured: the authority names no gas ledger (its Err).
const ledgers = { icrc1_balance_of: [0n], get_icp_xdr_conversion_rate: new Error('offline'), pending_icp_deposits: [[]], pending_gas_transfers: [[]], get_gas_ledger: [{ Err: 'no EVM config' }] };

await check('console, repos panel: the fee table and the balance are written as numbers or ?', async () => {
  let c = await consoleAt('repos', [], [
    [/\/api\/pricing$/, { ...pricing, push_per_byte: BAD, rent_per_byte_year: BAD }],
    [/\/api\/account\//, { balance: 5e12, repos: [] }],
  ], ledgers);
  assert.ok(!c.page.written().includes('<img'), 'the repos panel wrote the answer\'s markup');
  assert.match(c.page.el('main').innerHTML, /a push costs 1\.0 B cycles \+ \? cycles\/byte; storage rent \? cycles per byte-year/);
  c = await consoleAt('repos', [], [[/\/api\/pricing$/, pricing], [/\/api\/account\//, { balance: 5e12, repos: [] }]], ledgers);
  assert.match(c.page.el('main').innerHTML, /\(5000000000000 cycles\).*\+ 1000 cycles\/byte; storage rent 10 cycles per byte-year/s);
});

// The repo panel and its governance panel, ungoverned (the govern guard)
// and governed.
const info = { owner: ME, members: [], storage_bytes: BAD, required_votes: BAD, app_canister: 'aaaaa-aa', governed: false, delinquent: false, rent_owed: 0, require_signed_push: false, pending_owner: null };
await check('console, repo and governance panels: storage and required votes are written as numbers or ?', async () => {
  for (const governed of [false, true]) {
    const c = await consoleAt('repo', ['r'], [
      [/\/api\/r\/info$/, { ...info, governed }], [/\/api\/r\/proposals$/, []], [/\/api\/pricing$/, pricing],
    ], { list_push_tokens: [[]] });
    assert.ok(!c.page.written().includes('<img'), 'the repo panel wrote the answer\'s markup (governed ' + governed + ')');
    assert.match(c.page.el('main').innerHTML, /storage \? bytes &middot; deploys need \? approvals/);
    assert.match(c.page.el('main').innerHTML, governed ? /the voters approve, \? of 1\./ : /a commit the voters approve \(\? of 1 today\)/);
  }
  const c = await consoleAt('repo', ['r'], [
    [/\/api\/r\/info$/, { ...info, storage_bytes: 4096, required_votes: 2 }], [/\/api\/r\/proposals$/, []], [/\/api\/pricing$/, pricing],
  ], { list_push_tokens: [[]] });
  assert.match(c.page.el('main').innerHTML, /storage 4096 bytes &middot; deploys need 2 approvals/);
});

await check('console, pull requests: the form is a writer\'s, the close button a writer\'s or the author\'s', async () => {
  const writer = { ...info, storage_bytes: 0, required_votes: 0 };
  const other = '2vxsx-fae';
  let c = await consoleAt('pulls', ['r'], [[/\/api\/r\/info$/, writer]]);
  assert.match(c.page.el('main').innerHTML, /<form id="f-pull" class="stack">/);
  c = await consoleAt('pulls', ['r'], [[/\/api\/r\/info$/, { ...writer, owner: other }]]);
  assert.ok(!c.page.el('main').innerHTML.includes('f-pull'), 'a reader is offered no form');
  c = await consoleAt('pull', ['r', { id: 3, author: other, open: true }], [[/\/api\/r\/info$/, writer]]);
  assert.match(c.page.el('main').innerHTML, /close without merging/);
  c = await consoleAt('pull', ['r', { id: 3, author: ME, open: true }], [[/\/api\/r\/info$/, { ...writer, owner: other }]]);
  assert.match(c.page.el('main').innerHTML, /close without merging/, 'its author closes it');
  c = await consoleAt('pull', ['r', { id: 3, author: other, open: true }], [[/\/api\/r\/info$/, { ...writer, owner: other }]]);
  assert.ok(!c.page.el('main').innerHTML.includes('close without merging'));
  c = await consoleAt('pull', ['r', { id: 3, author: ME, open: false }], [[/\/api\/r\/info$/, writer]]);
  assert.ok(!c.page.el('main').innerHTML.includes('close without merging'), 'a finished request has nothing to close');
});

const oid = 'd'.repeat(40);
await check('console, approvals: the counts are written as numbers or ?', async () => {
  let c = await consoleAt('commit', ['r', oid], [
    [/\/api\/r\/info$/, { ...info, storage_bytes: 0, required_votes: 1 }],
    [/\/api\/r\/votes\//, { approvals: BAD, objections: BAD, required: BAD, reached: false, ballots: [] }],
  ]);
  assert.ok(!c.page.written().includes('<img'), 'the approvals panel wrote the answer\'s markup');
  assert.match(c.page.el('main').innerHTML, /<p>\? approve, \? object: net NaN of \? required/);
  c = await consoleAt('commit', ['r', oid], [
    [/\/api\/r\/info$/, { ...info, storage_bytes: 0, required_votes: 1 }],
    [/\/api\/r\/votes\//, { approvals: 3, objections: 1, required: 2, reached: true, ballots: [] }],
  ]);
  assert.match(c.page.el('main').innerHTML, /<p>3 approve, 1 objects: net 2 of 2 required<\/p>/);
});

// --- the console: the gas ledger --------------------------------------------

const gas = ledger => ({
  ...ledgers,
  get_gas_ledger: [{ Ok: ledger }],
  get_gas_account: [{ Ok: { available: 10n ** 18n, reserved: 0n } }],
  get_gas_charges: [{ Ok: [] }],
  icrc1_fee: [10_000_000_000n],
  // A lying ledger, or a lying node in front of the real one.
  icrc1_decimals: [24],
  icrc1_symbol: [BAD],
});
const reposApi = [[/\/api\/pricing$/, pricing], [/\/api\/account\//, { balance: 5e12, repos: [] }]];

await check('console, gas: a gas ledger it does not pin gets no deposit or withdrawal', async () => {
  const c = await consoleAt('repos', [], reposApi, gas('aaaaa-aa'));
  const box = c.page.el('gas').innerHTML;
  assert.match(box, /aaaaa-aa<\/span>, which this console does not know/);
  assert.ok(!box.includes('f-gas-in') && !box.includes('f-gas-out'), 'a deposit or withdrawal form for a ledger it does not pin');
  assert.ok(!c.asked.includes('icrc1_fee'), 'it asked the unknown ledger for its fee');
});

await check('console, gas: a pinned ledger is read in its pinned decimals and symbol, not in what a query answers', async () => {
  const c = await consoleAt('repos', [], reposApi, gas(CKSEPOLIAETH));
  const box = c.page.el('gas').innerHTML;
  assert.ok(!box.includes('<img') && !box.includes('&lt;img'), 'the ledger\'s symbol answer reached the page');
  assert.match(box, /gas balance <b>1 ckSepoliaETH<\/b>/);
  assert.match(box, /name="amount" placeholder="deposit, in ckSepoliaETH \(at least 0\.0000001 ckSepoliaETH\)"/);
  assert.ok(box.includes('f-gas-in') && box.includes('f-gas-out'));
  assert.ok(!c.asked.includes('icrc1_decimals') && !c.asked.includes('icrc1_symbol'), 'it asked for decimals or a symbol it pins');
});

await check('no read left a promise rejected with no handler', async () => {
  await settle();
  assert.deepEqual(rejections.map(e => String(e)), []);
});

console.log(failed ? failed + ' of ' + (passed + failed) + ' checks FAILED' : passed + ' checks passed');
process.exit(failed ? 1 : 0);
