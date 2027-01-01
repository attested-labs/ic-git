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
    // The listeners an element was given, by event: a test fires one.
    on: {}, addEventListener(type, fn) { this.on = { ...this.on, [type]: fn }; }, querySelectorAll() { return []; }, querySelector() { return mk('?'); }, focus() {},
  });
  const getElementById = id => { if (!els.has(id)) els.set(id, mk(id)); return els.get(id); };
  // Everything any element was given as markup.
  const written = () => [...els.values()].map(e => e.innerHTML).join('\n');
  return { document: { getElementById, querySelectorAll: () => [], baseURI: 'https://ic-git.com/' }, written, el: getElementById };
}

// fetch, answering by the first pattern the URL matches. `asked`, if
// given, is told each request: [url, method].
const fetcher = (answers, asked) => async (url, init = {}) => {
  if (asked) asked.push([url, init.method || 'GET']);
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
async function browse(hash, answers, asked) {
  const page = dom();
  const mounted = [];
  const location = { hash, pathname: '/', origin: 'https://ic-git.com' };
  const Diff = { hunks: () => [], header: () => '' };
  // A commit is mounted with the browser's check of it, a function: the
  // first three arguments are what is compared here.
  new Function('document', 'window', 'location', 'fetch', 'Routes', 'Console', 'Diff', 'Objects', 'IC', 'console', BROWSER)(
    page.document, win, location, fetcher(answers, asked), Routes, { mount: async (...a) => { mounted.push(a.slice(0, 3)); } }, Diff, Objects, NO_OBJECTS, quiet);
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
async function consoleAt(view, args, api, replies = {}, who = ME) {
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
  const localStorage = { getItem: () => who, setItem() {}, removeItem() {} };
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

await check('console, a visitor: the prices are the canister\'s numbers or are left out, and the box is there either way', async () => {
  let c = await consoleAt('repos', [], [[/\/api\/pricing$/, pricing]], {}, null);
  let box = c.page.el('main').innerHTML;
  assert.match(box, /Creating a repository costs 1\.000 T\. A push costs 1\.0 B cycles and 1000 cycles a byte\. Storage is 10 cycles a byte a year\./);
  assert.ok(box.includes('what a wallet does here'));
  c = await consoleAt('repos', [], [[/\/api\/pricing$/, { ...pricing, push_per_byte: BAD, rent_per_byte_year: BAD }]], {}, null);
  assert.ok(!c.page.written().includes('<img'), 'the visitor\'s box wrote the answer\'s markup');
  assert.match(c.page.el('main').innerHTML, /and \? cycles a byte\. Storage is \? cycles a byte a year/);
  for (const bad of [{ ...pricing, create_repo: BAD }, { error: BAD }, BAD]) {
    c = await consoleAt('repos', [], [[/\/api\/pricing$/, bad]], {}, null);
    box = c.page.el('main').innerHTML;
    assert.ok(!c.page.written().includes('<img') && !box.includes('what it costs') && box.includes('what a wallet does here'), 'prices that are none took the box with them, or were written');
  }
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

// --- the repo browser: Markdown, drawn ------------------------------------------

// A file of the repository is a tenant's, and a pushed README is drawn on
// the repository's first view: whatever it holds reaches the page as text
// inside the few tags the drawing writes, and a link goes to http(s) or to
// a view of the same repository, nowhere else.
const HOSTILE_MD = [
  '# <img src=x onerror=alert(1)> **bold <i onmouseover=1>**',
  '',
  '<script>alert(1)</script> <svg onload=alert(1)> plain & "quoted" \'single\'',
  '',
  '[js](javascript:alert(1)) [data](data:text/html,<script>alert(1)</script>) [scheme](//evil.example/x)',
  '[vb](VBScript:msgbox) [file](docs/A.md) [up](../../../../etc/passwd) [frag](#x) [abs](/SECURITY.md)',
  '[quote"onclick="alert(1)](https://e.example/"onmouseover="alert(1)) ![pixel](https://e.example/p.png)',
  '<https://e.example/"onfocus="alert(1)> `<img src=y onerror=alert(2)>`',
  '',
  '## <iframe src=//evil.example></iframe>',
  '',
  '| <img src=z> | `<b>` |',
  '|---|---|',
  '| <object data=x> | [t](javascript:alert(3)) |',
  '',
  '- <embed src=x>',
  '  1. <form action=//evil.example><input>',
  '',
  '> <style>*{display:none}</style>',
  '> # <base href=//evil.example/>',
  '',
  '```<script>',
  '</code></pre><script>alert(4)</script>',
  '```',
  '',
  '***',
  '</div></details><script>alert(5)</script>',
  '',
  // Past where a file is looked at for being binary, the bytes the
  // drawing keeps its own places with.
  'pad '.repeat(2100),
  '',
  'held \x000\x00 and \x001\x00 and \x0099\x00 places',
].join('\n');
// Every tag the drawing may write, whole: a tag with anything else in it,
// an attribute above all, is not one of these.
const MD_TAG = /^<\/?(div|p|h[1-6]|b|i|code|pre|ul|ol|li|table|tr|th|td|blockquote|details|summary)>$|^<hr>$|^<div class="md">$|^<details class="sec">$|^<a href="(https?:\/\/[^"<>\s]*|#\/[^"<>\s]*)"( rel="noopener noreferrer")?>$|^<\/a>$/;
function drawn(html, what) {
  const i = html.indexOf('<div class="md">');
  assert.ok(i >= 0, what + ': nothing was drawn');
  // Up to the fold under it, the page's own: a list's, or a file's source
  // (which carries the page's id for it).
  const end = html.indexOf('<details class="fold"', i);
  const md = html.slice(i, end < 0 ? undefined : end);
  for (const tag of md.match(/<[^>]*>?/g) || []) assert.match(tag, MD_TAG, what + ': wrote ' + tag);
  assert.ok(!/javascript:|vbscript:|data:text/i.test((md.match(/<a [^>]*>/g) || []).join(' ')), what + ': a link with a scheme that runs');
  return md;
}
const mdTree = { commit: 'a'.repeat(40), path: '', entries: [{ name: 'README.md', mode: '100644', kind: 'blob', oid: 'b'.repeat(40) }] };
await check('Markdown: a hostile file is drawn as text in the drawing\'s own tags, and its links go to http(s) or the repository\'s views', async () => {
  const { page } = await browse('#/r/blob/main/docs/EVIL.md', [[/\/api\/r\/commit\/main$/, { oid: 'a'.repeat(40) }], [/\/api\/r\/blob\//, HOSTILE_MD]]);
  const md = drawn(page.el('main').innerHTML, 'the file view');
  assert.ok(md.includes('&lt;script&gt;alert(1)&lt;/script&gt;') && md.includes('&lt;img src=x onerror=alert(1)&gt;'), 'the file\'s markup is not there as text');
  assert.ok(md.includes('<code>&lt;img src=y onerror=alert(2)&gt;</code>'), 'a code span is not its text');
  assert.ok(md.includes('<a href="#/r/blob/main/docs/docs/A.md">file</a>'), 'a path does not go to the file\'s view, from the file\'s folder');
  assert.ok(md.includes('<a href="#/r/blob/main/SECURITY.md">abs</a>'), 'a path from the root does not go to the file\'s view');
  assert.ok(md.includes('<a href="https://e.example/p.png" rel="noopener noreferrer">pixel</a>'), 'an image is not its text, linked');
  for (const dead of ['js', 'data', 'scheme', 'vb', 'up', 'frag']) assert.ok(!new RegExp('<a [^>]*>' + dead + '</a>').test(md), 'the link "' + dead + '" goes somewhere');
  assert.ok(!md.includes('\x00'), 'a NUL of the file reached the page');
  assert.ok(md.includes('held 0 and 1 and 99 places'), 'the file\'s own placeholders were filled in');
  // The source under it is the file, escaped, as before: built when its
  // fold is opened, and looked at here once it is.
  const fold = page.el('blob-source');
  fold.open = true; fold.on.toggle();
  assert.ok(fold.innerHTML.includes('<pre class="src">') && fold.innerHTML.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'the source is not under the fold once opened');
  assert.ok(!page.written().includes('<script>') && !page.written().includes('<img'), 'the page holds the file\'s markup');
});
await check('Markdown: a hostile README under a repository\'s list is drawn the same way, its sections folded', async () => {
  const { page } = await browse('#/r/tree/main', [
    [/\/api\/r\/refs$/, [{ name: 'refs/heads/main', oid: 'a'.repeat(40) }]],
    [/\/api\/r\/tree\//, mdTree], [/\/api\/r\/commits\//, [{ oid: 'a'.repeat(40), message: BAD + '\nmore', author: { name: BAD, time: BAD } }]],
    [/\/api\/repos$/, [{ name: 'r', head: BAD }, { name: BAD, head: 'refs/heads/main' }]],
    [/\/api\/r\/blob\//, HOSTILE_MD]]);
  const md = drawn(page.el('readme').innerHTML, 'the README');
  assert.ok(md.includes('<details class="sec"><summary>&lt;iframe src=//evil.example&gt;&lt;/iframe&gt;</summary>'), 'a section is not one line that opens');
  assert.ok(!page.written().includes('<img') && !page.written().includes('<script>') && !page.written().includes('<iframe'), 'the page holds an answer\'s markup');
  assert.ok(page.el('latest').innerHTML.includes('class="latest"') && !page.el('latest').innerHTML.includes('<img'), 'the newest commit is not over the list, as text');
});
await check('Markdown: a file written to cost time is drawn in little, or shown as its source; a quote nests so deep; a link to a folder goes to it', async () => {
  const view = async (md, path = 'docs/a/README.md') => (await browse('#/r/blob/main/' + path, [[/\/api\/r\/commit\/main$/, { oid: 'a'.repeat(40) }], [/\/api\/r\/blob\//, md]])).page.el('main').innerHTML;
  const slow = [
    '# x' + ' '.repeat(60000) + 'x', '# ' + '#'.repeat(60000) + 'x', '|a|\n|' + ' -'.repeat(60000) + 'x', '|a|\n' + '-'.repeat(100000) + 'x',
    '['.repeat(200000), '!['.repeat(100000), '[a]('.repeat(60000), '<http://a'.repeat(28000), '*'.repeat(200000), '`'.repeat(200000),
    ('['.repeat(1900) + '\n\n').repeat(130), ('- ' + '['.repeat(1900) + '\n').repeat(130), '>'.repeat(60000), '> '.repeat(3000) + 'x', ('>'.repeat(40) + ' x\n').repeat(3000),
  ];
  for (const md of slow) {
    const t = Date.now();
    const html = await view(md);
    assert.ok(Date.now() - t < 2000, 'a file of ' + md.length + ' characters starting ' + JSON.stringify(md.slice(0, 12)) + ' took ' + (Date.now() - t) + ' ms');
    assert.ok(html.includes('<div class="md">') && !html.includes('class="err"'), 'it was not drawn: ' + JSON.stringify(md.slice(0, 12)));
    drawn(html, 'a file written to cost time');
  }
  // Past the size that is drawn: the source, as any other file's.
  const big = await view('# a\n\n' + 'word '.repeat(60000));
  assert.ok(!big.includes('<div class="md">') && big.includes('<pre class="src">'));
  const links = await view('[q](?q) [up](..) [here](.) [dir](sub/) [file](sub/x.md) [top](../..) [out](../../..)');
  for (const [label, href] of [['up', '#/r/tree/main/docs'], ['here', '#/r/tree/main/docs/a'], ['dir', '#/r/tree/main/docs/a/sub'], ['file', '#/r/blob/main/docs/a/sub/x.md'], ['top', '#/r/tree/main']]) {
    assert.ok(links.includes('<a href="' + href + '">' + label + '</a>'), 'the link "' + label + '" does not go to ' + href);
  }
  assert.ok(!/<a [^>]*>(q|out)<\/a>/.test(links), 'a link to nowhere goes somewhere');
  assert.ok((await view('# C#\n\n# Title ##\n')).includes('<h1>C#</h1><h1>Title</h1>'));
});
await check('Markdown: a file\'s source view is built when its fold is first opened, once, and written as text', async () => {
  const md = '# title\n\n' + BAD + '\n\nline four\n';
  const { page } = await browse('#/r/blob/main/docs/a.md', [[/\/api\/r\/commit\/main$/, { oid: 'a'.repeat(40) }], [/\/api\/r\/blob\//, md]]);
  const main = page.el('main').innerHTML;
  assert.ok(main.includes('<div class="md">'), 'the file was not drawn');
  assert.match(main, /<details class="fold" id="blob-source"><summary>source, 6 lines<\/summary><\/details>/, 'the fold is not there, empty, with its count');
  assert.ok(!page.written().includes('class="src"') && !page.written().includes('class="l"'), 'the source view was built before its fold was opened');
  const fold = page.el('blob-source');
  assert.equal(typeof fold.on.toggle, 'function', 'the fold does not listen for its opening');
  // Closed (a toggle that closes it, or one before it opens): nothing.
  fold.open = false; fold.on.toggle();
  assert.equal(fold.innerHTML, '');
  fold.open = true; fold.on.toggle();
  assert.equal((fold.innerHTML.match(/<pre class="src">/g) || []).length, 1, 'the source was not built on opening');
  assert.equal((fold.innerHTML.match(/<span class="l">/g) || []).length, 6, 'a span a line');
  assert.ok(fold.innerHTML.includes('<span class="l">&lt;img src=x onerror=alert(1)&gt;</span>') && !fold.innerHTML.includes('<img'), 'the source is not written as text');
  // Closed and opened again: the one built stays, and no second is made.
  const once = fold.innerHTML;
  fold.open = false; fold.on.toggle(); fold.open = true; fold.on.toggle();
  assert.equal(fold.innerHTML, once, 'the source was built again');
  // A file that is not drawn is its source at once, as before.
  const plain = await browse('#/r/blob/main/a.txt', [[/\/api\/r\/commit\/main$/, { oid: 'a'.repeat(40) }], [/\/api\/r\/blob\//, 'one\ntwo']]);
  assert.match(plain.page.el('main').innerHTML, /<pre class="src"><span class="l">one<\/span><span class="l">two<\/span><\/pre>/);
  assert.ok(!plain.page.el('main').innerHTML.includes('blob-source'));
});
await check('the "this page" line: asked for by HEAD where the page can read its own headers, and not asked for anywhere else', async () => {
  const pageAsked = asked => asked.filter(([url]) => url === '/');
  // Where the page's origin is not its address's (sandboxed under /site/
  // on the canister's host, where it is "null"; here, none at all): the
  // headers could not be read, so nothing is asked.
  let asked = [];
  let b = await browse('#/', [[/\/api\/repos/, { repos: [] }]], asked);
  assert.deepEqual(pageAsked(asked), [], 'the page was fetched for headers it cannot read');
  assert.equal(b.page.el('prov').innerHTML, '');
  const was = Object.getOwnPropertyDescriptor(globalThis, 'origin');
  Object.defineProperty(globalThis, 'origin', { value: 'null', configurable: true, writable: true });
  try {
    asked = [];
    await browse('#/', [[/\/api\/repos/, { repos: [] }]], asked);
    assert.deepEqual(pageAsked(asked), [], 'a sandboxed page was fetched for headers it cannot read');
  } finally { if (was) Object.defineProperty(globalThis, 'origin', was); else delete globalThis.origin; }
  // At its home: one HEAD, never the page's body again; what it names is text.
  Object.defineProperty(globalThis, 'origin', { value: 'https://ic-git.com', configurable: true, writable: true });
  try {
    asked = [];
    const headers = { 'x-ic-git-commit': 'c'.repeat(40), 'x-ic-git-repo': 'ic-git' };
    const answer = h => ({ ok: true, status: 200, statusText: 'OK', headers: { get: k => h[k] ?? null }, json: async () => ({}), text: async () => '' });
    const fetch = (url, init = {}) => { asked.push([url, init.method || 'GET']); return Promise.resolve(answer(url === '/' ? headers : {})); };
    const run = async () => {
      const page = dom();
      new Function('document', 'window', 'location', 'fetch', 'Routes', 'Console', 'Diff', 'Objects', 'IC', 'console', BROWSER)(
        page.document, win, { hash: '#/', pathname: '/', origin: 'https://ic-git.com' }, fetch, Routes, { mount: async () => {} }, { hunks: () => [], header: () => '' }, Objects, NO_OBJECTS, quiet);
      await settle();
      return page;
    };
    let page = await run();
    assert.deepEqual(pageAsked(asked), [['/', 'HEAD']], 'the page is asked about once, by HEAD');
    assert.match(page.el('prov').innerHTML, /^this page: <a class="oid" href="[^"]*">ic-git@c{7,12}<\/a>$/);
    headers['x-ic-git-repo'] = BAD; headers['x-ic-git-commit'] = BAD;
    page = await run();
    assert.ok(!page.el('prov').innerHTML.includes('<img'), 'a header was written as markup');
  } finally { if (was) Object.defineProperty(globalThis, 'origin', was); else delete globalThis.origin; }
});
await check('the list of repositories: a clone address is cut short, whole in what the dots and the button give, and a name is written as text', async () => {
  const { page } = await browse('#/', [[/\/api\/repos$/, [{ name: 'r', head: 'refs/heads/main', site: true }, { name: BAD, head: BAD, site: false }]]]);
  const main = page.el('main').innerHTML;
  const whole = 'git clone https://' + GIT + '.raw.icp0.io/r.git';
  assert.ok(main.includes('<code class="tok cut" data-full="' + whole + '">git clone https://34koz<button class="dots" title="show the whole address">&hellip;</button>/r.git</code><button class="small" data-copy="' + whole + '">copy</button>'), 'the address is not cut short with the whole of it kept');
  assert.ok(!main.includes('<img') && main.includes('href="#/.about"'));
});
await check('the about page: drawn from the page alone, at an address no repository has', async () => {
  const asked = [];
  const { page, mounted } = await browse('#/.about', [[/./, (asked.push(1), { error: BAD })]]);
  const main = page.el('main').innerHTML;
  assert.ok(main.includes('<div class="about">') && main.includes('<svg ') && main.includes('What the extension checks'));
  assert.deepEqual(mounted, []);
  // Past the name, the address is a repository's view again, and fails as one that is not there does.
  assert.ok(!(await browse('#/.about/tree/HEAD', [])).page.el('main').innerHTML.includes('class="about"'));
});
await check('the ref menu: HEAD is its branch where the list of repositories names one, and itself where it names none', async () => {
  const refs = [{ name: 'refs/heads/dev', oid: 'c'.repeat(40) }, { name: 'refs/heads/main', oid: 'a'.repeat(40) }, { name: 'refs/tags/v1', oid: 'a'.repeat(40) }];
  const view = repos => browse('#/r/tree/HEAD', [[/\/api\/r\/refs$/, refs], [/\/api\/r\/tree\//, { ...mdTree, entries: [] }], [/\/api\/repos$/, repos]]);
  let main = (await view([{ name: 'r', head: 'refs/heads/main' }])).page.el('main').innerHTML;
  assert.ok(main.includes('<option value="main" selected>main</option>') && !main.includes('>HEAD</option>'), 'HEAD is listed beside its branch');
  assert.ok(main.includes('<span class="pick"><span>branch</span><select id="ref" aria-label="branch">'), 'the menu does not say it chooses a branch');
  assert.ok(main.includes('<option value="v1">tag v1</option>'), 'a tag is not named as one');
  for (const repos of [[{ name: 'r', head: 'refs/heads/gone' }], [{ name: 'r', head: 7 }], { error: BAD }]) {
    main = (await view(repos)).page.el('main').innerHTML;
    assert.ok(main.includes('<option selected value="HEAD">HEAD</option>') && !main.includes('<img'), 'a HEAD that is no ref is not listed as itself');
  }
});

await check('no read left a promise rejected with no handler', async () => {
  await settle();
  assert.deepEqual(rejections.map(e => String(e)), []);
});

console.log(failed ? failed + ' of ' + (passed + failed) + ' checks FAILED' : passed + ' checks passed');
process.exit(failed ? 1 : 0);
