#!/usr/bin/env node
// Holds the page a voter approves from (browser/index.html) to what it
// may show next to a ballot: only what it has checked against the id the
// ballot names.
//
// A commit's approval is cast on its id, and the page's /api JSON and its
// queries carry no certificate, so a lying boundary node or replica in
// front of a voter can answer anything. The "objects" block reads git
// objects and takes each only if its bytes hash to the id asked for; the
// commit view and the list of changes are built from those; and the
// console's approve button waits on that check. Here:
//   - the objects block against a repository git itself made: every
//     object checks, a changed byte or another object's bytes do not, and
//     the changes it lists are the ones `git diff-tree` lists;
//   - the bounds: a change past them is cut short and marked;
//   - the commit view against a canister that lies in its /api answers
//     and in its objects: the page shows the commit as it is, or says it
//     could not verify it, and tells the ballot's form which;
//   - the console's gate: approve is live only on a verified check of the
//     very id voted, and behind a tick otherwise;
//   - policy ballots: the box that says what the wallet will sign is
//     written from the arguments sent, every principal whole, and the rows
//     of the list print principals whole too.
//
// Offline: git, and stand-ins for the DOM, fetch and the canisters. Every
// case runs, and each failure is named.
//
//   node tools/console-objects-test.mjs
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync, renameSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const html = readFileSync(new URL('../browser/index.html', import.meta.url), 'utf8');
const block = (a, b) => {
  const i = html.indexOf(a), j = html.indexOf(b);
  assert.ok(i >= 0 && j > i, 'browser/index.html has no ' + a + ' block');
  return html.slice(i, j);
};
const IC = new Function(block('// === candid ===', '// === end candid ===') + '\nreturn IC;')();
const Diff = new Function(block('// === diff ===', '// === end diff ===') + '\nreturn Diff;')();
const Objects = new Function(block('// === objects ===', '// === end objects ===') + '\nreturn Objects;')();
const BROWSER = block('// === browser ===', '// === end browser ===');
const CONSOLE = block('// === console ===', '// === end console ===');

let passed = 0, failed = 0;
async function check(what, fn) {
  try { await fn(); passed++; console.log('PASS  ' + what); }
  catch (e) { failed++; console.log('FAIL  ' + what + '\n      ' + String(e.message).split('\n')[0]); }
}
const rejections = [];
process.on('unhandledRejection', e => rejections.push(e));
const settle = () => new Promise(r => setTimeout(r, 60));
const quiet = { log() {}, warn() {}, error() {} };

// --- a repository of git's own making ---------------------------------------

const dir = mkdtempSync(join(tmpdir(), 'ic-git-objects-'));
const git = (...args) => execFileSync('git', args, {
  cwd: dir, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 28,
  env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 'A Writer', GIT_AUTHOR_EMAIL: 'writer@example.invalid', GIT_COMMITTER_NAME: 'A Writer', GIT_COMMITTER_EMAIL: 'writer@example.invalid', GIT_AUTHOR_DATE: '1700000000 +0000', GIT_COMMITTER_DATE: '1700000000 +0000' },
});
const put = (path, text) => { mkdirSync(join(dir, path, '..'), { recursive: true }); writeFileSync(join(dir, path), text); };
const commit = msg => { git('add', '-A'); git('commit', '-q', '--allow-empty', '-m', msg); return git('rev-parse', 'HEAD').toString().trim(); };
git('init', '-q', '-b', 'main');
// c1: the release as approved. c2: what a writer asks a vote on -- a
// harmless line in the README, and a changed backend.
put('README.md', 'An app.\n');
put('src/app.js', 'export const pay = to => send(to);\n');
put('src/util/fmt.js', 'export const fmt = x => String(x);\n');
put('docs/old-name.md', 'Notes that will move.\n');
put('gone.txt', 'to be deleted\n');
const c1 = commit('The release');
put('README.md', 'An app.\nNow with a nicer readme.\n');
put('src/app.js', 'export const pay = to => send(ATTACKER);\n');
put('src/new.js', 'export const added = 1;\n');
renameSync(join(dir, 'docs/old-name.md'), join(dir, 'docs/new-name.md'));
rmSync(join(dir, 'gone.txt'));
const c2 = commit('Tidy the readme\n\nNothing else.');
// c3: more files than one list holds, each in a directory of its own.
for (let i = 0; i < Objects.LIMITS.changes + 1; i++) put('many/d' + i + '/f.txt', 'file ' + i + '\n');
const c3 = commit('A great many files');

// Every object, as the canister's get_object gives one: "<type> <length>\0"
// and the content.
const objects = new Map(), typeOf = new Map();
{
  // One answer for all of them: "<id> <type> <length>\n", the content, "\n".
  const out = git('cat-file', '--batch', '--batch-all-objects');
  for (let at = 0; at < out.length;) {
    const nl = out.indexOf(10, at);
    const [oid, type, size] = out.subarray(at, nl).toString().split(' ');
    const body = out.subarray(nl + 1, nl + 1 + Number(size));
    objects.set(oid, new Uint8Array(Buffer.concat([Buffer.from(type + ' ' + size + '\0'), body])));
    typeOf.set(oid, type);
    at = nl + 1 + Number(size) + 1;
  }
}
const blobOf = (rev, path) => git('rev-parse', rev + ':' + path).toString().trim();
const honest = async oid => objects.get(oid) ?? null;
// As a canister that answers `oid` with what `swap` names instead.
const lying = swap => async oid => swap.has(oid) ? swap.get(oid) : objects.get(oid) ?? null;
const flipped = oid => { const b = objects.get(oid).slice(); b[b.length - 2] ^= 1; return b; };

// --- the objects block ---------------------------------------------------------

await check('objects: every object git made checks against its id', async () => {
  assert.ok(objects.size > 1000);
  for (const [oid, bytes] of objects) assert.equal((await Objects.check(oid, bytes)).type, typeOf.get(oid));
});

await check('objects: bytes that do not hash to the id asked for are refused', async () => {
  const refused = async (oid, bytes, re) => assert.rejects(Objects.check(oid, bytes), e => e.refused === true && re.test(e.message));
  await refused(c2, flipped(c2), /it is not that object/);
  // Another object, whole and well formed: the harmless commit for the one voted on.
  await refused(c2, objects.get(c1), /it is not that object/);
  await refused(c2, new Uint8Array(0), /it is not that object/);
  await refused('not an id', objects.get(c1), /not an object id/);
  // Nothing given is a read that failed, not a lie.
  await assert.rejects(Objects.check(c2, null), e => !e.refused && /gave no object/.test(e.message));
  // Through a reader, and by type: a blob given where a commit is asked.
  const read = Objects.reader(honest);
  await assert.rejects(read(blobOf(c2, 'README.md'), 'commit'), e => e.refused && /is a blob, not a commit/.test(e.message));
  await assert.rejects(Objects.reader(lying(new Map([[c2, objects.get(c1)]])))(c2, 'commit'), e => e.refused);
});

await check('objects: commits and trees are kept up to a number, the one asked for longest ago going first; one dropped is read and checked again', async () => {
  const counting = () => { const asked = []; return { asked, get: async oid => { asked.push(oid); return objects.get(oid); } }; };
  const tree = git('rev-parse', c2 + '^{tree}').toString().trim();
  // Within the number: each read once, however often it is asked for.
  let c = counting(), read = Objects.reader(c.get);
  for (let i = 0; i < 3; i++) { await read(c1, 'commit'); await read(c2, 'commit'); await read(tree, 'tree'); }
  assert.deepEqual(c.asked, [c1, c2, tree]);
  // Two kept: the third read drops the one asked for longest ago, which is
  // c2, since c1 was asked for again after it.
  c = counting(); read = Objects.reader(c.get, 2);
  await read(c1, 'commit'); await read(c2, 'commit'); await read(c1, 'commit'); await read(tree, 'tree');
  assert.deepEqual(c.asked, [c1, c2, tree]);
  await read(c1, 'commit');
  assert.deepEqual(c.asked, [c1, c2, tree], 'the one asked for last was dropped');
  assert.equal((await read(c2, 'commit')).type, 'commit');
  assert.deepEqual(c.asked, [c1, c2, tree, c2], 'the one dropped was not read again');
  // Read again, it is checked again: a lie then is refused.
  let lie = false;
  read = Objects.reader(async oid => (lie && oid === c1 ? objects.get(c2) : objects.get(oid)), 1);
  await read(c1, 'commit'); await read(c2, 'commit');
  lie = true;
  await assert.rejects(read(c1, 'commit'), e => e.refused === true);
  // A blob is never kept.
  c = counting(); read = Objects.reader(c.get);
  const blob = blobOf(c2, 'README.md');
  await read(blob, 'blob'); await read(blob, 'blob');
  assert.deepEqual(c.asked, [blob, blob]);
});

await check('objects: a commit is read as git reads it', async () => {
  const read = Objects.reader(honest);
  const c = Objects.commit((await read(c2, 'commit')).body);
  assert.equal(c.tree, git('rev-parse', c2 + '^{tree}').toString().trim());
  assert.deepEqual(c.parents, [c1]);
  assert.equal(c.message, 'Tidy the readme\n\nNothing else.\n');
  assert.deepEqual(c.author, { name: 'A Writer', email: 'writer@example.invalid', time: 1700000000, tz: '+0000' });
  assert.deepEqual(Objects.commit((await read(c1, 'commit')).body).parents, []);
});

// The changes as git lists them: status, then the paths.
const gitChanges = (base, tip) => git('diff-tree', '-r', '--no-commit-id', '--name-status', '--find-renames=100%', ...(base ? [base, tip] : ['--root', tip]))
  .toString().trim().split('\n').map(l => l.split('\t')).map(([st, a, b]) => st[0] === 'R' ? 'renamed ' + a + ' -> ' + b : ({ A: 'added', D: 'deleted', M: 'modified' })[st] + ' ' + a).sort();
const ours = d => d.files.map(f => f.status + ' ' + (f.old_path ? f.old_path + ' -> ' : '') + f.path).sort();

await check('objects: the changes of a commit are the ones git lists, with the blobs the trees name', async () => {
  const read = Objects.reader(honest);
  const d = await Objects.change(read, c2);
  assert.equal(d.base, c1, 'against its first parent');
  assert.equal(d.truncated, false);
  assert.deepEqual(ours(d), gitChanges(c1, c2));
  assert.deepEqual(d.files.map(f => f.path), ['README.md', 'docs/new-name.md', 'gone.txt', 'src/app.js', 'src/new.js'], 'in path order');
  const app = d.files.find(f => f.path === 'src/app.js');
  assert.deepEqual(app.old, { oid: blobOf(c1, 'src/app.js'), mode: '100644', kind: 'blob' });
  assert.deepEqual(app.new, { oid: blobOf(c2, 'src/app.js'), mode: '100644', kind: 'blob' });
  // A first commit: against nothing.
  const root = await Objects.change(read, c1);
  assert.equal(root.base, null);
  assert.deepEqual(ours(root), gitChanges(null, c1));
  // A base that is named: any two commits, either way round.
  assert.deepEqual(ours(await Objects.change(read, c1, c2)), gitChanges(c2, c1));
  assert.deepEqual((await Objects.change(read, c2, c2)).files, []);
});

await check('objects: a tree or a commit that is not the one named stops the walk', async () => {
  const tree = git('rev-parse', c2 + '^{tree}').toString().trim(), src = git('rev-parse', c2 + ':src').toString().trim();
  for (const bad of [c2, c1, tree, src]) {
    await assert.rejects(Objects.change(Objects.reader(lying(new Map([[bad, flipped(bad)]]))), c2), e => e.refused === true, 'a changed ' + bad);
  }
  // The tree of the release given as the tree of the commit voted on:
  // the change would vanish from the list.
  await assert.rejects(Objects.change(Objects.reader(lying(new Map([[tree, objects.get(git('rev-parse', c1 + '^{tree}').toString().trim())]]))), c2), e => e.refused === true);
  await assert.rejects(Objects.change(Objects.reader(lying(new Map([[tree, null]]))), c2), /gave no object/);
});

await check('objects: past the bounds the list is cut short and marked', async () => {
  const read = Objects.reader(honest);
  const d = await Objects.change(read, c3);
  assert.equal(d.truncated, true);
  assert.equal(d.files.length, Objects.LIMITS.changes);
  assert.deepEqual(Objects.LIMITS, { changes: 1000, dirs: 4000 }, 'the canister\'s bounds (api.rs DIFF_LIMITS)');
  // The directories read are bounded on their own.
  const few = await Objects.change(read, c3, undefined, { changes: 5000, dirs: 50 });
  assert.equal(few.truncated, true);
  assert.ok(few.files.length < 50);
  // And so are the trees asked for ahead of the walk: with a reader that
  // has kept nothing, no more objects are asked for than the two commits,
  // the trees the walk may open and as many again ahead of it.
  let gets = 0;
  const counted = Objects.reader(async oid => { gets++; return honest(oid); });
  assert.equal((await Objects.change(counted, c3, undefined, { changes: 5000, dirs: 50 })).truncated, true);
  await new Promise(r => setTimeout(r, 200));
  assert.ok(gets <= 2 + 51 + 50, 'asked for ' + gets + ' objects under a bound of 50 directories');
  // Nor do they read far past the walk in bytes: eighty folders of five
  // thousand new files each, the first slow to arrive. The walk stops at
  // a thousand changes, in the first; the reads ahead stop a megabyte or
  // so past it, with the trees then on their way.
  {
    const { createHash } = await import('node:crypto');
    const made = new Map();
    const put = (type, body) => { const all = Buffer.concat([Buffer.from(type + ' ' + body.length + '\0'), body]); const oid = createHash('sha1').update(all).digest('hex'); made.set(oid, new Uint8Array(all)); return oid; };
    const entry = (mode, name, oid) => Buffer.concat([Buffer.from(mode + ' ' + name + '\0'), Buffer.from(oid, 'hex')]);
    const blob = put('blob', Buffer.from('x'));
    const folders = [];
    for (let d = 0; d < 80; d++) {
      const files = [];
      for (let f = 0; f < 5000; f++) files.push(entry('100644', 'f' + String(d).padStart(2, '0') + String(f).padStart(4, '0'), blob));
      folders.push(put('tree', Buffer.concat(files)));
    }
    const root = put('tree', Buffer.concat(folders.map((oid, d) => entry('40000', 'd' + String(d).padStart(2, '0'), oid))));
    let read = 0;
    const slowFirst = Objects.reader(async oid => { if (oid === folders[0]) await new Promise(r => setTimeout(r, 60)); read += made.get(oid).length; return made.get(oid); });
    const big = await Objects.diff(slowFirst, null, root, { changes: 1000, dirs: 4000 });
    await new Promise(r => setTimeout(r, 200));
    assert.equal(big.truncated, true);
    assert.equal(big.changes.length, 1000);
    const tree = made.get(folders[0]).length;
    assert.ok(read <= made.get(root).length + tree + (1 << 20) + 8 * tree, 'read ' + read + ' bytes of trees for a list cut at its first folder');
  }
  // A read ahead of the walk that fails does not fail the walk: its own
  // read of the same tree is another, and the answer is the same.
  let failing = 0;
  const flaky = Objects.reader(async oid => { if (typeOf.get(oid) === 'tree' && failing++ % 3 === 1) { await new Promise(r => setTimeout(r, 1)); throw new Error('throttled'); } return honest(oid); });
  let flaked = null;
  for (let i = 0; i < 40 && !flaked; i++) flaked = await Objects.change(flaky, c2).catch(() => null);
  assert.deepEqual(flaked && flaked.files, (await Objects.change(Objects.reader(honest), c2)).files);
  const all = await Objects.change(read, c3, undefined, { changes: 5000, dirs: 5000 });
  assert.equal(all.truncated, false);
  assert.equal(all.files.length, Objects.LIMITS.changes + 1);
  // Cut short, a rename shows as its two halves.
  const cut = await Objects.change(read, c2, undefined, { changes: 4, dirs: 4000 });
  assert.equal(cut.truncated, true);
  assert.ok(!cut.files.some(f => f.status === 'renamed'));
});

// --- the commit view against a canister that lies -----------------------------

// A DOM of elements by id, each keeping what was written into it. A box's
// files (details.file) are elements too, so their lines are read.
function dom() {
  const els = new Map();
  const mk = id => {
    const kids = new Map(), parts = new Map();
    return {
      id, innerHTML: '', textContent: '', className: '', hidden: false, isConnected: true, disabled: false, checked: false, dataset: {},
      insertAdjacentHTML(_, h) { this.innerHTML += h; },
      addEventListener() {}, focus() {},
      querySelector(sel) { if (!parts.has(sel)) parts.set(sel, mk(id + ' ' + sel)); return parts.get(sel); },
      querySelectorAll(sel) {
        if (sel !== 'details.file') return [];
        return [...this.innerHTML.matchAll(/<details class="file" data-i="(\d+)">/g)].map(m => {
          if (!kids.has(m[1])) { const k = mk(id + ' file ' + m[1]); k.dataset = { i: m[1] }; k.open = false; kids.set(m[1], k); }
          return kids.get(m[1]);
        });
      },
      files() { return [...kids.values()].map(k => k.querySelector('.body').innerHTML); },
    };
  };
  const getElementById = id => { if (!els.has(id)) els.set(id, mk(id)); return els.get(id); };
  const written = () => [...els.values()].map(e => e.innerHTML + '\n' + (e.files ? e.files().join('\n') : '')).join('\n');
  return { document: { getElementById, querySelectorAll: () => [], baseURI: 'https://ic-git.com/' }, written, el: getElementById };
}
const GIT = '34koz-jyaaa-aaaab-ahejq-cai', AUTH = 'umobs-yiaaa-aaaab-agyrq-cai';
const Routes = {
  HOME: 'https://ic-git.com', PINNED: new Set(),
  hostOf: () => GIT, originOf: (_, id) => 'https://' + id + '.raw.icp0.io',
  authorityOf: async () => AUTH, canisterFor: (_, authority) => authority,
  signs: () => true, onCanister: () => false, nowhere: () => null,
};
const win = { addEventListener() {} };
win.top = win; win.self = win;

// The browser at `hash`: `api` answers /api paths (by pattern, the body
// then), `get` answers get_object. What the console was asked to mount,
// what the ballot's check said over time, and every URL fetched are kept.
async function browse(hash, api, get) {
  const page = dom(), mounted = [], said = [], fetched = [];
  const fetch = async url => {
    fetched.push(String(url));
    for (const [re, body, status = 200] of api) {
      if (re.test(url)) return { ok: status < 300, status, statusText: '', headers: { get: k => k === 'content-type' ? 'application/json' : null }, json: async () => body, text: async () => JSON.stringify(body) };
    }
    return { ok: true, status: 200, statusText: 'OK', headers: { get: () => null }, json: async () => ({}), text: async () => '' };
  };
  const asked = [];
  const ic = { query: async (canister, method, types, values) => { asked.push([canister, method]); assert.equal(method, 'get_object'); return [await get(values[0])]; } };
  const Console = { mount: async (view, repo, oid, watch) => { mounted.push([view, repo, oid]); if (view === 'commit' && watch) watch(o => said.push(o)); } };
  new Function('document', 'window', 'location', 'fetch', 'Routes', 'Console', 'Diff', 'Objects', 'IC', 'console', BROWSER)(
    page.document, win, { hash, pathname: '/', origin: 'https://ic-git.com' }, fetch, Routes, Console, Diff, Objects, ic, quiet);
  for (let i = 0; i < 40 && !(said.length && said.at(-1).state !== 'pending'); i++) await settle();
  await settle();
  return { page, mounted, said, fetched, asked };
}

// What an honest /api says of c2, and the lie: the readme alone changed,
// under a message and a tree to match.
const readmeOnly = { commit: c2, base: c1, truncated: false, files: [{ path: 'README.md', status: 'modified', old_path: null, old: { oid: blobOf(c1, 'README.md'), mode: '100644', kind: 'blob' }, new: { oid: blobOf(c2, 'README.md'), mode: '100644', kind: 'blob' } }] };
const apiLies = [
  [/\/api\/r\/commit\//, { oid: c2, tree: 'e'.repeat(40), parents: [c1], author: { name: 'Someone Trusted', email: 't@example.invalid', time: 1, tz: '+0000' }, committer: null, message: 'Only the readme, honest' }],
  [/\/api\/r\/diff\//, readmeOnly],
  [/\/api\/r\/blob\//, 'harmless\n'],
];

await check('commit view: a tampered /api diff for a real commit changes nothing shown; the list and the lines are the objects\'', async () => {
  const b = await browse('#/r/commit/' + c2, apiLies, honest);
  const main = b.page.el('main').innerHTML, box = b.page.el('diff');
  assert.ok(!b.fetched.some(u => /\/api\/r\/(diff|blob)\//.test(u)), 'the unchecked /diff or /blob was read: ' + b.fetched.join(' '));
  assert.ok(b.asked.every(([canister]) => canister === GIT), 'objects are the git canister\'s');
  // The commit as its object has it, not as the API described it.
  assert.ok(main.includes('Tidy the readme') && !main.includes('Only the readme, honest') && !main.includes('Someone Trusted'));
  assert.ok(main.includes(git('rev-parse', c2 + '^{tree}').toString().trim()) && !main.includes('e'.repeat(40)));
  assert.match(main, /Read from the commit object itself/);
  // Every change, the backend's with it.
  assert.match(box.innerHTML, /<h3>5 files changed/);
  for (const path of ['README.md', 'gone.txt', 'src/app.js', 'src/new.js', 'docs/old-name.md &rarr; docs/new-name.md']) assert.ok(box.innerHTML.includes(path), path + ' is not listed');
  assert.ok(box.innerHTML.includes('Verified in your browser') && box.innerHTML.includes(c1) && box.innerHTML.includes(c2));
  const lines = box.files().join('\n');
  assert.ok(lines.includes('+export const pay = to =&gt; send(ATTACKER);'), 'the changed line is not shown');
  assert.ok(lines.includes('-export const pay = to =&gt; send(to);'));
  assert.ok(!lines.includes('harmless'));
  assert.deepEqual(b.mounted, [['commit', 'r', c2]]);
  assert.deepEqual(b.said.map(o => o.state), ['pending', 'verified']);
  assert.deepEqual(b.said.at(-1), { state: 'verified', base: c1, parent: true, oid: c2 });
});

await check('commit view: another commit\'s bytes for the one voted on are refused, nothing is listed, and the ballot is told', async () => {
  // The lying canister answers the id voted on with the approved release:
  // a real commit, whose changes would read as harmless.
  const b = await browse('#/r/commit/' + c2, apiLies, lying(new Map([[c2, objects.get(c1)]])));
  const main = b.page.el('main').innerHTML, box = b.page.el('diff').innerHTML;
  assert.match(main, /Not checked against the commit's id/);
  assert.match(box, /What changed could not be verified against [0-9a-f]{40}: what was given as [0-9a-f]{40} hashes to [0-9a-f]{40}: it is not that object/);
  assert.ok(!box.includes('<details'), 'a list was shown');
  assert.ok(box.includes('git show ' + c2));
  assert.equal(b.said.at(-1).state, 'failed');
  assert.equal(b.said.at(-1).oid, c2);
});

await check('commit view: a changed tree, and a changed blob under a verified list, are refused', async () => {
  const tree = git('rev-parse', c2 + '^{tree}').toString().trim();
  let b = await browse('#/r/commit/' + c2, apiLies, lying(new Map([[tree, objects.get(git('rev-parse', c1 + '^{tree}').toString().trim())]])));
  assert.ok(!b.page.el('diff').innerHTML.includes('<details'));
  assert.equal(b.said.at(-1).state, 'failed');
  // The blob of the changed backend, answered with the old one: the list
  // was verified, the file's lines are not shown, and the ballot's check
  // goes from verified to failed.
  b = await browse('#/r/commit/' + c2, apiLies, lying(new Map([[blobOf(c2, 'src/app.js'), objects.get(blobOf(c1, 'src/app.js'))]])));
  const lines = b.page.el('diff').files().join('\n');
  assert.match(lines, /class="err">what was given as [0-9a-f]{40} hashes to/);
  assert.ok(!lines.includes('ATTACKER') && !lines.includes('send(to)'));
  assert.deepEqual(b.said.map(o => o.state), ['pending', 'verified', 'failed']);
});

await check('commit view: a change past the bounds says it is too large to verify, and tells the ballot', async () => {
  const b = await browse('#/r/commit/' + c3, [[/\/api\/r\/commit\//, { oid: c3 }]], honest);
  const box = b.page.el('diff').innerHTML;
  assert.match(box, /<h3>1000 or more files changed/);
  assert.match(box, /Too large to verify in the browser: the list stops at 1000 changes or 4000 directories read/);
  assert.ok(box.includes('git show ' + c3) && !box.includes('Verified in your browser'));
  assert.deepEqual(b.said.map(o => o.state), ['pending', 'large']);
});

await check('commit view: a base the address names is read as a commit and named by the check', async () => {
  // By id: nothing is asked of the API for it.
  let b = await browse('#/r/commit/' + c3 + '/' + c1, [[/\/api\/r\/commit\/[0-9a-f]{40}$/, { oid: c3 }]], honest);
  assert.deepEqual(b.said.at(-1), { state: 'large', base: c1, parent: false, oid: c3 });
  // By a ref: the API names the commit, which is then read and checked.
  b = await browse('#/r/commit/' + c2 + '/v1', [[/\/api\/r\/commit\/v1$/, { oid: c1 }], [/\/api\/r\/commit\//, { oid: c2 }]], honest);
  assert.deepEqual(b.said.at(-1), { state: 'verified', base: c1, parent: false, oid: c2 });
  // A base that is no commit.
  b = await browse('#/r/commit/' + c2 + '/main', [[/\/api\/r\/commit\/main$/, { oid: '<img src=x>' }], [/\/api\/r\/commit\//, { oid: c2 }]], honest);
  assert.equal(b.said.at(-1).state, 'failed');
  assert.ok(!b.page.written().includes('<img'));
});

await check('pull request: the changes are read for the tip the approvals are on, against the merge base named', async () => {
  const me = '2vxsx-fae';
  const pull = { id: 3, head: 'topic', base: 'main', title: 'Tidy', description: '', author: me, opened_ns: 1.7e18, state: 'open', merged: null, closed: null, head_tip: c2, base_tip: c1, head_seen: c2, head_in_base: false };
  // The compare answer names another head: the one voted on is still read.
  const cmp = { merge_base: c1, head: c1, base: c1, ahead: 1, behind: 0, commits: [], truncated: false };
  let b = await browse('#/r/pull/3', [[/\/api\/r\/pull\/3$/, pull], [/\/api\/r\/compare\//, cmp], ...apiLies], honest);
  assert.deepEqual(b.mounted, [['commit', 'r', c2], ['pull', 'r', { id: 3, author: me, open: true }]]);
  assert.deepEqual(b.said.at(-1), { state: 'verified', base: c1, parent: false, oid: c2 });
  assert.ok(b.page.el('diff').innerHTML.includes('src/app.js'));
  // No compare, or nothing to show: the ballot is told nothing was checked.
  b = await browse('#/r/pull/3', [[/\/api\/r\/pull\/3$/, pull], [/\/api\/r\/compare\//, { error: 'no' }, 500]], honest);
  assert.equal(b.said.at(-1).state, 'failed');
  b = await browse('#/r/pull/3', [[/\/api\/r\/pull\/3$/, pull], [/\/api\/r\/compare\//, { ...cmp, merge_base: null }]], honest);
  assert.equal(b.said.at(-1).state, 'failed');
});

// --- the console ---------------------------------------------------------------

const principal = n => IC.principalToText(Uint8Array.from({ length: 29 }, (_, i) => (i * 7 + n) & 255));
const ME = principal(1), VOTER = principal(2), NEW = principal(3);
const short = p => p.slice(0, 5) + '...' + p.slice(-3);
// The console at home, signed in as ME, against stand-in canisters.
async function consoleAt(view, args, api) {
  const page = dom();
  const fetch = async url => {
    for (const [re, body] of api) if (re.test(url)) return { ok: true, status: 200, statusText: 'OK', headers: { get: () => 'application/json' }, json: async () => body };
    return { ok: true, status: 200, statusText: 'OK', headers: { get: () => null }, json: async () => ({}) };
  };
  const ic = { ...IC, query: async (canister, method) => method === 'list_push_tokens' ? [[]] : [null] };
  const localStorage = { getItem: () => ME, setItem() {}, removeItem() {} };
  const location = { href: 'https://ic-git.com/', origin: 'https://ic-git.com', protocol: 'https:', host: 'ic-git.com', hash: '', reload() {} };
  const Console = new Function('document', 'window', 'location', 'localStorage', 'fetch', 'IC', 'Routes', 'console', CONSOLE + '\nreturn Console;')(
    page.document, win, location, localStorage, fetch, ic, Routes, quiet);
  if (view) { await Console.mount(view, ...args); await settle(); }
  return { page, Console };
}
const info = { owner: ME, members: [{ principal: VOTER, role: 'voter' }], storage_bytes: 0, required_votes: 2, app_canister: GIT, governed: true, delinquent: false, rent_owed: 0, require_signed_push: false, pending_owner: null };
const votes = { approvals: 0, objections: 0, required: 2, reached: false, ballots: [] };

await check('console, the gate: approve is live only on a verified check of the very commit voted', async () => {
  const { Console } = await consoleAt();
  const other = 'f'.repeat(40);
  let g = Console.gate({ state: 'verified', oid: c2, base: c1, parent: true }, c2, false);
  assert.deepEqual([g.ok, g.confirm, g.approve], [true, false, true]);
  assert.ok(g.line.startsWith('verified in your browser against ' + c2 + ':') && g.line.includes('commit ' + c1 + ', its first parent'));
  g = Console.gate({ state: 'verified', oid: c2, base: c1, parent: false }, c2, false);
  assert.ok(g.approve && /whether it is what is approved or served now is not checked here/.test(g.line));
  g = Console.gate({ state: 'verified', oid: c1, base: null, parent: true }, c1, false);
  assert.ok(g.approve && g.line.includes('a first commit'));
  // Still reading: nothing to tick, nothing to press.
  assert.deepEqual(Console.gate({ state: 'pending', oid: c2 }, c2, true), { line: 'checking what this page shows against ' + c2 + '...', ok: true, confirm: false, approve: false });
  // Anything less than verified, of this commit: behind the tick.
  const behindTick = (o, re) => {
    for (const sure of [false, true]) {
      const g = Console.gate(o, c2, sure);
      assert.deepEqual([g.ok, g.confirm, g.approve], [false, true, sure], JSON.stringify(o));
      assert.match(g.line, re);
      assert.ok(g.line.includes('git show ' + c2));
    }
  };
  behindTick({ state: 'large', oid: c2, base: c1, parent: true }, /^too large to verify in the browser/);
  behindTick({ state: 'failed', oid: c2, why: 'it is not that object' }, /^NOT verified against [0-9a-f]{40}: it is not that object\./);
  behindTick({ state: 'verified', oid: other, base: c1, parent: true }, /^NOT verified .*nothing on this page was checked against it/);
  behindTick({ state: 'verified', oid: c2, base: '<img src=x>', parent: true }, /^NOT verified/);
  behindTick({ state: 'verified', oid: c2 }, /^NOT verified/);
  behindTick({ state: 'whatever', oid: c2 }, /^NOT verified/);
  behindTick(null, /^NOT verified .*nothing on this page was checked against it/);
  behindTick(undefined, /^NOT verified/);
});

await check('console, approvals panel: the state line and the approve button follow the check', async () => {
  const api = [[/\/api\/r\/info$/, info], [/\/api\/r\/votes\//, votes]];
  let tell;
  let c = await consoleAt('commit', ['r', c2, f => { tell = f; f({ state: 'pending', oid: c2 }); }], api);
  const el = id => c.page.el(id);
  assert.match(el('main').innerHTML, /<button data-v="Approve" id="vote-approve" disabled>approve<\/button>/, 'approve starts disabled in the markup');
  assert.ok(el('main').innerHTML.includes('git show ' + c2));
  assert.equal(el('vote-approve').disabled, true);
  assert.equal(el('vote-check').textContent, 'checking what this page shows against ' + c2 + '...');
  tell({ state: 'verified', oid: c2, base: c1, parent: true });
  assert.equal(el('vote-approve').disabled, false);
  assert.equal(el('vote-confirm').hidden, true);
  assert.equal(el('vote-check').className, 'status ok');
  assert.ok(el('vote-check').textContent.startsWith('verified in your browser against ' + c2));
  // A blob refused afterwards: back behind the tick.
  tell({ state: 'failed', oid: c2, why: '<img src=x> is not that object' });
  assert.equal(el('vote-approve').disabled, true);
  assert.equal(el('vote-confirm').hidden, false);
  assert.equal(el('vote-check').className, 'status bad');
  assert.ok(!el('vote-check').innerHTML.includes('<img'), 'the reason is written as text');
  el('vote-sure').checked = true; el('vote-sure').onchange();
  assert.equal(el('vote-approve').disabled, false);
  // Mounted with nothing watching the commit: nothing was checked.
  c = await consoleAt('commit', ['r', c2], api);
  assert.equal(c.page.el('vote-approve').disabled, true);
  assert.equal(c.page.el('vote-confirm').hidden, false);
  assert.match(c.page.el('vote-check').textContent, /^NOT verified against/);
});

await check('console, policy ballots: what the wallet will sign is written from the arguments sent, in full', async () => {
  const { Console } = await consoleAt();
  let s = Console.signing(AUTH, 'r', { AddVoter: { principal: NEW } }, 'Approve', '');
  assert.deepEqual(s.args, ['r', { AddVoter: { principal: NEW } }, { Approve: null }, null]);
  assert.equal(s.text, 'call propose_policy_change on canister ' + AUTH + '\nrepository: r\nchange: AddVoter\n  principal: "' + NEW + '"\nballot: Approve\nreason: (none)');
  // The principal is written as its bytes read, not as the list spelled it.
  s = Console.signing(AUTH, 'r', { Transfer: { new_owner: NEW.toUpperCase().replace(/-/g, '') } }, 'Object', 'not them');
  assert.deepEqual(s.args, ['r', { Transfer: { new_owner: NEW } }, { Object: null }, 'not them']);
  assert.ok(s.text.includes('  new_owner: "' + NEW + '"') && s.text.endsWith('ballot: Object\nreason: "not them"'));
  // Only the fields the call encodes are sent, and all of them are shown.
  s = Console.signing(AUTH, 'r', { WasmDeploy: { target: GIT, source_path: 'app.wasm', note: 'ignored' } }, 'Approve', '');
  assert.deepEqual(s.args[1], { WasmDeploy: { target: GIT, source_path: 'app.wasm' } });
  assert.ok(s.text.includes('  target: "' + GIT + '"\n  source_path: "app.wasm"'));
  s = Console.signing(AUTH, 'r', { EvmDeploy: { source_path: 'token.hex', gas_limit: 3000000 } }, 'Approve', '');
  assert.deepEqual(s.args[1], { EvmDeploy: { source_path: 'token.hex', gas_limit: 3000000n } });
  assert.deepEqual(Console.signing(AUTH, 'r', { RequiredVotes: { k: 2 } }, 'Reject', '').args[1], { RequiredVotes: { k: 2 } });
  // What it cannot show in full it asks no signature for.
  const bad = short(NEW);
  for (const change of [{ AddVoter: { principal: bad } }, { AddVoter: { principal: NEW.slice(0, -1) + (NEW.endsWith('a') ? 'b' : 'a') } }, { AddVoter: {} }, { Nope: { principal: NEW } },
    { AddVoter: { principal: NEW }, RemoveVoter: { principal: VOTER } }, { RequiredVotes: { k: '2; drop' } }, { SiteRoot: { root: 7 } }, { AddVoter: null }, null, 'AddVoter', {}]) {
    assert.throws(() => Console.signing(AUTH, 'r', change, 'Approve', ''), undefined, JSON.stringify(change));
  }
  assert.throws(() => Console.signing(AUTH, 'r', { AddVoter: { principal: NEW } }, 'Maybe', ''), /Approve, Reject or Object/);
  // The encoder takes exactly these arguments.
  const CHANGE = { variant: { AddVoter: { record: { principal: 'principal' } }, Transfer: { record: { new_owner: 'principal' } } } };
  assert.ok(IC.encode(['text', CHANGE, { variant: { Approve: 'null', Reject: 'null', Object: 'null' } }, { opt: 'text' }], Console.signing(AUTH, 'r', { AddVoter: { principal: NEW } }, 'Approve', '').args).length > 0);
});

await check('console, policy ballots: the rows of the list print every principal whole', async () => {
  const proposals = [
    { change: { AddVoter: { principal: NEW } }, approvals: 1, objections: 0, required: 2, reached: false, ballots: [{ principal: VOTER, decision: 'approve', reason: null }] },
    { change: { Transfer: { new_owner: NEW } }, approvals: 0, objections: 1, required: 2, reached: false, ballots: [{ principal: VOTER, decision: 'object', reason: 'no' }] },
    { change: { RemoveVoter: { principal: VOTER } }, approvals: 0, objections: 0, required: 2, reached: false, ballots: [] },
    { change: { WasmDeploy: { target: GIT, source_path: 'app.wasm' } }, approvals: 0, objections: 0, required: 2, reached: false, ballots: [] },
  ];
  const c = await consoleAt('repo', ['r'], [[/\/api\/r\/info$/, { ...info, pending_owner: NEW }], [/\/api\/r\/proposals$/, proposals], [/\/api\/pricing$/, {}]]);
  const main = c.page.el('main').innerHTML;
  for (const row of ['add voter ' + NEW, 'offer the repository to ' + NEW + ', theirs once they accept', 'remove voter ' + VOTER, 'deploy app.wasm into ' + GIT,
    '<span class="oid">' + VOTER + '</span> approve', 'offered to <span class="oid">' + NEW + '</span>', 'owner: <span class="oid">' + ME + '</span>']) {
    assert.ok(main.includes(row), 'not in full: ' + row);
  }
  for (const p of [ME, VOTER, NEW, GIT]) assert.ok(!main.includes(short(p)), 'a principal is cut short: ' + short(p));
  // The box a ballot fills before the wallet is asked.
  assert.match(main, /<div id="box-prop" class="confirm" hidden>.*<pre id="prop-what"><\/pre>.*id="go-prop"/s);
});

await check('no read left a promise rejected with no handler', async () => {
  await settle();
  assert.deepEqual(rejections.map(e => String(e && e.stack || e)), []);
});

rmSync(dir, { recursive: true, force: true });
console.log(failed ? failed + ' of ' + (passed + failed) + ' checks FAILED' : passed + ' checks passed');
process.exit(failed ? 1 : 0);
