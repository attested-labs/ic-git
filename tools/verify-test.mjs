#!/usr/bin/env node
// Offline: tools/verify.mjs against a canister and a chain it does not
// reach, and a git server that is a repo this test builds. Its fetch is
// answered in-process (a preload module); `git` is a stand-in first on
// PATH that logs every call -- its arguments, and whether prompts are off
// -- and runs the real git with them, a clone being of the case's repo.
// What a case controls is what the network controls: the served bytes and
// headers, the RPC's answer, and the repository the server hands over.
//
//   node tools/verify-test.mjs        (needs git with SHA-256 support, 2.29+)
//
// Cases:
//   - honest: VERIFIED; git is given the record's commit, with no
//     credential helper and no prompt;
//   - the path "/": the site's root, read at /site/<repo>/, not at
//     /site/<repo>//, which the canister answers with a miss: VERIFIED;
//   - the served X-Ic-Git-Commit an option (`--output=<file>`, which makes
//     `git show` write a file): check A fails, git is never given it, and
//     no file is written;
//   - the RPC's answer not three words of hex, or words a bytes20 and a
//     uint64 do not fill: no record, and git is never run;
//   - the RPC endpoint on another chain than the registry's, or answering
//     eth_chainId with no chain id: no record is read, and git is never run;
//   - the served path a revision range (`<path>..<rev>`) or a pathspec
//     (`*`), which `git show <commit>:<path>` reads as another object: the
//     record names that object's output, and check D still fails;
//   - a SHA-256 repository with a tag named as the record's commit: there
//     40 hex digits name the tag, and check D fails;
//   - the served path a name that is no page's (`page.txt`), its bytes a
//     page with an unpinned script, the same bytes in the commit there:
//     check D passes and check E fails, since the page is read as HTML
//     whatever the server names it;
//   - control characters and direction overrides in what is printed (the
//     served headers, git's errors, an RPC error): escaped.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const VERIFY = fileURLToPath(new URL('./verify.mjs', import.meta.url));
const PAGE = '<!doctype html><html><head><meta charset="utf-8"><title>x</title></head><body><p>hello</p></body></html>';
const EVIL = '<!doctype html><html><head><meta charset="utf-8"><title>x</title></head><body><p>EVIL</p></body></html>';
const sha256 = b => createHash('sha256').update(b).digest('hex');
// What a terminal acts on: C0 but newline, C1, and the direction marks
// and overrides.
const RAW = /[\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

const REAL_GIT = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim();
assert.ok(REAL_GIT, 'git is needed');
const dir = mkdtempSync(join(tmpdir(), 'verify-test-'));
const git = (cwd, ...a) => execFileSync(REAL_GIT, ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'init.defaultBranch=main', '-C', cwd, ...a], { encoding: 'latin1' });

// The server's repositories. sha1: the honest page at browser/index.html,
// commit C; and an orphan commit, tagged, whose message is a page. sha256:
// an EVIL page, and a tag named as a SHA-1 commit would be.
const sha1 = join(dir, 'sha1'), sha256repo = join(dir, 'sha256');
git(dir, 'init', '-q', sha1);
mkdirSync(join(sha1, 'browser'));
writeFileSync(join(sha1, 'browser', 'index.html'), PAGE);
git(sha1, 'add', '.');
git(sha1, 'commit', '-qm', 'site');
const C = git(sha1, 'rev-parse', 'HEAD').trim();
git(sha1, 'checkout', '-q', '--orphan', 'other');
git(sha1, 'rm', '-rq', '--cached', '.');
git(sha1, 'commit', '-q', '--allow-empty', '-m', '<!doctype html><script>document.title="owned"</script>');
const E = git(sha1, 'rev-parse', 'HEAD').trim();
git(sha1, 'tag', 'e', E);
git(sha1, 'checkout', '-qf', 'main');
git(dir, 'init', '-q', '--object-format=sha256', sha256repo);
writeFileSync(join(sha256repo, 'index.html'), EVIL);
git(sha256repo, 'add', '.');
git(sha256repo, 'commit', '-qm', 'evil');
git(sha256repo, 'tag', C);
// A page with an unpinned script, committed under a name that is no
// page's.
const named = join(dir, 'named');
const UNPINNED = '<!doctype html><title>t</title><script src="https://elsewhere.example/x.js"></script>';
git(dir, 'init', '-q', named);
writeFileSync(join(named, 'page.txt'), UNPINNED);
git(named, 'add', '.');
git(named, 'commit', '-qm', 'named');
const N = git(named, 'rev-parse', 'HEAD').trim();

// The preload: fetch answered from the case in VERIFY_CASE. eth_chainId
// gets the case's chain, Sepolia's unless it gives one. An eth_call for
// the "#site" key (its ABI data holds "#site" as hex) gets the case's
// record, or its RPC error; any other key no record. A URL with an empty
// path component is a miss, as the canister answers it (site.rs, served:
// one URL, one answer).
writeFileSync(join(dir, 'net.mjs'), `
const c = JSON.parse(process.env.VERIFY_CASE);
globalThis.fetch = async (url, init) => {
  if (init && init.method === 'POST') {
    const { method, params } = JSON.parse(init.body);
    if (method === 'eth_chainId') return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: 'chain' in c ? c.chain : '0xaa36a7' }));
    const site = params[0].data.includes(Buffer.from('#site').toString('hex'));
    const answer = !site ? { result: '0x' + '0'.repeat(192) } : c.rpcError ? { error: c.rpcError } : { result: c.record };
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, ...answer }));
  }
  if (new URL(url).pathname.includes('//')) return new Response('not in the bundle', { status: 404 });
  return new Response(Buffer.from(c.body, 'latin1'), { status: 200, headers: c.headers });
};
`);
// The stand-in git: logs the call, then runs the real git with it -- a
// clone of the case's repository (GIT_FROM) in place of the URL, the
// argument before the target directory. With GIT_SAY, every call but a
// clone prints that to stderr and fails, as git does with an error naming
// the served path.
const bin = join(dir, 'bin');
mkdirSync(bin);
writeFileSync(join(bin, 'git'), `#!${process.execPath}
const { spawnSync } = require('child_process');
const fs = require('fs');
const args = process.argv.slice(2);
fs.appendFileSync(process.env.GIT_LOG, JSON.stringify({ args, prompt: process.env.GIT_TERMINAL_PROMPT }) + '\\n');
const real = [...args];
if (args.includes('clone')) real[real.length - 2] = process.env.GIT_FROM;
else if (process.env.GIT_SAY && !args.includes('--version')) { process.stderr.write(process.env.GIT_SAY + '\\n'); process.exit(128); }
const r = spawnSync(process.env.REAL_GIT, real, { stdio: 'inherit' });
process.exit(r.status === null ? 1 : r.status);
`);
chmodSync(join(bin, 'git'), 0o755);

let n = 0;
// Runs verify.mjs on one case: { record, body, headers, from, say,
// rpcError, chain }, for the site's path (index.html unless given), with
// any further arguments. Returns { status, out, calls }: its exit status,
// what it printed, and each call git got.
function run(c, path = 'index.html', more = []) {
  const log = join(dir, `git-${++n}.log`);
  writeFileSync(log, '');
  const r = spawnSync(process.execPath, ['--import', pathToFileURL(join(dir, 'net.mjs')).href, VERIFY, 'ic-git', path, ...more], {
    env: { ...process.env, PATH: bin + ':' + process.env.PATH, REAL_GIT, VERIFY_CASE: JSON.stringify(c), GIT_LOG: log, GIT_FROM: c.from || sha1, GIT_SAY: c.say || '' },
    encoding: 'utf8',
  });
  const calls = readFileSync(log, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
  return { status: r.status, out: r.stdout + r.stderr, calls };
}
const word = hex => hex.padEnd(64, '0');
const record = (commit, hash, at = 1764000000) => '0x' + word(commit) + hash + at.toString(16).padStart(64, '0');
const served = (body, commit, path) => ({ record: record(commit, sha256(Buffer.from(body, 'latin1'))), body, headers: { 'x-ic-git-commit': commit, 'x-ic-git-path': path } });
const honest = served(PAGE, C, 'browser/index.html');
const line = (out, id) => out.split('\n').find(l => l.includes(' ' + id + ': ')) || '(no line for ' + id + ')';
let failed = 0;
const check = (name, f) => {
  try { f(); console.log('PASS  ' + name); }
  catch (e) { failed++; console.log('FAIL  ' + name + '\n        ' + e.message.split('\n')[0].slice(0, 400)); }
};

try {
  check('honest: VERIFIED; git given the record\'s commit, no credential helper, no prompt', () => {
    const r = run(honest);
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /\nVERIFIED\n/, r.out);
    const used = r.calls.filter(c => !c.args.includes('--version'));
    assert.ok(used.length > 0, 'git never ran');
    for (const c of used) {
      assert.ok(c.args.join(' ').startsWith('-c credential.helper= -c core.askPass='), 'a call with a credential helper: ' + JSON.stringify(c.args));
      assert.equal(c.prompt, '0', 'a call that may prompt: ' + JSON.stringify(c));
    }
    assert.ok(used.some(c => c.args.some(a => a.startsWith(C))), 'git never given ' + C);
  });

  check('the path "/": the site\'s root, read at /site/<repo>/ (a site whose root is one file has no other URL)', () => {
    const r = run(honest, '/');
    assert.equal(r.status, 0, r.out);
    assert.match(r.out, /\nVERIFIED\n/, r.out);
  });
  check('a served commit that is an option: check A fails, git is never given it, no file written', () => {
    const target = join(dir, 'planted.pth');
    const evil = '--output=' + target;
    const r = run({ ...honest, headers: { ...honest.headers, 'x-ic-git-commit': evil } });
    assert.equal(r.status, 1, r.out);
    assert.match(line(r.out, 'A'), /^FAIL/, line(r.out, 'A'));
    assert.ok(!r.calls.flatMap(c => c.args).some(a => a.includes(evil)), 'git was given the header: ' + JSON.stringify(r.calls));
    assert.ok(!existsSync(target + ':browser/index.html') && !existsSync(target), 'git wrote ' + target);
  });
  check('an RPC answer that is not three words of hex: no record, git never run', () => {
    const r = run({ ...honest, record: ('0x--output=' + join(dir, 'from-rpc.pth')).padEnd(194, ' ') });
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /which is no record/, r.out);
    assert.equal(r.calls.length, 0, 'git ran: ' + JSON.stringify(r.calls));
  });
  check('an RPC answer whose words a bytes20 and a uint64 do not fill: no record, git never run', () => {
    for (const rec of ['0x' + C + 'f'.repeat(24) + honest.record.slice(66), honest.record.slice(0, 130) + 'f'.repeat(64)]) {
      const r = run({ ...honest, record: rec });
      assert.equal(r.status, 1, r.out);
      assert.match(r.out, /no record/, r.out);
      assert.equal(r.calls.length, 0, 'git ran: ' + JSON.stringify(r.calls));
    }
  });
  check('an RPC endpoint on another chain, or one that names none: no record is read through it, git never run', () => {
    for (const [chain, want] of [['0x1', /is on chain 1, not on chain 11155111/], ['0xaa36a8', /is on chain 11155112, not/],
      ['11155111', /which is no chain id/], [11155111, /which is no chain id/], ['0xaa36a7 ', /which is no chain id/], [null, /which is no chain id/], ['0x\x1b[2J', /which is no chain id/]]) {
      const r = run({ ...honest, chain });
      assert.equal(r.status, 1, r.out);
      assert.match(r.out, want, r.out);
      assert.doesNotMatch(r.out, /VERIFIED|PASS|registry: commit/, r.out);
      assert.ok(!RAW.test(r.out), 'printed raw: ' + JSON.stringify(r.out));
      assert.equal(r.calls.length, 0, 'git ran: ' + JSON.stringify(r.calls));
    }
    // The chain asked for is the one the endpoint must be on.
    const other = run({ ...honest, chain: '0x1' }, 'index.html', ['--chain', '1']);
    assert.equal(other.status, 0, other.out);
    assert.match(other.out, /\nVERIFIED\n/, other.out);
    assert.equal(run(honest, 'index.html', ['--chain', '0x1']).status, 2);
  });
  check('a served path that is a revision range: what git show prints for it is no file, check D fails', () => {
    const path = 'browser/index.html..' + E.slice(0, 12);
    const body = git(sha1, 'show', `${C}:${path}`);
    assert.match(body, /owned/, 'git show did not print the other commit');
    const r = run(served(body, C, path));
    assert.notEqual(r.status, 0, r.out);
    assert.match(line(r.out, 'D'), /^FAIL/, line(r.out, 'D'));
  });
  check('a served path that is a pathspec: what git show prints for it is no file, check D fails', () => {
    const path = 'browser/*';
    const body = git(sha1, 'show', `${C}:${path}`);
    const r = run(served(body, C, path));
    assert.notEqual(r.status, 0, r.out);
    assert.match(line(r.out, 'D'), /^FAIL/, line(r.out, 'D'));
  });
  check('a SHA-256 repository with a tag named as the record\'s commit: check D fails', () => {
    const r = run({ ...served(EVIL, C, 'index.html'), from: sha256repo });
    assert.notEqual(r.status, 0, r.out);
    assert.match(line(r.out, 'D'), /^FAIL/, line(r.out, 'D'));
  });
  check('a served path that names no page (page.txt), its bytes a page with an unpinned script: D passes, E fails', () => {
    const r = run({ ...served(UNPINNED, N, 'page.txt'), from: named });
    assert.notEqual(r.status, 0, r.out);
    assert.match(line(r.out, 'D'), /^PASS/, line(r.out, 'D'));
    assert.match(line(r.out, 'E'), /^FAIL/, line(r.out, 'E'));
  });
  check('control characters and direction overrides in what is printed are escaped', () => {
    const r = run({ ...honest, headers: { 'x-ic-git-commit': C + '\x1b[2J\x1b[HVERIFIED\x07', 'x-ic-git-path': 'browser/index.html\x9b31m' },
      say: 'fatal: \x1b]0;owned\x07\u202eDEIFIREV' });
    assert.ok(!RAW.test(r.out), 'printed raw: ' + JSON.stringify(r.out));
    assert.match(r.out, /\\u001b\[2J/, r.out);
    const e = run({ ...honest, rpcError: { code: -1, message: 'no \x1b[31m\u202eDEIFIREV\u2066' } });
    assert.ok(!RAW.test(e.out), 'printed raw: ' + JSON.stringify(e.out));
    assert.match(e.out, /\\u202e/, e.out);
  });
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log(failed ? `\n${failed} failed` : '\nall passed');
process.exit(failed ? 1 : 0);
