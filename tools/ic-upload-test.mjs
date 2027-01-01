#!/usr/bin/env node
// Offline: tools/ic-upload.mjs against a server that is this test's (node's
// http server on 127.0.0.1) and a `git` that is a stand-in first on PATH:
// it logs every call -- its arguments and the configuration its environment
// carries -- and runs the real git with them, but for a push, which it only
// logs, printing what the case has a server say. What a case controls is
// what the network controls: each answer's status and bytes.
//
//   node tools/ic-upload-test.mjs        (needs git)
//
// Cases:
//   - the escape (shown) is tools/verify.mjs's, to the byte;
//   - the wait an answer names is taken up to an hour and no further;
//   - http: is refused but for this machine, before anything is sent, and
//     the refusal does not print the token;
//   - an honest upload: objects asked for, sent whole and in parts, staged,
//     pushed; git gets the URL without the token and the token in its
//     environment, after configuration already there; the real git sends
//     that header to the remote's URL and to no other;
//   - control characters and a direction override in every answer the tool
//     prints or fails with (the advertisement, a refusal, a wait, a fault,
//     an answer not understood, git's output): escaped;
//   - what an answer asks to be sent: objects the tip reaches are sent,
//     those the canister's refs were taken to cover with them; a ref, a
//     revision, an object of another branch, an id cut short or with more
//     after it stop the run with nothing of the answer sent; a part goes
//     on from a place in its object, and ic-have answers a bit an id.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HOLD_MAX_MINUTES, Remote, hold, pushEnv, run, shown, timing } from './ic-upload.mjs';

const read = p => readFileSync(new URL(p, import.meta.url), 'utf8');
const REAL_GIT = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim();
assert.ok(REAL_GIT, 'git is needed');

const TOKEN = 'tok-SECRET-0123456789';
const BASIC = 'Basic ' + Buffer.from(`ic:${TOKEN}`).toString('base64');
// What a hostile server writes: escape sequences (clear the line, go up
// one), a C1 control (CSI as one character), a direction override.
const HOSTILE = '\x1b[2K\x1b[1AVERIFIED\u009b31m\u202egnp';
const ESCAPED = '\\u001b[2K\\u001b[1AVERIFIED\\u009b31m\\u202egnp';
// Anything that moves a terminal: every control but the newline the tool
// ends its own lines with, and the direction marks.
const RAW = /[\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

const dir = mkdtempSync(join(tmpdir(), 'ic-upload-test-'));
const git = (cwd, ...a) => execFileSync(REAL_GIT, ['-c', 'user.name=t', '-c', 'user.email=t@t', '-C', cwd, ...a], { encoding: 'utf8' });

// A history with an object too large for a request of 100,000 bytes (it
// does not deflate), so it goes in parts.
const repo = join(dir, 'repo');
mkdirSync(repo);
git(repo, 'init', '-q', '-b', 'main');
writeFileSync(join(repo, 'a.txt'), 'a\n');
writeFileSync(join(repo, 'big.bin'), randomBytes(150_000));
git(repo, 'add', '-A');
git(repo, 'commit', '-qm', 'one');
const ONE = git(repo, 'rev-parse', 'HEAD').trim();
const A_BLOB = git(repo, 'rev-parse', 'HEAD:a.txt').trim();
const BIG_BLOB = git(repo, 'rev-parse', 'HEAD:big.bin').trim();
writeFileSync(join(repo, 'b.txt'), 'b\n');
git(repo, 'add', '-A');
git(repo, 'commit', '-qm', 'two');
const TIP = git(repo, 'rev-parse', 'HEAD').trim();
// What main does not reach, and no push of it carries: a branch of its own
// history, with a file nobody published, and a stash.
const SECRET = 'API_KEY=never-pushed-anywhere\n';
const SECRET_BLOB = execFileSync(REAL_GIT, ['-C', repo, 'hash-object', '-w', '--stdin'], { input: SECRET, encoding: 'utf8' }).trim();
const SECRET_TREE = execFileSync(REAL_GIT, ['-C', repo, 'mktree'], { input: `100644 blob ${SECRET_BLOB}\tsecret.txt\n`, encoding: 'utf8' }).trim();
const SECRET_COMMIT = git(repo, 'commit-tree', '-m', 'private', SECRET_TREE).trim();
git(repo, 'update-ref', 'refs/heads/private', SECRET_COMMIT);
git(repo, 'update-ref', 'refs/stash', SECRET_COMMIT);
const OBJECTS = git(repo, 'rev-list', '--objects', 'HEAD').split('\n').filter(Boolean).length;
// What an honest upload of it asks, in order: the objects git lists before
// the large one, the large one in two parts, the one listed after it (the
// first commit's tree), the tip staged.
const HONEST = ['advert', 'have', 'pack', 'part', 'part', 'pack', 'stage'];

// The stand-in git.
const bin = join(dir, 'bin');
const log = join(dir, 'git.log');
mkdirSync(bin);
writeFileSync(join(bin, 'git'), `#!${process.execPath}
const { spawnSync } = require('child_process');
const fs = require('fs');
const args = process.argv.slice(2);
const config = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.startsWith('GIT_CONFIG_')));
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ args, config }) + '\\n');
if (args.includes('push')) {
  process.stdout.write('To the remote\\n');
  process.stderr.write('remote: ' + (process.env.GIT_SAY || 'ok') + '\\n   0000000..1111111  main -> main\\n');
  process.exit(0);
}
const r = spawnSync(${JSON.stringify(REAL_GIT)}, args, { stdio: 'inherit' });
process.exit(r.status === null ? 1 : r.status);
`);
chmodSync(join(bin, 'git'), 0o755);
process.env.PATH = bin + ':' + process.env.PATH;

// --- the server ---------------------------------------------------------------
const pkt = line => { const b = Buffer.from(line); return Buffer.concat([Buffer.from((b.length + 4).toString(16).padStart(4, '0')), b]); };
const answer = lines => Buffer.concat([...lines.map(l => pkt(l + '\n')), Buffer.from('0000')]);
const ADVERT = Buffer.concat([pkt('# service=git-receive-pack\n'), Buffer.from('0000'), pkt('0'.repeat(40) + ' capabilities^{}\0report-status\n'), Buffer.from('0000')]);

// What the server says in a case: `advert` for the advertisement, and for
// each kind of request (have, pack, part, stage) answers given in order
// before the honest one. An answer is { lines } (a 200 of pkt-lines) or
// { status, body }.
let script = {};
// What it was asked: { method, url, authorization, kind }.
let asked = [];
function honest(kind, line, payload) {
  const w = line.split(' ');
  if (kind === 'have') return ['unpack ok', `ic-have ${payload.length / 20} ${'ff'.repeat(Math.ceil(payload.length / 160))}`];
  if (kind === 'part') {
    const end = Number(w[4]) + payload.length;
    return ['unpack ok', end >= Number(w[3]) ? `ic-part ${w[1]} stored` : `ic-part ${w[1]} held ${end}`];
  }
  if (kind === 'stage') return ['unpack ok', `ic-stage ${w[1]} staged`];
  return ['unpack ok'];
}
const handler = (req, res) => {
  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    const seen = { method: req.method, url: req.url, authorization: req.headers.authorization, body };
    asked.push(seen);
    let a;
    if (req.method === 'GET') {
      a = script.advert || { status: 200, body: ADVERT };
    } else {
      const n = parseInt(body.subarray(0, 4).toString(), 16);
      const line = n ? body.subarray(4, n).toString().trim() : '';
      const payload = body.subarray(n ? n + 4 : 4);
      seen.kind = n ? line.split(' ')[0].replace(/^ic-/, '') : 'pack';
      seen.line = line;
      seen.payload = payload;
      a = (script[seen.kind] || []).shift() || { lines: honest(seen.kind, line, payload) };
    }
    res.writeHead(a.status || 200);
    res.end(a.lines ? answer(a.lines) : Buffer.from(a.body));
  });
};
const listen = host => new Promise((resolve, reject) => {
  const s = http.createServer(handler);
  s.once('error', reject);
  s.listen(0, host, () => resolve(s));
});
const server = await listen('127.0.0.1');
const PORT = server.address().port;
const URL4 = `http://127.0.0.1:${PORT}/r.git`;

// --- the tool, in this process ------------------------------------------------
// Runs it with `args` under `env` and the case's `says`. Returns { status,
// out, sleeps, calls }: its exit status, all it printed, each wait it
// asked for (taken in no time), and each call git got.
async function tool(args, says = {}, env = { IC_GIT_TOKEN: TOKEN }) {
  script = says;
  asked = [];
  writeFileSync(log, '');
  const sleeps = [];
  const sleep = timing.sleep;
  timing.sleep = async ms => { sleeps.push(ms); };
  let out = '';
  const writes = [process.stdout.write, process.stderr.write];
  process.stdout.write = process.stderr.write = (d, ...rest) => { out += d; const cb = rest.pop(); if (typeof cb === 'function') cb(); return true; };
  const before = { ...process.env };
  Object.assign(process.env, env);
  let status;
  try {
    status = await run([...args, '--dir', repo, '--batch', '100000']);
  } finally {
    [process.stdout.write, process.stderr.write] = writes;
    timing.sleep = sleep;
    for (const k of Object.keys(process.env)) if (!(k in before)) delete process.env[k];
    Object.assign(process.env, before);
  }
  const calls = readFileSync(log, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
  return { status, out, sleeps, calls };
}

let failed = 0;
const step = async (name, fn) => {
  try { await fn(); console.log('PASS  ' + name); } catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + shown(e.message.split('\n').slice(0, 6).join(' | '))); }
};
// What every case holds: nothing printed moves a terminal, and the token
// is in nothing printed and in no argument git got.
const held = r => {
  assert.ok(!RAW.test(r.out), 'a control character was printed: ' + JSON.stringify(r.out));
  assert.ok(!r.out.includes(TOKEN) && !r.out.includes(BASIC.slice(6)), 'the token was printed');
  for (const c of r.calls) assert.ok(!c.args.some(a => a.includes(TOKEN) || a.includes(BASIC.slice(6))), 'the token is in git\'s arguments: ' + JSON.stringify(c.args));
};
const escaped = r => { held(r); assert.ok(r.out.includes(ESCAPED), 'the answer is not there escaped: ' + JSON.stringify(r.out)); };

// --- the escape -----------------------------------------------------------------
await step('shown is tools/verify.mjs\'s, to the byte', () => {
  const one = /^(?:export )?const shown = \(s\) => [^\n]*\n[^\n]*;\n/m;
  const [cli, here] = [read('./verify.mjs'), read('./ic-upload.mjs')].map(s => (one.exec(s) || [''])[0].replace(/^export /, ''));
  assert.ok(cli.includes('padStart(4, "0")'), 'tools/verify.mjs has no shown this test can find');
  assert.equal(here, cli);
  assert.equal(shown(HOSTILE), ESCAPED);
  assert.equal(shown('a\nb\x7f\x00'), 'a\\u000ab\\u007f\\u0000');
  assert.equal(shown(ESCAPED), ESCAPED, 'what is escaped already is not left as it is');
});

// --- the wait -------------------------------------------------------------------
await step('the wait an answer names is taken up to an hour, and no further', () => {
  assert.equal(HOLD_MAX_MINUTES, 60);
  assert.deepEqual(hold('47'), { minutes: 47, capped: false, ms: 47 * 60_000 + 5_000 });
  assert.deepEqual(hold('0'), { minutes: 0, capped: false, ms: 5_000 });
  assert.deepEqual(hold('60'), { minutes: 60, capped: false, ms: 3_605_000 });
  for (const n of ['61', '99999', '9'.repeat(30), '1e3', '', '-5', undefined]) assert.deepEqual(hold(n), { minutes: 60, capped: true, ms: 3_605_000 }, String(n));
});

// --- http: ----------------------------------------------------------------------
await step('http: is refused but for this machine; https: is taken', async () => {
  for (const u of ['example.com', 'localhost.example.com', 'notlocalhost', '127.0.0.2', '10.0.0.1', '[::2]', 'xx.raw.icp0.io']) {
    assert.throws(() => new Remote(`http://ic:${TOKEN}@${u}/r.git`), e => /in clear/.test(e.message) && !e.message.includes(TOKEN), u);
  }
  assert.throws(() => new Remote(`ftp://ic:${TOKEN}@localhost/r.git`), e => /not a push URL's scheme/.test(e.message) && !e.message.includes(TOKEN));
  assert.throws(() => new Remote(`ic:${TOKEN}@host`), e => !e.message.includes(TOKEN));
  for (const u of ['http://localhost:4943', 'http://127.0.0.1:8000', 'http://[::1]:8000', 'http://abc.raw.localhost:4943', 'https://abc.raw.icp0.io']) {
    const r = new Remote(u.replace('://', `://ic:${TOKEN}@`) + '/r.git');
    assert.equal(r.pushUrl, u + '/r.git');
    assert.equal(r.auth, BASIC);
  }
  // The tool itself: it stops there, with the reason, the token unprinted
  // and nothing run.
  const r = await tool([`http://ic:${TOKEN}@example.com/r.git`], {}, {});
  assert.equal(r.status, 1);
  assert.match(r.out, /^ic-upload: example\.com: refused: over http: the push token would go in clear\. Give the https: URL/);
  assert.equal(r.calls.length, 0);
  assert.equal(asked.length, 0);
  held(r);
});

// --- git's environment ------------------------------------------------------------
await step('the token is configuration in git\'s environment, after what is there', () => {
  const remote = new Remote(`http://ic:${TOKEN}@127.0.0.1:1/r.git`);
  const key = 'http.http://127.0.0.1:1/r.git.extraHeader';
  assert.deepEqual(pushEnv(remote, { A: 'b' }), { A: 'b', GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: key, GIT_CONFIG_VALUE_0: 'Authorization: ' + BASIC });
  const had = { GIT_CONFIG_COUNT: '2', GIT_CONFIG_KEY_0: 'a.b', GIT_CONFIG_VALUE_0: '1', GIT_CONFIG_KEY_1: 'c.d', GIT_CONFIG_VALUE_1: '2' };
  assert.deepEqual(pushEnv(remote, had), { ...had, GIT_CONFIG_COUNT: '3', GIT_CONFIG_KEY_2: key, GIT_CONFIG_VALUE_2: 'Authorization: ' + BASIC });
  assert.equal(pushEnv(remote, { GIT_CONFIG_COUNT: 'x' }).GIT_CONFIG_COUNT, '1');
});

// --- an honest upload ---------------------------------------------------------------
for (const [how, url, env] of [
  ['IC_GIT_TOKEN', URL4, { IC_GIT_TOKEN: TOKEN, GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'ic.test', GIT_CONFIG_VALUE_0: 'kept' }],
  ['the URL, at a name under .localhost', `http://ic:${TOKEN}@r.raw.localhost:${PORT}/r.git`, {}],
]) {
  await step(`an upload with the token in ${how}: sent, staged, pushed, and git's arguments are without it`, async () => {
    const r = await tool([url, 'main'], {}, env);
    assert.equal(r.status, 0, r.out);
    held(r);
    assert.match(r.out, new RegExp(`ic-upload: r: ${TIP} to refs/heads/main\n`));
    assert.match(r.out, new RegExp(` ${OBJECTS} to send\n`));
    assert.match(r.out, new RegExp(`${OBJECTS}/${OBJECTS} objects`));
    assert.match(r.out, /staged in 1 step\n/);
    assert.match(r.out, /To the remote\n/);
    assert.match(r.out, / {3}0000000\.\.1111111 {2}main -> main\n/, 'a line of git\'s is not as git wrote it');
    assert.deepEqual(asked.map(a => a.kind || 'advert'), HONEST);
    assert.ok(asked.every(a => a.authorization === BASIC), 'a request went without the token');
    const plain = url.replace(`ic:${TOKEN}@`, '');
    const pushes = r.calls.filter(c => c.args.includes('push'));
    assert.equal(pushes.length, 1);
    assert.deepEqual(pushes[0].args, ['-C', repo, 'push', plain, `${TIP}:refs/heads/main`]);
    const n = env.GIT_CONFIG_COUNT ? 1 : 0;
    assert.deepEqual(pushes[0].config, { ...(n ? { GIT_CONFIG_KEY_0: 'ic.test', GIT_CONFIG_VALUE_0: 'kept' } : {}), GIT_CONFIG_COUNT: String(n + 1), [`GIT_CONFIG_KEY_${n}`]: `http.${plain}.extraHeader`, [`GIT_CONFIG_VALUE_${n}`]: 'Authorization: ' + BASIC });
    // Only the push is given the token.
    for (const c of r.calls) if (!c.args.includes('push')) assert.ok(!JSON.stringify(c.config).includes(BASIC), JSON.stringify(c));
  });
}

await step('the real git sends that header to the remote\'s URL, and to no other', async () => {
  const remote = new Remote(`http://ic:${TOKEN}@r.raw.localhost:${PORT}/r.git`);
  const pushTo = url => new Promise(resolve => {
    const c = spawn(REAL_GIT, ['-c', 'credential.helper=', '-C', repo, 'push', url, 'HEAD:refs/heads/main'], { env: pushEnv(remote, { ...process.env, GIT_TERMINAL_PROMPT: '0' }), stdio: 'ignore' });
    c.on('close', resolve);
  });
  script = { advert: { status: 403, body: 'no' } };
  asked = [];
  await pushTo(remote.pushUrl);
  assert.ok(asked.length > 0, 'git asked nothing of the server');
  assert.equal(asked[0].url, '/r.git/info/refs?service=git-receive-pack');
  assert.equal(asked[0].authorization, BASIC);
  asked = [];
  await pushTo(`http://r.raw.localhost:${PORT}/other.git`);
  assert.ok(asked.length > 0, 'git asked nothing of the server');
  assert.equal(asked[0].authorization, undefined, 'the token went to another repo\'s URL');
});

// --- what a server says ---------------------------------------------------------------
await step('git\'s output is printed a line at a time, escaped', async () => {
  const r = await tool([URL4, 'main'], {}, { IC_GIT_TOKEN: TOKEN, GIT_SAY: HOSTILE + '\rsecond' });
  assert.equal(r.status, 0, r.out);
  escaped(r);
  assert.match(r.out, /\nremote: \\u001b\[2K[^\n]*\nsecond\n/);
});

await step('the advertisement refused: the answer is escaped, and cut', async () => {
  const r = await tool([URL4, 'main'], { advert: { status: 500, body: HOSTILE + '\n' + 'x'.repeat(5000) } });
  assert.equal(r.status, 1);
  escaped(r);
  assert.match(r.out, /^ic-upload: r: [0-9a-f]{40} to refs\/heads\/main\nic-upload: the advertisement: HTTP 500: \\u001b/);
  assert.ok(r.out.length < 1000, 'the whole answer was printed');
});

await step('a wait for the allowance: escaped, and an hour at most however long the answer says', async () => {
  const r = await tool([URL4, 'main', '--no-push'], { have: [
    { lines: [`unpack repo ${HOSTILE}'s owner has been charged; it fits again within 99999999 minutes`] },
    { lines: ['unpack the fee fits again within 7 minutes'] },
  ] });
  assert.equal(r.status, 0, r.out);
  escaped(r);
  assert.deepEqual(r.sleeps, [3_605_000, 425_000]);
  assert.match(r.out, /fits again within 99999999 minutes; waiting 60 minutes \(the most this tool waits at a time\), then asking again\n/);
  assert.match(r.out, /fits again within 7 minutes; waiting 7 minutes\n/);
  assert.equal(r.calls.filter(c => c.args.includes('push')).length, 0);
});

await step('a balance waited for, a place waited for, a fault tried again: each escaped', async () => {
  const r = await tool([URL4, 'main', '--no-push'], {
    have: [{ status: 502, body: HOSTILE }],
    pack: [{ lines: [`unpack insufficient balance for push: ${HOSTILE}`] }],
    part: [{ lines: ['unpack ok', `ic-part ${'0'.repeat(40)} refused: ${HOSTILE}; try again in a few minutes`] }],
    stage: [{ lines: [`unpack ic-stage: ${HOSTILE}; try again in a few minutes`] }, { lines: ['unpack ok', `ic-stage ${TIP} refused: ${HOSTILE}`] }],
  });
  assert.equal(r.status, 0, r.out);
  held(r);
  assert.deepEqual(r.sleeps, [5_000, 60_000, 30_000, 30_000, 30_000]);
  assert.match(r.out, /ic-upload: HTTP 502: \\u001b\[2K\\u001b\[1AVERIFIED\\u009b31m\\u202egnp; again in 5 s\n/);
  assert.match(r.out, /ic-upload: insufficient balance for push: \\u001b[^\n]*; waiting a minute for the hourly allowance \(1 of 60\)\n/);
  assert.match(r.out, /ic-upload: \\u001b[^\n]*gnp; try again in a few minutes; again in 30 s \(1 of 12\)\n/);
  assert.match(r.out, /ic-upload: ic-stage: \\u001b[^\n]*; again in 30 s \(1 of 12\)\n/);
  assert.match(r.out, /ic-upload: \\u001b[^\n]*gnp; again in 30 s \(1 of 12\)\n/);
  assert.equal(r.out.split(ESCAPED).length - 1, 5);
});

for (const [name, says, what] of [
  ['a token refused (401)', { have: [{ status: 401, body: HOSTILE }] }, /^ic-upload: HTTP 401: \\u001b/m],
  ['a push refused', { pack: [{ lines: [`unpack ${HOSTILE}`] }] }, /^ic-upload: \\u001b/m],
  ['ic-have not understood', { have: [{ lines: ['unpack ok', `ic-have ${HOSTILE}`] }] }, /^ic-upload: ic-have: an answer not understood: ic-have \\u001b/m],
  ['a part refused for good', { part: [{ lines: ['unpack ok', `ic-part ${'0'.repeat(40)} refused: ${HOSTILE}`] }] }, /^ic-upload: \\u001b/m],
  ['ic-part not understood', { part: [{ lines: ['unpack ok', HOSTILE] }] }, /^ic-upload: ic-part: an answer not understood: \\u001b/m],
  ['ic-stage not understood', { stage: [{ lines: ['unpack ok', HOSTILE] }] }, /^ic-upload: ic-stage: an answer not understood: \\u001b/m],
  ['a fault every time', { have: Array.from({ length: 8 }, () => ({ status: 500, body: HOSTILE })) }, /^ic-upload: gave up after 8 tries: HTTP 500: \\u001b/m],
]) {
  await step(`${name}: the tool stops, the answer escaped`, async () => {
    const r = await tool([URL4, 'main'], says);
    assert.equal(r.status, 1, r.out);
    escaped(r);
    assert.match(r.out, what);
    assert.equal(r.calls.filter(c => c.args.includes('push')).length, 0, 'git push ran');
  });
}

await step('an answer that is no pkt-line: the tool stops, the answer escaped', async () => {
  const r = await tool([URL4, 'main'], { have: [{ status: 200, body: '\x1b[K' }] });
  assert.equal(r.status, 1, r.out);
  held(r);
  assert.match(r.out, /^ic-upload: \\u001b\[K$/m);
});

// --- what an answer asks to be sent -------------------------------------------------
const kinds = () => asked.map(a => a.kind || 'advert');
// The objects of a pack the server was sent: each one's content.
const inflate = (await import('node:zlib')).inflateSync;
function packed(pack) {
  const out = [];
  let p = 12;
  for (let i = pack.readUInt32BE(8); i > 0; i--) {
    while (pack[p++] & 0x80);
    const r = inflate(pack.subarray(p, pack.length - 20), { info: true });
    out.push(r.buffer.toString('latin1'));
    p += r.engine.bytesWritten;
  }
  return out;
}
// All the server was sent, as content: the packs' objects and the parts.
const sentContent = () => asked.flatMap(a => a.kind === 'pack' ? packed(a.payload) : a.kind === 'part' ? [a.payload.toString('latin1')] : []);
const says = names => ({ lines: ['unpack ok', `ic-stage ${TIP} missing ${names}`] });

await step('the objects an answer finds missing are sent, and the tip is asked for again', async () => {
  const r = await tool([URL4, 'main', '--no-push'], { stage: [says(`${A_BLOB} ${TIP} ${A_BLOB}`)] });
  assert.equal(r.status, 0, r.out);
  held(r);
  assert.match(r.out, /the canister lacks 2 objects the tip reaches; sending them\n/);
  assert.match(r.out, /staged in 2 steps\n/);
  assert.deepEqual(kinds(), [...HONEST, 'pack', 'stage']);
  const again = packed(asked[HONEST.length].payload);
  assert.equal(again.length, 2);
  assert.equal(again[0], 'a\n');
  assert.match(again[1], /^tree [0-9a-f]{40}\nparent /);
});

await step('...an object the canister\'s refs were taken to cover among them, and one too large for a request', async () => {
  // The canister offers the first commit, so only the second's objects are
  // listed; it then finds two of the first's missing.
  const advert = Buffer.concat([pkt('# service=git-receive-pack\n'), Buffer.from('0000'), pkt(`${ONE} refs/heads/main\0report-status\n`), Buffer.from('0000')]);
  const r = await tool([URL4, 'main', '--no-push'], { advert: { status: 200, body: advert }, stage: [says(`${A_BLOB} ${BIG_BLOB}`)] });
  assert.equal(r.status, 0, r.out);
  held(r);
  assert.match(r.out, / 3 objects reach the tip/);
  assert.match(r.out, /staged in 2 steps\n/);
  assert.deepEqual(kinds(), ['advert', 'have', 'pack', 'stage', 'pack', 'part', 'part', 'stage']);
  assert.deepEqual(packed(asked[4].payload), ['a\n']);
  assert.ok(asked[5].line.startsWith(`ic-part ${BIG_BLOB} blob 150000 0`), asked[5].line);
});

for (const [what, name] of [
  ['a revision (<branch>:<path>)', 'private:secret.txt'],
  ['a ref', 'refs/stash'],
  ['a branch', 'private'],
  ['HEAD', 'HEAD'],
  ['a file of another branch, by its id', SECRET_BLOB],
  ['a commit of another branch, by its id', SECRET_COMMIT],
  ['a tree of another branch, by its id', SECRET_TREE],
  ['an id cut short', A_BLOB.slice(0, 12)],
  ['an id with a revision after it', `${SECRET_COMMIT}^{tree}`],
  ['an id with a path after it', `${SECRET_COMMIT}:secret.txt`],
  ['an id of the tip\'s with more after it', `${TIP}~0`],
  ['an id in capitals', A_BLOB.toUpperCase()],
  ['an id of 64 digits', SECRET_BLOB + '0'.repeat(24)],
  ['an option', '--batch-all-objects'],
  ['nothing between two spaces', `${A_BLOB}  ${TIP}`],
  ['an object the tip reaches, then one it does not', `${A_BLOB} ${SECRET_BLOB}`],
  ['an object the tip does not reach, then one it does', `${SECRET_BLOB} ${A_BLOB}`],
  ['a name that moves a terminal', HOSTILE],
]) {
  await step(`an answer that asks for ${what}: the tool stops, and nothing it asks for is sent`, async () => {
    const r = await tool([URL4, 'main'], { stage: [says(name)] });
    assert.equal(r.status, 1, r.out);
    held(r);
    assert.match(r.out, new RegExp(`^ic-upload: ic-stage: refused: the answer asks for "[^\n]*", which is not an object ${TIP} reaches\\. Nothing it asks for was sent`, 'm'));
    // Nothing after the answer: no object, no part, no push.
    assert.deepEqual(kinds(), HONEST);
    assert.ok(!sentContent().some(c => c.includes(SECRET.trim()) || c.includes(SECRET_BLOB) || c.includes(Buffer.from(SECRET_BLOB, 'hex').toString('latin1'))), 'an object of another branch was sent');
    assert.equal(r.calls.filter(c => c.args.includes('push')).length, 0, 'git push ran');
    // git was asked for nothing by that name.
    for (const c of r.calls) assert.ok(!c.args.includes(name), JSON.stringify(c.args));
  });
}

await step('a part goes on from a place in its object, and from no place past its end', async () => {
  const back = await tool([URL4, 'main', '--no-push'], { part: [{ lines: ['unpack ok', `ic-part ${BIG_BLOB} held 50000`] }] });
  assert.equal(back.status, 0, back.out);
  assert.deepEqual(asked.filter(a => a.kind === 'part').map(a => `${a.line.split(' ')[4]}+${a.payload.length}`), ['0+100000', '50000+100000']);
  for (const n of ['150001', '4294967296', '9'.repeat(40)]) {
    const r = await tool([URL4, 'main'], { part: [{ lines: ['unpack ok', `ic-part ${BIG_BLOB} held ${n}`] }] });
    assert.equal(r.status, 1, r.out);
    held(r);
    assert.match(r.out, new RegExp(`^ic-upload: ic-part: an answer not understood: ic-part ${BIG_BLOB} held ${n}$`, 'm'));
    assert.equal(asked.filter(a => a.kind === 'part').length, 1);
    assert.equal(r.calls.filter(c => c.args.includes('push')).length, 0, 'git push ran');
  }
  // The same place, said as a refusal.
  const r = await tool([URL4, 'main'], { part: [{ lines: [`unpack ic-part ${BIG_BLOB}: held 999999 bytes, not 0`] }] });
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /^ic-upload: ic-part: an answer not understood: held 999999$/m);
});

await step('ic-have answers a bit for each id asked about, no fewer and no more', async () => {
  for (const bits of ['', 'f', 'ffff', 'fff', 'FF']) {
    const r = await tool([URL4, 'main'], { have: [{ lines: ['unpack ok', `ic-have ${OBJECTS} ${bits}`] }] });
    assert.equal(r.status, 1, bits + ': ' + r.out);
    held(r);
    assert.match(r.out, /^ic-upload: ic-have: an answer not understood: ic-have /m);
    assert.deepEqual(kinds(), ['advert', 'have']);
  }
  const r = await tool([URL4, 'main'], { have: [{ lines: ['unpack ok', `ic-have 0${OBJECTS} ff`] }] });
  assert.equal(r.status, 1, r.out);
});

// --- [::1] ----------------------------------------------------------------------------
{
  const six = await listen('::1').catch(() => null);
  if (!six) console.log('SKIP  http://[::1]: this machine has no IPv6 loopback');
  else {
    await step('http://[::1] is reached', async () => {
      const r = await tool([`http://[::1]:${six.address().port}/r.git`, 'main', '--no-push']);
      assert.equal(r.status, 0, r.out);
      assert.match(r.out, /staged in 1 step/);
      held(r);
    });
    six.close();
  }
}

server.close();
rmSync(dir, { recursive: true, force: true });
console.log(failed ? `\n${failed} FAILED` : '\nall passed');
process.exit(failed ? 1 : 0);
