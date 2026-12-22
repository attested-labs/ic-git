#!/usr/bin/env node
// Checks the core's reading of site hosts (core/verifier.js: readSiteHost,
// verify({ siteHost }), and judge's site host case), offline, against a
// stand-in IC whose certificates this test signs with a root key of its
// own (passed as `rootKey`, as a replica's would be):
//   - a site host: its certified state shows the git canister its only
//     controller and the module the ic-git#site-host record names, and its
//     certified answer at /.well-known/ic-git-site
//     names the repo, the commit and that git canister; verify then checks
//     its page as a page is checked on the git canister's host, with the
//     objects read from the git canister, and pins no sandbox;
//   - each way that answer can lie is refused: a body, a status or a
//     certified header not the one certified; a certificate signed by
//     another key, for another canister, outside its subnet's delegated
//     ranges, or of version 1; a witness of other data; an answer
//     certified only at a wildcard (as a host serving no commit answers);
//     an expression it does not take; a git canister other than the pinned
//     one; and a canister someone else controls, alone or beside the git
//     canister;
//   - a canister the git canister alone controls that runs another module
//     than the recorded one is no site host, whatever its certified answer
//     says (the audit of 2026-12-21: anyone can install a module of their
//     own that names any repo and the git canister, and hand the canister
//     over); nor is any canister while there is no record, or none can be
//     read;
//   - an uncertified header added on the way does not matter;
//   - judge: a site host running the module ic-git#site-host records is
//     approved; one running another, or with no record, is blocked; one
//     whose record cannot be read is unreadable;
//   - and the real module's replies, captured from a local replica
//     (tools/vectors/site_host_local.json: its read_state and its
//     http_request answer at /.well-known/ic-git-site, signed by that
//     replica's root key), read as they are, and refused with one byte of
//     the repo's name changed. The stand-in above follows this test's
//     reading of ic-http-certification; the capture holds the reading to
//     what the crate makes.
//
//   node tools/site-host-test.mjs
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
globalThis.crypto ??= webcrypto;

const read = p => readFileSync(new URL(p, import.meta.url), 'utf8');
const Verifier = new Function(read('../core/bls12-381.js') + '\n' + read('../core/verifier.js') + '\nreturn [Verifier, NobleBls];')();
const [V, Bls] = Verifier;
const te = new TextEncoder(), td = new TextDecoder();
const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const sha = (alg, b) => new Uint8Array(createHash(alg).update(b).digest());
const sha256 = b => sha('sha256', b);
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
const uleb = n => { n = BigInt(n); const o = []; do { let b = Number(n & 0x7fn); n >>= 7n; if (n) b |= 0x80; o.push(b); } while (n); return o; };
const sleb = n => { const o = []; for (;;) { const b = n & 0x7f; n >>= 7; if ((n === 0 && !(b & 0x40)) || (n === -1 && (b & 0x40))) { o.push(b); return o; } o.push(b | 0x80); } };

// --- CBOR, enough for certificates, replies and requests.
function enc(v, tag = true) {
  const out = tag ? [0xd9, 0xd9, 0xf7] : [];
  const head = (mt, n) => { n = BigInt(n); if (n < 24n) out.push((mt << 5) | Number(n)); else { const w = n < 256n ? 1 : n < 65536n ? 2 : n < 4294967296n ? 4 : 8; out.push((mt << 5) | { 1: 24, 2: 25, 4: 26, 8: 27 }[w]); for (let i = w - 1; i >= 0; i--) out.push(Number((n >> BigInt(8 * i)) & 255n)); } };
  const item = v => {
    if (typeof v === 'number' || typeof v === 'bigint') head(0, v);
    else if (typeof v === 'string') { const u = te.encode(v); head(3, u.length); out.push(...u); }
    else if (v instanceof Uint8Array) { head(2, v.length); out.push(...v); }
    else if (Array.isArray(v)) { head(4, v.length); v.forEach(item); }
    else { const k = Object.keys(v); head(5, k.length); for (const x of k) { item(x); item(v[x]); } }
  };
  item(v);
  return Uint8Array.from(out);
}
function dec(b) {
  let p = 0;
  const item = () => {
    const ib = b[p++], mt = ib >> 5, ai = ib & 31;
    let n = ai;
    if (ai >= 24 && ai <= 27) { n = 0; for (let i = 0; i < 2 ** (ai - 24); i++) n = n * 256 + b[p++]; }
    if (mt === 0) return n;
    if (mt === 2) { const r = b.slice(p, p + n); p += n; return r; }
    if (mt === 3) { const s = td.decode(b.subarray(p, p + n)); p += n; return s; }
    if (mt === 4) { const a = []; for (let i = 0; i < n; i++) a.push(item()); return a; }
    if (mt === 5) { const o = {}; for (let i = 0; i < n; i++) { const k = item(); o[k] = item(); } return o; }
    if (mt === 6) return item();
    throw new Error('cbor: unsupported');
  };
  return item();
}

// --- hash trees, built sorted, and their root hashes.
const sep = s => concat(Uint8Array.of(s.length), te.encode(s));
const bytes = x => typeof x === 'string' ? te.encode(x) : x;
const leaf = v => [3, bytes(v)];
const labeled = (l, t) => [2, bytes(l), t];
const fork = (a, b) => [1, a, b];
// A level of labeled subtrees, in label order, as forks.
const level = entries => {
  const nodes = entries.map(([l, t]) => labeled(l, t)).sort((a, b) => Buffer.compare(Buffer.from(a[1]), Buffer.from(b[1])));
  return nodes.reduceRight((acc, n) => acc ? fork(n, acc) : n, null) || [0];
};
const treeHash = t => t[0] === 0 ? sha256(sep('ic-hashtree-empty'))
  : t[0] === 1 ? sha256(concat(sep('ic-hashtree-fork'), treeHash(t[1]), treeHash(t[2])))
  : t[0] === 2 ? sha256(concat(sep('ic-hashtree-labeled'), t[1], treeHash(t[2])))
  : t[0] === 3 ? sha256(concat(sep('ic-hashtree-leaf'), t[1]))
  : t[1];

// --- principals.
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
const CRC = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc32 = b => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
function principalText(b) {
  const c = crc32(b), all = Uint8Array.of(c >>> 24, (c >>> 16) & 255, (c >>> 8) & 255, c & 255, ...b);
  let bits = 0, val = 0, s = '';
  for (const x of all) { val = ((val << 8) | x) >>> 0; bits += 8; while (bits >= 5) { s += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits) s += B32[(val << (5 - bits)) & 31];
  return s.match(/.{1,5}/g).join('-');
}
function principalBytes(t) {
  let bits = 0, val = 0; const out = [];
  for (const ch of t.replace(/-/g, '')) { val = (val << 5) | B32.indexOf(ch); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  return Uint8Array.from(out.slice(4));
}
const canister = n => Uint8Array.of(0, 0, 0, 0, 0, 0x30, n, 0, 1, 1);
const HOST_B = canister(7), OTHER_B = canister(9);
const HOST = principalText(HOST_B), OTHER = principalText(OTHER_B);
const GIT = V.DEFAULTS.git, GIT_B = principalBytes(GIT);
const STRANGER = principalText(canister(42));
const SUBNET = Uint8Array.from({ length: 29 }, (_, i) => i + 1);

// --- keys: a root key, and a subnet key it delegates.
const DER_PREFIX = V.DEFAULTS.rootKey.slice(0, 74);
const sk = n => { const k = new Uint8Array(32); k[31] = n; return k; };
const ROOT_SK = sk(11), SUBNET_SK = sk(12), WRONG_SK = sk(13);
const der = s => unhex(DER_PREFIX + hex(Bls.shortSignatures.getPublicKey(s).toBytes()));
const ROOT_KEY = DER_PREFIX + hex(Bls.shortSignatures.getPublicKey(ROOT_SK).toBytes());
const sign = (tree, s) => Bls.shortSignatures.sign(Bls.shortSignatures.hash(concat(sep('ic-state-root'), treeHash(tree))), s).toBytes();
const NOW = Date.now();
const time = () => leaf(Uint8Array.from(uleb(BigInt(NOW) * 1_000_000n)));

// A certificate of `entries` (the canister/<id> level's labels for HOST_B,
// or for `cid`), signed by the subnet key under a delegation from the root
// key for `ranges`.
function certificate(entries, { cid = HOST_B, ranges = [[canister(0), canister(200)]], signer = SUBNET_SK } = {}) {
  const dtree = level([['subnet', level([[SUBNET, level([['canister_ranges', leaf(enc(ranges))], ['public_key', leaf(der(SUBNET_SK))]])]])], ['time', time()]]);
  const delegation = { subnet_id: SUBNET, certificate: enc({ tree: dtree, signature: sign(dtree, ROOT_SK) }) };
  const tree = level([['canister', level([[cid, level(entries)]])], ['time', time()]]);
  return enc({ tree, signature: sign(tree, signer), delegation });
}

// --- Candid: the site host's HttpResponse, encoded as a Rust canister's
// reply is, its StreamingStrategy (a variant holding a func) in the table.
const idlHash = s => { let h = 0; for (const c of te.encode(s)) h = (Math.imul(h, 223) + c) >>> 0; return h; };
const ctext = s => { const u = te.encode(s); return [...uleb(u.length), ...u]; };
function httpResponse({ status, headers, body, streaming = false }) {
  const sorted = names => names.map(([n, t]) => [idlHash(n), t]).sort((a, b) => a[0] - b[0]);
  const rec = fields => [...sleb(-20), ...uleb(fields.length), ...fields.flatMap(([id, t]) => [...uleb(id), ...sleb(t)])];
  const table = [
    rec(sorted([['status_code', -6], ['headers', 1], ['body', 3], ['upgrade', 4], ['streaming_strategy', 5]])), // 0
    [...sleb(-19), ...sleb(2)], // 1: vec 2
    rec([[0, -15], [1, -15]]), // 2: record { text; text }
    [...sleb(-19), ...sleb(-5)], // 3: blob
    [...sleb(-18), ...sleb(-2)], // 4: opt bool
    [...sleb(-18), ...sleb(6)], // 5: opt 6
    [...sleb(-21), ...uleb(1), ...uleb(idlHash('Callback')), ...sleb(7)], // 6: variant { Callback : 7 }
    rec(sorted([['callback', 8], ['token', 9]])), // 7
    [...sleb(-22), ...uleb(1), ...sleb(9), ...uleb(1), ...sleb(10), ...uleb(1), 1], // 8: func (9) -> (10) query
    rec(sorted([['key', -15], ['content_encoding', -15], ['index', -3], ['sha256', 11]])), // 9
    rec(sorted([['body', 3], ['token', 12]])), // 10
    [...sleb(-18), ...sleb(3)], // 11: opt blob
    [...sleb(-18), ...sleb(9)], // 12: opt 9
  ];
  const value = {
    status_code: [status & 255, status >> 8],
    headers: [...uleb(headers.length), ...headers.flatMap(([k, v]) => [...ctext(k), ...ctext(v)])],
    body: [...uleb(body.length), ...body],
    upgrade: [0],
    // A strategy's value holds a func reference, which no reply the core
    // reads should carry.
    streaming_strategy: streaming ? [1, 0, 1, 1, ...uleb(HOST_B.length), ...HOST_B, ...ctext('cb')] : [0],
  };
  const order = ['status_code', 'headers', 'body', 'upgrade', 'streaming_strategy'].sort((a, b) => idlHash(a) - idlHash(b));
  return Uint8Array.from([...te.encode('DIDL'), ...uleb(table.length), ...table.flat(), 1, 0, ...order.flatMap(n => value[n])]);
}

// --- the site host's answer at /.well-known/ic-git-site, certified as
// ic-http-certification certifies it.
const SITE_HOST_HEADERS = ['Content-Type', 'Cache-Control', 'Location', 'X-Ic-Git-Repo', 'X-Ic-Git-Commit', 'X-Ic-Git-Path', 'Content-Security-Policy', 'Content-Range'];
const RESPONSE_ONLY = 'default_certification(ValidationArgs{certification:Certification{no_request_certification:Empty{},response_certification:ResponseCertification{certified_response_headers:ResponseHeaderList{headers:["' + SITE_HOST_HEADERS.join('","') + '"]}}}})';
const FULL = 'default_certification(ValidationArgs{certification:Certification{request_certification:RequestCertification{certified_request_headers:["range"],certified_query_parameters:[]},response_certification:ResponseCertification{certified_response_headers:ResponseHeaderList{headers:["Content-Type"]}}}})';
const rih = pairs => sha256(concat(...pairs.map(([k, v]) => concat(sha256(te.encode(k)), sha256(typeof v === 'number' ? Uint8Array.from(uleb(v)) : te.encode(v)))).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))));
const REPO = 'demo', COMMIT = 'c'.repeat(40);
const B64 = b => Buffer.from(b).toString('base64');

// The answer and its certification, then `alter` to lie about it. Options:
// what it says (repo, commit, git_canister), the status, the expression,
// the path it is certified at, and the certificate's own options.
function wellKnown({ info = { repo: REPO, commit: COMMIT, git_canister: GIT }, status = 200, expr = RESPONSE_ONLY, path = ['.well-known', 'ic-git-site', '<$>'],
  certCid = HOST_B, ranges, signer, version = 2, dataFor = null, alter = r => r, streaming = false } = {}) {
  const body = te.encode(JSON.stringify(info));
  const headers = [['Content-Type', 'application/json'], ['Cache-Control', 'no-cache'], ['IC-CertificateExpression', expr]];
  const named = (/headers:\[([^\]]*)\]\}\}\}\}\)$/.exec(expr) || [, ''])[1].replace(/"/g, '').split(',').map(h => h.toLowerCase());
  const covered = headers.map(([k, v]) => [k.toLowerCase(), v]).filter(([k]) => k === 'ic-certificateexpression' || named.includes(k));
  const hash = sha256(concat(rih([...covered, [':ic-cert-status', status]]), sha256(body)));
  let node = level([[hash, leaf(new Uint8Array(0))]]);
  node = level([[new Uint8Array(0), node]]);
  node = level([[sha256(te.encode(expr)), node]]);
  for (const seg of [...path].reverse()) node = level([[seg, node]]);
  const witness = level([['http_expr', node]]);
  const cert = certificate([['certified_data', leaf(dataFor || treeHash(witness))]], { cid: certCid, ranges, signer });
  const r = alter({ status, headers: [...headers, ['IC-Certificate', 'certificate=:' + B64(cert) + ':, tree=:' + B64(enc(witness)) + ':, version=' + version + ', expr_path=:' + B64(enc(['http_expr', ...path])) + ':']], body, streaming });
  return httpResponse(r);
}

// --- git objects of the site: index.html in a tree in a commit.
const PAGE = te.encode('<!doctype html><title>demo</title><script>window.ok = 1;</script>');
function object(type, body) { const raw = concat(te.encode(type + ' ' + body.length + '\0'), body); return { oid: hex(sha('sha1', raw)), raw }; }
const BLOB = object('blob', PAGE);
const TREE = object('tree', concat(te.encode('100644 index.html\0'), unhex(BLOB.oid)));
const COMMIT_OBJ = object('commit', te.encode('tree ' + TREE.oid + '\nauthor a <a> 0 +0000\ncommitter a <a> 0 +0000\n\nsite\n'));
const OBJECTS = Object.fromEntries([BLOB, TREE, COMMIT_OBJ].map(o => [o.oid, o.raw]));
const SITE_COMMIT = COMMIT_OBJ.oid;
const optBlob = b => Uint8Array.from([...te.encode('DIDL'), 2, ...sleb(-18), 1, ...sleb(-19), ...sleb(-5), 1, 0, ...(b ? [1, ...uleb(b.length), ...b] : [0])]);
const optRoot = root => Uint8Array.from([...te.encode('DIDL'), 2, ...sleb(-18), 1, ...sleb(-20), 1, ...uleb(idlHash('root')), ...sleb(-15), 1, 0, 1, ...ctext(root)]);

// --- the registry: records by key, through an EIP-1193 provider.
const word = h => h.padEnd(64, '0');
const record = (commit, hash) => '0x' + word(commit) + hash + (1).toString(16).padStart(64, '0');
function provider(records) {
  return {
    async request({ method, params }) {
      if (method === 'eth_chainId') return '0xaa36a7';
      const data = params[0].data.slice(10), len = parseInt(data.slice(64, 128), 16);
      const key = td.decode(unhex(data.slice(128, 128 + len * 2)));
      return records[key] || '0x' + '0'.repeat(192);
    },
  };
}

// --- the stand-in IC and gateway.
const PAGE_URL = 'https://' + HOST + '.icp0.io/';
const MODULE = 'ab'.repeat(32), FOREIGN = 'ee'.repeat(32), RELEASE = 'd'.repeat(40);
// `hostRecord`: the module ic-git#site-host records (null: no record).
// `registry`: 'down' for a registry that cannot be read.
function world({ controllers = [GIT_B], module = MODULE, answer = wellKnown(), page = PAGE, redirect = null, records = {}, hostRecord = MODULE, registry = 'up' } = {}) {
  const state = certificate([['controllers', leaf(enc(controllers))], ['module_hash', leaf(unhex(module))]]);
  const reply = (b, status = 200) => ({ ok: status === 200, status, redirected: false, url: '', arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) });
  const replied = arg => reply(enc({ status: 'replied', reply: { arg } }));
  const fetch = async (url, init = {}) => {
    if (url === PAGE_URL) return redirect ? { ...reply(page), redirected: true, url: redirect } : reply(page);
    const m = /\/api\/v2\/canister\/([a-z0-9-]+)\/(query|read_state)$/.exec(url);
    if (!m) throw new Error('unexpected fetch ' + url);
    const [, id, kind] = m;
    if (kind === 'read_state') return id === HOST ? reply(enc({ certificate: state })) : reply(new Uint8Array(0), 404);
    const { content } = dec(new Uint8Array(init.body));
    if (id === HOST && content.method_name === 'http_request') return replied(answer);
    if (id === GIT && content.method_name === 'get_site') return replied(optRoot(''));
    if (id === GIT && content.method_name === 'get_object') { const oid = td.decode(content.arg.subarray(8)); return replied(optBlob(OBJECTS[oid] || null)); }
    throw new Error('unexpected query ' + id + ' ' + content.method_name);
  };
  const sitePage = hex(sha256(PAGE));
  const held = { [REPO + '#site']: record(SITE_COMMIT, sitePage), ...(hostRecord ? { 'ic-git#site-host': record(RELEASE, hostRecord) } : {}), ...records };
  const reads = registry === 'down' ? { request: async () => { throw new Error('the endpoint is down'); } } : provider(held);
  // providerOnly: no test here reads the registry over the network.
  return { fetch, rootKey: ROOT_KEY, now: NOW, provider: reads, providerOnly: true, providerName: 'test' };
}

let passed = 0;
const pass = m => { passed++; console.log('PASS  ' + m); };
const failed = (r, id) => { const c = r.checks.find(c => !c.ok); return c ? c.id + ': ' + c.detail : null; };
async function refused(m, opts, id, why) {
  const r = await V.readSiteHost(HOST, opts);
  assert.equal(r.siteHost, false, m + ': taken');
  const bad = r.checks.find(c => !c.ok);
  assert.ok(bad, m + ': no failed check');
  assert.equal(bad.id, id, m + ': failed at ' + bad.id + ' (' + bad.detail + ')');
  if (why) assert.match(bad.detail, why, m);
  pass(m + ' -- ' + bad.id + ': ' + bad.detail);
}

// --- a site host, read and verified.
{
  const r = await V.readSiteHost(HOST, world());
  assert.equal(failed(r), null);
  assert.deepEqual([r.siteHost, r.repo, r.commit, r.controllers, r.moduleHash], [true, REPO, COMMIT, [GIT], MODULE]);
  assert.deepEqual(r.checks.map(c => c.id), ['H1', 'H0', 'H2']);
  pass('a site host: the git canister its only controller, the recorded module, and its certified answer names ' + REPO + ' at ' + COMMIT.slice(0, 12));
}
{
  const r = await V.verify({ siteHost: HOST, ...world({ answer: wellKnown({ info: { repo: REPO, commit: SITE_COMMIT, git_canister: GIT } }) }) });
  assert.equal(failed(r), null, JSON.stringify(r.checks));
  assert.equal(r.verified, true);
  assert.deepEqual(r.checks.map(c => c.id), ['H1', 'H0', 'H2', 'R', 'B', 'D', 'E']);
  assert.deepEqual([r.repo, r.key, r.host, r.siteHost, r.url, r.path], [REPO, REPO + '#site', GIT, HOST, PAGE_URL, 'index.html']);
  assert.ok(r.policy.startsWith("script-src 'sha256-"), r.policy);
  assert.ok(!/sandbox/.test(r.policy), 'no sandbox at an origin of its own');
  pass('verify at a site host: H1 H0 H2 R B D E, objects from the git canister, its policy with no sandbox');
}
{
  // The host still serves the commit before; the page is the same.
  const r = await V.verify({ siteHost: HOST, ...world() });
  assert.equal(r.verified, true);
  assert.match(r.checks.find(c => c.id === 'D').detail, /serves commit cccccccccccc, whose page is the same/);
  pass('a host serving another commit with the same page verifies, and says so');
}
{
  const r = await V.verify({ siteHost: HOST, repo: 'other', ...world() });
  assert.equal(r.verified, false);
  assert.equal(failed(r).slice(0, 3), 'H3:');
  pass('verify refuses a host serving another repo than the one asked for -- ' + failed(r));
}
{
  const r = await V.verify({ siteHost: HOST, ...world({ redirect: 'https://elsewhere.example/' }) });
  assert.equal(r.verified, false);
  assert.match(failed(r), /^S: it was redirected/);
  pass('verify refuses a site host page that was redirected -- ' + failed(r));
}
{
  const r = await V.verify({ siteHost: HOST, ...world({ page: te.encode('<!doctype html><script>steal()</script>') }) });
  assert.equal(r.verified, false);
  assert.deepEqual(r.checks.filter(c => !c.ok).map(c => c.id), ['B', 'D']);
  pass('verify refuses a page that is not the recorded one (B, D)');
}
{
  const r = await V.verify({ siteHost: HOST, ...world({ controllers: [OTHER_B] }) });
  assert.equal(r.verified, false);
  assert.deepEqual(r.checks.map(c => c.id), ['H1']);
  pass('verify stops at H1 for a canister that is no site host');
}

// --- a foreign canister handed to the git canister (the audit of
// 2026-12-21, H1). Its module is its author's: it certifies, validly,
// that it serves this repo at this commit for the pinned git canister, and
// its controllers were then set to the git canister alone. Everything the
// IC certifies about it is what a site host's certificate shows, but for
// the module.
{
  const foreign = () => world({ module: FOREIGN, answer: wellKnown({ info: { repo: REPO, commit: SITE_COMMIT, git_canister: GIT } }) });
  await refused('a foreign module in a canister handed to the git canister, certifying this repo\'s name', foreign(), 'H0', /runs module eeeeeeeeeeeeeeee\.\.\., where ic-git#site-host records abababababababab\.\.\. \(commit dddddddddddd\): not ic-git's site host module/);
  const r = await V.verify({ siteHost: HOST, ...foreign() });
  assert.equal(r.verified, false);
  assert.deepEqual(r.checks.map(c => [c.id, c.ok]), [['H1', true], ['H0', false]]);
  assert.equal(r.policy, undefined, 'no policy for it');
  pass('verify stops at H0 for it: its page, the recorded one or not, is not verified at its origin');
}
await refused('any canister while the registry holds no ic-git#site-host record', world({ hostRecord: null }), 'H0', /holds no ic-git#site-host record/);
await refused('...or while the record cannot be read', world({ registry: 'down' }), 'H0', /record could not be read \(test read failed: the endpoint is down\)/);
{
  // A record on another chain is no record: the wallet says it is elsewhere.
  const w = world();
  const elsewhere = { request: async a => a.method === 'eth_chainId' ? '0x1' : w.provider.request(a) };
  await refused('...or is read on another chain', { ...w, provider: elsewhere }, 'H0', /is on chain 1, not/);
}

// --- each way the answer, the certificate or the state can lie.
await refused('a canister someone else controls', world({ controllers: [OTHER_B] }), 'H1', /no site host of the git canister/);
await refused('...or beside the git canister', world({ controllers: [GIT_B, OTHER_B] }), 'H1', /no site host/);
await refused('...or nobody', world({ controllers: [] }), 'H1', /controlled by nobody/);
await refused('an answer naming another git canister (a canister made elsewhere, then handed over)',
  world({ answer: wellKnown({ info: { repo: REPO, commit: COMMIT, git_canister: STRANGER } }) }), 'H2', /names .* as the git canister/);
await refused('an answer altered after it was certified (another repo)',
  world({ answer: wellKnown({ alter: r => ({ ...r, body: te.encode(JSON.stringify({ repo: 'victim', commit: COMMIT, git_canister: GIT })) }) }) }), 'H2', /not the one its certificate covers/);
await refused('...another status', world({ answer: wellKnown({ alter: r => ({ ...r, status: 203 }) }) }), 'H2', /not the one its certificate covers/);
await refused('...a certified header changed', world({ answer: wellKnown({ alter: r => ({ ...r, headers: r.headers.map(([k, v]) => k === 'Content-Type' ? [k, 'text/html'] : [k, v]) }) }) }), 'H2', /not the one/);
await refused('...a certified header added', world({ answer: wellKnown({ alter: r => ({ ...r, headers: [...r.headers, ['Location', '/x']] }) }) }), 'H2', /not the one/);
{
  const r = await V.readSiteHost(HOST, world({ answer: wellKnown({ alter: r => ({ ...r, headers: [...r.headers, ['X-Gateway', 'added']] }) }) }));
  assert.equal(r.siteHost, true, failed(r));
  pass('an uncertified header added on the way does not matter');
}
await refused('a certificate signed by another key', world({ answer: wellKnown({ signer: WRONG_SK }) }), 'H2', /not signed/);
await refused('a certificate of another canister\'s data', world({ answer: wellKnown({ certCid: OTHER_B }) }), 'H2', /no certified data for it/);
await refused('a canister outside its subnet\'s delegated ranges', world({ answer: wellKnown({ ranges: [[canister(100), canister(200)]] }) }), 'H2', /outside the ranges/);
await refused('a witness of other data', world({ answer: wellKnown({ dataFor: new Uint8Array(32) }) }), 'H2', /witness .* not of its certified data/);
await refused('an answer certified only at a wildcard', world({ answer: wellKnown({ path: ['<*>'] }) }), 'H2', /not the one its certificate covers/);
await refused('...as a host that serves no commit answers', world({ answer: wellKnown({ path: ['<*>'], status: 404 }) }), 'H2', /serves no commit/);
await refused('an expression this reader does not take', world({ answer: wellKnown({ expr: FULL }) }), 'H2', /expression this reader does not take/);
await refused('a certificate of version 1', world({ answer: wellKnown({ version: 1 }) }), 'H2', /version 2/);
await refused('an answer with no certificate', world({ answer: wellKnown({ alter: r => ({ ...r, headers: r.headers.filter(([k]) => k !== 'IC-Certificate') }) }) }), 'H2', /no certificate/);
await refused('two certificates', world({ answer: wellKnown({ alter: r => ({ ...r, headers: [...r.headers, r.headers.find(([k]) => k === 'IC-Certificate')] }) }) }), 'H2', /no certificate/);
await refused('an answer with a streaming strategy (a func the core does not read)', world({ answer: wellKnown({ streaming: true }) }), 'H2', /candid/);
await refused('an answer naming no commit', world({ answer: wellKnown({ info: { repo: REPO, commit: null, git_canister: GIT } }) }), 'H2', /no repo and commit/);

// --- judge: the site host as a backend, held to ic-git#site-host.
const judged = async opts => (await V.checkBackends(REPO, { ...world(opts), canisters: [HOST] })).backends[0];
{
  const b = await judged({});
  assert.deepEqual([b.kind, b.ok, b.warn], ['approved', true, false], b.detail);
  pass('a site host running the module ic-git#site-host records is approved -- ' + b.detail);
}
{
  const b = await judged({ module: FOREIGN });
  assert.deepEqual([b.kind, b.ok, b.warn], ['blocked', false, false], b.detail);
  assert.match(b.detail, /controlled by the git canister alone, but runs module eeeeeeeeeeeeeeee.*not ic-git's site host module/);
  pass('a canister the git canister controls running another module is blocked -- ' + b.detail);
  const r = await V.checkBackends(REPO, { ...world({ module: FOREIGN }), canisters: [HOST] });
  assert.deepEqual([r.ok, r.warn, r.allowed, r.check.ok], [false, false, [], false]);
  pass('...so check G fails, and no call to it is allowed');
}
{
  const b = await judged({ hostRecord: null });
  assert.deepEqual([b.kind, b.ok, b.warn], ['blocked', false, false], b.detail);
  assert.match(b.detail, /holds no ic-git#site-host record/);
  pass('one with no record is blocked -- ' + b.detail);
}
{
  const b = await judged({ registry: 'down' });
  assert.deepEqual([b.kind, b.ok, b.warn], ['unreadable', false, false], b.detail);
  assert.match(b.detail, /record could not be read/);
  pass('one whose record cannot be read is unreadable, and not allowed -- ' + b.detail);
}
{
  const r = await V.checkBackends(REPO, { ...world(), canisters: undefined, siteHost: HOST, host: GIT,
    fetch: async (url, init) => /\/api\/demo\/info$/.test(url) ? { ok: true, json: async () => ({}) } : world().fetch(url, init) }).catch(e => e);
  assert.ok(!(r instanceof Error), String(r));
  assert.deepEqual(r.backends.filter(b => b.canister === HOST).map(b => b.kind), ['approved'], 'the site host is among the judged');
  pass('checkBackends judges the site host the page is at (siteHost)');
}

// --- the real module, as a local replica answered it.
{
  const cap = JSON.parse(read('./vectors/site_host_local.json'));
  const replies = alter => async url => {
    const h = url.endsWith('/read_state') ? cap.read_state_hex : url.endsWith('/query') ? alter(cap.http_request_reply_hex) : null;
    if (!h) throw new Error('unexpected fetch ' + url);
    const b = unhex(h);
    return { ok: true, status: 200, arrayBuffer: async () => b.buffer };
  };
  // The registry of this test, recording the module the replica ran.
  const recorded = module => ({ provider: provider({ 'ic-git#site-host': record(RELEASE, module) }), providerOnly: true, providerName: 'test' });
  const opts = (alter, module = cap.module_hash) => ({ fetch: replies(alter), rootKey: cap.root_key, git: cap.git, now: cap.time + 1000, ...recorded(module) });
  const r = await V.readSiteHost(cap.canister, opts(h => h));
  assert.equal(failed(r), null);
  assert.deepEqual([r.siteHost, r.repo, r.commit, r.moduleHash, r.controllers], [true, cap.repo, cap.commit, cap.module_hash, [cap.git]]);
  pass('the real site host module\'s replies (a local replica, ' + cap.captured.slice(0, 10) + ') read as ' + r.repo + ' at ' + r.commit.slice(0, 12));
  const name = hex(te.encode('"repo":"' + cap.repo + '"'));
  assert.equal(cap.http_request_reply_hex.split(name).length, 2, 'the repo is named once in the reply');
  const bad = await V.readSiteHost(cap.canister, opts(h => h.replace(name, hex(te.encode('"repo":"' + cap.repo.slice(0, -1) + 'x"')))));
  assert.equal(bad.siteHost, false);
  assert.match(failed(bad), /^H2: its answer is not the one its certificate covers/);
  pass('...and refused with the repo\'s name changed in its body -- ' + failed(bad));
  const old = await V.readSiteHost(cap.canister, opts(h => h, MODULE));
  assert.equal(old.siteHost, false);
  assert.match(failed(old), /^H0: it runs module /);
  pass('...and while the record names another module (a release under way) -- ' + failed(old));
}

console.log(`\nsite host reader: ${passed} checks passed`);
