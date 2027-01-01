#!/usr/bin/env node
// Checks the certified reader, Verifier.readCanisterState (core/verifier.js,
// with the vendored BLS verifier core/bls12-381.js):
//   - fixed vectors: read_state replies captured from mainnet
//     (tools/vectors/read_state.json) verify, and yield the module hash,
//     controllers and subnet they held when captured;
//   - a tamper suite: each way a certificate can lie is caught by the check
//     that owns it, and nothing tampered is ever reported certified --
//     a flipped signature, an altered leaf, a wrong root key, a canister
//     outside the delegated ranges, a nested delegation, a pruned path, a
//     reply with no certificate, a reply or a certificate cut short at any
//     byte or with a byte after it, and the core loaded without the BLS code;
//   - freshness: a certificate older than the bound is stale, not failed;
//   - checkBackends, offline over the same vectors: a canister under the NNS
//     root is a system canister; one under anyone else is ungoverned and
//     warned; one under ic-git alone is approved only when its certified
//     module hash is the <repo>#app record's, blocked otherwise or with no
//     record, and unreadable when its certificate fails -- and only the
//     approved and system and ungoverned ones are allowed; and ic-git under
//     its governor (tools/vectors/read_state_governed.json, captured after
//     the handover of 2026-12-09) is approved only when the governor is the pinned one --
//     no controllers, the pinned module -- and ic-git runs what
//     ic-git#canister records, warned (never blocked) otherwise;
//   - with --live: umobs and the ICP ledger verify against mainnet now, and
//     the pinned root key is the one /api/v2/status reports.
//
//   node tools/certified-test.mjs           # offline
//   node tools/certified-test.mjs --live    # plus mainnet
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
globalThis.crypto ??= webcrypto;

const read = p => readFileSync(new URL(p, import.meta.url), 'utf8');
const bls = read('../core/bls12-381.js'), core = read('../core/verifier.js');
const load = withBls => new Function((withBls ? bls + '\n' : '') + core + '\nreturn Verifier;')();
const Verifier = load(true);
const vectors = JSON.parse(read('./vectors/read_state.json'));
const governed = JSON.parse(read('./vectors/read_state_governed.json'));

const te = new TextEncoder(), td = new TextDecoder();
const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const sha256 = b => new Uint8Array(createHash('sha256').update(b).digest());
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };

// CBOR enough to take a certificate apart and put it back: maps keep key
// order, so an untouched certificate re-encodes to the same bytes.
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
function enc(v, tag = true) {
  const out = tag ? [0xd9, 0xd9, 0xf7] : [];
  const head = (mt, n) => { if (n < 24) out.push((mt << 5) | n); else if (n < 256) out.push((mt << 5) | 24, n); else if (n < 65536) out.push((mt << 5) | 25, n >> 8, n & 255); else out.push((mt << 5) | 26, n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255); };
  const item = v => {
    if (typeof v === 'number') { if (v < 0) head(1, -1 - v); else head(0, v); }
    else if (typeof v === 'string') { const u = te.encode(v); head(3, u.length); out.push(...u); }
    else if (v instanceof Uint8Array) { head(2, v.length); out.push(...v); }
    else if (Array.isArray(v)) { head(4, v.length); for (const x of v) item(x); }
    else { const k = Object.keys(v); head(5, k.length); for (const x of k) { item(x); item(v[x]); } }
  };
  item(v);
  return Uint8Array.from(out);
}
const sep = s => concat(Uint8Array.of(s.length), te.encode(s));
const treeHash = t => t[0] === 0 ? sha256(sep('ic-hashtree-empty'))
  : t[0] === 1 ? sha256(concat(sep('ic-hashtree-fork'), treeHash(t[1]), treeHash(t[2])))
  : t[0] === 2 ? sha256(concat(sep('ic-hashtree-labeled'), t[1], treeHash(t[2])))
  : t[0] === 3 ? sha256(concat(sep('ic-hashtree-leaf'), t[1])) : t[1];
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
// The labeled node at `path` (so a test can alter or prune it in place).
function nodeAt(t, path) {
  const find = (n, label) => n[0] === 2 ? (eq(n[1], label) ? n : null) : n[0] === 1 ? find(n[1], label) ?? find(n[2], label) : null;
  let n = t;
  for (const s of path) { n = find(n, typeof s === 'string' ? te.encode(s) : s); assert.ok(n, 'path present'); if (s !== path[path.length - 1]) n = n[2]; }
  return n;
}

let passed = 0;
const pass = m => { passed++; console.log('PASS  ' + m); };
const UMOBS = 'umobs-yiaaa-aaaab-agyrq-cai', LEDGER = 'ryjl3-tyaaa-aaaaa-aaaba-cai';
const reply = bytes => ({ fetch: async () => ({ ok: true, status: 200, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) }) });
// A reader over `body`, dated a second after the certificate it holds.
const run = (id, body, extra = {}, V = Verifier) => V.readCanisterState(id, { ...reply(body), now: vectors[id].time + 1000, ...extra });
const failedAt = (r, want) => {
  assert.equal(r.certified, false, 'must not be certified');
  const bad = r.checks.filter(c => !c.ok).map(c => c.id);
  assert.deepEqual(bad, [want], 'expected ' + want + ' to fail, got ' + JSON.stringify(r.checks.filter(c => !c.ok)));
  return r.checks.find(c => c.id === want).detail;
};

for (const [id, v] of Object.entries(vectors)) {
  const r = await run(id, unhex(v.reply_hex));
  assert.equal(r.certified, true, JSON.stringify(r.checks));
  assert.equal(r.moduleHash, v.moduleHash);
  assert.deepEqual(r.controllers, v.controllers);
  assert.equal(r.subnet, v.subnet);
  assert.equal(r.time, v.time);
  assert.equal(r.stale, false);
  assert.equal(r.checks.length, 5);
  pass(`${id}: the captured certificate verifies (${v.subnet ? 'delegated to ' + v.subnet.slice(0, 5) : 'signed by the root key'}), module ${v.moduleHash.slice(0, 8)}..., ${v.controllers.length} controller`);
}

// Freshness is a flag on a verified result, in either direction.
{
  const body = unhex(vectors[UMOBS].reply_hex);
  const old = await run(UMOBS, body, { now: vectors[UMOBS].time + 6 * 60_000 });
  assert.equal(old.certified, true); assert.equal(old.stale, true);
  assert.match(old.checks.find(c => c.id === 'C4').detail, /^STALE/);
  const future = await run(UMOBS, body, { now: vectors[UMOBS].time - 6 * 60_000 });
  assert.equal(future.certified, true); assert.equal(future.stale, true);
  const edge = await run(UMOBS, body, { now: vectors[UMOBS].time + 5 * 60_000 });
  assert.equal(edge.stale, false);
  const tight = await run(UMOBS, body, { now: vectors[UMOBS].time + 2000, freshMs: 1000 });
  assert.equal(tight.stale, true);
  pass('a certificate past the freshness bound (default 5 min) is certified and stale, not failed');
}

// --- tamper suite, on the delegated certificate (umobs) and the direct one (ledger)
const parts = id => { const body = dec(unhex(vectors[id].reply_hex)); const cert = dec(body.certificate); return { body, cert }; };
const rebuild = (body, cert) => enc({ ...body, certificate: enc(cert) });

for (const id of [UMOBS, LEDGER]) {
  const { body, cert } = parts(id);
  assert.ok(eq(rebuild(body, cert), unhex(vectors[id].reply_hex)), 'the test codec reproduces the reply byte for byte');

  let c = structuredClone(cert); c.signature[7] ^= 1;
  assert.match(failedAt(await run(id, rebuild(body, c)), 'C3'), /does not verify/);
  c = structuredClone(cert); c.signature = Uint8Array.of(...c.signature.subarray(0, 47)); // 47 bytes: not a point
  assert.match(failedAt(await run(id, rebuild(body, c)), 'C3'), /does not verify/);
  pass(`${id}: a tampered or malformed signature fails C3`);

  c = structuredClone(cert);
  // The canister's id bytes: the one label under /canister in this reply.
  const firstLabel = n => n[0] === 2 ? n[1] : n[0] === 1 ? firstLabel(n[1]) ?? firstLabel(n[2]) : null;
  const cid = firstLabel(nodeAt(c.tree, ['canister'])[2]);
  const leaf = nodeAt(c.tree, ['canister', cid, 'module_hash'])[2];
  assert.equal(leaf[0], 3); leaf[1][0] ^= 1;
  assert.match(failedAt(await run(id, rebuild(body, c)), 'C3'), /does not verify/);
  pass(`${id}: an altered module hash leaf breaks the signed root (C3)`);

  c = structuredClone(cert);
  const t = nodeAt(c.tree, ['time'])[2]; t[1] = Uint8Array.of(...t[1]); t[1][0] ^= 1;
  failedAt(await run(id, rebuild(body, c)), 'C3');
  pass(`${id}: an altered time leaf breaks the signed root (C3)`);

  // A pruned subtree keeps the root (its hash stands in), so the signature
  // holds and the reader must notice the value is simply not shown.
  c = structuredClone(cert);
  const node = nodeAt(c.tree, ['canister', cid, 'module_hash']);
  node[2] = [4, treeHash(node[2])];
  assert.match(failedAt(await run(id, rebuild(body, c)), 'C5'), /pruned/);
  c = structuredClone(cert);
  const ctl = nodeAt(c.tree, ['canister', cid, 'controllers']);
  ctl[2] = [4, treeHash(ctl[2])];
  assert.match(failedAt(await run(id, rebuild(body, c)), 'C5'), /pruned/);
  pass(`${id}: a pruned module hash or controllers is "not shown", never a value (C5)`);

  const badKey = Verifier.DEFAULTS.rootKey.slice(0, -2) + (Verifier.DEFAULTS.rootKey.endsWith('ae') ? 'af' : 'ae');
  const r = await run(id, rebuild(body, cert), { rootKey: badKey });
  assert.match(failedAt(r, cert.delegation ? 'C2' : 'C3'), cert.delegation ? /not signed by the NNS root key/ : /does not verify/);
  pass(`${id}: under another root key nothing verifies (${cert.delegation ? 'C2, the delegation' : 'C3, the certificate'})`);

  const noBls = await run(id, rebuild(body, cert), {}, load(false));
  assert.match(failedAt(noBls, cert.delegation ? 'C2' : 'C3'), /BLS verifier not loaded/);
  pass(`${id}: without core/bls12-381.js the certificate is reported unverified, not trusted`);
}

{
  const { body, cert } = parts(UMOBS);
  // umobs's certificate asked about the ledger: the ledger is on another
  // subnet, so the delegation does not cover it (and the tree would not
  // hold its paths either; the range check comes first).
  assert.match(failedAt(await run(LEDGER, rebuild(body, cert), { now: vectors[UMOBS].time + 1000 }), 'C2'), /outside the ranges/);
  pass('a certificate from one subnet does not speak for a canister on another (C2)');

  let c = structuredClone(cert);
  const dc = dec(c.delegation.certificate);
  dc.delegation = { subnet_id: c.delegation.subnet_id, certificate: c.delegation.certificate };
  c.delegation = { ...c.delegation, certificate: enc(dc) };
  assert.match(failedAt(await run(UMOBS, rebuild(body, c)), 'C2'), /delegation of its own/);
  pass('a delegation certificate carrying its own delegation is refused (C2)');

  c = structuredClone(cert);
  const ranges = nodeAt(dec(c.delegation.certificate).tree, ['subnet', c.delegation.subnet_id, 'canister_ranges']);
  const dc2 = dec(c.delegation.certificate);
  nodeAt(dc2.tree, ['subnet', c.delegation.subnet_id, 'canister_ranges'])[2] = [4, treeHash(ranges[2])];
  c.delegation = { ...c.delegation, certificate: enc(dc2) };
  assert.match(failedAt(await run(UMOBS, rebuild(body, c)), 'C2'), /no canister ranges/);
  pass('a delegation that hides its canister ranges is refused (C2)');

  // The delegation's own signature, altered: the subnet key is then
  // anyone's claim.
  c = structuredClone(cert);
  const dc3 = dec(c.delegation.certificate); dc3.signature[3] ^= 1;
  c.delegation = { ...c.delegation, certificate: enc(dc3) };
  assert.match(failedAt(await run(UMOBS, rebuild(body, c)), 'C2'), /not signed by the NNS root key/);
  pass('a delegation certificate with an altered signature is refused (C2)');

  // The time leaf pruned: a verified certificate with no date is a failure,
  // since freshness could not be judged.
  c = structuredClone(cert);
  const tn = nodeAt(c.tree, ['time']); tn[2] = [4, treeHash(tn[2])];
  assert.match(failedAt(await run(UMOBS, rebuild(body, c)), 'C4'), /no \/time/);
  pass('a certificate that hides /time fails C4');

  assert.match(failedAt(await run(UMOBS, enc({ nothing: 1 })), 'C1'), /no certificate/);
  const http = await Verifier.readCanisterState(UMOBS, { fetch: async () => ({ ok: false, status: 503 }) });
  assert.match(failedAt(http, 'C1'), /HTTP 503/);
  assert.match(failedAt(await Verifier.readCanisterState('not-a-canister', {}), 'C1'), /bad canister id/);
  pass('a reply without a certificate, an HTTP error, and a bad id fail C1 before anything is believed');
}

// --- where the bytes end. The CBOR reader once indexed its buffer bare: a
// read past the end gave undefined, which arithmetic made a number of, so
// a reply cut short decoded to something, and bytes after a complete value
// were never looked at. Every proper prefix of a reply is refused as
// truncated, and a reply or a certificate with a byte after it as over-long,
// at C1, before anything is believed.
for (const id of [UMOBS, LEDGER]) {
  const whole = unhex(vectors[id].reply_hex);
  for (let n = 0; n < whole.length; n++) {
    const detail = failedAt(await run(id, whole.slice(0, n)), 'C1');
    assert.match(detail, /^cbor: truncated/, n + ' of ' + whole.length + ' bytes: ' + detail);
  }
  assert.match(failedAt(await run(id, concat(whole, Uint8Array.of(0))), 'C1'), /^cbor: 1 bytes follow the value/);
  const { body, cert } = parts(id);
  assert.match(failedAt(await run(id, enc({ ...body, certificate: concat(enc(cert), Uint8Array.of(0xf6)) })), 'C1'), /^cbor: 1 bytes follow the value/);
  assert.match(failedAt(await run(id, enc({ ...body, certificate: enc(cert).slice(0, -1) })), 'C1'), /^cbor: truncated/);
  pass(`${id}: each of the reply's ${whole.length} proper prefixes is refused as truncated, and a reply or a certificate with a byte after it as over-long (C1)`);
}
// The delegation's certificate, inside the signed-over envelope but not
// itself under the outer signature, is read the same way (C2).
{
  const { body, cert } = parts(UMOBS);
  for (const [what, bytes, want] of [
    ['a byte after it', concat(cert.delegation.certificate, Uint8Array.of(0)), /^cbor: 1 bytes follow the value/],
    ['its last byte gone', cert.delegation.certificate.slice(0, -1), /^cbor: truncated/]]) {
    const c = structuredClone(cert);
    c.delegation = { ...c.delegation, certificate: bytes };
    assert.match(failedAt(await run(UMOBS, rebuild(body, c)), 'C2'), want, what);
  }
  pass('a delegation certificate with a byte after it, or one short, is refused (C2)');
}

// --- forged shapes. A hash tree's labels, leaves and pruned hashes are byte
// strings, and so are the bounds of a delegation's canister ranges. The
// reader once took other CBOR in their place: an array hashed as its
// elements taken mod 256, so the signature still held, while the
// comparisons read it otherwise -- a label given as an array of text
// strings matched any canister id, and range bounds shifted by 256
// covered every canister. Each shape is refused before the tree is read.
{
  const asText = b => Array.from(b, x => String(x));
  const firstUnder = (t, path) => { const first = n => n[0] === 2 ? n : n[0] === 1 ? first(n[1]) ?? first(n[2]) : null; return first(nodeAt(t, path)[2]); };
  const others = ['34koz-jyaaa-aaaab-ahejq-cai', UMOBS, 'kdnwp-tqaaa-aaaab-ahhaa-cai'];
  const at = (id, bytes, time) => Verifier.readCanisterState(id, { ...reply(bytes), now: time + 1000 });

  // The ledger's certificate (signed by the root key itself), its canister
  // label as an array of text strings, offered for other canisters.
  {
    const { body, cert } = parts(LEDGER), time = vectors[LEDGER].time;
    const c = structuredClone(cert);
    const node = firstUnder(c.tree, ['canister']);
    node[1] = asText(node[1]);
    const forged = rebuild(body, c);
    for (const id of others) assert.match(failedAt(await at(id, forged, time), 'C3'), /malformed hash tree/);
    const be = await Verifier.checkBackends('x', { ...reply(forged), now: time + 1000, canisters: [others[0]] });
    assert.equal(be.backends[0].kind, 'unreadable'); assert.ok(!be.ok); assert.ok(!be.allowed.includes(others[0]));
    pass('a canister label given as an array of text strings is refused (C3), not read as another canister\'s state');
  }

  // umobs's certificate (delegated), offered for the ledger on another
  // subnet: the label as above, and the range leaf as an array of integers
  // whose first range starts 256 lower and ends 256 higher.
  {
    const { body, cert } = parts(UMOBS), time = vectors[UMOBS].time;
    const c = structuredClone(cert);
    const node = firstUnder(c.tree, ['canister']);
    node[1] = asText(node[1]);
    const dc = dec(c.delegation.certificate);
    const leaf = nodeAt(dc.tree, ['subnet', c.delegation.subnet_id, 'canister_ranges'])[2];
    const ranges = dec(leaf[1]), bytes = Array.from(leaf[1]);
    const idx = (needle, from) => { for (let i = from; i + needle.length <= bytes.length; i++) if (needle.every((x, k) => bytes[i + k] === x)) return i; return -1; };
    const lo = idx(Array.from(ranges[0][0]), 0), hi = idx(Array.from(ranges[0][1]), lo + ranges[0][0].length);
    assert.ok(lo >= 0 && hi > lo, 'the first range is in the leaf');
    bytes[lo] -= 256; bytes[hi] += 256;
    leaf[1] = bytes;
    c.delegation = { ...c.delegation, certificate: enc(dc) };
    assert.match(failedAt(await at(LEDGER, rebuild(body, c), time), 'C2'), /malformed hash tree/);
    pass('a delegation whose range leaf is an array of shifted integers is refused (C2), not taken to cover every canister');
  }

  // Every other shape that is not the spec's: a pruned hash that is not 32
  // bytes, a leaf or label that is not a byte string even when its values
  // are bytes, a node with an extra element, an unknown tag.
  {
    const { body, cert } = parts(LEDGER), time = vectors[LEDGER].time;
    const cid = firstUnder(cert.tree, ['canister'])[1];
    const shapes = {
      'a pruned hash of 33 bytes': t => { const n = nodeAt(t, ['canister', cid, 'controllers']); n[2] = [4, Uint8Array.of(...treeHash(n[2]), 0)]; },
      'a pruned hash of 31 bytes': t => { const n = nodeAt(t, ['canister', cid, 'controllers']); n[2] = [4, treeHash(n[2]).subarray(1)]; },
      'a label as an array of byte values': t => { const n = nodeAt(t, ['time']); n[1] = Array.from(n[1]); },
      'a label as a text string': t => { const n = nodeAt(t, ['time']); n[1] = 'time'; },
      'a leaf as an array of byte values': t => { const n = nodeAt(t, ['time']); n[2][1] = Array.from(n[2][1]); },
      'a labeled node with a fourth element': t => { nodeAt(t, ['time']).push(Uint8Array.of(0)); },
      'a node with an unknown tag': t => { const n = nodeAt(t, ['time']); n[2] = [5, n[2][1]]; },
      'a node that is not an array': t => { const n = nodeAt(t, ['time']); n[2] = { 0: 3, 1: n[2][1] }; },
    };
    for (const [what, edit] of Object.entries(shapes)) {
      const c = structuredClone(cert); edit(c.tree);
      assert.match(failedAt(await at(LEDGER, rebuild(body, c), time), 'C3'), /malformed hash tree/, what);
    }
    pass(`${Object.keys(shapes).length} more shapes outside the spec's hash tree are refused as malformed (C3)`);
  }
}

// --- checkBackends: the judgment over the reads
{
  const umobs = vectors[UMOBS], ledger = vectors[LEDGER];
  const owner = umobs.controllers[0]; // umobs's one controller
  // read_state by canister id; anything else is the site's /info.
  const fetchFor = (info, tamper) => async (url) => {
    const id = /canister\/([a-z0-9-]+)\/read_state/.exec(url);
    if (id) {
      const v = vectors[id[1]];
      if (!v) return { ok: false, status: 404 };
      let bytes = unhex(v.reply_hex);
      if (tamper === id[1]) { bytes = Uint8Array.from(bytes); bytes[bytes.length - 20] ^= 1; }
      return { ok: true, status: 200, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) };
    }
    return { ok: true, status: 200, json: async () => info };
  };
  // A registry whose <repo>#app record is (commit, hash), or none.
  const word = h => h.padEnd(64, '0');
  const registry = rec => ({ request: async ({ method }) => method === 'eth_chainId' ? '0xaa36a7'
    : rec ? '0x' + word('ab'.repeat(20)) + rec + (1_700_000_000).toString(16).padStart(64, '0') : '0x' + '0'.repeat(192) });
  const base = { now: umobs.time + 1000, provider: registry(null), providerOnly: true, providerName: 'stub' };
  const judge = (ids, extra = {}) => Verifier.checkBackends('r', { ...base, canisters: ids, fetch: fetchFor({}), ...extra });

  let r = await judge([LEDGER]);
  assert.equal(r.backends[0].kind, 'system'); assert.ok(r.ok && !r.warn); assert.deepEqual(r.allowed, [LEDGER]);
  pass('a canister controlled by the NNS root is a system canister: allowed');

  r = await judge([UMOBS]);
  assert.equal(r.backends[0].kind, 'ungoverned'); assert.ok(r.ok && r.warn); assert.match(r.backends[0].detail, /without a vote/);
  pass('a canister under anyone else is ungoverned: allowed, warned');

  // With "ic-git" being umobs's controller, umobs reads as governed by it.
  r = await judge([UMOBS], { canister: owner, provider: registry(umobs.moduleHash) });
  assert.equal(r.backends[0].kind, 'approved'); assert.ok(r.ok && !r.warn); assert.match(r.backends[0].detail, /approved build of commit abababab/);
  pass('under ic-git alone with the recorded module hash: approved');
  r = await judge([UMOBS], { canister: owner, provider: registry('11'.repeat(32)) });
  assert.equal(r.backends[0].kind, 'blocked'); assert.ok(!r.ok); assert.deepEqual(r.allowed, []); assert.match(r.backends[0].detail, /runs module 2bfd2127/);
  pass('under ic-git alone with another module hash: blocked');
  r = await judge([UMOBS], { canister: owner });
  assert.equal(r.backends[0].kind, 'blocked'); assert.match(r.backends[0].detail, /no "r#app" record/);
  pass('under ic-git alone with no record: blocked');
  r = await judge([UMOBS], { canister: owner, provider: { request: async () => { throw new Error('rpc down'); } } });
  assert.equal(r.backends[0].kind, 'unreadable'); assert.match(r.backends[0].detail, /record could not be read/);
  pass('under ic-git alone with the registry unreachable: unreadable, not allowed');
  // An answer that is not three ABI words, as hex, or whose words a
  // bytes20 and a uint64 do not fill, is no answer of the registry's: the
  // record is unread, which is neither approved nor "no record". The core
  // once looked at its length alone.
  const good = '0x' + word('ab'.repeat(20)) + umobs.moduleHash + (1_700_000_000).toString(16).padStart(64, '0');
  const answering = ret => ({ request: async ({ method }) => method === 'eth_chainId' ? '0xaa36a7' : ret });
  r = await judge([UMOBS], { canister: owner, provider: answering(good) });
  assert.equal(r.backends[0].kind, 'approved');
  r = await judge([UMOBS], { canister: owner, provider: answering(good.toUpperCase().replace('0X', '0x')) });
  assert.equal(r.backends[0].kind, 'approved', 'hex in capitals is the same record');
  for (const [what, ret] of [
    ['no 0x', good.slice(2)], ['a word more', good + '0'.repeat(64)], ['a digit short', good.slice(0, -1)], ['a digit more', good + '0'],
    ['not hex', good.slice(0, 100) + 'zz' + good.slice(102)], ['not text', 7], ['nothing', undefined], ['null', null],
    ['a bytes20 that overflows its 20 bytes', good.slice(0, 42) + 'f' + good.slice(43)],
    ['a uint64 that overflows its 8 bytes', good.slice(0, 130) + '1' + good.slice(131)],
  ]) {
    r = await judge([UMOBS], { canister: owner, provider: answering(ret) });
    assert.equal(r.backends[0].kind, 'unreadable', what + ': ' + JSON.stringify(r.backends[0]));
    assert.match(r.backends[0].detail, /record could not be read: the registry's answer/, what);
    assert.ok(!r.ok, what);
  }
  r = await judge([UMOBS], { canister: owner, provider: answering('0x') });
  assert.equal(r.backends[0].kind, 'blocked'); assert.match(r.backends[0].detail, /no "r#app" record/);
  pass('a registry answer that is not three ABI words of hex, or overflows a word, is unread: unreadable, never a record');
  // The chain a provider names, as hex or it is no chain's.
  for (const chain of ['0xaa36a7 and more', 'aa36a7', 11155111, '11155111', '', null]) {
    r = await judge([UMOBS], { canister: owner, provider: { request: async ({ method }) => method === 'eth_chainId' ? chain : good } });
    assert.equal(r.backends[0].kind, 'unreadable', JSON.stringify(chain));
  }
  pass('a provider whose eth_chainId is not a chain id, as hex, is on no chain: nothing is read through it');

  r = await judge([UMOBS], { fetch: fetchFor({}, UMOBS) });
  assert.equal(r.backends[0].kind, 'unreadable'); assert.ok(!r.ok); assert.match(r.backends[0].detail, /could not be certified/);
  pass('a canister whose certificate fails is unreadable: not allowed');

  // Stale is a warning on an allowed verdict, and says so -- not that the
  // backend is ungoverned.
  r = await judge([LEDGER], { now: ledger.time + 10 * 60_000 });
  assert.equal(r.backends[0].kind, 'system'); assert.ok(r.ok && r.warn); assert.match(r.backends[0].detail, /stale \(10 min old\)/);
  assert.equal(r.warning, "a backend's certificate is stale");
  pass('a stale certificate warns on an otherwise allowed backend, in its own words');

  // The default list: ic-git, the system canisters, and the site's app
  // canister from /info; the vectors cover two of them, the rest 404.
  r = await Verifier.checkBackends('r', { ...base, fetch: fetchFor({ app_canister: LEDGER }) });
  assert.deepEqual(r.backends.map(b => b.canister).slice(0, 1), [UMOBS]);
  assert.equal(r.backends.length, 4, 'an app canister already on the list is judged once');
  assert.equal(r.backends.find(b => b.canister === LEDGER).kind, 'system');
  assert.ok(!r.ok, 'the unreachable system canisters are unreadable, so not ok');
  assert.equal(r.note, '');
  assert.equal(r.check.id, 'G'); assert.equal(r.check.ok, false); assert.match(r.check.detail, /^umobs: not governed/);
  assert.match(r.warning, /not governed.*\(umobs\)/);
  r = await Verifier.checkBackends('r', { ...base, fetch: fetchFor({}) });
  assert.equal(r.note, 'the site has no app canister');
  r = await Verifier.checkBackends('r', { ...base, fetch: async url => /read_state/.test(url) ? fetchFor({})(url) : { ok: false, status: 500 } });
  assert.match(r.note, /could not read the site's info/);
  pass('the default list is ic-git, the system canisters and the app canister /info names, with the note saying what was not read');
}

// --- ic-git under its governor (docs/GOVERNOR.md)
{
  const GOV = 'kdnwp-tqaaa-aaaab-ahhaa-cai';
  const umobs = governed[UMOBS], gov = governed[GOV];
  assert.deepEqual(umobs.controllers, [GOV]); assert.deepEqual(gov.controllers, []);
  const fetchFor = tamper => async (url) => {
    const id = /canister\/([a-z0-9-]+)\/read_state/.exec(url);
    const v = id && governed[id[1]];
    if (!v) return { ok: false, status: 404 };
    let bytes = unhex(v.reply_hex);
    if (tamper === id[1]) { bytes = Uint8Array.from(bytes); bytes[bytes.length - 20] ^= 1; }
    return { ok: true, status: 200, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) };
  };
  const word = h => h.padEnd(64, '0');
  const registry = rec => ({ request: async ({ method }) => method === 'eth_chainId' ? '0xaa36a7'
    : rec ? '0x' + word('aba98c7a70a69b332d299885f6658a20e5a18399') + rec + (1_700_000_000).toString(16).padStart(64, '0') : '0x' + '0'.repeat(192) });
  const base = { now: Math.max(umobs.time, gov.time) + 1000, providerOnly: true, providerName: 'stub', canisters: [UMOBS] };
  const judge = extra => Verifier.checkBackends('r', { ...base, fetch: fetchFor(), provider: registry(umobs.moduleHash), ...extra }).then(r => [r, r.backends[0]]);

  let [r, b] = await judge({});
  assert.equal(b.kind, 'approved'); assert.ok(r.ok && !r.warn); assert.equal(r.warning, '');
  assert.match(b.detail, /governed by its governor kdnwp.*recorded build of commit aba98c7a70a6/);
  pass('ic-git under the pinned, immutable governor, running what ic-git#canister records: approved');

  [r, b] = await judge({ provider: registry('11'.repeat(32)) });
  assert.equal(b.kind, 'governed'); assert.ok(r.ok && r.warn); assert.match(b.detail, /runs module 35b9fcfe.*records 11111111/);
  assert.match(r.warning, /record does not name yet \(umobs\)/);
  [r, b] = await judge({ provider: registry(null) });
  assert.equal(b.kind, 'governed'); assert.match(b.detail, /holds no ic-git#canister record/);
  [r, b] = await judge({ provider: { request: async () => { throw new Error('rpc down'); } } });
  assert.equal(b.kind, 'governed'); assert.ok(r.ok); assert.match(b.detail, /record could not be read/);
  pass('...with the record behind, absent or unreadable: governed, allowed and warned, never blocked');

  [r, b] = await judge({ governor: { id: GOV, module: '00'.repeat(32) } });
  assert.equal(b.kind, 'ungoverned'); assert.ok(r.ok && r.warn); assert.match(b.detail, /governor runs module a5e48260.*not the recorded 00000000/);
  [r, b] = await judge({ fetch: fetchFor(GOV) });
  assert.equal(b.kind, 'ungoverned'); assert.match(b.detail, /governor's state could not be certified/);
  [r, b] = await judge({ governor: { id: 'aaaaa-aa', module: gov.moduleHash } });
  assert.equal(b.kind, 'ungoverned'); assert.match(b.detail, /not governed: controlled by kdnwp/);
  pass('...a governor running another module, one whose state cannot be certified, or one that is not the pinned id: ungoverned');

  // The git canister (docs/CANISTER_SPLIT.md, step 14) is judged as
  // ic-git is, under a governor of its own and by its own record,
  // ic-git#git. The captured governed canister stands in for it here, and
  // the registry answers only for that key, so a judgment that read
  // ic-git#canister would find no record.
  const keyHex = k => Buffer.from(k).toString('hex');
  const byKey = (key, rec) => ({ request: async ({ method, params }) => method === 'eth_chainId' ? '0xaa36a7'
    : params[0].data.includes(keyHex(key)) ? registry(rec).request({ method, params }) : '0x' + '0'.repeat(192) });
  const asGit = { canister: 'aaaaa-aa', git: UMOBS, gitGovernor: { id: GOV, module: gov.moduleHash } };
  [r, b] = await judge({ ...asGit, provider: byKey('ic-git#git', umobs.moduleHash) });
  assert.equal(b.kind, 'approved'); assert.ok(r.ok && !r.warn);
  assert.match(b.detail, /governed by its governor kdnwp.*recorded build of commit aba98c7a70a6/);
  [r, b] = await judge({ ...asGit, provider: byKey('ic-git#canister', umobs.moduleHash) });
  assert.equal(b.kind, 'governed'); assert.match(b.detail, /holds no ic-git#git record/);
  pass('the git canister under its pinned governor, running what ic-git#git records: approved; ic-git#canister is not its record');
  [r, b] = await judge({ ...asGit, gitGovernor: null, provider: byKey('ic-git#git', umobs.moduleHash) });
  assert.equal(b.kind, 'ungoverned'); assert.ok(r.ok && r.warn); assert.match(b.detail, /not governed: controlled by kdnwp/);
  [r, b] = await judge({ ...asGit, gitGovernor: { id: GOV, module: '00'.repeat(32) }, provider: byKey('ic-git#git', umobs.moduleHash) });
  assert.equal(b.kind, 'ungoverned'); assert.match(b.detail, /not the recorded 00000000/);
  pass('...with no governor pinned for it, or one running another module: ungoverned');
  assert.equal(Verifier.DEFAULTS.git, '34koz-jyaaa-aaaab-ahejq-cai');
  const ids = JSON.parse(read('../canister_ids.json'));
  assert.equal(ids.git_canister.ic, Verifier.DEFAULTS.git);
  pass('the pinned git canister is canister_ids.json\'s git_canister');

  // The pin is the recorded governor: the one in verified.json.
  const rec = JSON.parse(read('../verified.json')).governor;
  const pin = Verifier.DEFAULTS.governor;
  assert.deepEqual([pin.id, pin.module], [rec.id, rec.module_hash]);
  assert.equal(gov.moduleHash, pin.module);
  pass('the pinned governor is verified.json\'s, and the captured governor runs it');

  // So is the git canister's: verified.json's git_canister section names
  // the canister the core pins and the governor it pins for it, which
  // runs the same module as the first (split step 15).
  const git = JSON.parse(read('../verified.json')).git_canister;
  const gitPin = Verifier.DEFAULTS.gitGovernor;
  assert.equal(git.id, Verifier.DEFAULTS.git);
  assert.deepEqual([gitPin.id, gitPin.module], [git.governor.id, git.governor.module_hash]);
  assert.equal(gitPin.module, pin.module);
  pass('the pinned git governor is verified.json\'s git_canister.governor, on the same module');
}

if (process.argv.includes('--live')) {
  for (const id of [UMOBS, LEDGER]) {
    const r = await Verifier.readCanisterState(id);
    assert.equal(r.certified, true, JSON.stringify(r.checks));
    assert.equal(r.stale, false);
    assert.match(r.moduleHash, /^[0-9a-f]{64}$/);
    pass(`live: ${id} certified now; module ${r.moduleHash.slice(0, 8)}..., controllers ${r.controllers.join(' ')}`);
  }
  const status = dec(new Uint8Array(await (await fetch(Verifier.DEFAULTS.icApi + '/api/v2/status')).arrayBuffer()));
  assert.equal(hex(status.root_key), Verifier.DEFAULTS.rootKey);
  pass('live: the pinned root key is the one /api/v2/status reports');
  const be = await Verifier.checkBackends('ic-vote');
  assert.ok(be.ok, JSON.stringify(be.backends));
  assert.equal(be.backends.filter(b => b.kind === 'system').length, 3);
  assert.ok(be.backends.every(b => ['system', 'approved', 'governed', 'ungoverned'].includes(b.kind)));
  assert.match(be.backends.find(b => b.canister === UMOBS).kind, /^(approved|governed)$/, 'ic-git is under its governor');
  pass('live: ic-vote\'s backends judge as ' + be.backends.map(b => b.kind).join(', '));
}

console.log(`certified reader: ${passed} checks passed`);
