#!/usr/bin/env node
// Checks the readers of the IC's answers -- principals, LEB128, Candid
// replies, CBOR and hash-tree lookup: the "codec" block of core/verifier.js,
// which browser/index.html (the console) carries a copy of -- against
// bytes that end early and bytes that go on too long. Offline, no vectors.
//
//   - the console's block is the core's, byte for byte;
//   - CBOR: every proper prefix of an encoding is refused as truncated, a
//     byte after a whole value is refused, a string, an array or a map
//     that claims more than the buffer holds is refused, and so is what the
//     reader does not take (a float, a string in chunks, a break alone);
//   - Candid: the same for a reply, and for a vec, a text or a blob that
//     claims more than is left, a number that never ends, a type table of
//     more entries than bytes, an opt or a bool that is neither 0 nor 1, a
//     variant index past its arms, a type the table does not hold;
//   - principals: text too short to hold its checksum is refused;
//   - lookup: found, absent and unknown are told apart, and a node that is
//     not the spec's is refused where it is walked;
//   - the console's own on top of them: decode names what it reads, and
//     callResult takes a reply only from a well-formed certificate.
//
//   node tools/codec-test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
globalThis.crypto ??= webcrypto;

const read = p => readFileSync(new URL(p, import.meta.url), 'utf8');
const START = '// === codec ===', END = '// === end codec ===';
const between = (s, a, b) => { const i = s.indexOf(a), j = s.indexOf(b); assert.ok(i !== -1 && j > i, 'no ' + a + ' block'); return s.slice(i, j + b.length); };
const core = read('../core/verifier.js'), html = read('../browser/index.html');
const block = between(core, START, END);
const C = new Function('te', 'td', block + '\nreturn { principalBytes, principalText, uleb, idlHash, candid, cborEnc, cbor, lookup };')(new TextEncoder(), new TextDecoder());
const IC = new Function(html.slice(html.indexOf('// === candid ==='), html.indexOf('// === end candid ===')) + '\nreturn IC;')();

let failed = 0, passed = 0;
const step = async (name, fn) => {
  try { await fn(); passed++; console.log('PASS  ' + name); } catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + String(e.message).split('\n')[0]); }
};
const te = new TextEncoder();
const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g) || [], x => parseInt(x, 16));
const cat = (...a) => Uint8Array.from(a.flatMap(x => typeof x === 'number' ? [x] : [...x]));
const TRUNCATED = /truncated/, OVER = /bytes follow the value/;
// Every proper prefix of `bytes` is refused, and so is `bytes` with one
// byte more; `bytes` itself is read.
const ends = (readIt, bytes, short = TRUNCATED) => {
  readIt(bytes);
  for (let n = 0; n < bytes.length; n++) assert.throws(() => readIt(bytes.slice(0, n)), short, n + ' of ' + bytes.length + ' bytes of ' + hex(bytes));
  assert.throws(() => readIt(cat(bytes, 0)), OVER, 'a byte after ' + hex(bytes));
};

await step('the console carries the core\'s codec block, byte for byte', () => {
  assert.equal(between(html, START, END), block, 'run node tools/sync-core.mjs');
});

// --- CBOR ---
const SAMPLES = [
  0, 23, 24, 255, 256, 65535, 65536, 4294967295, 4294967296, Number.MAX_SAFE_INTEGER, 18446744073709551615n,
  '', 'replied', 'x'.repeat(300), new Uint8Array(0), Uint8Array.of(1, 2, 3), new Uint8Array(70000).fill(7),
  [], [1, [2, [3, 'x']]], { status: 'replied', reply: { arg: Uint8Array.of(68, 73, 68, 76, 0, 0) } },
  { content: { request_type: 'query', sender: Uint8Array.of(4), ingress_expiry: 1_700_000_000_000_000_000n, paths: [[te.encode('time')]] } },
];
await step('CBOR: what is written is read back, a number past 2^53 as a bigint', () => {
  for (const v of SAMPLES) assert.deepEqual(C.cbor(C.cborEnc(v)), v);
  assert.equal(typeof C.cbor(C.cborEnc(18446744073709551615n)), 'bigint');
  assert.equal(C.cbor(unhex('1b0020000000000000')), 9007199254740992n);
  assert.equal(C.cbor(unhex('3b0020000000000000')), -9007199254740993n);
  assert.equal(C.cbor(unhex('38ff')), -256);
  assert.deepEqual(C.cbor(unhex('83f4f5f6')), [false, true, null]);
  // Indefinite arrays and maps, to their break.
  assert.deepEqual(C.cbor(unhex('9f0102ff')), [1, 2]);
  assert.deepEqual(C.cbor(unhex('bf616101ff')), { a: 1 });
});
await step('CBOR: every proper prefix of an encoding is truncated, and a byte after it is over-long', () => {
  for (const v of SAMPLES.filter(v => !(v instanceof Uint8Array && v.length > 1000))) ends(C.cbor, C.cborEnc(v));
  ends(C.cbor, unhex('9f0102ff'));
  ends(C.cbor, unhex('bf616101ff'));
  // The big byte string, at its ends only.
  const big = C.cborEnc(SAMPLES.find(v => v instanceof Uint8Array && v.length > 1000));
  for (const n of [0, 1, 4, 5, 8, 9, big.length - 1]) assert.throws(() => C.cbor(big.slice(0, n)), TRUNCATED);
  assert.throws(() => C.cbor(cat(big, 0xff)), OVER);
  assert.throws(() => IC.cbor(cat(big, 0xff)), OVER, 'the console\'s');
});
await step('CBOR: a length past the end of the buffer is refused, whatever it is of', () => {
  for (const h of [
    '5803aabb', '5a00010000aa', '5affffffff', '5b0000000100000000', '5bffffffffffffffff', // byte strings
    '6361', '7affffffff', '7bffffffffffffffff', // text
    '8301', '9affffffff01', '9bffffffffffffffff', '9b0020000000000000', // arrays
    'a26161', 'baffffffff616101', 'bbffffffffffffffff', // maps
    '9f01', 'bf6161', 'bf616101', // no break
    '18', '19ff', '1a000000', '1b00000000000000', // the number itself cut
    'd9d9f7', 'c0', // a tag and nothing under it
  ]) assert.throws(() => C.cbor(unhex(h)), TRUNCATED, h);
  // Before 2026-12 these decoded: a 3-byte string out of two bytes, a
  // number out of none.
  assert.throws(() => IC.cbor(unhex('5803aabb')), TRUNCATED);
  assert.throws(() => IC.cbor(unhex('19ff')), TRUNCATED);
});
await step('CBOR: what the reader does not take is refused, not read as something else', () => {
  for (const [h, want] of [
    ['fb3ff0000000000000', /unsupported value/], ['fa3f800000', /unsupported value/], ['f93c00', /unsupported value/], // floats
    ['f0', /unsupported value/], ['f820', /unsupported value/], // simple values
    ['5f4101ff', /unsupported length/], ['7f6161ff', /unsupported length/], // strings in chunks
    ['ff', /unsupported length/], ['1c', /unsupported length/], ['1f', /unsupported length/], // a break alone, reserved lengths
  ]) assert.throws(() => C.cbor(unhex(h)), want, h);
  for (const v of ['00', [0], null, undefined, 7, new Uint16Array(2), new ArrayBuffer(2), { length: 1, 0: 0 }]) assert.throws(() => C.cbor(v), /cbor: not bytes/);
});
await step('CBOR: the writer refuses what it cannot write whole', () => {
  for (const v of [-1, -1n, 18446744073709551616n, 1.5, NaN, null, undefined, true, { a: null }, [undefined]]) assert.throws(() => C.cborEnc(v), /cbor: cannot encode|cannot be converted/, String(v));
  assert.equal(hex(C.cborEnc({ a: 1, b: 'x', c: Uint8Array.of(9), d: [23, 24, 256, 65536] })), 'd9d9f7a461610161626178616341096164841718181901001a00010000');
  assert.equal(hex(C.cborEnc(4294967296n)), 'd9d9f71b0000000100000000');
});

// --- Candid ---
const USER = '3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe';
const DIDL = [68, 73, 68, 76];
const REPLIES = [
  [['text'], ['ic-git']],
  [['nat', 'int', 'nat8', 'nat32', 'nat64', 'bool', 'null'], [300n, -129n, 7, 4000000000, 2n ** 63n, true, null]],
  [['principal', { opt: 'text' }, { opt: 'text' }], [USER, 'x', null]],
  [['blob', { vec: 'text' }, { vec: { vec: 'nat8' } }], [Uint8Array.of(1, 2, 3), ['a', 'bc'], [Uint8Array.of(9)]]],
  [[{ record: { owner: 'principal', balance: 'nat', role: { variant: { Writer: 'null', Voter: 'null' } } } }], [{ owner: USER, balance: 5n, role: { Voter: null } }]],
  [[{ variant: { Ok: { vec: { record: { id: 'text', created_ns: { opt: 'nat64' } } } }, Err: 'text' } }], [{ Ok: [{ id: 'a', created_ns: 1n }, { id: 'b', created_ns: null }] }]],
  [[], []],
];
await step('Candid: a reply is read back, by the console under its names and by the core in id order', () => {
  for (const [types, values] of REPLIES) assert.deepEqual(IC.decode(IC.encode(types, values)), values);
  const [rec] = C.candid(IC.encode([{ record: { owner: 'principal', balance: 'nat' } }, 'nat64'], [{ owner: USER, balance: 5n }, 9n]));
  // The core's shapes: a nat a number, a record its values with `ids`.
  assert.deepEqual([...rec].sort(), [5, USER].sort());
  assert.deepEqual([...rec.ids].sort(), [C.idlHash('owner'), C.idlHash('balance')].sort());
  assert.equal(rec[rec.ids.indexOf(C.idlHash('balance'))], 5);
  assert.deepEqual(C.candid(IC.encode([{ variant: { Ok: 'text', Err: 'text' } }], [{ Err: 'no' }]))[0], { index: C.idlHash('Ok') < C.idlHash('Err') ? 1 : 0, value: 'no' });
  // A func type in the table (an HttpResponse's streaming strategy), no
  // value of it read: table [func (text) -> (text) query, opt 0], one opt, absent.
  assert.deepEqual(C.candid(cat(DIDL, 2, 0x6a, 1, 0x71, 1, 0x71, 1, 1, 0x6e, 0, 1, 1, 0)), [null]);
});
await step('Candid: every proper prefix of a reply is refused, and a byte after it is over-long', () => {
  for (const [types, values] of REPLIES) {
    const bytes = IC.encode(types, values);
    for (const readIt of [C.candid, IC.decode]) ends(readIt, bytes, /truncated|reply is not candid/);
  }
  ends(C.candid, cat(DIDL, 2, 0x6a, 1, 0x71, 1, 0x71, 1, 1, 0x6e, 0, 1, 1, 0), /truncated|reply is not candid/);
});
await step('Candid: a count or a length past the end of the buffer is refused before it is walked', () => {
  const huge = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]; // 2^49 - 1
  for (const [what, bytes] of [
    ['a blob', cat(DIDL, 1, 0x6d, 0x7b, 1, 0, huge)],
    ['a blob one byte short', cat(DIDL, 1, 0x6d, 0x7b, 1, 0, 3, 1, 2)],
    ['a text', cat(DIDL, 0, 1, 0x71, huge)],
    ['a text one byte short', cat(DIDL, 0, 1, 0x71, 3, 0x61, 0x62)],
    ['a vec of text', cat(DIDL, 1, 0x6d, 0x71, 1, 0, huge)],
    ['a vec of nat64, two for the space of one', cat(DIDL, 1, 0x6d, 0x78, 1, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8)],
    ['a type table', cat(DIDL, huge)],
    ['a record\'s fields', cat(DIDL, 1, 0x6c, huge)],
    ['the values', cat(DIDL, 0, huge)],
    ['a func\'s annotations', cat(DIDL, 1, 0x6a, 0, 0, huge)],
    ['a principal', cat(DIDL, 0, 1, 0x68, 1, huge)],
    ['a nat8 that is not there', cat(DIDL, 0, 1, 0x7b)],
    ['a nat16 of one byte', cat(DIDL, 0, 1, 0x7a, 1)],
    ['a nat64 of seven bytes', cat(DIDL, 0, 1, 0x78, 1, 2, 3, 4, 5, 6, 7)],
    ['a nat with no last byte', cat(DIDL, 0, 1, 0x7d, 0x80)],
  ]) for (const readIt of [C.candid, IC.decode]) assert.throws(() => readIt(bytes), TRUNCATED, what);
  // A vec that claims more values than there are bytes is refused by its
  // count, not by walking it: 2^49 texts would be a long walk.
  const t0 = Date.now();
  assert.throws(() => C.candid(cat(DIDL, 1, 0x6d, 0x71, 1, 0, huge, new Uint8Array(4096))), /a vec of \d+ values in 4096 bytes/);
  assert.ok(Date.now() - t0 < 1000);
});
await step('Candid: a value that is not the type\'s is refused', () => {
  for (const [what, bytes, want] of [
    ['a bool of 2', cat(DIDL, 0, 1, 0x7e, 2), /bad bool/],
    ['an opt of 2', cat(DIDL, 1, 0x6e, 0x71, 1, 0, 2, 0), /bad opt/],
    ['a variant index past its arms', cat(DIDL, 1, 0x6b, 1, 0, 0x7f, 1, 0, 1), /bad variant/],
    ['a type the table does not hold', cat(DIDL, 0, 1, 5), /cannot read type 5/],
    ['a vec of such a type', cat(DIDL, 1, 0x6d, 9, 1, 0, 1, 0), /cannot read type 9/],
    ['a value of a func type', cat(DIDL, 1, 0x6a, 0, 0, 0, 1, 0, 1), /cannot read type 0/],
    ['an opaque principal', cat(DIDL, 0, 1, 0x68, 0), /bad principal/],
    ['a type the reader does not take (float64)', cat(DIDL, 0, 1, 0x72, 0, 0, 0, 0, 0, 0, 0, 0), /cannot read type -14/],
    ['a table entry that is no type (service)', cat(DIDL, 1, 0x69, 0, 0), /unsupported type -23/],
    ['a number that never ends', cat(DIDL, 0, 1, 0x7d, new Uint8Array(64).fill(0x80), 1), /a number of more than 40 bytes/],
    ['a count past 2^53', cat(DIDL, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01), /out of range/],
    ['no magic', cat(68, 73, 68, 77, 0, 0), /reply is not candid/],
    ['nothing', new Uint8Array(0), /reply is not candid/],
  ]) for (const readIt of [C.candid, IC.decode]) assert.throws(() => readIt(bytes), want, what);
  for (const v of ['DIDL\0\0', [68, 73, 68, 76, 0, 0], null, undefined]) assert.throws(() => C.candid(v), /candid: not bytes/);
});

// --- principals and LEB128 ---
await step('principals: text too short for its checksum is refused; the empty principal is read', () => {
  for (const id of [USER, 'umobs-yiaaa-aaaab-agyrq-cai', 'ryjl3-tyaaa-aaaaa-aaaba-cai', 'aaaaa-aa']) assert.equal(C.principalText(C.principalBytes(id)), id);
  assert.equal(C.principalBytes('aaaaa-aa').length, 0);
  // Before 2026-12 the console read each of these as the empty principal:
  // the checksum bytes that were not there compared as zeros.
  for (const id of ['', 'a', 'aa', 'aaaa', 'aaaaa-a']) for (const f of [C.principalBytes, IC.principalFromText]) assert.throws(() => f(id), /bad canister id|bad principal/, JSON.stringify(id));
  for (const id of ['umobs-yiaaa-aaaab-agyrq-cbi', 'not-a-canister', 'umobs-yiaaa-aaaab-agyrq-ca1']) assert.throws(() => C.principalBytes(id), /bad canister id/, id);
  assert.equal(IC.principalToText(IC.principalFromText(USER)), USER);
});
await step('LEB128: a negative number is refused, not written forever', () => {
  assert.deepEqual(C.uleb(0), [0]);
  assert.deepEqual(C.uleb(624485), [0xe5, 0x8e, 0x26]);
  assert.deepEqual(C.uleb(624485n), [0xe5, 0x8e, 0x26]);
  assert.deepEqual(C.uleb(2n ** 64n), [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]);
  for (const v of [-1, -1n]) assert.throws(() => C.uleb(v), /negative/);
  assert.throws(() => IC.encode(['nat'], [-1n]), /negative/);
});

// --- hash trees ---
const L = (label, sub) => [2, typeof label === 'string' ? te.encode(label) : label, sub];
const leaf = v => [3, typeof v === 'string' ? te.encode(v) : v];
const PRUNED = [4, new Uint8Array(32)];
const fork = (a, b) => [1, a, b];
await step('lookup: found, absent and unknown are three answers', () => {
  const tree = fork(L('a', leaf('1')), fork(PRUNED, fork(L('m', fork(L('x', leaf('2')), L('z', PRUNED))), L('q', leaf('3')))));
  for (const look of [C.lookup, IC.lookup]) {
    assert.deepEqual(look(tree, ['a']), { status: 'found', value: te.encode('1') });
    assert.deepEqual(look(tree, ['m', 'x']), { status: 'found', value: te.encode('2') });
    assert.deepEqual(look(tree, [te.encode('q')]), { status: 'found', value: te.encode('3') });
    assert.deepEqual(look(tree, ['0']), { status: 'absent' }, 'before the first label');
    assert.deepEqual(look(tree, ['z']), { status: 'absent' }, 'after the last');
    assert.deepEqual(look(tree, ['n']), { status: 'absent' }, 'between two adjacent labels');
    assert.deepEqual(look(tree, ['m', 'y']), { status: 'absent' });
    assert.deepEqual(look(tree, ['b']), { status: 'unknown' }, 'a pruned node could hide it');
    assert.deepEqual(look(tree, ['m', 'z']), { status: 'unknown' }, 'a pruned value');
    assert.deepEqual(look(tree, ['m']), { status: 'unknown' }, 'a subtree is no value');
    assert.deepEqual(look([0], ['a']), { status: 'absent' });
    assert.deepEqual(look(tree, ['a', 'b']), { status: 'unknown' }, 'under a leaf');
  }
});
await step('lookup: a node that is not the spec\'s is refused where it is walked', () => {
  const MALFORMED = /malformed hash tree/;
  for (const [what, tree, path] of [
    ['no tree', undefined, ['a']], ['a number', 7, ['a']], ['an empty array', [], ['a']],
    ['a label of text', fork([2, 'a', leaf('1')], L('b', leaf('2'))), ['a']],
    ['a label of numbers', [2, [97], leaf('1')], ['a']],
    ['a leaf of text, at the path\'s end', L('a', [3, '1']), ['a']],
    ['a fork of two', [1, L('a', leaf('1'))], ['a']],
    ['a labeled node of four', [2, te.encode('a'), leaf('1'), 0], ['a']],
    ['an empty node of two', [0, 0], ['a']],
    ['a pruned hash of 31 bytes', fork([4, new Uint8Array(31)], L('b', leaf('2'))), ['b']],
    ['a tag past 4', fork([5, new Uint8Array(32)], L('b', leaf('2'))), ['b']],
    ['a subtree that is no node, at the path\'s end', L('a', 'x'), ['a']],
  ]) for (const look of [C.lookup, IC.lookup]) assert.throws(() => look(tree, path), MALFORMED, what);
});

// --- the console's callResult ---
await step('the console\'s callResult takes a reply only from a well-formed certificate', async () => {
  const content = { request_type: 'call', sender: Uint8Array.of(4), canister_id: IC.principalFromText('umobs-yiaaa-aaaab-agyrq-cai'), method_name: 'm', arg: IC.encode([], []), ingress_expiry: 1_700_000_000_000_000_000n };
  const id = await IC.requestId(content);
  const b64 = v => IC.b64enc(v instanceof Uint8Array ? v : C.cborEnc(v));
  const cert = status => ({ tree: L('request_status', L(id, status)), signature: new Uint8Array(48) });
  const reply = IC.encode([{ variant: { Ok: 'text', Err: 'text' } }], [{ Ok: 'done' }]);
  const replied = fork(L('reply', leaf(reply)), L('status', leaf('replied')));
  const call = (c, m = content) => IC.callResult({ contentMap: b64(m), certificate: b64(c) });
  assert.deepEqual(await call(cert(replied)), [{ Ok: 'done' }]);
  await assert.rejects(call(cert(fork(L('reject_message', leaf('no such method')), L('status', leaf('rejected'))))), /call rejected: no such method/);
  await assert.rejects(call(cert(fork(PRUNED, L('status', leaf('processing'))))), /no reply in certificate \(status processing\)/);
  await assert.rejects(call({ tree: L('request_status', PRUNED), signature: new Uint8Array(48) }), /no reply in certificate \(status unknown\)/);
  // A certificate cut short, one with a byte after it, a reply with a
  // byte after it, and a tree that is no hash tree.
  const whole = C.cborEnc(cert(replied));
  await assert.rejects(call(whole.slice(0, -1)), TRUNCATED);
  await assert.rejects(call(cat(whole, 0)), OVER);
  await assert.rejects(call(cert(fork(L('reply', leaf(cat(reply, 0))), L('status', leaf('replied'))))), OVER);
  await assert.rejects(call(cert(fork(L('reply', leaf(reply.slice(0, -1))), L('status', leaf('replied'))))), TRUNCATED);
  await assert.rejects(call({ tree: [2, 'request_status', [2, id, replied]] }), /malformed hash tree/);
  await assert.rejects(call({ signature: new Uint8Array(48) }), /malformed hash tree/);
  await assert.rejects(IC.callResult({ contentMap: b64(content).slice(0, -8), certificate: b64(cert(replied)) }), TRUNCATED);
});

console.log(failed ? `\n${failed} failed` : `\ncodec: ${passed} checks passed`);
process.exit(failed ? 1 : 0);
