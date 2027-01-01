#!/usr/bin/env node
// Holds tools/extension-rules.mjs to what it is for: the static rules and
// the manifests' host lists of both extension packages are what
// Verifier.DEFAULTS gives, and a file written by hand, or a pin changed
// without them, fails its --check. Run on a scratch copy of the files it
// reads; offline.
//
//   - the committed files are what it writes;
//   - a rule or a host list edited by hand fails --check, and a write
//     puts it back;
//   - another pin in the core (a canister id, a second domain) fails
//     --check until the files are written again, and then every rule,
//     permission and match names the new pin and none the old;
//   - a pinned domain that is no zone covers its own name alone, and every
//     name under it is stopped (Chrome's rule 14, Firefox's 8), as the
//     packages had it before the zone; several domains share each rule;
//   - a zone whose own name is not pinned is refused: no rule was ever
//     written for one;
//   - Firefox's rules are Chrome's 6, 7, 8, 9, 11, 12, 13 (and 14), their
//     action and condition the same;
//   - the words a worker holds itself (the no-script policy, the headers
//     stripped, the IC's API) changed in one place alone fail --check.
//
//   node tools/extension-rules-test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const repo = new URL('../', import.meta.url).pathname;
const FILES = ['tools/extension-rules.mjs', 'core/verifier.js',
  ...['extension', 'extension-firefox'].flatMap(p => ['rules.json', 'manifest.json', 'background.js', 'site-hosts.js', 'shared.js'].map(f => p + '/' + f))];
const OUT = ['extension/rules.json', 'extension-firefox/rules.json', 'extension/manifest.json', 'extension-firefox/manifest.json'];
let dir;
// A fresh copy of the files as committed.
const fresh = () => {
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = mkdtempSync(join(tmpdir(), 'extension-rules-'));
  for (const f of FILES) { mkdirSync(join(dir, f, '..'), { recursive: true }); cpSync(join(repo, f), join(dir, f)); }
};
const tool = (...args) => {
  const r = spawnSync(process.execPath, [join(dir, 'tools/extension-rules.mjs'), ...args], { cwd: dir, encoding: 'utf8' });
  return { code: r.status, out: r.stdout + r.stderr };
};
const read = f => readFileSync(join(dir, f), 'utf8');
const write = (f, t) => writeFileSync(join(dir, f), t);
const edit = (f, a, b) => { const t = read(f); assert.ok(t.includes(a), f + ' holds no ' + a); write(f, t.replace(a, b)); };
const rules = pkg => JSON.parse(read(pkg + '/rules.json'));
const manifest = pkg => JSON.parse(read(pkg + '/manifest.json'));
const D = new Function(readFileSync(join(repo, 'core/verifier.js'), 'utf8') + '\nreturn Verifier.DEFAULTS;')();
const [DOMAIN] = Object.keys(D.domains);
assert.ok(DOMAIN && D.zones.includes(DOMAIN), 'this test is written for a pinned domain that is a zone too');
// The pins, as the core's text has them.
const DOMAINS_LINE = "    domains: { '" + DOMAIN + "': '" + D.domains[DOMAIN] + "' },", ZONES_LINE = "    zones: ['" + DOMAIN + "'],";

let failed = 0;
const step = (name, fn) => {
  fresh();
  try { fn(); console.log('PASS  ' + name); } catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + String(e.message).split('\n')[0].slice(0, 400)); }
};

step('the committed files are what the tool writes from Verifier.DEFAULTS', () => {
  const r = tool('--check');
  assert.equal(r.code, 0, r.out);
  for (const f of OUT) assert.ok(r.out.includes(f), r.out);
  const before = OUT.map(read);
  assert.equal(tool().code, 0);
  assert.deepEqual(OUT.map(read), before, 'a write changed a file --check passed');
});

step('a rule, a permission or a match edited by hand fails --check, and a write puts it back', () => {
  const committed = Object.fromEntries(OUT.map(f => [f, read(f)]));
  const edits = [
    ['extension/rules.json', '"priority": 4', '"priority": 1'],
    ['extension-firefox/rules.json', '/site([/?#]|$)', '/site/'],
    ['extension/rules.json', "script-src 'none'; ", ''],
    ['extension/manifest.json', '"https://' + DOMAIN + '/*",\n', ''],
    ['extension-firefox/manifest.json', '.raw.icp0.io/site/*"', '.raw.icp0.io/*"'],
    ['extension/manifest.json', '    "https://*.icp0.io/*",\n', '    "https://*.icp0.io/*",\n    "https://example.com/*",\n'],
  ];
  for (const [f, a, b] of edits) {
    edit(f, a, b);
    const r = tool('--check');
    assert.equal(r.code, 1, f + ': ' + r.out);
    assert.match(r.out, new RegExp(f.replace(/[.\/]/g, '\\$&') + ' is not what Verifier\\.DEFAULTS gives'), r.out);
    assert.equal(tool().code, 0);
    assert.equal(read(f), committed[f], f + ' was not put back');
  }
  // What is not the tool's to write stays as it was written.
  edit('extension/manifest.json', '"name": "ic-git verifier"', '"name": "another name"');
  assert.equal(tool('--check').code, 0, 'the tool holds a manifest to more than its host lists');
});

step('another canister pinned in the core fails --check until the files are written, and then every rule and list names it', () => {
  const NEW = 'rrkah-fqaaa-aaaaa-aaaaq-cai';
  edit('core/verifier.js', "    git: '" + D.git + "',", "    git: '" + NEW + "',");
  let r = tool('--check');
  assert.equal(r.code, 1, r.out);
  for (const f of OUT) assert.ok(r.out.includes(f + ' is not what'), f + ': ' + r.out);
  assert.equal(tool().code, 0);
  assert.equal(tool('--check').code, 0);
  for (const f of OUT) {
    assert.ok(!read(f).includes(D.git), f + ' still names ' + D.git);
    assert.ok(read(f).includes(NEW), f + ' does not name ' + NEW);
  }
  // Its rules keep the ids the git canister's had.
  const mine = rules('extension').filter(x => JSON.stringify(x).includes(NEW) && !JSON.stringify(x).includes(D.canister));
  assert.deepEqual(mine.map(x => x.id), [4, 5, 17]);
});

step('a second pinned domain, no zone: each domain rule holds both, its own name alone is covered, and every name under it is stopped', () => {
  edit('core/verifier.js', DOMAINS_LINE, DOMAINS_LINE.replace(' },', ", 'app.example': 'app' },"));
  assert.equal(tool('--check').code, 1);
  assert.equal(tool().code, 0, tool().out);
  const c = rules('extension'), f = rules('extension-firefox');
  assert.equal(new Set(c.map(x => x.id)).size, c.length, 'Chrome: an id twice');
  assert.deepEqual(f.map(x => x.id), f.map((_, i) => i + 1));
  const byId = id => c.find(x => x.id === id);
  const test = (id, url) => new RegExp(byId(id).condition.regexFilter, 'i').test(url);
  for (const id of [10, 11, 12, 13, 15]) assert.ok(byId(id).condition.regexFilter.includes('app\\.example') && byId(id).condition.regexFilter.includes(DOMAIN.replace(/\./g, '\\.')), 'rule ' + id);
  for (const url of ['https://app.example/', 'https://u@app.example/x', 'https://' + DOMAIN + '/', 'https://a.b.' + DOMAIN + '/x']) assert.ok(test(10, url), url + ' gets no policy');
  for (const url of ['https://www.app.example/', 'https://app.example.evil.test/', 'https://xapp.example/', 'https://evil.test/app.example/']) assert.ok(!test(10, url), url + ' is taken for the domain');
  // The names under the domain that is no zone, and none under the zone.
  assert.equal(byId(14).action.type, 'block');
  assert.deepEqual(byId(14).condition.resourceTypes, ['main_frame', 'sub_frame']);
  for (const url of ['https://www.app.example/', 'http://a.b.app.example/x', 'https://u@www.app.example.:8443/']) assert.ok(test(14, url), url + ' is not stopped');
  for (const url of ['https://app.example/', 'https://www.' + DOMAIN + '/', 'https://app.example.evil.test/']) assert.ok(!test(14, url), url + ' is stopped');
  assert.deepEqual(byId(3).condition.initiatorDomains.slice(-2), [DOMAIN, 'app.example']);
  for (const pkg of ['extension', 'extension-firefox']) {
    const m = manifest(pkg);
    assert.ok(m.host_permissions.includes('https://app.example/*') && !m.host_permissions.includes('https://*.app.example/*'), pkg);
    for (const cs of m.content_scripts) assert.ok(cs.matches.includes('https://app.example/*') && cs.matches.includes('https://*.' + DOMAIN + '/*') && !cs.matches.includes('https://*.app.example/*'), pkg);
  }
});

step('with no zone, the rules are the ones the packages had before the zone, word for word', () => {
  edit('core/verifier.js', ZONES_LINE, '    zones: [],');
  assert.equal(tool().code, 0, tool().out);
  const d = DOMAIN.replace(/\./g, '\\.');
  const want = {
    10: '^https://([^/?#@]*@)?' + d + '/',
    11: '^http://([^/?#@]*@)?' + d + '(:[0-9]+)?([/?#]|$)',
    12: '^https?://([^/?#@]*@)?' + d + '(\\.|\\.?:[0-9]+)([/?#]|$)',
    13: '^https?://([^/?#@]*@)?' + d + '\\.?(:[0-9]+)?([/?#]|$)',
    14: '^https?://([^/?#@]*@)?([^/?#@.:]+\\.)+' + d + '\\.?(:[0-9]+)?([/?#]|$)',
    15: '^https://([^/?#@]*@)?' + d + '/',
  };
  const c = rules('extension'), f = rules('extension-firefox');
  for (const [id, re] of Object.entries(want)) assert.equal(c.find(x => x.id === +id).condition.regexFilter, re, 'rule ' + id);
  assert.deepEqual(c.map(x => x.id), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]);
  assert.deepEqual(f.map(x => [x.id, x.priority, x.condition.regexFilter || x.condition.urlFilter]), [6, 7, 8, 9, 11, 12, 13, 14].map((id, i) => {
    const x = c.find(y => y.id === id);
    return [i + 1, i < 3 ? 1 : 4, x.condition.regexFilter || x.condition.urlFilter];
  }));
  for (const pkg of ['extension', 'extension-firefox']) assert.ok(!read(pkg + '/manifest.json').includes('https://*.' + DOMAIN), pkg + ' still asks for the names under ' + DOMAIN);
});

step('a zone whose own name is not pinned is refused, and nothing is written', () => {
  edit('core/verifier.js', ZONES_LINE, "    zones: ['" + DOMAIN + "', 'zone.example'],");
  const before = OUT.map(read);
  for (const args of [[], ['--check']]) {
    const r = tool(...args);
    assert.equal(r.code, 2, r.out);
    assert.match(r.out, /the zone zone\.example is not also a pinned domain/);
  }
  assert.deepEqual(OUT.map(read), before);
});

step('Firefox\'s rules are Chrome\'s 6, 7, 8, 9, 11, 12 and 13, the first three at priority 1', () => {
  const c = rules('extension'), f = rules('extension-firefox');
  const ids = [6, 7, 8, 9, 11, 12, 13];
  assert.equal(f.length, ids.length);
  f.forEach((x, i) => {
    const y = c.find(z => z.id === ids[i]);
    assert.deepEqual([x.id, x.action, x.condition], [i + 1, y.action, y.condition], 'Firefox rule ' + (i + 1));
    assert.equal(y.priority, 4);
    assert.equal(x.priority, i < 3 ? 1 : 4);
  });
});

step('a word a worker holds itself, changed there alone, fails --check', () => {
  for (const [f, a, b] of [
    ['extension/site-hosts.js', "frame-src 'none'; base-uri 'none'\";", "frame-src 'none'\";"],
    ['extension/site-hosts.js', "'Set-Cookie', ", ''],
    ['extension/site-hosts.js', '(icp-api\\\\.io|icp0\\\\.io|ic0\\\\.app)/api/v[0-9]+/(canister/|subnet/|status)\';\n  const EVERY_TYPE', '(icp-api\\\\.io|icp0\\\\.io)/api/v[0-9]+/(canister/|subnet/|status)\';\n  const EVERY_TYPE'],
    ['extension/background.js', "'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'];\nconst tabRules", "'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'];\nconst tabRules"],
    ['extension-firefox/background.js', "const BLOCK = \"script-src 'none'; ", "const BLOCK = \"script-src 'self'; "],
    ['extension-firefox/background.js', "'set-cookie', ", ''],
  ]) {
    fresh();
    edit(f, a, b);
    const r = tool('--check');
    assert.equal(r.code, 1, f + ': ' + r.out);
    assert.match(r.out, new RegExp(f.replace(/[.\/]/g, '\\$&') + ' no longer holds what the static rules are written with'), r.out);
  }
});

if (dir) rmSync(dir, { recursive: true, force: true });
console.log(failed ? '\n' + failed + ' failed' : '\nall passed');
process.exit(failed ? 1 : 0);
