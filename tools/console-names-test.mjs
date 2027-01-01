// The console's Candid decoder (browser/index.html, the "candid" block)
// names a record's fields and a variant's tags from NAMES, a fixed list:
// a name missing from it comes out under its hash ("_<n>"), and code that
// reads the field by name reads undefined, with no error anywhere. On
// 2026-12-14 get_site_host's `canister` and `error` were missing: the
// console showed "site host undefined", and would have shown a host whose
// copy failed as serving the commit before.
//
// This holds NAMES to the interfaces. A method the console names in a
// string is taken to be one it calls, at the canister its routes send it
// to (GIT_METHODS: the git canister's, canisters/git/git.did; any other,
// the authority's, canisters/authority/authority.did), and every record
// field and variant tag in what that method answers, through every type
// it names, must be in NAMES.
//
//   node tools/console-names-test.mjs
import { readFileSync } from 'node:fs';

const read = p => readFileSync(new URL('../' + p, import.meta.url), 'utf8');
let failures = 0;
const report = (label, ok, detail) => {
  console.log((ok ? 'PASS  ' : 'FAIL  ') + label + (ok || !detail ? '' : '\n      ' + detail));
  if (!ok) failures++;
};

// --- a Candid interface: its named types and its service's methods ---
function parseDid(src) {
  const toks = src.replace(/\/\/[^\n]*/g, '').match(/"(?:[^"\\]|\\.)*"|->|[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[{}();:,=]/g) || [];
  let i = 0;
  const peek = () => toks[i], next = () => toks[i++];
  const expect = t => { if (next() !== t) throw new Error('expected ' + t + ' at token ' + (i - 1) + ', found ' + toks[i - 1]); };
  const label = t => (t[0] === '"' ? JSON.parse(t) : t);
  function type() {
    const t = next();
    if (t === 'opt' || t === 'vec') return { k: t, of: type() };
    if (t === 'record' || t === 'variant') {
      expect('{');
      const fields = [];
      while (peek() !== '}') {
        const a = peek(), b = toks[i + 1];
        if (b === ':' && a !== 'record' && a !== 'variant') {
          next(); next();
          fields.push({ name: /^[0-9]+$/.test(a) ? null : label(a), type: type() });
        } else if (t === 'variant') {
          fields.push({ name: label(next()), type: null });
        } else {
          fields.push({ name: null, type: type() });
        }
        if (peek() === ';') next();
      }
      expect('}');
      return { k: t, fields };
    }
    if (t === 'func') {
      args(); expect('->'); args();
      while (/^[a-z_]+$/.test(peek()) && peek() !== ';' && toks[i + 1] !== ':') next();
      return { k: 'func' };
    }
    return { k: 'ref', name: t };
  }
  function args() {
    expect('(');
    const out = [];
    while (peek() !== ')') {
      if (toks[i + 1] === ':' && !['record', 'variant', 'opt', 'vec'].includes(peek())) { next(); next(); }
      out.push(type());
      if (peek() === ',') next();
    }
    expect(')');
    return out;
  }
  const types = {}, methods = {};
  while (i < toks.length) {
    const t = next();
    if (t === 'type') {
      const name = next(); expect('='); types[name] = type(); if (peek() === ';') next();
    } else if (t === 'service') {
      expect(':');
      if (peek() === '(') { args(); expect('->'); }
      expect('{');
      while (peek() !== '}') {
        const m = label(next()); expect(':');
        args(); expect('->'); const ret = args();
        while (peek() !== ';' && peek() !== '}') next();
        if (peek() === ';') next();
        methods[m] = ret;
      }
      expect('}');
    }
  }
  return { types, methods };
}

// Every field and tag name in what a method answers, through every type
// it names, each type walked once.
function namesIn(rets, types) {
  const out = new Set(), seen = new Set();
  const walk = t => {
    if (!t) return;
    if (t.k === 'ref') {
      if (types[t.name] && !seen.has(t.name)) { seen.add(t.name); walk(types[t.name]); }
    } else if (t.k === 'opt' || t.k === 'vec') walk(t.of);
    else if (t.k === 'record' || t.k === 'variant') for (const f of t.fields) { if (f.name !== null) out.add(f.name); walk(f.type); }
  };
  rets.forEach(walk);
  return out;
}

const page = read('browser/index.html');
const m = /const NAMES = \{\}; for \(const n of (\[[^\]]*\])\) NAMES\[idlHash\(n\)\] = n;/.exec(page);
report('the console\'s NAMES list is found', !!m);
if (!m) process.exit(1);
const NAMES = new Set(JSON.parse(m[1].replace(/'/g, '"')));
const strings = new Set([...page.matchAll(/'([a-z][a-z0-9_]*)'/g)].map(x => x[1]));
const g = /const GIT_METHODS = new Set\((\[[^\]]*\])\);/.exec(page);
report('the console\'s GIT_METHODS list is found', !!g);
if (!g) process.exit(1);
const GIT_METHODS = new Set(JSON.parse(g[1].replace(/'/g, '"')));

let called = 0;
for (const [did, ours] of [['canisters/authority/authority.did', m => !GIT_METHODS.has(m)], ['canisters/git/git.did', m => GIT_METHODS.has(m)]]) {
  const { types, methods } = parseDid(read(did));
  report(did + ': parsed, ' + Object.keys(methods).length + ' methods', Object.keys(methods).length > 20);
  for (const [method, rets] of Object.entries(methods)) {
    if (!strings.has(method) || !ours(method)) continue;
    called++;
    const missing = [...namesIn(rets, types)].filter(n => !NAMES.has(n)).sort();
    report(did.split('/').pop() + ' ' + method + ': every name it answers with is in NAMES', missing.length === 0, 'missing: ' + missing.join(', '));
  }
}
report('the console calls methods of both interfaces', called > 20, called + ' found');
for (const method of GIT_METHODS) report('the git canister answers ' + method + ', as GIT_METHODS has it', !!parseDid(read('canisters/git/git.did')).methods[method]);

// The case of 2026-12-14, named, so a parser change cannot drop it unseen.
report('get_site_host\'s canister and error are named', NAMES.has('canister') && NAMES.has('error'));

console.log(failures ? failures + ' failed' : 'all passed');
process.exit(failures ? 1 : 0);
