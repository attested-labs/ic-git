#!/usr/bin/env node
// Copies core/verifier.js, the source of truth for the verification core,
// and core/bls12-381.js, the vendored BLS verifier it needs for certified
// reads (tools/vendor-bls.mjs), to the places that carry them:
//   - loader/index.html, inline between its "// === bls ===" ..
//     "// === end bls ===" and "// === core ===" .. "// === end core ==="
//     lines: the loader is one self-contained file, and its registry record
//     is that file's hash;
//   - extension/ and extension-firefox/, as bls12-381.js and verifier.js,
//     whole: an extension can load only files inside its own package.
// Two parts of the core are carried on their own, each between the two
// marker lines it has in the core:
//   - browser/index.html (the console), its "// === codec ===" block: the
//     readers of the IC's answers (principals, LEB128, Candid, CBOR,
//     hash-tree lookup). Until 2026-12 the console kept its own, which had
//     drifted from the core's;
//   - tools/verify.mjs, its "// === shared: unverifiableSubresource ==="
//     block: check E's walk. Until 2026-12 it was pasted in by hand and
//     held to the core's by tools/loader-test.mjs alone.
// And one line of the console is the core's to say: the policy in its
// <meta http-equiv="Content-Security-Policy">, which is what the core's
// derivePolicy gives for the file (the hash of each inline script and of
// the style), so the page's own policy and the one an extension pins on
// it are one. It is written after the codec block, from the file as it
// then is; a script or the style edited without it leaves the line
// stale, and --check says so.
// It also copies extension/content.js, the content script both extensions
// share, and extension/site-hosts.js and extension/shared.js, which both
// workers load, to extension-firefox/. Until 2026-12 what is in shared.js
// was written out in each background.js, and the two had drifted.
// Edits go to core/verifier.js, extension/content.js,
// extension/site-hosts.js and extension/shared.js, and are synced
// from here; core/bls12-381.js is regenerated, never edited.
//
// The core is also a package other projects carry a copy of (ic-vote's
// tools/sync-ic-git-core.mjs vendors both files), by version:
// Verifier.VERSION names the text, and core/RELEASES lists each version
// with the sha256 of both files, oldest first, each followed by what
// changed. A listed version never changes, so a change to either file is
// a new version: --check fails until VERSION and core/RELEASES name the
// files as they are, and, given --base, if a version listed at that ref
// was changed or dropped.
//
//   node tools/sync-core.mjs                      # rewrite every copy
//   node tools/sync-core.mjs --check [--base <ref>]
//                                                 # exit 1 if any copy differs,
//                                                 # or the release list does
//   node tools/sync-core.mjs --release            # list VERSION with the files'
//                                                 # hashes (then say what changed)
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const block = (file, START, END) => {
  const text = readFileSync(new URL('../' + file, import.meta.url), 'utf8').replace(/\n$/, '');
  if (!text.startsWith(START) || !text.endsWith(END)) {
    console.error(`${file} must start with "${START}" and end with "${END}"`);
    process.exit(2);
  }
  return { text, START, END };
};
const core = block('core/verifier.js', '// === core ===', '// === end core ===');
const bls = block('core/bls12-381.js', '// === bls ===', '// === end bls ===');
// A part of the core, from its START line to its END line.
const part = (START, END) => {
  const a = core.text.indexOf(START), b = core.text.indexOf(END);
  if (a === -1 || b < a || core.text.indexOf(START, a + 1) !== -1) {
    console.error(`core/verifier.js must hold one "${START}" .. "${END}" block`);
    process.exit(2);
  }
  return { text: core.text.slice(a, b + END.length), START, END };
};
const codec = part('// === codec ===', '// === end codec ===');
const scanner = part('// === shared: unverifiableSubresource ===', '// === end shared ===');
const copies = [];
// `file` with each block written over the one between the same two lines
// there, which it must hold once.
const spliced = (file, blocks) => {
  const url = new URL('../' + file, import.meta.url);
  const now = readFileSync(url, 'utf8');
  let want = now;
  for (const { text, START, END } of blocks) {
    const a = want.indexOf(START), b = want.indexOf(END);
    if (a === -1 || b < a) {
      console.error(`${file} has no ${START} block to replace`);
      process.exit(2);
    }
    want = want.slice(0, a) + text + want.slice(b + END.length);
  }
  copies.push({ name: file, url, now, want });
};
spliced('loader/index.html', [bls, core]);
spliced('browser/index.html', [codec]);
spliced('tools/verify.mjs', [scanner]);
// The console's own policy line (above): one <meta>, on a line of its
// own, its content the core's policy for the file. The line is no script
// and no style, so writing it changes nothing the policy pins; that is
// checked, not assumed.
const CONSOLE_POLICY = /^<meta http-equiv="Content-Security-Policy" content="([^"]*)">$/gm;
// Why the line could not be written, if it could not: said with the
// release list's problems, and the line left as it is.
const policyProblems = [];
{
  const c = copies.find(c => c.name === 'browser/index.html');
  try {
    if ([...c.want.matchAll(CONSOLE_POLICY)].length !== 1) throw new Error('it must hold one <meta http-equiv="Content-Security-Policy" content="..."> line');
    const Verifier = new Function(core.text + '\nreturn Verifier;')();
    const policyOf = text => Verifier.derivePolicy(new TextEncoder().encode(text), 'https://ic-git.com/');
    const policy = await policyOf(c.want);
    if (policy.includes('"')) throw new Error('its policy holds a double quote');
    const want = c.want.replace(CONSOLE_POLICY, '<meta http-equiv="Content-Security-Policy" content="' + policy + '">');
    if (await policyOf(want) !== policy) throw new Error('writing its policy line changed its policy');
    c.want = want;
  } catch (e) {
    policyProblems.push('browser/index.html: its policy line could not be written from the core (' + (e.message || e) + ')');
  }
}
const whole = (name, want) => {
  const url = new URL('../' + name, import.meta.url);
  copies.push({ name, url, now: existsSync(url) ? readFileSync(url, 'utf8') : '', want });
};
whole('extension/verifier.js', core.text + '\n');
whole('extension-firefox/verifier.js', core.text + '\n');
whole('extension/bls12-381.js', bls.text + '\n');
whole('extension-firefox/bls12-381.js', bls.text + '\n');
whole('extension-firefox/content.js', readFileSync(new URL('../extension/content.js', import.meta.url), 'utf8'));
whole('extension-firefox/site-hosts.js', readFileSync(new URL('../extension/site-hosts.js', import.meta.url), 'utf8'));
whole('extension-firefox/shared.js', readFileSync(new URL('../extension/shared.js', import.meta.url), 'utf8'));
const stale = copies.filter(c => c.now !== c.want);

// --- the release list (core/RELEASES) ---
// Each file is hashed as a copy holds it: its text without the final
// newline, from its first marker line to its last.
const sha256 = text => createHash('sha256').update(text).digest('hex');
const RELEASES = new URL('../core/RELEASES', import.meta.url);
// What --release writes under a new version: no note until replaced.
const PLACEHOLDER = '  (what changed: say it here)';
const ENTRY = /^(\d+)\.(\d+)\.(\d+) ([0-9a-f]{64}) ([0-9a-f]{64})$/;
// The entries, oldest first: { version, parts, core, bls, line, notes }.
function parseReleases(text, name) {
  const list = [];
  for (const [i, line] of text.split('\n').entries()) {
    if (line === '' || line.startsWith('#')) continue;
    if (line.startsWith('  ')) {
      if (!list.length) throw new Error(`${name}:${i + 1}: a note before any version`);
      if (line !== PLACEHOLDER) list[list.length - 1].notes++;
      continue;
    }
    const m = ENTRY.exec(line);
    if (!m) throw new Error(`${name}:${i + 1}: not "<version> <sha256 of core/verifier.js> <sha256 of core/bls12-381.js>": ${line}`);
    list.push({ version: `${m[1]}.${m[2]}.${m[3]}`, parts: [+m[1], +m[2], +m[3]], core: m[4], bls: m[5], line, notes: 0 });
  }
  return list;
}
const older = (a, b) => a.parts[0] - b.parts[0] || a.parts[1] - b.parts[1] || a.parts[2] - b.parts[2];
// What is wrong with the list against the files as they are, and against
// the list at `base` (a git ref), if given: [] when nothing is.
function releaseProblems(base) {
  const problems = [];
  const named = [...core.text.matchAll(/^  const VERSION = '(\d+\.\d+\.\d+)';$/gm)];
  if (named.length !== 1) return ["core/verifier.js must name its version once, as `  const VERSION = '<major>.<minor>.<patch>';`"];
  const version = named[0][1];
  let list;
  try { list = parseReleases(existsSync(RELEASES) ? readFileSync(RELEASES, 'utf8') : '', 'core/RELEASES'); } catch (e) { return [e.message]; }
  for (let i = 1; i < list.length; i++) {
    if (older(list[i - 1], list[i]) >= 0) problems.push(`core/RELEASES: ${list[i].version} is listed after ${list[i - 1].version}, which is not older`);
  }
  for (const e of list) if (!e.notes) problems.push(`core/RELEASES: ${e.version} says nothing of what changed (indented lines under it)`);
  const last = list[list.length - 1];
  if (!last || last.version !== version) {
    problems.push(`core/verifier.js is version ${version}, which is not the newest in core/RELEASES${last ? ` (${last.version})` : ''}: a change to the core is a new version (node tools/sync-core.mjs --release)`);
  } else if (last.core !== sha256(core.text) || last.bls !== sha256(bls.text)) {
    problems.push(`core/RELEASES lists ${version} with other hashes than the files have: a change to the core is a new version (raise VERSION, then node tools/sync-core.mjs --release)`);
  }
  if (base) {
    // A base this checkout cannot read is a failure, not an empty list: a
    // CI job that forgot to fetch main would otherwise pass any rewrite.
    // A commit from before core/RELEASES existed is an empty list.
    const root = new URL('..', import.meta.url).pathname;
    const git = args => execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    let commit = '';
    try { commit = git(['rev-parse', '--verify', '--quiet', `${base}^{commit}`]).trim(); } catch (_) { commit = ''; }
    if (!commit) {
      problems.push(`--base ${base} names no commit this checkout has (fetch it first): the versions listed there cannot be compared`);
    } else {
      let was = '';
      let listed = true;
      try { git(['cat-file', '-e', `${commit}:core/RELEASES`]); } catch (_) { listed = false; }
      if (listed) {
        try { was = git(['show', `${commit}:core/RELEASES`]); } catch (_) { problems.push(`core/RELEASES at ${base} cannot be read`); }
      }
      let before = [];
      try { before = parseReleases(was, `${base}:core/RELEASES`); } catch (e) { problems.push(e.message); }
      for (const [i, e] of before.entries()) {
        if (!list[i] || list[i].line !== e.line) problems.push(`core/RELEASES: ${e.version}, listed at ${base}, was changed or dropped: a listed version never changes`);
      }
    }
  }
  return problems;
}

const arg = name => { const i = process.argv.indexOf(name); return i === -1 ? undefined : process.argv[i + 1]; };
if (process.argv.includes('--release')) {
  const version = (/^  const VERSION = '(\d+\.\d+\.\d+)';$/m.exec(core.text) || [])[1];
  if (!version) { console.error("core/verifier.js names no version (`  const VERSION = '<major>.<minor>.<patch>';`)"); process.exit(2); }
  const text = existsSync(RELEASES) ? readFileSync(RELEASES, 'utf8') : '';
  const list = parseReleases(text, 'core/RELEASES');
  const entry = `${version} ${sha256(core.text)} ${sha256(bls.text)}`;
  const last = list[list.length - 1];
  let out;
  if (last && last.version === version) {
    // Not yet merged anywhere, or --check --base says so: rewritten.
    out = text.replace(last.line, entry);
  } else {
    const mine = { parts: version.split('.').map(Number) };
    if (last && older(last, mine) >= 0) { console.error(`core/verifier.js is version ${version}, not newer than ${last.version}: raise VERSION`); process.exit(2); }
    out = text.replace(/\n*$/, '\n') + `\n${entry}\n${PLACEHOLDER}\n`;
  }
  writeFileSync(RELEASES, out);
  console.log(`core/RELEASES: ${entry}`);
}
const problems = [...policyProblems, ...releaseProblems(arg('--base'))];

if (process.argv.includes('--check')) {
  for (const c of stale) console.error(`${c.name} is out of step with its source: run node tools/sync-core.mjs`);
  for (const p of problems) console.error(p);
  if (stale.length || problems.length) process.exit(1);
  console.log('every copy is in step: ' + copies.map(c => c.name).join(', '));
  console.log(`core/RELEASES lists the core as it is${arg('--base') ? `, and every version listed at ${arg('--base')} unchanged` : ''}`);
} else {
  for (const c of stale) { writeFileSync(c.url, c.want); console.log(`synced ${c.name}`); }
  if (!stale.length) console.log('every copy already in step');
  for (const p of problems) console.log('note: ' + p);
}
