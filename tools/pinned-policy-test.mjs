#!/usr/bin/env node
// What a page built with tools/pin-site.mjs can load under the extensions'
// pinned policy, measured in real browsers (docs/EXTENSION.md,
// "Measurements", 20, 21 and 25), and what pin-site.mjs writes.
//
//   node tools/pinned-policy-test.mjs                    # pin-site.mjs's output only
//   node tools/pinned-policy-test.mjs --chrome <binary> [--firefox <binary>]
//
// In a browser, each case is a page served with a policy shaped as the
// core's derivePolicy shapes it (hash sources only; the empty-style hash),
// and every module that runs, and every load that fails, reports to this
// server. A case passes when exactly what it expects ran. Prints PASS or
// FAIL per check; exits 1 if any fails.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HOOK, pinSite } from './pin-site.mjs';

let failed = 0;
const check = (name, ok, got) => {
  if (!ok) failed++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `\n      got: ${got}`}`);
};
const sri = (text) => 'sha384-' + createHash('sha384').update(text).digest('base64');
const inline = (text) => "'sha256-" + createHash('sha256').update(text).digest('base64') + "'";
const EMPTY_STYLE = inline('');

// --- pin-site.mjs on a small build ----------------------------------------
{
  const dist = mkdtempSync(join(tmpdir(), 'pin-site-'));
  mkdirSync(join(dist, 'assets'));
  mkdirSync(join(dist, '[pool]'));
  const files = {
    'assets/app.js': 'import("./lazy.js");',
    'assets/lazy.js': 'export default 1;',
    '[pool]/chunk.js': 'self.x = 1;',
    'assets/site.css': 'body{background:url(./bg.png)}a{background:url(/abs.png)}b{background:url(data:x)}',
    'index.html': '<!doctype html><html><head><link rel="stylesheet" href="/assets/site.css"><link rel="preload" as="style" href="/assets/site.css"><link rel="preload" as="script" href="/assets/app.js"><script type="module" src="/assets/app.js"></script><script src="https://cdn.example/x.js"></script></head><body></body></html>',
  };
  for (const [f, t] of Object.entries(files)) writeFileSync(join(dist, f), t);
  const r = pinSite(dist);
  const html = readFileSync(join(dist, 'index.html'), 'utf8');
  const map = JSON.parse(html.match(/<script type="importmap">(.*?)<\/script>/)[1]).integrity;
  check('pin-site: every script of the build is in the import map, by the URL it is asked at',
    JSON.stringify(Object.keys(map).sort()) === JSON.stringify(['/%5Bpool%5D/chunk.js', '/assets/app.js', '/assets/lazy.js'])
      && map['/assets/lazy.js'] === sri(files['assets/lazy.js']), JSON.stringify(map));
  check('  ...its script tag and its script preload get the integrity',
    html.includes(`<script type="module" src="/assets/app.js" integrity="${sri(files['assets/app.js'])}">`)
      && html.includes(`<link rel="preload" as="script" href="/assets/app.js" integrity="${sri(files['assets/app.js'])}">`), html);
  check('  ...a script of another host does not', html.includes('<script src="https://cdn.example/x.js"></script>'), html);
  check('  ...its stylesheet goes inline, relative url()s absolute, the link and its preload gone',
    html.includes('<style data-href="/assets/site.css">body{background:url(/assets/bg.png)}a{background:url(/abs.png)}b{background:url(data:x)}</style>')
      && !/<link[^>]*site\.css/.test(html), html);
  check('  ...the hook first in <head>, then the import map', html.indexOf(HOOK) === html.indexOf('<head>') + 6 && html.indexOf('<script type="importmap">') === html.indexOf(HOOK) + HOOK.length, html.slice(0, 200));
  check('  ...and it says what it did', JSON.stringify(r) === JSON.stringify({ pages: 1, scripts: 3, pinned: 2, styles: 1 }), JSON.stringify(r));
  assert.throws(() => pinSite(dist), /already has an import map/);
  check('  ...a page pinned already is refused', true);
  writeFileSync(join(dist, 'assets/site.css'), '@import url(x.css);');
  writeFileSync(join(dist, 'index.html'), '<html><head></head></html>');
  let why = '';
  try { pinSite(dist); } catch (e) { why = e.message; }
  check('  ...a stylesheet with an @import stops it', /@import/.test(why), why);
  rmSync(dist, { recursive: true, force: true });
}

// --- the browser cases -----------------------------------------------------
const arg = (name) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : undefined; };
const BROWSERS = [['chrome', arg('--chrome')], ['firefox', arg('--firefox')]].filter(([, b]) => b);

const report = (c, what) => `fetch('/report?case=${c}&what=${what}');`;
const mod = (c, name, body = '') => `${report(c, name)}\n${body}\n`;
const tryImport = (c, url) => `import('${url}').catch((e) => fetch('/report?case=${c}&what=import-failed'));`;
const addScript = (c, url, integrity) => `const s = document.createElement('script'); s.src = '${url}';${integrity ? ` s.integrity = '${integrity}';` : ''} s.onerror = () => fetch('/report?case=${c}&what=load-failed'); document.head.appendChild(s);`;
const styled = (c, how) => `const st = document.createElement('style'); document.head.append(st);
${how}
await new Promise((r) => setTimeout(r, 200));
fetch('/report?case=${c}&what=' + (getComputedStyle(document.body).backgroundColor === 'rgb(1, 2, 3)' ? 'applied' : 'not-applied'));`;

// A form the page's code adds and sends, to its own origin or to another
// (the same server under its other name), and what the policy says of it.
const sendForm = (c, other) => `document.addEventListener('securitypolicyviolation', (e) => fetch('/report?case=${c}&what=refused-' + e.effectiveDirective));
const f = document.createElement('form'); f.method = 'post';
f.action = ${other ? "'http://localhost:' + location.port + " : ''}'/report?case=${c}&what=form-sent';
document.body.append(f);
// After the entry's own report has left: a navigation ends a request not yet sent.
setTimeout(() => f.submit(), 400);`;

const cases = {
  A: { note: 'import() with no import map', files: { 'lazy.js': mod('A', 'lazy') }, map: false, pinned: ['lazy.js'], entry: tryImport('A', '/A/lazy.js'), expect: 'entry import-failed' },
  B: { note: 'import(), its integrity in the import map and pinned', files: { 'lazy.js': mod('B', 'lazy') }, map: ['lazy.js'], pinned: ['lazy.js'], entry: tryImport('B', '/B/lazy.js'), expect: 'entry lazy' },
  C: { note: 'as B, the file served tampered', files: { 'lazy.js': mod('C', 'lazy') }, served: { 'lazy.js': mod('C', 'tampered') }, map: ['lazy.js'], pinned: ['lazy.js'], entry: tryImport('C', '/C/lazy.js'), expect: 'entry import-failed' },
  D: { note: 'in the import map, not pinned by the policy', files: { 'lazy.js': mod('D', 'lazy') }, map: ['lazy.js'], pinned: [], entry: tryImport('D', '/D/lazy.js'), expect: 'entry import-failed' },
  E: { note: 'import() of a module with a static import, both in the map', files: { 'lazy.js': mod('E', 'lazy', "import '/E/dep.js';"), 'dep.js': mod('E', 'dep') }, map: ['lazy.js', 'dep.js'], pinned: ['lazy.js', 'dep.js'], entry: tryImport('E', '/E/lazy.js'), expect: 'dep entry lazy' },
  F: { note: "the entry's static import, in the map, no modulepreload", files: { 'dep.js': mod('F', 'dep') }, map: ['dep.js'], pinned: ['dep.js'], head: "import '/F/dep.js';", entry: '', expect: 'dep entry' },
  G: { note: 'a classic script added by code, its integrity set, pinned', files: { 'chunk.js': mod('G', 'chunk') }, map: false, pinned: ['chunk.js'], entry: addScript('G', '/G/chunk.js', '%SRI:chunk.js%'), expect: 'chunk entry' },
  H: { note: 'a module added by a modulepreload with no integrity, then import()', files: { 'lazy.js': mod('H', 'lazy') }, map: ['lazy.js'], pinned: ['lazy.js'], entry: "const l = document.createElement('link'); l.rel = 'modulepreload'; l.href = '/H/lazy.js'; document.head.append(l);\n" + tryImport('H', '/H/lazy.js'), expect: 'entry lazy' },
  I: { note: 'an empty <style>, filled by insertRule', files: {}, map: false, pinned: [], entry: styled('I', "st.sheet.insertRule('body { background: rgb(1, 2, 3) }');"), expect: 'applied entry' },
  J: { note: 'that <style>, then text put in it', files: {}, map: false, pinned: [], entry: styled('J', "st.textContent = 'body { background: rgb(1, 2, 3) }';"), expect: 'entry not-applied' },
  K: { note: 'that <style>, then a text node appended', files: {}, map: false, pinned: [], entry: styled('K', "st.append(document.createTextNode('body { background: rgb(1, 2, 3) }'));"), expect: 'entry not-applied' },
  L: { note: "pin-site's hook: a classic script added by code with no integrity, in the map", hook: true, files: { 'chunk.js': mod('L', 'chunk') }, map: ['chunk.js'], pinned: ['chunk.js'], entry: addScript('L', '/L/chunk.js'), expect: 'chunk entry' },
  M: { note: "pin-site's hook: such a script, not in the map", hook: true, files: { 'chunk.js': mod('M', 'chunk') }, map: [], pinned: ['chunk.js'], entry: addScript('M', '/M/chunk.js'), expect: 'entry load-failed' },
  N: { note: "pin-site's hook: such a script, in the map, served tampered", hook: true, files: { 'chunk.js': mod('N', 'chunk') }, served: { 'chunk.js': mod('N', 'tampered') }, map: ['chunk.js'], pinned: ['chunk.js'], entry: addScript('N', '/N/chunk.js'), expect: 'entry load-failed' },
  O: { note: "pin-site's hook: a stylesheet link of a sheet inline, added by code, reports loaded", hook: true, files: {}, map: [], pinned: [], inlineSheet: '/O/s.css',
    entry: "const l = document.createElement('link'); l.rel = 'stylesheet'; l.href = '/O/s.css'; l.onload = () => fetch('/report?case=O&what=sheet-loaded'); l.onerror = () => fetch('/report?case=O&what=sheet-failed'); document.head.appendChild(l);", expect: 'entry sheet-loaded' },
  P: { note: "form-action 'self': a form sent to the page's own origin", files: {}, map: false, pinned: [], entry: sendForm('P', false), expect: 'entry form-sent' },
  Q: { note: "form-action 'self': a form sent to another origin", files: {}, map: false, pinned: [], entry: sendForm('Q', true), expect: 'entry refused-form-action' },
  R: { note: "as P, under the git canister's sandbox (an opaque origin): 'self' is still the page's address", files: {}, map: false, pinned: [], sandbox: true, entry: sendForm('R', false), expect: 'entry form-sent' },
  S: { note: 'as Q, under the sandbox', files: {}, map: false, pinned: [], sandbox: true, entry: sendForm('S', true), expect: 'entry refused-form-action' },
};
// The sandbox the git canister sends with every page of its /site family
// (crates/git/src/site.rs SITE_SANDBOX), which the extensions put after
// the pinned policy there.
const SANDBOX = 'sandbox allow-scripts allow-forms allow-modals allow-popups allow-popups-to-escape-sandbox allow-downloads';

for (const [c, s] of Object.entries(cases)) {
  let entry = `${s.head || ''}\n${report(c, 'entry')}\n${s.entry}\n`.replace(/%SRI:([^%]+)%/g, (_, f) => sri(s.files[f]));
  s.files['entry.js'] = entry;
  const map = s.map && JSON.stringify({ integrity: Object.fromEntries(s.map.map((f) => [`/${c}/${f}`, sri(s.files[f])])) });
  const sheet = s.inlineSheet ? `<style data-href="${s.inlineSheet}">p{}</style>` : '';
  s.html = `<!doctype html><html><head>${s.hook ? HOOK : ''}${map ? `<script type="importmap">${map}</script>` : ''}${sheet}<script type="module" src="/${c}/entry.js" integrity="${sri(entry)}"></script></head><body></body></html>`;
  const pins = [`'${sri(entry)}'`, ...s.pinned.map((f) => `'${sri(s.files[f])}'`)];
  if (s.hook) pins.push(inline(HOOK.slice('<script>'.length, -'</script>'.length)));
  if (map) pins.push(inline(map));
  const styles = [EMPTY_STYLE, ...(sheet ? [inline('p{}')] : [])];
  s.policy = `script-src ${pins.join(' ')}; style-src ${styles.join(' ')}; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'self'${s.sandbox ? '; ' + SANDBOX : ''}`;
}

if (BROWSERS.length) {
  const seen = {};
  const server = createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    // A sandboxed page asks from an opaque origin: its module and its
    // reports are cross-origin requests.
    res.setHeader('access-control-allow-origin', '*');
    if (u.pathname === '/report') {
      (seen[u.searchParams.get('case')] ??= []).push(u.searchParams.get('what'));
      return res.writeHead(204).end();
    }
    const [, c, file] = u.pathname.split('/');
    const s = cases[c];
    if (!s) return res.writeHead(404).end();
    if (!file) {
      res.writeHead(200, { 'content-type': 'text/html', 'content-security-policy': s.policy, 'cache-control': 'no-store' });
      return res.end(s.html);
    }
    const body = s.served?.[file] ?? s.files[file];
    if (body === undefined) return res.writeHead(404).end();
    res.writeHead(200, { 'content-type': file.endsWith('.css') ? 'text/css' : 'text/javascript', 'cache-control': 'no-store' });
    res.end(body);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  // Chrome over the DevTools protocol, one tab for every case; Firefox
  // started bare, headless, on a fresh profile, once a case.
  async function chromeVisit(bin) {
    const dir = mkdtempSync(join(tmpdir(), 'pinned-policy-'));
    const port = 9400 + Math.floor(Math.random() * 500);
    const p = spawn(bin, ['--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${dir}`, 'about:blank'], { stdio: 'ignore' });
    let target;
    for (let i = 0; i < 50 && !target; i++) {
      await sleep(200);
      try { target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json(); } catch {}
    }
    assert.ok(target, 'headless Chrome did not start');
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((r) => { ws.onopen = r; });
    let seq = 0;
    const pending = {};
    ws.onmessage = (m) => { const d = JSON.parse(m.data); if (pending[d.id]) { pending[d.id](d.result); delete pending[d.id]; } };
    const send = (method, params = {}) => new Promise((r) => { pending[++seq] = r; ws.send(JSON.stringify({ id: seq, method, params })); });
    return {
      visit: async (url) => { await send('Page.navigate', { url }); await sleep(1500); },
      close: () => { ws.close(); p.kill('SIGKILL'); rmSync(dir, { recursive: true, force: true }); },
    };
  }
  async function firefoxVisit(bin) {
    return {
      visit: async (url) => {
        const dir = mkdtempSync(join(tmpdir(), 'pinned-policy-'));
        const p = spawn(bin, ['--headless', '--no-remote', '--profile', dir, url], { stdio: 'ignore' });
        await sleep(6000);
        p.kill('SIGKILL');
        await sleep(300);
        rmSync(dir, { recursive: true, force: true });
      },
      close: () => {},
    };
  }
  for (const [kind, bin] of BROWSERS) {
    const b = kind === 'chrome' ? await chromeVisit(bin) : await firefoxVisit(bin);
    for (const [c, s] of Object.entries(cases)) {
      delete seen[c];
      await b.visit(`${origin}/${c}/`);
      const got = (seen[c] ?? []).sort().join(' ') || '(nothing ran)';
      const want = s.expect.split(' ').sort().join(' ');
      check(`${kind} ${c}: ${s.note}: ${want}`, got === want, got);
    }
    b.close();
  }
  server.close();
}
process.exit(failed ? 1 : 0);
