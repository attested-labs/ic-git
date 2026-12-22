#!/usr/bin/env node
// Drives each extension in a headless browser with no network at all, at
// the origins a site has for itself (a pinned domain, a site host), for
// two things only a browser can show (audit of 2026-12-21):
//
//   - the policy a site sends there stays, and the extension's is enforced
//     beside it: a script the pinned policy does not admit is refused, a
//     request the site's own policy does not admit is refused, the
//     no-script policies of the rules under a pinned one do not apply, and
//     a report-only policy is still only reported; on the git canister's
//     host, which every site shares, the response's policy is replaced
//     (Chrome), as before;
//   - what an origin kept from before the extension covered it is removed
//     once -- localStorage, IndexedDB, cookies -- and what is kept there
//     after stays, across a restart too.
//
// Every host resolves to a server of this test (Chrome's resolver rules,
// Firefox's proxy), which answers for the site host, the domain, the git
// canister's host and any other, and fails every registry and IC read. So
// no site verifies here: what is measured is what the browser does with
// the headers and the storage. In Chrome the worker is driven over the
// DevTools protocol: its own pin() is called for the policy (verifySite,
// which fails here, pins nothing), and the core's readSiteHost is stood in
// for so that a site host is learned. Firefox gives a test no way into the
// background page, so its cases are the pinned domain's: a page that does
// not verify there gets the no-script policy beside the domain's own, and
// installing the extension removes what the domain kept.
//
//   node tools/extension-own-origin-test.mjs --chrome "/path/to/Chrome for Testing" [--firefox /path/to/firefox]
//
// The Chrome needs to load an unpacked extension from the command line
// (Chrome for Testing does; branded Chrome no longer does).
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttp } from 'node:http';
import { createServer as createHttps } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const arg = name => (process.argv.includes(name) ? process.argv[process.argv.indexOf(name) + 1] : null);
const CHROME = arg('--chrome'), FIREFOX = arg('--firefox');
if (!CHROME && !FIREFOX) {
  console.error('usage: extension-own-origin-test.mjs --chrome <Chrome for Testing binary> [--firefox <firefox binary>]');
  process.exit(2);
}
const dirOf = p => fileURLToPath(new URL(p, import.meta.url));
const Verifier = new Function(readFileSync(dirOf('../core/verifier.js'), 'utf8') + '\nreturn Verifier;')();
const GIT = Verifier.DEFAULTS.git + '.raw.icp0.io';
// A canister id that is no pinned host, taken here for a site host's.
const ID = 'ryjl3-tyaaa-aaaaa-aaaba-cai';
const HOSTED = 'https://' + ID + '.icp0.io', HOME = 'https://ic-git.com', SHARED = 'https://' + GIT + '/site/ic-git/', ELSEWHERE = 'https://elsewhere.example/x';
const sleep = ms => new Promise(r => setTimeout(r, ms));

// What the pinned policy admits: one inline script, by its hash.
const PINNED = 'window.__pinned = 1;', OTHER = 'window.__other = 1;';
const POLICY = "script-src 'sha256-" + createHash('sha256').update(PINNED).digest('base64') + "'; object-src 'none'";
// What a site sends at an origin of its own.
const OWN = "connect-src 'self'", REPORT = "script-src 'none'";
const NO_SCRIPT = "script-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'";

// The server every host resolves to.
function answer(req, res) {
  const host = (req.headers.host || '').replace(/:\d+$/, ''), path = req.url.split('?')[0];
  const html = (body, headers = {}) => { res.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store', ...headers }); res.end('<!doctype html><title>t</title>' + body); };
  // What a page kept before the extension covered its origin.
  const PLANT = '<script>localStorage.setItem("planted", "1"); document.cookie = "planted=1; Secure; Path=/; Max-Age=3600"; indexedDB.open("planted");</script><p>planted</p>';
  if (host === ID + '.icp0.io' || host === 'ic-git.com') {
    // The plant page says nothing of ic-git: an answer whose header was
    // stripped on the way, at a host the extension does not know yet.
    if (path === '/plant') return html(PLANT);
    return html('<p>a page of the site</p>', { 'x-ic-git-repo': 'demo', 'content-security-policy': OWN, 'content-security-policy-report-only': REPORT });
  }
  // On the shared host a liar's policy, which the pinned one replaces.
  if (host === GIT) return html('<p>a page on the host</p>', { 'content-security-policy': "connect-src 'none'" });
  if (host === 'elsewhere.example') { res.writeHead(200, { 'content-type': 'text/plain', 'access-control-allow-origin': '*' }); return res.end('reached'); }
  // The registry's endpoints, the IC's API and everything else: down.
  res.writeHead(502, { 'access-control-allow-origin': '*' });
  res.end('no network in this test');
}
function serve(dir) {
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=test',
    '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')], { stdio: 'ignore' });
  const tls = createHttps({ key: readFileSync(join(dir, 'key.pem')), cert: readFileSync(join(dir, 'cert.pem')) }, answer);
  // As a proxy (Firefox): every CONNECT ends here, whatever host it names.
  const proxy = createHttp((req, res) => { res.writeHead(502); res.end(); });
  proxy.on('connect', (req, socket) => { socket.write('HTTP/1.1 200 Connection Established\r\n\r\n'); tls.emit('connection', socket); });
  return new Promise(r => tls.listen(0, '127.0.0.1', () => proxy.listen(0, '127.0.0.1', () => r({ tls, proxy, close: () => { tls.close(); proxy.close(); tls.closeAllConnections(); proxy.closeAllConnections(); } }))));
}

let failed = 0;
const report = (name, ok, got) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : '\n        got ' + JSON.stringify(got)}`);
  if (!ok) failed++;
};

// Run in the page: what its policies do. Scripts are added as markup the
// page's own code could add; the evaluation itself is the debugger's, and
// under no policy.
const PROBE = `(async () => {
  const seen = [];
  const hear = e => seen.push(e.disposition + ' ' + e.effectiveDirective + ' <' + e.originalPolicy + '>');
  document.addEventListener('securitypolicyviolation', hear);
  delete window.__pinned; delete window.__other;
  for (const text of [${JSON.stringify(PINNED)}, ${JSON.stringify(OTHER)}]) { const s = document.createElement('script'); s.textContent = text; document.documentElement.appendChild(s); s.remove(); }
  const reached = await fetch(${JSON.stringify(ELSEWHERE)}).then(r => r.text(), () => 'refused');
  await new Promise(r => setTimeout(r, 300));
  document.removeEventListener('securitypolicyviolation', hear);
  return JSON.stringify({ origin: self.origin, pinned: window.__pinned || 0, other: window.__other || 0, reached, seen: [...new Set(seen)].sort() });
})()`;
const STORED = `(async () => JSON.stringify({ local: Object.keys(localStorage).sort(), cookie: document.cookie, idb: (await indexedDB.databases()).map(d => d.name).sort() }))()`;

// --- Chrome ---
async function chrome(bin, dir, port, { extension = true } = {}) {
  const EXT = dirOf('../extension');
  const debug = 9300 + Math.floor(Math.random() * 300);
  const p = spawn(bin, ['--headless=new', '--use-mock-keychain', '--password-store=basic', `--host-resolver-rules=MAP * 127.0.0.1:${port}, EXCLUDE localhost`, '--ignore-certificate-errors',
    `--remote-debugging-port=${debug}`, `--user-data-dir=${dir}`, ...(extension ? [`--load-extension=${EXT}`, `--disable-extensions-except=${EXT}`] : ['--disable-extensions']), 'about:blank'], { stdio: 'ignore' });
  let version;
  for (let i = 0; i < 60 && !version; i++) {
    await sleep(200);
    try { version = await (await fetch(`http://127.0.0.1:${debug}/json/version`)).json(); } catch {}
  }
  if (!version) throw new Error('Chrome did not start');
  const ws = new WebSocket(version.webSocketDebuggerUrl);
  await new Promise(r => { ws.onopen = r; });
  let seq = 0;
  const pending = new Map();
  ws.onmessage = m => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); } };
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, d => (d.error ? reject(new Error(method + ': ' + d.error.message)) : resolve(d.result)));
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
  let sw;
  for (let i = 0; i < 50 && !sw && extension; i++) {
    const { targetInfos } = await send('Target.getTargets');
    for (const t of targetInfos.filter(t => t.type === 'service_worker' && t.url.startsWith('chrome-extension://'))) {
      const { sessionId } = await send('Target.attachToTarget', { targetId: t.targetId, flatten: true });
      const name = (await send('Runtime.evaluate', { expression: 'chrome.runtime.getManifest().name', returnByValue: true }, sessionId)).result.value;
      if (name === 'ic-git verifier') { sw = sessionId; break; }
      await send('Target.detachFromTarget', { sessionId });
    }
    if (!sw) await sleep(200);
  }
  if (!sw && extension) throw new Error('the extension did not load');
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId: page } = await send('Target.attachToTarget', { targetId, flatten: true });
  await send('Page.enable', {}, page);
  const evaluate = async (expression, session = page) => {
    const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, session);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  return {
    sw, evaluate,
    go: async (url, wait = 4_000) => { await send('Page.navigate', { url }, page); await sleep(wait); },
    json: async (expression, session) => JSON.parse(await evaluate(expression, session)),
    close: async () => { ws.close(); const exited = new Promise(r => p.once('exit', r)); p.kill(); await exited; },
  };
}

async function chromeCases(bin) {
  const dir = mkdtempSync(join(tmpdir(), 'own-origin-'));
  const server = await serve(dir);
  const port = server.tls.address().port;
  const profile = join(dir, 'profile');
  try {
    // 1. Before the extension: the domain and the canister's host each keep
    // what a page there left.
    let b = await chrome(bin, profile, port, { extension: false });
    await b.go(HOME + '/plant', 2_000);
    await b.go(HOSTED + '/plant', 2_000);
    const before = await b.json(STORED);
    await b.close();
    report('Chrome, before the extension: a page at the origin keeps localStorage, a cookie and a database', before.local.includes('planted') && /planted=1/.test(before.cookie) && before.idb.includes('planted'), before);

    // 2. The extension installed: the pinned domain is covered from now on,
    // and what it kept is gone. The site host is not known yet, and keeps
    // its own.
    b = await chrome(bin, profile, port);
    await sleep(3_000);
    await b.go(HOME + '/', 4_000);
    const home = await b.json(STORED);
    report('Chrome: the pinned domain\'s storage from before the extension covered it is removed', home.local.length === 0 && home.cookie === '' && home.idb.length === 0, home);
    report('  ...and that it was is kept', JSON.stringify(await b.json("chrome.storage.local.get('clearedDomains').then(r => JSON.stringify(r.clearedDomains || []))", b.sw)) === '["ic-git.com"]', null);
    await b.go(HOSTED + '/plant', 2_000);
    const unknown = await b.json(STORED);
    report('  ...a canister\'s host not known as a site host keeps its own', unknown.local.includes('planted'), unknown);

    // 3. The site host learned (readSiteHost stood in for: no certified
    // read can be made here): covered, and what it kept is gone.
    await b.evaluate("Verifier.readSiteHost = async () => ({ siteHost: true, repo: 'demo', commit: 'c'.repeat(40), controllers: [Verifier.DEFAULTS.git], checks: [] }); 'stood in'", b.sw);
    await b.go(HOSTED + '/', 6_000);
    const known = await b.json("chrome.storage.local.get('siteHosts').then(r => JSON.stringify(r.siteHosts || {}))", b.sw);
    const hosted = await b.json(STORED);
    report('Chrome: a site host first covered has its storage from before removed, and that it was is kept',
      known[ID] && known[ID].cleared === true && hosted.local.length === 0 && hosted.cookie === '' && hosted.idb.length === 0, { known, hosted });

    // 4. What is kept after stays: the rules made again, the hosts read
    // again, and a restart.
    for (const o of [HOSTED, HOME]) { await b.go(o + '/', 3_000); await b.evaluate("localStorage.setItem('mine', '1'); 'kept'"); }
    await b.evaluate('(async () => { await SiteHosts.cover(); await SiteHosts.learn(' + JSON.stringify(ID) + '); await SiteHosts.reread(); await clearAll(); return "again"; })()', b.sw);
    await sleep(2_000);
    const kept = {};
    for (const o of [HOSTED, HOME]) { await b.go(o + '/', 3_000); kept[o] = (await b.json(STORED)).local; }
    report('  ...what is kept there after stays, when the rules are made and the hosts read again', Object.values(kept).every(l => l.join() === 'mine'), kept);
    await b.close();
    b = await chrome(bin, profile, port);
    await sleep(3_000);
    for (const o of [HOSTED, HOME]) { await b.go(o + '/', 3_000); kept[o] = (await b.json(STORED)).local; }
    report('  ...and across a restart of the browser', Object.values(kept).every(l => l.join() === 'mine'), kept);

    // 5. The policies. The worker's own pin() for a site at the site host,
    // and for ic-git's site, whose domain is pinned. No site verifies here,
    // so the rule ids are ones verifySite will not take back.
    await b.evaluate(`(async () => { await pin(900, ${JSON.stringify(ID)}, 'demo', ${JSON.stringify(POLICY)}); await pin(901, Verifier.DEFAULTS.git, 'ic-git', ${JSON.stringify(POLICY)}); return 'pinned'; })()`, b.sw);
    const enforced = (seen, policy, directive) => seen.includes('enforce ' + directive + ' <' + policy + '>');
    for (const [name, url] of [['a site host', HOSTED + '/'], ['a pinned domain', HOME + '/']]) {
      await b.go(url, 5_000);
      const r = await b.json(PROBE);
      report(`Chrome, ${name}, pinned: the pinned script runs and no other (the no-script rules under the pinned one do not apply)`,
        r.pinned === 1 && r.other === 0 && enforced(r.seen, POLICY, 'script-src-elem'), r);
      report('  ...the site\'s own policy stands beside it: a request it does not admit is refused', r.reached === 'refused' && enforced(r.seen, OWN, 'connect-src'), r);
      report('  ...and its report-only policy is reported, not enforced', r.seen.includes('report script-src-elem <' + REPORT + '>') && !r.seen.some(s => s.startsWith('enforce') && s.endsWith('<' + REPORT + '>')), r);
      report('  ...at the site\'s own origin', r.origin === new URL(url).origin, r);
    }
    for (const [name, url] of [['a site host', HOSTED + '/elsewhere'], ['a pinned domain', HOME + '/elsewhere']]) {
      await b.go(url, 4_000);
      const r = await b.json(PROBE);
      report(`Chrome, ${name}, a page no record covers: no script runs`, r.pinned === 0 && r.other === 0 && enforced(r.seen, NO_SCRIPT, 'script-src-elem'), r);
    }
    await b.go(SHARED, 5_000);
    const s = await b.json(PROBE);
    report('Chrome, the shared host, pinned: the response\'s policy is replaced by the pinned one with the sandbox (the pinned script runs, at an origin of its own, and a liar\'s connect-src is gone)',
      s.pinned === 1 && s.other === 0 && s.origin === 'null' && s.reached === 'reached' && !s.seen.some(x => /connect-src/.test(x)), s);
    await b.close();
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  }
}

// --- Firefox, over WebDriver BiDi ---
async function firefoxCases(bin) {
  const dir = mkdtempSync(join(tmpdir(), 'own-origin-'));
  const server = await serve(dir);
  const p = server.proxy.address().port;
  const profile = join(dir, 'profile');
  execFileSync('mkdir', ['-p', profile]);
  writeFileSync(join(profile, 'user.js'), [
    ['network.proxy.type', 1], ['network.proxy.ssl', '"127.0.0.1"'], ['network.proxy.ssl_port', p],
    ['network.proxy.http', '"127.0.0.1"'], ['network.proxy.http_port', p], ['network.proxy.no_proxies_on', '""'],
    ['browser.shell.checkDefaultBrowser', false], ['app.update.enabled', false], ['network.captive-portal-service.enabled', false],
    ['browser.safebrowsing.malware.enabled', false], ['browser.safebrowsing.phishing.enabled', false],
    ['datareporting.policy.dataSubmissionEnabled', false], ['toolkit.telemetry.enabled', false],
  ].map(([k, v]) => `user_pref("${k}", ${v});`).join('\n') + '\n');
  const port = 9700 + Math.floor(Math.random() * 200);
  const ff = spawn(bin, ['--headless', '--no-remote', '--profile', profile, `--remote-debugging-port=${port}`, 'about:blank'], { stdio: 'ignore' });
  try {
    let ws;
    for (let i = 0; i < 80 && !ws; i++) {
      await sleep(250);
      try {
        const w = new WebSocket(`ws://127.0.0.1:${port}/session`);
        await new Promise((ok, no) => { w.onopen = ok; w.onerror = no; });
        ws = w;
      } catch {}
    }
    if (!ws) throw new Error('Firefox did not start');
    let seq = 0;
    const pending = new Map();
    ws.onmessage = m => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); } };
    const send = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++seq;
      pending.set(id, d => (d.type === 'error' ? reject(new Error(method + ': ' + d.error + ' ' + d.message)) : resolve(d.result)));
      ws.send(JSON.stringify({ id, method, params }));
    });
    await send('session.new', { capabilities: { alwaysMatch: { acceptInsecureCerts: true } } });
    const context = (await send('browsingContext.getTree', {})).contexts[0].context;
    const json = async expression => JSON.parse((await send('script.evaluate', { expression, target: { context }, awaitPromise: true })).result.value);
    const go = async (url, wait) => { await send('browsingContext.navigate', { context, url, wait: 'none' }); await sleep(wait); };

    await go(HOME + '/plant', 3_000);
    const before = await json(STORED);
    report('Firefox, before the extension: a page at the domain keeps localStorage, a cookie and a database', before.local.includes('planted') && /planted=1/.test(before.cookie) && before.idb.includes('planted'), before);
    await go('about:blank', 500);
    await send('webExtension.install', { extensionData: { type: 'path', path: dirOf('../extension-firefox') } });
    await sleep(4_000);
    await go(HOME + '/', 8_000);
    const after = await json(STORED);
    report('Firefox: the pinned domain\'s storage from before the extension covered it is removed', after.local.length === 0 && after.cookie === '' && after.idb.length === 0, after);
    // The page does not verify (no registry here): the no-script policy,
    // beside the policy the domain sent.
    const r = await json(PROBE);
    const enforced = (policy, directive) => r.seen.some(s => s.startsWith('enforce ' + directive + ' <') && s.includes(policy));
    report('Firefox, a pinned domain, not verified: no script runs', r.pinned === 0 && r.other === 0 && enforced(NO_SCRIPT, 'script-src-elem'), r);
    report('  ...the domain\'s own policy stands beside the extension\'s: a request it does not admit is refused', r.reached === 'refused' && enforced(OWN, 'connect-src'), r);
    report('  ...and its report-only policy is not enforced', !r.seen.some(s => s.startsWith('enforce') && s.endsWith('<' + REPORT + '>')), r);
    try { await send('session.end', {}); } catch {}
    ws.close();
  } finally {
    const exited = new Promise(r => ff.once('exit', r));
    ff.kill('SIGTERM');
    await Promise.race([exited, sleep(5_000)]);
    server.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  }
}

if (CHROME) await chromeCases(CHROME);
if (FIREFOX) await firefoxCases(FIREFOX);
console.log(failed ? `\n${failed} failed` : '\nall passed');
process.exit(failed ? 1 : 0);
