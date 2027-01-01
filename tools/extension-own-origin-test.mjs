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
//     after stays, across a restart too;
//   - a page of the site other than its root (Chrome, with the core's
//     verify stood in for): checked by its path, written, run under a
//     policy of its own at its own address, with OK on the badge, which
//     stays while the page moves its own address within the origin; an
//     address that is no page of the site is stopped; and a pinned domain
//     whose repo has a site host is checked at that host.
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
// Another, taken for the site host of the pinned domain's repo.
const ID2 = 'rrkah-fqaaa-aaaaa-aaaaq-cai';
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
  if (host === ID + '.icp0.io' || host === ID2 + '.icp0.io' || host === 'ic-git.com' || host.endsWith('.ic-git.com')) {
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
    await b.evaluate('(async () => { await SiteHosts.cover(); await SiteHosts.learn(' + JSON.stringify(ID) + '); await SiteHosts.reread(); await Shared.clearAll(); return "again"; })()', b.sw);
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

    // 6. Pages other than the root. The core's verify is stood in for (no
    // record can be read here): it answers as the core does for a page of
    // the commit -- its own bytes, the policy the core derives for them --
    // and refuses app.js as no HTML page. Everything after is the worker's
    // own: the page's key and rule, the reload under its policy, the
    // written bytes, the badge.
    await b.evaluate(`(() => {
      globalThis.__asked = [];
      const te = new TextEncoder();
      const hex = async b => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', b)), x => x.toString(16).padStart(2, '0')).join('');
      Verifier.readSiteHost = async id => ({ siteHost: true, repo: id === ${JSON.stringify(ID2)} ? 'ic-git' : 'demo', commit: 'c'.repeat(40), controllers: [Verifier.DEFAULTS.git], checks: [] });
      Verifier.siteHostOf = async repo => (repo === 'ic-git' ? ${JSON.stringify(ID2)} : null);
      Verifier.checkBackends = async () => ({ ok: true, warning: '', backends: [], allowed: [], check: { id: 'G', ok: true, label: 'backends', detail: '' } });
      Verifier.verify = async o => {
        __asked.push({ repo: o.repo, siteHost: o.siteHost || null, host: o.host || null, path: o.path || '' });
        const path = o.path || '';
        const record = { commit: 'c'.repeat(40), bundleHash: 'b'.repeat(64) };
        if (/\\.js$/.test(path)) return { repo: o.repo, verified: false, record, checks: [{ id: 'P', ok: false, label: 'the address is an HTML page of the site', detail: 'it is ' + path + ', which is no HTML page' }] };
        const bytes = te.encode('<!doctype html><title>page</title><script>window.__page = ' + JSON.stringify(o.repo + ':' + path) + ';<' + '/script><p>a checked page</p>');
        return { repo: o.repo, verified: true, record, hash: await hex(bytes), bytes, policy: await Verifier.derivePolicy(bytes, 'https://x/'), checks: [{ id: 'D', ok: true, label: 'the served page is the recorded one', detail: '' }], host: Verifier.DEFAULTS.git };
      };
      return 'stood in';
    })()`, b.sw);
    const badgeOf = () => b.json("chrome.tabs.query({}).then(async ts => { const t = ts.find(t => /^https:/.test(t.url || '')); return JSON.stringify(t ? { url: t.url, text: await chrome.action.getBadgeText({ tabId: t.id }), title: await chrome.action.getTitle({ tabId: t.id }) } : null); })", b.sw);
    const shownPage = () => b.json("JSON.stringify({ page: window.__page || null, origin: self.origin, path: location.pathname + location.search, text: document.body ? document.body.textContent : '' })");
    await b.go(HOSTED + '/earn/%5Bpool%5D/?x=1', 9_000);
    let pg = await shownPage(), bd = await badgeOf();
    report('Chrome, a site host: a page other than the root is checked by its path, written and run under its own policy, at its own address',
      pg.page === 'demo:earn/%5Bpool%5D/' && pg.origin === HOSTED && pg.path === '/earn/%5Bpool%5D/?x=1', pg);
    report('  ...with OK on the badge', bd && bd.text === 'OK', bd);
    const probe = await b.json(PROBE);
    report('  ...and no script but the checked page\'s', probe.pinned === 0 && probe.other === 0, probe);
    await b.evaluate("history.pushState({}, '', '/borrow/now?y=2'); history.pushState({}, '', '/'); history.pushState({}, '', '/stake'); 'moved'");
    await sleep(1_500);
    pg = await shownPage(); bd = await badgeOf();
    report('  ...the page moving its own address within the origin keeps OK (the checked page is still the one running)', bd && bd.text === 'OK' && /\/stake$/.test(bd.url) && pg.page === 'demo:earn/%5Bpool%5D/', { pg, bd });
    await b.go(HOSTED + '/loan/', 9_000);
    pg = await shownPage(); bd = await badgeOf();
    report('  ...another page loaded there is checked as itself, under a rule of its own', pg.page === 'demo:loan/' && bd && bd.text === 'OK', { pg, bd });
    await b.go(HOSTED + '/earn/%5Bpool%5D/', 6_000);
    pg = await shownPage(); bd = await badgeOf();
    report('  ...and the first again, from what was kept of it', pg.page === 'demo:earn/%5Bpool%5D/' && bd && bd.text === 'OK', { pg, bd });
    await b.go(HOSTED + '/app.js', 7_000);
    pg = await shownPage(); bd = await badgeOf();
    report('Chrome, a site host: an address that is no HTML page of the site is stopped, and runs nothing', pg.page === null && bd && bd.text === '!' && !/a page of the site/.test(pg.text), { pg, bd });
    const rulesNow = await b.json("chrome.declarativeNetRequest.getSessionRules().then(rs => JSON.stringify(rs.filter(r => r.id >= 100 && r.id < 900).map(r => r.condition.regexFilter)))", b.sw);
    report('  ...and each checked page has one rule, for its address alone', rulesNow.length === 2 && rulesNow.some(r => /loan/.test(r)) && rulesNow.some(r => /pool/.test(r)), rulesNow);

    // 7. The pinned domain, its repo at a site host: checked there.
    // (The rule step 5 pinned by hand at the domain is no site's in the
    // worker's state, so nothing takes it back but this.)
    await b.evaluate("(async () => { __asked.length = 0; await unpin(901); await resolveRepo('ic-git', true); return 'resolved'; })()", b.sw);
    await sleep(2_000);
    await b.go(HOME + '/earn/', 9_000);
    pg = await shownPage(); bd = await badgeOf();
    const asked = await b.json('JSON.stringify(__asked)', b.sw);
    report('Chrome, a pinned domain whose repo has a site host: its page is checked at the host, and written at the domain',
      pg.page === 'ic-git:earn/' && pg.origin === HOME && asked.length > 0 && asked.every(a => a.siteHost === ID2 && a.repo === 'ic-git' && a.path === 'earn/'), { pg, asked });
    report('  ...with OK on the badge, kept while the page moves its own address', bd && bd.text === 'OK', bd);
    await b.evaluate("history.pushState({}, '', '/pools/7'); 'moved'");
    await sleep(1_500);
    bd = await badgeOf();
    report('  ...and after', bd && bd.text === 'OK' && /\/pools\/7$/.test(bd.url), bd);
    await b.go(HOME + '/', 9_000);
    pg = await shownPage(); bd = await badgeOf();
    report('  ...and its root too', pg.page === 'ic-git:' && pg.origin === HOME && bd && bd.text === 'OK', { pg, bd });

    // 8. Names under the zone. Whose a name is is the core's to say
    // (siteAtDomain, stood in for): app.ic-git.com is the site host's
    // site, nobody.ic-git.com is no site's. What the name answers is the
    // domain's own page, with a script of its own, which never runs.
    await b.evaluate(`(() => {
      __asked.length = 0;
      Verifier.siteAtDomain = async d => d === 'app.ic-git.com'
        ? { ok: true, unread: false, domain: d, repo: 'demo', siteHost: ${JSON.stringify(ID)}, checks: [] }
        : { ok: false, unread: false, domain: d, repo: null, siteHost: null, checks: [{ id: 'Z1', ok: false, label: 'the git canister names the site that holds ' + d, detail: 'no site holds it' }] };
      return 'stood in';
    })()`, b.sw);
    const NAME = 'https://app.ic-git.com', NOBODY = 'https://nobody.ic-git.com';
    await b.go(NAME + '/earn/', 9_000);
    pg = await shownPage(); bd = await badgeOf();
    const askedAt = await b.json('JSON.stringify(__asked)', b.sw);
    report('Chrome, a name under the zone that a site host lists: its page is checked at the host, by its path, and written at the name',
      pg.page === 'demo:earn/' && pg.origin === NAME && askedAt.length > 0 && askedAt.every(a => a.siteHost === ID && a.repo === 'demo' && a.path === 'earn/'), { pg, askedAt });
    report('  ...with OK on the badge', bd && bd.text === 'OK', bd);
    await b.evaluate("history.pushState({}, '', '/pools/7'); 'moved'");
    await sleep(1_500);
    bd = await badgeOf();
    report('  ...kept while the page moves its own address', bd && bd.text === 'OK' && /\/pools\/7$/.test(bd.url), bd);
    await b.go(NAME + '/', 9_000);
    pg = await shownPage(); bd = await badgeOf();
    report('  ...and its root too', pg.page === 'demo:' && pg.origin === NAME && bd && bd.text === 'OK', { pg, bd });
    await b.go(NOBODY + '/', 7_000);
    pg = await shownPage(); bd = await badgeOf();
    // The stop page is in a closed shadow root, which no page reads: that
    // it is up, and what the worker gave it to say.
    const overlay = await b.json("JSON.stringify(!!document.querySelector('ic-git-verifier'))");
    const why = await b.json("JSON.stringify(SiteHosts.whyNot('nobody.ic-git.com'))", b.sw);
    report('Chrome, a name under the zone that no site holds: stopped, nothing of what it answers runs', pg.page === null && pg.origin === NOBODY && overlay === true && bd && bd.text !== 'OK', { pg, bd, overlay });
    report('  ...and the stop page is given why', /no site holds it/.test(why), why);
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
