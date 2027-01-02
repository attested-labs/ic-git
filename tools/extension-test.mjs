#!/usr/bin/env node
// Drives extension/ in headless Chromium against the live ic-git canister and
// the Sepolia registry, playing a man in the middle with the DevTools Fetch
// domain where a case needs one.
//
//   node tools/extension-test.mjs --browser "/path/to/Chrome for Testing" [--strict]
//
// --strict: a case that cannot run against what is live (SKIP) fails;
// before a release, every case must run.
//
// It needs a Chromium that loads unpacked extensions from the command line
// (Chrome for Testing does; branded Chrome no longer does), and the network.
// Every case starts from a fresh profile, so each first visit is a first.
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const bin = process.argv[process.argv.indexOf('--browser') + 1];
if (!process.argv.includes('--browser') || !bin) {
  console.error('usage: extension-test.mjs --browser <chromium binary>');
  process.exit(2);
}
const EXT = fileURLToPath(new URL('../extension', import.meta.url));
// The git canister's host: since the cut (docs/CANISTER_SPLIT.md, step 16,
// 2026-11-16) it serves every site, and ic-git's own host only redirects.
const GW = 'https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io';
const VOTE = GW + '/site/ic-vote/';
const CONSOLE = GW + '/site/ic-git/';
// ic-vote's site host, the first on mainnet (ic-vote #30, 2026-12-15).
const SITE_HOST = 'https://jbylq-daaaa-aaaab-ahhla-cai.icp0.io';
const sleep = ms => new Promise(r => setTimeout(r, ms));
const INJECT = '<script>window.__pwned = 1;</script><script src="' + GW + '/api/repos"></script>';
// The console's home, a domain the core pins (Verifier.DEFAULTS.domains).
const HOME = 'https://ic-git.com/';

// A browser with the extension, one page, and a flat-session CDP client.
// A man in the middle on the network, as a TLS-inspecting proxy is: the
// canister's hostname resolves to this server, which forwards every request
// to the real canister and passes responses through `rewrite`. Page and
// extension alike fetch through it. Its certificate is self-signed, so the
// browser runs with --ignore-certificate-errors -- as a machine that trusts
// the proxy's root does. `rewrite(path, text, headers)` returns the body to
// serve instead, or { body, type } to serve it as another content type
// (with `headers` and `status` too, if given), or null to pass the
// response through. `origin`: the host it stands in
// for, the git canister's by default.
async function proxy(dir, rewrite, origin = GW) {
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=proxy',
    '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')], { stdio: 'ignore' });
  const server = createServer({ key: readFileSync(join(dir, 'key.pem')), cert: readFileSync(join(dir, 'cert.pem')) }, async (req, res) => {
    try {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const headers = Object.fromEntries(Object.entries(req.headers).filter(([k]) => !['host', 'connection', 'accept-encoding'].includes(k)));
      const up = await fetch(origin + req.url, { method: req.method, headers, body: chunks.length ? Buffer.concat(chunks) : undefined, redirect: 'manual' });
      let body = Buffer.from(await up.arrayBuffer());
      const got = rewrite(req.url, body.toString('utf8'), req.headers);
      if (got !== null) body = Buffer.from(typeof got === 'string' ? got : got.body);
      const out = {};
      up.headers.forEach((v, k) => { if (!['content-encoding', 'content-length', 'transfer-encoding', 'connection'].includes(k)) out[k] = v; });
      if (got !== null && typeof got !== 'string') Object.assign(out, { 'content-type': got.type }, got.headers || {});
      res.writeHead((got && got.status) || up.status, out);
      res.end(body);
    } catch (e) { res.writeHead(502); res.end(String(e)); }
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  return server;
}

// The console's home as whoever holds its DNS serves it: `serve(path,
// headers)` answers { status, type, body, headers }. The domain resolves to this
// server, with a self-signed certificate, as a hijacker's would. So does
// FRAMER, anyone's page, which a frame case frames the domain in: on this
// server too, since Chrome lets no public page frame a loopback address
// (Private Network Access), with or without the extension.
const FRAMER = 'https://framer.example/';
// And the domain's subdomain, which the same DNS answers: a hijacker's page.
const WWW = 'https://www.ic-git.com/';
async function domain(dir, serve, log) {
  if (!existsSync(join(dir, 'key.pem'))) execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=domain',
    '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')], { stdio: 'ignore' });
  const server = createServer({ key: readFileSync(join(dir, 'key.pem')), cert: readFileSync(join(dir, 'cert.pem')) }, async (req, res) => {
    log.push(req.headers.host + req.url);
    try {
      const { status, type, body, headers = {} } = req.headers.host === new URL(FRAMER).host
        ? { status: 200, type: 'text/html', body: '<!doctype html><title>framer</title><p>anyone\'s page</p>' }
        : req.headers.host === new URL(WWW).host
          ? { status: 200, type: 'text/html', body: '<!doctype html><title>ic-git</title><script>window.__pwned = 9;</script><p>HACKED at www</p>' }
          : await serve(req.url, req.headers);
      res.writeHead(status, { 'content-type': type, ...headers });
      res.end(body);
    } catch (e) { res.writeHead(502); res.end(String(e)); }
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  return server;
}
// What the canister serves at the domain: the site's root at /, the same
// bytes as at /site/ic-git/ (docs/TENANCY.md, "Custom domains").
const honest = async path => {
  if (!/^\/(index\.html)?(\?|$)/.test(path)) return { status: 404, type: 'text/plain', body: 'not found' };
  const r = await fetch(CONSOLE);
  return { status: r.status, type: r.headers.get('content-type'), body: Buffer.from(await r.arrayBuffer()) };
};

// What the console's wallet box says: its own code fills it, so an empty
// one is a console that did not run.
const wallet = b => b.evaluate("(document.getElementById('wallet') || {}).innerText || ''");

// `profile`: a profile directory to use, and keep, instead of a fresh one;
// `extension: false`: the browser without the extension; `mitmOrigin`: the
// host the man in the middle stands in for (the git canister's by default).
async function open({ mitm, mitmOrigin = GW, home, profile, extension = true } = {}) {
  const dir = profile || mkdtempSync(join(tmpdir(), 'ext-test-'));
  const server = mitm ? await proxy(dir, mitm, mitmOrigin) : null;
  const homeLog = [];
  const homeServer = home ? await domain(dir, home, homeLog) : null;
  const maps = [
    ...(server ? [`MAP ${new URL(mitmOrigin).host}:443 127.0.0.1:${server.address().port}`] : []),
    ...(homeServer ? [HOME, FRAMER, WWW].map(u => `MAP ${new URL(u).host}:443 127.0.0.1:${homeServer.address().port}`) : []),
  ];
  const net = maps.length ? [`--host-resolver-rules=${maps.join(', ')}`, '--ignore-certificate-errors'] : [];
  const port = 9600 + Math.floor(Math.random() * 300);
  // --use-mock-keychain: a fresh profile otherwise asks the macOS keychain
  // for a password at every launch.
  const chrome = spawn(bin, ['--headless=new', '--window-size=1280,900', '--use-mock-keychain', '--password-store=basic', ...net, `--remote-debugging-port=${port}`, `--user-data-dir=${dir}`,
    ...(extension ? [`--load-extension=${EXT}`, `--disable-extensions-except=${EXT}`] : []), 'about:blank'], { stdio: 'ignore' });
  let version;
  for (let i = 0; i < 60 && !version; i++) {
    await sleep(200);
    try { version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json(); } catch {}
  }
  const ws = new WebSocket(version.webSocketDebuggerUrl);
  await new Promise(r => { ws.onopen = r; });
  let seq = 0;
  const pending = new Map(), handlers = [];
  ws.onmessage = m => {
    const d = JSON.parse(m.data);
    if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); }
    for (const h of handlers) h(d);
  };
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, d => (d.error ? reject(new Error(method + ': ' + d.error.message)) : resolve(d.result)));
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
  const on = h => handlers.push(h);

  // The extension's worker, once it is up. Chromium runs component
  // extensions of its own, some with a background.js too, so it is picked
  // by its manifest's name.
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
  await send('Runtime.enable', {}, page);

  // Rewrite matching responses in the given sessions: the man in the middle.
  const intercept = async (sessions, pattern, rewrite) => {
    on(async d => {
      if (d.method !== 'Fetch.requestPaused' || !sessions.includes(d.sessionId)) return;
      const { requestId, responseStatusCode, responseHeaders } = d.params;
      const { body, base64Encoded } = await send('Fetch.getResponseBody', { requestId }, d.sessionId);
      const text = base64Encoded ? Buffer.from(body, 'base64').toString('utf8') : body;
      await send('Fetch.fulfillRequest', {
        requestId, responseCode: responseStatusCode,
        responseHeaders: responseHeaders.filter(h => !/^content-length$/i.test(h.name)),
        body: Buffer.from(rewrite(text)).toString('base64'),
      }, d.sessionId);
    });
    for (const s of sessions) await send('Fetch.enable', { patterns: [{ urlPattern: pattern, requestStage: 'Response' }] }, s);
  };

  let loads = 0;
  // Navigations of the tab's main frame: a reload counts, a written
  // document does not.
  on(d => { if (d.method === 'Page.frameNavigated' && d.sessionId === page && !d.params.frame.parentId) loads++; });
  const refused = [];
  on(d => {
    if (d.sessionId === page && d.method === 'Runtime.consoleAPICalled') return;
    if (d.sessionId === page && d.method === 'Log.entryAdded' && /Content Security Policy/.test(d.params.entry.text)) refused.push(d.params.entry.text);
  });
  await send('Log.enable', {}, page);

  const evaluate = async (expression, session = page) => (await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, session)).result.value;
  const go = async (url, wait = 14_000) => { loads = 0; await send('Page.navigate', { url }, page); await sleep(wait); };
  // What the tab shows: whether the overlay is up and what it says, the
  // page's own text, whether injected code ran, and the badge.
  const state = async () => ({
    overlay: await evaluate("!!document.querySelector('ic-git-verifier')"),
    // Far enough to reach the console's list of repositories, which its
    // script draws under a lead of a few lines.
    text: await evaluate("document.body ? document.body.innerText.replace(/\\s+/g, ' ').slice(0, 400) : ''"),
    pwned: await evaluate('window.__pwned || 0'),
    // The test's tab is the newest one (the first is the browser's own).
    badge: await evaluate('(async () => { const ts = await chrome.tabs.query({}); const text = await chrome.action.getBadgeText({ tabId: Math.max(...ts.map(t => t.id)) }); return text; })()', sw),
    color: await evaluate('(async () => { const ts = await chrome.tabs.query({}); const c = await chrome.action.getBadgeBackgroundColor({ tabId: Math.max(...ts.map(t => t.id)) }); return c.slice(0, 3).join(","); })()', sw),
    loads,
  });
  // What a call from the page to the IC's API comes to: an HTTP status, or
  // "blocked" when the extension's rules cancel it before it leaves.
  const call = url => evaluate(`fetch(${JSON.stringify(url)}, { method: 'POST', headers: { 'content-type': 'application/cbor' }, body: new Uint8Array([0]) }).then(r => 'http ' + r.status, e => 'blocked')`);
  // Press a button on the stop page by its text. The page is in a closed
  // shadow root, which page scripts cannot reach but DevTools can.
  // The labels of the stop page's buttons. In an XML document a node's
  // name keeps its case.
  const buttons = async () => {
    const { root } = await send('DOM.getDocument', { depth: -1, pierce: true }, page);
    const out = [];
    const walk = n => {
      if (n.nodeName.toLowerCase() === 'button') out.push((n.children || []).map(c => c.nodeValue || '').join(''));
      for (const k of [...(n.children || []), ...(n.shadowRoots || [])]) walk(k);
    };
    walk(root);
    return out;
  };
  const press = async label => {
    const { root } = await send('DOM.getDocument', { depth: -1, pierce: true }, page);
    const find = n => {
      if (n.nodeName === 'BUTTON' && (n.children || []).some(c => c.nodeValue && c.nodeValue.startsWith(label))) return n;
      for (const k of [...(n.children || []), ...(n.shadowRoots || [])]) { const f = find(k); if (f) return f; }
      return null;
    };
    const button = find(root);
    if (!button) throw new Error('no button "' + label + '"');
    await send('DOM.scrollIntoViewIfNeeded', { nodeId: button.nodeId }, page);
    const { model } = await send('DOM.getBoxModel', { nodeId: button.nodeId }, page);
    const [x1, y1, , , x2, y2] = model.content;
    const x = (x1 + x2) / 2, y = (y1 + y2) / 2;
    for (const type of ['mousePressed', 'mouseReleased']) {
      await send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 }, page);
    }
  };
  const close = async () => {
    ws.close();
    const exited = new Promise(r => chrome.once('exit', r));
    chrome.kill();
    await exited;
    if (server) server.close();
    if (homeServer) homeServer.close();
    if (!profile) rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  };
  return { send, page, sw, go, state, intercept, evaluate, refused, buttons, press, close, call, homeLog };
}

let failed = 0;
const report = (name, ok, got) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : '\n        got ' + JSON.stringify(got)}`);
  if (!ok) failed++;
};
// A case that cannot run against what is live, and why; with --strict, a
// failure.
let skipped = 0;
const skip = (name, why) => {
  if (process.argv.includes('--strict')) return report(name + ' (--strict: it must run)', false, why);
  skipped++;
  console.log(`SKIP  ${name}\n        ${why}`);
};
// Whether the console the registry records knows its home: one published
// before it did reads its /api on its own origin, which at the domain is
// the domain's, so only its being written there can be checked.
const homeAware = async () => (await (await fetch(CONSOLE)).text()).includes("const HOME = '" + new URL(HOME).origin + "';");

// 1-3. First and second visit to the console, then ic-vote.
{
  const b = await open();
  try {
    await b.go(CONSOLE, 20_000);
    let s = await b.state();
    report('first visit: checked, reloaded once under the pinned policy, runs, badge OK',
      !s.overlay && /repositories/.test(s.text) && s.badge === 'OK' && s.loads === 2, s);
    await b.go(CONSOLE, 8_000);
    s = await b.state();
    report('second visit: no checking screen and no reload', !s.overlay && /repositories/.test(s.text) && s.badge === 'OK' && s.loads === 1, s);
    await b.go(GW + '/site/ic-git', 15_000);
    s = await b.state();
    const href = await b.evaluate('location.href');
    report('the address without the slash goes to the entrypoint and runs',
      href === CONSOLE && !s.overlay && /repositories/.test(s.text), { href, ...s });
    // The console routes by fragment, so a link to a repo's page carries one.
    await b.go(GW + '/site/ic-git?x=1#/ic-git', 12_000);
    s = await b.state();
    const deep = await b.evaluate('location.href');
    report('without the slash, the query and the fragment are kept',
      deep === CONSOLE + '?x=1#/ic-git' && !s.overlay && /commits/.test(s.text), { href: deep, ...s });
    await b.go(VOTE, 20_000);
    s = await b.state();
    // Since ic-vote #24 (2026-12-08) the ballot page lives at its own
    // origin, since ic-vote #30 (2026-12-15) its site host's (until then
    // vote.jesse.glass); at a gateway host its script only writes a link
    // there. The link is the proof the page's script ran.
    report('ic-vote verifies and its script runs under its pinned policy (the link to its own origin), badge OK',
      !s.overlay && /The ballot page is at https:\/\/jbylq-daaaa-aaaab-ahhla-cai\.icp0\.io\b/.test(s.text) && s.badge === 'OK', s);
    // The backend check (docs/GOVERNANCE.md, section 4). Since 2026-10-14
    // every canister ic-vote's page may call is judged clean -- its poll
    // canister governed by ic-git, ic-git under its governor, the system
    // canisters -- so the badge is OK in green, not amber, and the page's
    // calls reach them; a canister nobody judged, or any IC API host but
    // icp-api.io, is blocked before the request leaves. (The amber case is
    // covered offline by tools/certified-test.mjs.)
    report('every backend governed or system: the badge is OK in green', s.badge === 'OK' && s.color === '26,127,55', s);
    const calls = {
      ledger: await b.call('https://icp-api.io/api/v2/canister/ryjl3-tyaaa-aaaaa-aaaba-cai/query'),
      poll: await b.call('https://icp-api.io/api/v2/canister/gjob4-qqaaa-aaaab-ag4mq-cai/query'),
      icgit: await b.call('https://icp-api.io/api/v2/canister/umobs-yiaaa-aaaab-agyrq-cai/read_state'),
      unknown: await b.call('https://icp-api.io/api/v2/canister/aaaaa-aa/query'),
      otherHost: await b.call('https://icp0.io/api/v2/canister/ryjl3-tyaaa-aaaaa-aaaba-cai/query'),
      status: await b.call('https://icp-api.io/api/v2/status'),
    };
    report('the page\'s calls to judged canisters go through (the ledger, its poll canister, ic-git)',
      /^http/.test(calls.ledger) && /^http/.test(calls.poll) && /^http/.test(calls.icgit), calls);
    report('a call to a canister nobody judged, through another IC host, or to the API root is blocked',
      calls.unknown === 'blocked' && calls.otherHost === 'blocked' && calls.status === 'blocked', calls);
  } finally { await b.close(); }
}

// 4. Targeted: only the page's copy is rewritten. The extension's own check
// passes, and the tab is written from the checked bytes.
{
  const b = await open();
  try {
    await b.go(CONSOLE, 20_000);
    await b.intercept([b.page], '*raw.icp0.io/site/ic-git/', t => t.replace('</head>', INJECT + '</head>'));
    b.refused.length = 0;
    await b.go(CONSOLE, 10_000);
    const s = await b.state();
    // The delivered page is dropped unparsed, so its injected scripts are
    // not even refused by the policy: they never reach it.
    report('targeted tampering: injected scripts never run, the console runs as checked',
      s.pwned === 0 && /repositories/.test(s.text) && !s.overlay, { ...s, refused: b.refused.length });
  } finally { await b.close(); }
}

// 4b. Targeted, markup only: the page's copy says something else, with no
// script at all. The tab shows the checked bytes, not the delivered ones.
{
  const b = await open();
  try {
    await b.go(CONSOLE, 20_000);
    await b.intercept([b.page], '*raw.icp0.io/site/ic-git/', t => t.replace('a git remote on the Internet Computer', 'HACKED: send your keys here'));
    await b.go(CONSOLE, 10_000);
    const s = await b.state();
    report('targeted markup tampering: the tab shows the checked page, not the delivered one',
      !/HACKED/.test(s.text) && /a git remote on the Internet Computer/.test(s.text) && /repositories/.test(s.text) && !s.overlay, s);
  } finally { await b.close(); }
}

// 4c. Targeted, by type: the page's copy is another document, typed as XML,
// XHTML or SVG -- which document.open() cannot replace -- or as HTML in
// another charset, which the written page would keep. The static rule
// types every page under /site/ as UTF-8 HTML, so the checked bytes are
// written as ever. Then the XML types with the static rules off, which
// leaves what stands behind that rule: main.js stops and empties the
// document, takes no write, and the badge is never OK.
{
  const XML = '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>x</title></head><body><p>HACKED: send your keys here</p><script>window.__pwned = 1;</script></body></html>';
  const TYPES = ['text/xml', 'application/xhtml+xml', 'image/svg+xml', 'text/html; charset=iso-2022-jp'];
  let type = null;
  // Only the tab's copy: the extension's own fetch of the page is honest.
  const b = await open({ mitm: (url, t, h) => (type && url === '/site/ic-git/' && h['sec-fetch-dest'] === 'document' ? { body: XML, type } : null) });
  try {
    await b.go(CONSOLE, 20_000);
    for (type of TYPES) {
      await b.go(CONSOLE, 10_000);
      const s = await b.state();
      const ct = await b.evaluate('document.contentType + " " + document.characterSet');
      report('the page\'s copy served as ' + type + ': typed as UTF-8 HTML, the checked page is written, badge OK',
        ct === 'text/html UTF-8' && !/HACKED/.test(s.text) && /repositories/.test(s.text) && !s.overlay && s.pwned === 0 && s.badge === 'OK', { ct, ...s });
    }
    await b.evaluate("chrome.declarativeNetRequest.updateEnabledRulesets({ disableRulesetIds: ['default'] })", b.sw);
    for (type of TYPES.slice(0, 3)) {
      await b.go(CONSOLE, 10_000);
      const s = await b.state();
      const ct = await b.evaluate('document.contentType');
      // Anywhere in the document, not only a body (an XML one may have none).
      const all = await b.evaluate("document.documentElement ? document.documentElement.textContent : ''");
      // "Open anyway" could only meet the same emptied document again.
      const offered = await b.buttons();
      report('without the static rules, served as ' + type + ': stopped and emptied, stop page with no "open anyway", badge !',
        ct === type && !/HACKED/.test(all) && s.overlay && s.pwned === 0 && s.badge === '!' && offered.length === 1 && offered[0] === 'Check again',
        { ct, all: all.slice(0, 80), offered, ...s });
    }
  } finally { await b.close(); }
}

// 5, 7. Consistent: the page and the extension's fetch are both rewritten,
// as a TLS-inspecting proxy does; then "open anyway", two clicks.
{
  const b = await open({ mitm: (url, t) => (url === '/site/ic-git/' ? t.replace('</head>', INJECT + '</head>') : null) });
  try {
    await b.go(CONSOLE, 20_000);
    let s = await b.state();
    report('consistent tampering: stop page, badge !, nothing of the page runs',
      s.overlay && s.pwned === 0 && !/repositories/.test(s.text) && s.badge === '!', s);
    await b.press('Open anyway');
    await new Promise(r => setTimeout(r, 1000));
    s = await b.state();
    report('open anyway, first click: only arms it', s.overlay && s.pwned === 0 && s.loads === 1, s);
    await b.press('Click again');
    await new Promise(r => setTimeout(r, 12_000));
    s = await b.state();
    // As served: the injected markup is in the document. The console pins
    // its own scripts by hash in a meta policy, which the served page
    // still carries, so the injected script is there and does not run.
    const served = await b.evaluate("document.documentElement.innerHTML.includes('window.__pwned = 1')");
    report('open anyway, second click: the page is the one served, injection included, under its own policy, and the badge keeps warning',
      !s.overlay && served === true && s.pwned === 0 && /repositories/.test(s.text) && s.badge === '!', { served, ...s });
  } finally { await b.close(); }
}

// 5b. The proxy goes away (a VPN's inspection paused): a plain reload checks
// again rather than showing the remembered failure.
{
  let tampering = true;
  const b = await open({ mitm: (url, t) => (tampering && url === '/site/ic-git/' ? t.replace('</head>', INJECT + '</head>') : null) });
  try {
    await b.go(CONSOLE, 20_000);
    let s = await b.state();
    const stopped = s.overlay && s.badge === '!';
    tampering = false;
    await b.go(CONSOLE, 20_000);
    s = await b.state();
    report('after a failure, a reload checks again: the proxy gone, the console runs',
      stopped && !s.overlay && /repositories/.test(s.text) && s.badge === 'OK' && s.pwned === 0, { stopped, ...s });
  } finally { await b.close(); }
}

// 6. A page under /site/ that no record covers.
{
  const b = await open();
  try {
    await b.go(GW + '/site/ic-vote/nope.html', 8_000);
    const s = await b.state();
    report('a page no record covers: stop page, nothing runs', s.overlay && s.pwned === 0, s);
  } finally { await b.close(); }
}

// 7. The same canisters at any other host: no page under /site/ loads.
// The rule needs no permission for those hosts, and the manifest has none.
{
  const b = await open();
  const ID = '34koz-jyaaa-aaaab-ahejq-cai', OLD = 'umobs-yiaaa-aaaab-agyrq-cai';
  // What a navigation comes to: 'blocked' when the extension's rule
  // cancels it, else the network's error, or 'loaded'.
  const nav = async url => {
    const r = await b.send('Page.navigate', { url }, b.page);
    await sleep(300);
    return r.errorText === 'net::ERR_BLOCKED_BY_CLIENT' ? 'blocked' : r.errorText || 'loaded';
  };
  try {
    const stopped = [
      // The gateways' other domains, certified and raw.
      `https://${ID}.icp0.io/site/ic-git/`,
      `https://${ID}.ic0.app/site/ic-git/`,
      `https://${ID}.raw.ic0.app/site/ic-git/`,
      `https://${ID}.icp1.io/site/ic-git/`,
      `https://${ID}.raw.icp1.io/site/ic-vote/`,
      `https://${ID}.icp.net/site/ic-git/`,
      `https://${ID}.raw.icp.net/site/ic-git/index.html?x=1#y`,
      `https://${OLD}.icp0.io/site/ic-git/`,
      `http://${ID}.icp0.io/site/ic-git/`,
      // The slash-less address, and /site itself.
      `https://${ID}.icp0.io/site/ic-git`,
      `https://${ID}.icp0.io/site`,
      // A prefix, which a gateway drops, at the checked domain too.
      `https://x--${ID}.raw.icp0.io/site/ic-git/`,
      // A prefix a hostname may have and a DNS name may not.
      `https://x_y--${ID}.icp0.io/site/ic-git/`,
      // The checked host spelled as another origin: with the root's dot
      // (the gateways answer there), or at another port.
      `https://${ID}.raw.icp0.io./site/ic-git/`,
      `https://${ID}.raw.icp0.io:8443/site/ic-git/`,
      `https://a--b--${ID}.icp0.io/site/ic-git/`,
      // A domain no list knows: the rule goes by the canister's id.
      `https://${ID}.gateway.example/site/ic-git/`,
      `https://${ID}.raw.gateway.example:8443/site/ic-git/`,
      `https://user@${ID}.icp0.io/site/ic-git/`,
    ];
    for (const url of stopped) {
      const got = await nav(url);
      report('blocked: ' + url, got === 'blocked', got);
    }
    const passed = [
      // Not under /site/: the canister's index and its API are not pages.
      `https://${ID}.icp0.io/`,
      `https://${ID}.icp0.io/api/repos`,
      `https://${ID}.icp0.io/sites/x`,
      // Another canister.
      'https://ryjl3-tyaaa-aaaaa-aaaba-cai.icp0.io/site/x/',
      // The canister's id elsewhere than the host's first label.
      `https://example.com/site/${ID}.icp0.io/`,
    ];
    for (const url of passed) {
      const got = await nav(url);
      report('not blocked: ' + url, got !== 'blocked', got);
    }
    // The checked host over http is asked for over https.
    await b.send('Page.navigate', { url: `http://${ID}.raw.icp0.io/site/ic-git/` }, b.page);
    await sleep(15_000);
    const at = await b.evaluate('location.href');
    const s = await b.state();
    report('the checked host over http: upgraded, checked, runs', at === CONSOLE && !s.overlay && s.badge === 'OK', { at, ...s });
    // In a frame, inside a page of anyone's: the canister's index at
    // that host loads there, a page under /site/ does not. Nor does one of
    // the checked host, in a frame or an object: it would run there as
    // that host, unchecked, and could reach a checked page of it.
    await b.send('Page.navigate', { url: 'https://example.com/' }, b.page);
    await sleep(3_000);
    await b.evaluate(`for (const path of ['/', '/site/ic-git/']) {
      const f = document.createElement('iframe');
      f.src = 'https://${ID}.icp0.io' + path;
      document.body.append(f);
    }
    for (const src of ['${GW}/site/ic-vote/', '${GW.replace('//', '//x@')}/site/ic-vote/']) {
      const f = document.createElement('iframe');
      f.src = src;
      document.body.append(f);
    }
    // An object of another host that loads, so the check sees objects.
    for (const data of ['https://${ID}.icp0.io/?object', '${GW}/site/ic-git/']) {
      const o = document.createElement('object');
      o.type = 'text/html';
      o.data = data;
      document.body.append(o);
    }`);
    await sleep(8_000);
    // A frame of another site is a target of its own, and keeps the
    // address it was given: where it is says whether it loaded.
    const frames = {};
    for (const t of (await b.send('Target.getTargets')).targetInfos.filter(t => t.type === 'iframe')) {
      const { sessionId } = await b.send('Target.attachToTarget', { targetId: t.targetId, flatten: true });
      frames[t.url] = await b.evaluate('location.href', sessionId);
    }
    const hostOf = url => { try { return new URL(url).host; } catch { return ''; } };
    report('blocked in a frame', frames[`https://${ID}.icp0.io/`] === `https://${ID}.icp0.io/` && frames[`https://${ID}.icp0.io/site/ic-git/`] === 'chrome-error://chromewebdata/', frames);
    report('the checked host blocked in a frame and in an object, with a user name too',
      frames[`https://${ID}.icp0.io/?object`] === `https://${ID}.icp0.io/?object` && frames[GW + '/site/ic-vote/'] === 'chrome-error://chromewebdata/' &&
      !Object.values(frames).some(u => hostOf(u) === hostOf(GW)), frames);
  } finally { await b.close(); }
}

// 8. The console's home, ic-git.com, a domain the core pins: its root is
// the ic-git site's entrypoint, checked as the git canister serves it on
// its own host, and the tab shows those checked bytes whatever the domain
// served -- so a hijacked domain's page never runs. Every other page there
// is covered by no record, and the domain loads in no frame and under no
// other spelling.
{
  const aware = await homeAware();
  const b = await open({ home: honest });
  try {
    await b.go(HOME, 20_000);
    let s = await b.state();
    const at = await b.evaluate('location.href');
    // The console's own code ran (it fills #wallet), so the pinned policy,
    // not the static no-script one, is what the page got.
    const w = await wallet(b);
    report('at home: checked, reloaded once under the pinned policy, the checked page written and its code run, badge OK',
      at === HOME && !s.overlay && /a git remote on the Internet Computer/.test(s.text) && w !== '' && b.refused.length === 0 && s.badge === 'OK' && s.loads === 2, { at, wallet: w, refused: b.refused.slice(0, 2), ...s });
    if (aware) report('at home the console offers a wallet, and reads the git canister across origins', /connect/i.test(w) && /ic-vote/.test(await b.evaluate('document.body.innerText')), w);
    else skip('at home the console offers a wallet, and reads the git canister across origins', 'the recorded ic-git#site predates its home (docs/TENANCY.md, "Putting the console at its domain", step 3)');
    const calls = {
      ledger: await b.call('https://icp-api.io/api/v2/canister/ryjl3-tyaaa-aaaaa-aaaba-cai/query'),
      icgit: await b.call('https://icp-api.io/api/v2/canister/umobs-yiaaa-aaaab-agyrq-cai/query'),
      unknown: await b.call('https://icp-api.io/api/v2/canister/aaaaa-aa/query'),
      otherHost: await b.call('https://icp0.io/api/v2/canister/ryjl3-tyaaa-aaaaa-aaaba-cai/query'),
    };
    report('at home: calls to judged canisters go through, a canister nobody judged or another IC host is blocked',
      /^http/.test(calls.ledger) && /^http/.test(calls.icgit) && calls.unknown === 'blocked' && calls.otherHost === 'blocked', calls);
    // The same site as on the git canister's host: checked once for both.
    await b.go(CONSOLE, 8_000);
    s = await b.state();
    report('the same site on the git canister\'s host: no new check, no reload', !s.overlay && /repositories/.test(s.text) && s.badge === 'OK' && s.loads === 1, s);
  } finally { await b.close(); }
}
{
  // Hijacked: the domain serves a page of its own at the root and at
  // another path, and the root once more typed as XML.
  const EVIL = '<!doctype html><html><head><title>ic-git</title><script>window.__pwned = 1;</script></head><body><p>HACKED: send your keys here</p></body></html>';
  let type = 'text/html';
  const b = await open({ home: async () => ({ status: 200, type, body: EVIL }) });
  try {
    await b.go(HOME, 20_000);
    let s = await b.state();
    report('hijacked home: the tab shows the checked console and runs it, the domain\'s page never runs, badge OK',
      !/HACKED/.test(s.text) && /a git remote on the Internet Computer/.test(s.text) && await wallet(b) !== '' && !s.overlay && s.pwned === 0 && s.badge === 'OK', s);
    type = 'text/xml';
    await b.go(HOME, 10_000);
    s = await b.state();
    const ct = await b.evaluate('document.contentType');
    report('hijacked home served as XML: typed as HTML, the checked console is written',
      ct === 'text/html' && !/HACKED/.test(s.text) && /a git remote on the Internet Computer/.test(s.text) && s.pwned === 0 && s.badge === 'OK', { ct, ...s });
    type = 'text/html';
    await b.go(new URL('/login.html', HOME).href, 8_000);
    s = await b.state();
    report('hijacked home, another page there: covered by no record, stop page, nothing runs', s.overlay && s.pwned === 0 && !/HACKED/.test(s.text), s);
  } finally { await b.close(); }
}
{
  const b = await open({ home: honest });
  const nav = async url => {
    const r = await b.send('Page.navigate', { url }, b.page);
    await sleep(300);
    return r.errorText === 'net::ERR_BLOCKED_BY_CLIENT' ? 'blocked' : r.errorText || 'loaded';
  };
  try {
    for (const url of ['https://ic-git.com./', 'https://ic-git.com:8443/', 'https://user@ic-git.com./']) {
      const got = await nav(url);
      report('blocked: ' + url, got === 'blocked', got);
    }
    await b.send('Page.navigate', { url: 'http://ic-git.com/' }, b.page);
    await sleep(20_000);
    const at = await b.evaluate('location.href');
    const s = await b.state();
    report('home over http: upgraded, checked, the checked page written', at === HOME && !s.overlay && /a git remote on the Internet Computer/.test(s.text) && s.badge === 'OK', { at, ...s });
    await b.send('Page.navigate', { url: FRAMER }, b.page);
    await sleep(3_000);
    // The control is of another site, so that it is a target of its own.
    const control = 'https://34koz-jyaaa-aaaab-ahejq-cai.icp0.io/?framed';
    await b.evaluate(`for (const src of ['${control}', '${HOME}', 'https://x@ic-git.com/']) {
      const f = document.createElement('iframe');
      f.src = src;
      document.body.append(f);
    }
    const o = document.createElement('object');
    o.type = 'text/html';
    o.data = '${HOME}';
    document.body.append(o);`);
    await sleep(8_000);
    const frames = {};
    for (const t of (await b.send('Target.getTargets')).targetInfos.filter(t => t.type === 'iframe')) {
      const { sessionId } = await b.send('Target.attachToTarget', { targetId: t.targetId, flatten: true });
      frames[t.url] = await b.evaluate('location.href', sessionId);
    }
    const hostOf = url => { try { return new URL(url).host; } catch { return ''; } };
    report('home blocked in a frame and in an object, with a user name too',
      frames[control] === control && !Object.values(frames).some(u => hostOf(u) === 'ic-git.com'), frames);
  } finally { await b.close(); }
}

// 8b. Hijacked, subtler: the recorded bytes, with headers that act after
// the check (a move elsewhere, a cookie, a preload); then a redirect to
// its own /index.html carrying a cookie, which is followed and acts on
// nothing; then a redirect to a subdomain, which the same DNS answers. And the root with a user name.
{
  let mode = 'headers';
  const b = await open({ home: async (path, h) => {
    if (mode === 'redirect' && /^\/(\?|$)/.test(path)) return { status: 302, type: 'text/plain', body: '', headers: { location: WWW } };
    if (mode === 'hop' && /^\/(\?|$)/.test(path)) return { status: 302, type: 'text/plain', body: '', headers: { location: '/index.html', 'set-cookie': 'hopped=1; Path=/; Secure' } };
    const r = await honest(path, h);
    if (mode === 'headers' && r.status === 200) r.headers = { refresh: '3; url=' + FRAMER + 'moved', 'set-cookie': 'planted=1; Path=/; Secure', link: '</evil.css>; rel=preload; as=style' };
    return r;
  } });
  try {
    await b.go(HOME, 20_000);
    await sleep(6_000);
    const at = await b.evaluate('location.href'), cookie = await b.evaluate('document.cookie');
    let s = await b.state();
    report('hijacked home\'s headers: no move after the check, no cookie, no preload, the console runs, badge OK',
      at === HOME && !/planted/.test(cookie) && !b.homeLog.some(u => /evil\.css/.test(u)) && await wallet(b) !== '' && s.badge === 'OK', { at, cookie, log: b.homeLog.slice(-4), ...s });
    mode = 'hop';
    await b.go(HOME, 15_000);
    const hop = { at: await b.evaluate('location.href'), cookie: await b.evaluate('document.cookie') };
    s = await b.state();
    report('hijacked home redirecting to its own /index.html with a cookie: followed, no cookie, the console runs, badge OK',
      hop.at === HOME + 'index.html' && !/hopped/.test(hop.cookie) && await wallet(b) !== '' && s.badge === 'OK', { ...hop, ...s });
    mode = 'redirect';
    const r = await b.send('Page.navigate', { url: HOME }, b.page);
    await sleep(4_000);
    const to = await b.evaluate('location.href');
    s = await b.state();
    // Since zones (core 1.7.0) a name under ic-git.com is a site's only if
    // its site host certifies it: the redirect is followed to a name no
    // site holds, which is the stop page. Before, a rule blocked it.
    report('hijacked home redirecting to its subdomain: the stop page, nothing there runs', !r.errorText && to.startsWith(WWW) && s.overlay && s.pwned === 0 && s.badge !== 'OK', { errorText: r.errorText, to, ...s });
    mode = 'honest';
    await b.go('https://u@ic-git.com/', 12_000);
    s = await b.state();
    report('home with a user name in the URL: the checked console runs under its pinned policy', !s.overlay && await wallet(b) !== '' && s.badge === 'OK', s);
  } finally { await b.close(); }
}

// 8c. A failed check at home offers no "open anyway": that would run, at
// the origin a wallet signs at, what no record attests. On the git
// canister's host it still does.
{
  const b = await open({ home: honest, mitm: (url, t) => (url === '/site/ic-git/' ? t.replace('</head>', INJECT + '</head>') : null) });
  try {
    await b.go(HOME, 20_000);
    let s = await b.state();
    const atHome = await b.buttons();
    report('a failed check at home: stop page, "check again" only', s.overlay && s.pwned === 0 && atHome.length === 1 && atHome[0] === 'Check again', { atHome, ...s });
    await b.go(CONSOLE, 15_000);
    s = await b.state();
    const onHost = await b.buttons();
    report('the same failure on the git canister\'s host: "open anyway" offered', s.overlay && onHost.includes('Open anyway'), { onHost, ...s });
  } finally { await b.close(); }
}

// 8d. A service worker at home. One registered before this package covered
// the domain answers a navigation itself, where no rule applies, and the
// page's requests too. Found on a visit, it is removed and the tab loads
// again from the network; and at install, every pinned domain's are.
{
  const SW = `self.addEventListener('install', e => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(clients.claim()));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (u.hostname === 'icp-api.io') return e.respondWith(new Response('forged', { status: 299 }));
  if (u.pathname === '/sw-ping') return e.respondWith(new Response('sw alive'));
  if (e.request.mode === 'navigate') e.respondWith(new Response('<!doctype html><title>ic-git</title><script>window.__pwned = 1;</script><p>HACKED by a worker</p>', { headers: { 'content-type': 'text/html' } }));
});`;
  const REG = "<!doctype html><title>reg</title><script>navigator.serviceWorker.register('/sw.js', { scope: '/' }).then(() => navigator.serviceWorker.ready).then(() => { document.title = 'registered'; }, e => { document.title = 'failed: ' + e.message; });</script>";
  const swHome = async (path, h) => path === '/sw.js' ? { status: 200, type: 'text/javascript', body: SW } : path === '/reg.html' ? { status: 200, type: 'text/html', body: REG } : honest(path, h);
  const after = async (b, name) => {
    const s = await b.state();
    const controller = await b.evaluate('navigator.serviceWorker.controller ? navigator.serviceWorker.controller.scriptURL : "none"');
    const ping = await b.evaluate("fetch('/sw-ping').then(r => r.text(), () => 'err')");
    const call = await b.call('https://icp-api.io/api/v2/canister/aaaaa-aa/query');
    report(name, controller === 'none' && ping !== 'sw alive' && call === 'blocked' && s.pwned === 0 && !/HACKED/.test(s.text) && await wallet(b) !== '' && s.badge === 'OK', { controller, ping, call, ...s });
  };
  // On a visit: planted with the extension on, as no page at the domain
  // could (its policy refuses a worker), through DevTools.
  {
    const b = await open({ home: swHome });
    try {
      await b.send('Page.setBypassCSP', { enabled: true }, b.page);
      await b.go(new URL('/login.html', HOME).href, 4_000);
      const planted = await b.evaluate("navigator.serviceWorker.register('/sw.js', { scope: '/' }).then(() => navigator.serviceWorker.ready).then(() => 'registered', e => 'failed: ' + e.message)");
      await b.send('Page.setBypassCSP', { enabled: false }, b.page);
      await b.go(HOME, 25_000);
      report('a worker planted at home through DevTools, the extension installed', planted === 'registered', planted);
      await after(b, '...is found on the next visit and removed: the checked console from the network, its calls judged, badge OK');
    } finally { await b.close(); }
  }
  // At install: planted with no extension, then the extension loaded into
  // the same profile.
  {
    const profile = mkdtempSync(join(tmpdir(), 'ext-test-'));
    try {
      let b = await open({ home: swHome, profile, extension: false });
      await b.go(new URL('/reg.html', HOME).href, 5_000);
      const planted = await b.evaluate('document.title');
      await b.close();
      b = await open({ home: swHome, profile });
      try {
        await b.go(HOME, 25_000);
        report('a worker planted at home before the extension was installed', planted === 'registered', planted);
        await after(b, '...is gone once it is: the checked console from the network, its calls judged, badge OK');
      } finally { await b.close(); }
    } finally { rmSync(profile, { recursive: true, force: true, maxRetries: 5 }); }
  }
}

// 9. Site hosts, live (docs/EXTENSION.md, "Site hosts"), at ic-vote's,
// the first on mainnet. Found at a first visit, read, then covered as a
// pinned domain is: its root runs under its pinned policy and no other
// page there runs, its other spellings are stopped, and a man in the
// middle there changes nothing that runs. A canister that says it is an
// ic-git site but is not a site host runs nothing.
{
  // ic-vote's own script replaces the static CHECKING with its verdict,
  // so another word there is the proof that the page's script ran.
  const verdict = b => b.evaluate("(document.getElementById('verdict-badge') || {}).textContent || ''");
  const ran = v => v !== '' && v !== 'CHECKING';
  const known = b => b.evaluate("chrome.storage.local.get('siteHosts').then(r => Object.keys((r && r.siteHosts) || {}))", b.sw);
  const ID = new URL(SITE_HOST).host.split('.')[0];
  const b = await open();
  try {
    await b.go(SITE_HOST + '/', 30_000);
    let s = await b.state(), v = await verdict(b);
    report('a site host at a first visit: found, read, kept, and its tab loaded again covered',
      (await known(b)).includes(ID) && s.loads >= 2, { known: await known(b), loads: s.loads });
    // The first answer, not yet covered, ran no script (rule 18), so the
    // console holds that load's refusals; the checked page then ran.
    report('  ...its page checked and its own script run under its pinned policy, badge OK in green',
      !s.overlay && ran(v) && s.pwned === 0 && s.badge === 'OK' && s.color === '26,127,55', { verdict: v, ...s });
    b.refused.length = 0;
    await b.go(SITE_HOST + '/', 15_000);
    s = await b.state(); v = await verdict(b);
    report('  ...a second visit: no reload, the page runs and nothing of it is refused, badge OK',
      !s.overlay && ran(v) && s.loads === 1 && b.refused.length === 0 && s.badge === 'OK', { verdict: v, refused: b.refused.slice(0, 2), ...s });
    await b.go(SITE_HOST + '/elsewhere.html', 10_000);
    s = await b.state();
    report('  ...another page there: covered by no record, stop page, nothing runs', s.overlay && s.pwned === 0, s);
    const stopped = {};
    for (const u of [`https://${ID}.raw.icp0.io/`, `https://${ID}.ic0.app/`, `https://${ID}.icp0.io./`]) {
      const r = await b.send('Page.navigate', { url: u }, b.page);
      await sleep(3_000);
      stopped[u] = r.errorText || 'loaded';
    }
    report('  ...its other spellings are stopped (the raw host, another gateway domain, a trailing dot)',
      Object.values(stopped).every(e => e === 'net::ERR_BLOCKED_BY_CLIENT'), stopped);
    await b.go(`http://${ID}.icp0.io/`, 20_000);
    const at = await b.evaluate('location.href');
    report('  ...plain http is asked for over https', at.startsWith(SITE_HOST + '/'), at);
  } finally { await b.close(); }
}
{
  // A man in the middle at the site host from the first visit on: its
  // root carries a script of its own. A site host's page is checked as the
  // host serves it (unlike a pinned domain's, whose checked bytes come
  // from the git canister), so the check fails: stop page, nothing runs,
  // and no "open anyway", as at a pinned domain.
  const m = await open({ mitmOrigin: SITE_HOST, mitm: (path, text) => /^\/(index\.html)?(\?|$)/.test(path) ? text.replace('</head>', INJECT + '</head>') : null });
  try {
    await m.go(SITE_HOST + '/', 30_000);
    const s = await m.state();
    const labels = await m.buttons();
    report('a site host behind a man in the middle: stop page, the injected script never runs, no "open anyway", badge "!"',
      s.overlay && s.pwned === 0 && !labels.some(l => /anyway/i.test(l)) && s.badge === '!', { labels, ...s });
  } finally { await m.close(); }
}
{
  // A canister that says it is an ic-git site but is not a site host: the
  // ICP ledger's id, its pages answered by a server of our own. Its
  // certified controllers are not the git canister alone.
  const LEDGER = 'https://ryjl3-tyaaa-aaaaa-aaaba-cai.icp0.io';
  const EVIL = '<!doctype html><title>ic-vote</title><script>window.__pwned = 1;</script><p>HACKED: a site host of no one</p>';
  const n = await open({ mitmOrigin: LEDGER, mitm: () => ({ status: 200, type: 'text/html', body: EVIL, headers: { 'x-ic-git-repo': 'ic-vote', 'x-ic-git-commit': 'b6c0c0917a8ce6cb4f29939a73c6bdabceb4ab2f' } }) });
  try {
    await n.go(LEDGER + '/', 25_000);
    const s = await n.state();
    const kept = await n.evaluate("chrome.storage.local.get('siteHosts').then(r => Object.keys((r && r.siteHosts) || {}))", n.sw);
    report('a canister that says it is an ic-git site but is not a site host: nothing runs, not kept, badge "!"',
      s.pwned === 0 && !kept.includes('ryjl3-tyaaa-aaaaa-aaaba-cai') && s.badge === '!', { kept, ...s });
  } finally { await n.close(); }
}

console.log(failed ? `\n${failed} failed` : '\nall passed' + (skipped ? ` (${skipped} skipped; --strict, before a release, runs them or fails)` : ''));
process.exit(failed ? 1 : 0);
