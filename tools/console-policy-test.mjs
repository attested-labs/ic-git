#!/usr/bin/env node
// Holds the console (browser/index.html) to the policy it ships for itself,
// its <meta http-equiv="Content-Security-Policy"> line:
//   - the line is there once, ahead of every script and style, and its
//     content is exactly what the core's derivePolicy gives for the file,
//     which is what an extension pins on the page (docs/EXTENSION.md): the
//     page's own policy and the pinned one are one policy;
//   - that policy names each inline script and the style by a hash this
//     test computes on its own, from the file's text, and nothing else: no
//     'unsafe-inline', no 'unsafe-eval', no host and no scheme;
//   - a script edited without the line rewritten is caught (the policy
//     derived then is another);
//   - the page writes no style attribute and no inline handler, which the
//     policy would drop (the review of 2026-12-30 found one style
//     attribute, written through innerHTML, that the pinned policy dropped
//     for everyone with an extension).
// And, with --chrome, in a real browser, the console served at its home by
// a server of this test that every host resolves to:
//   - it loads and runs under its own policy with no violation, on its
//     list of repositories and on a Markdown file's view, whose source
//     fold is then opened;
//   - the class that replaced the style attribute applies, where the
//     attribute it replaced is refused;
//   - markup put into the page the way a missed escape would put it runs
//     nothing: an inline handler, a script element, a style attribute and
//     a style element are each refused, and each is a violation heard.
//
//   node tools/console-policy-test.mjs
//   node tools/console-policy-test.mjs --chrome "/path/to/Chrome for Testing"
//
// A policy in a meta element cannot carry frame-ancestors (a browser reads
// it from a header only), so who may frame the console is not this
// policy's to say, and is not tested here.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const read = p => readFileSync(new URL('../' + p, import.meta.url), 'utf8');
const html = read('browser/index.html');
const Verifier = new Function(read('core/verifier.js') + '\nreturn Verifier;')();
const te = new TextEncoder();
const derive = text => Verifier.derivePolicy(te.encode(text), 'https://ic-git.com/');

let passed = 0, failed = 0;
async function check(what, fn) {
  try { await fn(); passed++; console.log('PASS  ' + what); }
  catch (e) { failed++; console.log('FAIL  ' + what + '\n      ' + String(e.message).split('\n')[0]); }
}

const LINE = /^<meta http-equiv="Content-Security-Policy" content="([^"]*)">$/gm;
const lines = [...html.matchAll(LINE)];
const policy = lines.length === 1 ? lines[0][1] : '';
const source = text => "'sha256-" + createHash('sha256').update(text).digest('base64') + "'";
const EMPTY_STYLE = source('');

await check('the console carries one policy line, after its charset and ahead of every script and style', async () => {
  assert.equal(lines.length, 1, 'policy lines: ' + lines.length);
  assert.equal((html.match(/http-equiv/gi) || []).length, 1, 'another http-equiv is in the file');
  const at = lines[0].index;
  const first = s => { const i = html.search(s); return i < 0 ? Infinity : i; };
  assert.ok(html.indexOf('<meta charset="utf-8">') >= 0 && html.indexOf('<meta charset="utf-8">') < at, 'the charset does not come first');
  assert.ok(at < first(/<script/i) && at < first(/<style/i) && at < first(/<link/i) && at < first(/<body/i), 'a script, a style or the body comes before the policy');
});

await check('its content is the policy the core derives for the file, the one an extension pins on it', async () => {
  assert.equal(policy, await derive(html));
});

await check('that policy is each inline script and the style by its hash, and nothing else', async () => {
  // The file's scripts and style, read here by their tags alone: the
  // console writes each as a bare <script> or <style>, a line of its own.
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
  const styles = [...html.matchAll(/<style>([\s\S]*?)<\/style>/g)].map(m => m[1]);
  assert.equal((html.match(/<script\b/g) || []).length, scripts.length, 'a script tag with attributes: read it here too');
  assert.equal((html.match(/<style\b/g) || []).length, styles.length, 'a style tag with attributes: read it here too');
  assert.ok(scripts.length > 0 && styles.length > 0);
  const directives = Object.fromEntries(policy.split('; ').map(d => { const [name, ...v] = d.split(' '); return [name, v]; }));
  assert.deepEqual(Object.keys(directives), ['script-src', 'style-src', 'object-src', 'frame-src', 'base-uri', 'form-action']);
  assert.deepEqual(directives['script-src'], scripts.map(source), 'script-src is not the hash of each script, in order');
  assert.deepEqual(directives['style-src'], [EMPTY_STYLE, ...styles.map(source)], 'style-src is not the empty style and the hash of each style');
  assert.deepEqual([directives['object-src'], directives['frame-src'], directives['base-uri'], directives['form-action']], [["'none'"], ["'none'"], ["'none'"], ["'self'"]]);
  assert.doesNotMatch(policy, /unsafe|\*|https?:|data:|blob:|'strict-dynamic'|report/, 'the policy admits more than hashes');
});

await check('a script or the style edited without the line rewritten is another policy: sync-core.mjs --check and this test fail', async () => {
  const edited = html.replace('<script>', '<script>window.added = 1;');
  assert.notEqual(edited, html);
  assert.notEqual(await derive(edited), policy);
  assert.notEqual(await derive(html.replace('<style>', '<style>b { color: red; }')), policy);
  // The line itself is no script and no style: rewriting it changes nothing.
  assert.equal(await derive(html.replace(LINE, '<meta http-equiv="Content-Security-Policy" content="script-src \'none\'">')), policy);
});

await check('the page writes no style attribute and no inline handler, which its policy would drop', async () => {
  // In its markup and in what its scripts write as markup: an attribute
  // after a space, with or without the backslash of a quoted string.
  const attrs = html.match(/\s(style|on[a-z]+)\s*=\s*\\?["'][^>]{0,60}/g) || [];
  assert.deepEqual(attrs, []);
  assert.doesNotMatch(html, /setAttribute\(\s*['"](style|on[a-z]+)['"]/, 'an attribute set by name');
  assert.doesNotMatch(html, /\bjavascript:(?![|/])/i, 'a javascript: address');
  assert.doesNotMatch(html, /\beval\(|new Function\(|createElement\(\s*['"](script|style|iframe|object|embed|base)['"]/, 'code or an element the policy refuses');
  assert.match(html, /^  \.thin \{ font-weight:400; \}$/m, 'the class that replaced the style attribute is gone');
  assert.match(html, /<span class="muted thin">/, 'the changed-files line does not carry it');
});

// --- in a browser -----------------------------------------------------------
const arg = name => (process.argv.includes(name) ? process.argv[process.argv.indexOf(name) + 1] : null);
const CHROME = arg('--chrome');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const GIT = Verifier.DEFAULTS.git + '.raw.icp0.io', HOME = 'https://ic-git.com/';
const MD = '# title\n\nsome text\n\n## a section\n\nmore\n';

// The server every host resolves to: the console at its home, the git
// canister's /api for one repository, and nothing else (the IC's API and
// the registry are down, which the console says and survives).
function answer(req, res) {
  const host = (req.headers.host || '').replace(/:\d+$/, ''), path = req.url.split('?')[0];
  const cors = { 'access-control-allow-origin': '*', 'cache-control': 'no-store' };
  const json = (v, status = 200) => { res.writeHead(status, { 'content-type': 'application/json', ...cors }); res.end(JSON.stringify(v)); };
  if (host === 'ic-git.com' && path === '/') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache', 'x-ic-git-repo': 'ic-git', 'x-ic-git-commit': 'c'.repeat(40) });
    return res.end(req.method === 'HEAD' ? '' : html);
  }
  if (host === GIT && path === '/api/repos') return json([{ name: 'r', head: 'refs/heads/main', site: false }]);
  if (host === GIT && path === '/api/r/commit/main') return json({ oid: 'a'.repeat(40) });
  if (host === GIT && path.startsWith('/api/r/blob/')) { res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', ...cors }); return res.end(MD); }
  json({ error: 'no network in this test' }, 502);
}

async function browser(bin, dir, port) {
  const debug = 9600 + Math.floor(Math.random() * 300);
  const p = spawn(bin, ['--headless=new', '--use-mock-keychain', '--password-store=basic', `--host-resolver-rules=MAP * 127.0.0.1:${port}, EXCLUDE localhost`, '--ignore-certificate-errors',
    `--remote-debugging-port=${debug}`, `--user-data-dir=${dir}`, '--disable-extensions', 'about:blank'], { stdio: 'ignore' });
  let version;
  for (let i = 0; i < 60 && !version; i++) {
    await sleep(200);
    try { version = await (await fetch(`http://127.0.0.1:${debug}/json/version`)).json(); } catch {}
  }
  if (!version) { p.kill(); throw new Error('Chrome did not start'); }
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
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId: page } = await send('Target.attachToTarget', { targetId, flatten: true });
  await send('Page.enable', {}, page);
  // Every violation the page hears, kept where the debugger reads it. The
  // debugger's own script is under no policy.
  await send('Page.addScriptToEvaluateOnNewDocument', { source: 'window.__violations = []; document.addEventListener("securitypolicyviolation", e => window.__violations.push(e.effectiveDirective + " " + e.disposition + " <" + (e.blockedURI || "") + ">"));' }, page);
  const evaluate = async expression => {
    const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, page);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  return {
    json: async expression => JSON.parse(await evaluate(expression)),
    go: async (url, wait = 2_500) => { await send('Page.navigate', { url: 'about:blank' }, page); await send('Page.navigate', { url }, page); await sleep(wait); },
    close: async () => { ws.close(); const exited = new Promise(r => p.once('exit', r)); p.kill(); await exited; },
  };
}

if (CHROME) {
  const dir = mkdtempSync(join(tmpdir(), 'console-policy-'));
  let b = null, server = null;
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=test', '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')], { stdio: 'ignore' });
    server = createServer({ key: readFileSync(join(dir, 'key.pem')), cert: readFileSync(join(dir, 'cert.pem')) }, answer);
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    b = await browser(CHROME, join(dir, 'profile'), server.address().port);
    const STATE = '(async () => JSON.stringify({ origin: self.origin, violations: window.__violations, main: document.getElementById("main").innerHTML, prov: document.getElementById("prov").textContent }))()';

    await check('Chrome: the console at its home runs under its own policy with no violation, and lists the repositories', async () => {
      await b.go(HOME);
      const s = await b.json(STATE);
      assert.equal(s.origin, 'https://ic-git.com');
      assert.deepEqual(s.violations, []);
      assert.match(s.main, /<h2>repositories<\/h2>/, 'its scripts did not draw the list: ' + s.main.slice(0, 200));
      assert.match(s.prov, /^this page: ic-git@c+$/, 'the "this page" line, by HEAD: ' + s.prov);
    });

    await check('Chrome: a Markdown file is drawn, and its source is built when its fold is opened, with no violation', async () => {
      await b.go(HOME + '#/r/blob/main/docs/a.md');
      let s = await b.json(STATE);
      assert.match(s.main, /<div class="md">/, s.main.slice(0, 300));
      assert.ok(!s.main.includes('class="src"'), 'the source was built before its fold was opened');
      s = await b.json('(async () => { document.getElementById("blob-source").open = true; await new Promise(r => setTimeout(r, 300)); return ' + STATE + '; })()');
      assert.equal((s.main.match(/<span class="l">/g) || []).length, MD.split('\n').length, 'a span a line once opened');
      assert.deepEqual(s.violations, []);
    });

    await check('Chrome: the class that replaced the style attribute applies, and the attribute it replaced is refused', async () => {
      await b.go(HOME);
      const s = await b.json(`(async () => {
        const main = document.getElementById('main');
        main.insertAdjacentHTML('beforeend', '<h3>1 file changed <span class="muted thin" id="now">against x</span> <span class="muted" style="font-weight:400" id="was">against x</span></h3>');
        await new Promise(r => setTimeout(r, 200));
        const weight = id => getComputedStyle(document.getElementById(id)).fontWeight;
        return JSON.stringify({ now: weight('now'), was: weight('was'), violations: window.__violations });
      })()`);
      assert.equal(s.now, '400', 'the class does not apply');
      assert.notEqual(s.was, '400', 'the style attribute applied: the policy does not refuse it');
      assert.ok(s.violations.length === 1 && s.violations[0].startsWith('style-src-attr enforce'), JSON.stringify(s.violations));
    });

    await check('Chrome: markup put into the page as a missed escape would put it runs nothing and styles nothing', async () => {
      await b.go(HOME);
      const s = await b.json(`(async () => {
        const main = document.getElementById('main');
        main.insertAdjacentHTML('beforeend', '<img src="https://ic-git.com/none.png" onerror="window.__handler = 1"><a id="link" href="javascript:window.__link = 1">x</a><style>#main { outline: 3px solid rgb(1, 2, 3); }</style><form id="out" action="https://elsewhere.example/take"><input name="x"></form>');
        const script = document.createElement('script'); script.textContent = 'window.__script = 1;'; document.body.appendChild(script);
        const frame = document.createElement('iframe'); frame.src = 'https://elsewhere.example/'; document.body.appendChild(frame);
        document.getElementById('link').click();
        document.getElementById('out').submit();
        await new Promise(r => setTimeout(r, 1200));
        return JSON.stringify({ handler: window.__handler || 0, link: window.__link || 0, script: window.__script || 0, outline: getComputedStyle(main).outlineColor, at: location.href,
          violations: [...new Set(window.__violations.map(v => v.split(' ')[0]))].sort() });
      })()`);
      assert.deepEqual([s.handler, s.link, s.script], [0, 0, 0], 'injected code ran');
      assert.notEqual(s.outline, 'rgb(1, 2, 3)', 'an injected style applied');
      assert.equal(s.at, HOME, 'the form took the tab elsewhere');
      for (const d of ['script-src-attr', 'script-src-elem', 'style-src-elem', 'frame-src', 'form-action']) assert.ok(s.violations.includes(d), d + ' was not refused: ' + JSON.stringify(s.violations));
    });
  } finally {
    if (b) await b.close().catch(() => {});
    if (server) { server.close(); server.closeAllConnections(); }
    rmSync(dir, { recursive: true, force: true });
  }
}

if (failed) { console.log('\n' + failed + ' of ' + (passed + failed) + ' checks FAILED'); process.exit(1); }
console.log('\n' + passed + ' checks passed' + (CHROME ? '' : ' (offline; --chrome <binary> runs the console under its policy in a browser)'));
