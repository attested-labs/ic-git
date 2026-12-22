#!/usr/bin/env node
// Holds both extension packages to what they promise about the two hosts
// and a tab's badge, offline (review of 2026-12-05, H3 first half and the
// lows that go with it):
//   - no document of either host runs script: every page and frame, at
//     every path, with or without a user name in the URL, gets the
//     no-script policy (Chrome's static rules, Firefox's HOST_DOCS
//     listener); pages under /site/ are typed HTML too, and nothing else
//     is retyped (a blob read as text/plain stays text);
//   - Chrome's /site/<repo> redirect takes a URL with a user name too;
//   - a page's calls to the IC's API are judged whatever kind of request
//     carries them: Chrome's static block takes every resource type, a
//     beacon and a form's navigation among them, and Firefox's listener
//     holds every kind that can carry a call;
//   - each worker's own badge logic, run here over stubbed browser APIs:
//     a page that moves its own address keeps OK only at its site's
//     entrypoint, and loses it anywhere else; and Chrome clears a tab's
//     verdict when the tab leaves for an address it does not cover;
//   - and the sandbox (H3b): every site page on the shared hosts runs in an
//     origin of its own, as the git canister serves it (a certified
//     Content-Security-Policy: sandbox ..., crates/git/src/site.rs
//     SITE_SANDBOX). Both extensions replace a page's policy, so both put
//     the same directive back on what they set for a host's /site/ page --
//     the pinned policy, and "open anyway" -- and never at a domain, which
//     is an origin of its own already;
//   - at an origin of a site's own (a pinned domain, a site host) the
//     policy the site sends stays, and the pinned one is added beside it
//     (Chrome's rule appends, Firefox's listener keeps the header); on the
//     hosts it is replaced; a report-only policy is left as it came;
//   - and what a pinned domain's origin kept from before it was covered is
//     removed once, by each worker, and never again.
// The rules are read as in tools/extension-domains-test.mjs: a regexFilter
// as a regular expression, case-insensitively unless the rule says
// otherwise, against the URL as the browser presents it.
//
//   node tools/extension-hosts-test.mjs [repo root]   # default: this repo
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const root = new URL((process.argv[2] ? process.argv[2].replace(/\/?$/, '/') : new URL('../', import.meta.url).pathname), 'file://');
const read = p => readFileSync(new URL(p, root), 'utf8');
const Verifier = new Function(read('core/verifier.js') + '\nreturn Verifier;')();
const HOSTS = [Verifier.DEFAULTS.canister, Verifier.DEFAULTS.git].map(h => h + '.raw.icp0.io');
const BLOCK = "script-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'";
const TYPES = ['main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'];
let failed = 0;
const step = (name, fn) => {
  try { fn(); console.log('PASS  ' + name); } catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + e.message.split('\n')[0]); }
};
const stepAsync = async (name, fn) => {
  try { await fn(); console.log('PASS  ' + name); } catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + e.message.split('\n')[0]); }
};

const canon = url => new URL(url).href;
const applies = (rule, url, type) => {
  const c = rule.condition;
  url = canon(url);
  const types = c.resourceTypes || TYPES.filter(t => t !== 'main_frame' && !(c.excludedResourceTypes || []).includes(t));
  if (!types.includes(type)) return false;
  const host = new URL(url).hostname;
  const under = (h, list) => (list || []).some(x => h === x || h.endsWith('.' + x));
  if (c.requestDomains && !under(host, c.requestDomains)) return false;
  if (c.excludedRequestDomains && under(host, c.excludedRequestDomains)) return false;
  if (c.regexFilter) return new RegExp(c.regexFilter, c.isUrlFilterCaseSensitive ? '' : 'i').test(url);
  if (c.urlFilter && c.urlFilter.startsWith('|')) return url.toLowerCase().startsWith(c.urlFilter.slice(1).toLowerCase());
  throw new Error('rule ' + rule.id + ': a condition this test does not read');
};
const sets = (rule, header, value) => rule.action.type === 'modifyHeaders'
  && (rule.action.responseHeaders || []).some(h => h.header.toLowerCase() === header.toLowerCase() && h.operation === 'set' && (value === undefined || h.value === value));

const chromeRules = JSON.parse(read('extension/rules.json'));

// The directive the git canister sends on every page of its /site family:
// crates/git/src/site.rs SITE_SANDBOX, read from there. Not finding it is
// a failure, not a fallback: a renamed constant would otherwise leave the
// extensions compared with nothing.
const SANDBOX = (() => {
  const m = /pub const SITE_SANDBOX:\s*&str\s*=\s*"([^"]*)";/.exec(read('crates/git/src/site.rs'));
  if (!m) throw new Error('crates/git/src/site.rs has no `pub const SITE_SANDBOX: &str = "...";` to hold the extensions to');
  return m[1];
})();
const cspOf = headers => headers.filter(h => h.name.toLowerCase() === 'content-security-policy').map(h => h.value);

step('Chrome: every document of both hosts gets the no-script policy, a user name in the URL or not', () => {
  for (const h of HOSTS) {
    for (const path of ['/', '/api/r/raw/main/x.svg', '/x.html', '/site', '/site/a/', '/site/a/sub.html', '/ic-git.git/info/refs']) {
      for (const pre of ['', 'u@', 'u:p@']) {
        const url = 'https://' + pre + h + path;
        for (const type of ['main_frame', 'sub_frame']) {
          const hit = chromeRules.filter(r => sets(r, 'Content-Security-Policy') && applies(r, url, type));
          assert.ok(hit.length > 0, url + ' (' + type + ') has no static policy');
          for (const r of hit) assert.ok(sets(r, 'Content-Security-Policy', BLOCK), 'rule ' + r.id + ' sets another policy on ' + url);
        }
      }
    }
  }
});

step('Chrome: pages under /site/ are typed HTML, a user name or not; the hosts\' other documents keep their type', () => {
  for (const h of HOSTS) {
    for (const url of ['https://' + h + '/site/a/', 'https://u@' + h + '/site/a/x.html', 'https://u:p@' + h + '/site/a/']) {
      assert.ok(chromeRules.some(r => sets(r, 'Content-Type', 'text/html; charset=utf-8') && applies(r, url, 'main_frame')), url + ' is not typed HTML');
    }
    for (const url of ['https://' + h + '/', 'https://' + h + '/api/r/raw/main/x.svg', 'https://u@' + h + '/api/x']) {
      for (const type of ['main_frame', 'sub_frame']) assert.ok(!chromeRules.some(r => sets(r, 'Content-Type') && applies(r, url, type)), url + ' (' + type + ') is retyped');
    }
  }
});

step('Chrome: /site/<repo> without the slash is redirected with a user name in the URL too, query and fragment kept', () => {
  for (const h of HOSTS) {
    const rule = chromeRules.find(r => r.action.type === 'redirect' && r.action.redirect.regexSubstitution.startsWith('https://' + h + '/site/'));
    assert.ok(rule, 'no redirect rule for ' + h);
    const re = new RegExp(rule.condition.regexFilter, rule.condition.isUrlFilterCaseSensitive ? '' : 'i');
    const sub = rule.action.redirect.regexSubstitution.replace(/\\(\d)/g, '$$$1');
    for (const [from, to] of [
      ['https://' + h + '/site/a', 'https://' + h + '/site/a/'],
      ['https://u@' + h + '/site/a?q=1#f', 'https://' + h + '/site/a/?q=1#f'],
      ['https://u:p@' + h + '/site/a#f', 'https://' + h + '/site/a/#f'],
    ]) {
      const u = canon(from);
      assert.ok(re.test(u), from + ' is not redirected');
      assert.equal(u.replace(re, sub), to, from);
    }
    for (const url of ['https://' + h + '/site/a/', 'https://u@' + h + '/site/a/x']) assert.ok(!re.test(canon(url)), url + ' is redirected');
  }
});

step('Chrome: calls to the IC\'s API from a page are blocked whatever kind of request carries them', () => {
  const api = chromeRules.find(r => r.action.type === 'block' && /\/api\/v\[0-9\]\+\//.test(r.condition.regexFilter || ''));
  assert.ok(api, 'no IC API block rule');
  for (const h of HOSTS) assert.ok(api.condition.initiatorDomains.includes(h), h + ' is not an initiator the block covers');
  for (const type of TYPES) assert.ok(applies(api, 'https://icp-api.io/api/v2/canister/aaaaa-aa/call', type), type + ' is not blocked');
});

// A browser API that records every call and answers each with a promise,
// enough for a worker's top level to run and its listeners to be called;
// storage.session is kept in `store`, which a worker started again (the
// browser ends an idle one) shares with the one before it.
function api(log, store, extra = {}) {
  const session = {
    ...extra,
    'api.storage.session.get': k => {
      const keys = k == null ? Object.keys(store) : typeof k === 'string' ? [k] : Array.isArray(k) ? k : Object.keys(k);
      return Object.fromEntries(keys.filter(x => x in store).map(x => [x, structuredClone(store[x])]));
    },
    'api.storage.session.set': o => { Object.assign(store, structuredClone(o)); },
    'api.storage.session.remove': k => { for (const x of [].concat(k)) delete store[x]; },
  };
  const make = path => new Proxy(function () {}, {
    get: (_, k) => (k === 'then' ? undefined : make(path + '.' + String(k))),
    apply: (_, __, args) => { log.push([path, args]); return Promise.resolve(session[path] ? session[path](...args) : {}); },
  });
  return make('api');
}
const lastBadge = (log, tabId) => {
  const text = log.filter(([p, a]) => p === 'api.action.setBadgeText' && a[0].tabId === tabId).pop();
  const title = log.filter(([p, a]) => p === 'api.action.setTitle' && a[0].tabId === tabId).pop();
  return text ? { text: text[1][0].text, title: title[1][0].title } : null;
};
const load = (file, names, store = {}, extra = {}) => {
  const log = [];
  // Each worker loads site-hosts.js first (Chrome's importScripts, the
  // Firefox manifest's background scripts).
  const src = read(file.replace(/[^/]+$/, 'site-hosts.js')) + '\n' + read(file);
  const ret = '\nreturn { ' + names.map(n => n + ': typeof ' + n + ' === "undefined" ? undefined : ' + n).join(', ') + ' };';
  const w = new Function('Verifier', 'chrome', 'browser', 'importScripts', src + ret)(Verifier, api(log, store, extra), api(log, store, extra), () => {});
  return { w, log, store };
};
const git = Verifier.DEFAULTS.git + '.raw.icp0.io';
const A = 'https://' + git + '/site/a/', B = 'https://' + git + '/site/b/';

await stepAsync('Chrome: a page moving its own address keeps OK only at its entrypoint; leaving for an address not covered clears the verdict', async () => {
  const { w, log } = load('extension/background.js', ['moved', 'given', 'keyOf']);
  assert.equal(typeof w.moved, 'function', 'the worker has no handler for a tab\'s address changing');
  assert.ok(log.some(([p, a]) => p === 'api.tabs.onUpdated.addListener' && a[0] === w.moved), 'the handler does not listen to tabs.onUpdated');
  const give = () => w.given.set(7, { key: w.keyOf(Verifier.DEFAULTS.git, 'a'), navStart: 1, written: true });
  // The same site's entrypoint, another query or fragment: still the page.
  give(); log.length = 0;
  for (const url of [A + '?x=1', A + '#/r', A + 'index.html', 'https://u@' + git + '/site/a/']) await w.moved(7, { url }, { url });
  await w.moved(7, { status: 'complete' }, { url: A });
  assert.ok(w.given.has(7), 'a move within the entrypoint took the verdict back');
  assert.equal(lastBadge(log, 7), null, 'the badge changed');
  // Another site's address, or a page of the site no record covers.
  for (const url of [B, A + 'sub.html', 'https://' + git + '/', 'https://' + Verifier.DEFAULTS.canister + '.raw.icp0.io/site/a/']) {
    give(); log.length = 0;
    await w.moved(7, { url }, { url });
    assert.ok(!w.given.has(7), 'a move to ' + url + ' kept the verdict');
    const b = lastBadge(log, 7);
    assert.ok(b && b.text === '!' && /moved the tab/.test(b.title), 'a move to ' + url + ' left the badge ' + JSON.stringify(b));
  }
  // Leaving for an address of no origin of ours: Chrome shows no URL.
  give(); log.length = 0;
  await w.moved(7, { status: 'loading' }, {});
  assert.ok(!w.given.has(7), 'a load elsewhere kept the verdict');
  assert.deepEqual(lastBadge(log, 7) && lastBadge(log, 7).text, '', 'a load elsewhere kept the badge');
  // A load at an origin of ours, of the same site: visit() answers it.
  give(); log.length = 0;
  await w.moved(7, { status: 'loading', url: A }, { url: A });
  assert.ok(w.given.has(7)); assert.equal(lastBadge(log, 7), null);
});

await stepAsync('Firefox: a page moving its own address keeps OK only at its entrypoint', async () => {
  const { w, log } = load('extension-firefox/background.js', ['moved', 'results']);
  assert.equal(typeof w.moved, 'function', 'the worker has no handler for a tab\'s address changing');
  const reg = log.find(([p, a]) => p === 'api.tabs.onUpdated.addListener' && a[0] === w.moved);
  assert.ok(reg, 'the handler does not listen to tabs.onUpdated');
  assert.deepEqual(reg[1][1], { properties: ['url'] }, 'the handler hears more than address changes');
  const give = () => w.results.set(7, { url: A, status: 'verified', site: { repo: 'a' } });
  give(); log.length = 0;
  for (const url of [A + '?x=1', A + '#/r', A + 'index.html']) await w.moved(7, { url });
  assert.ok(w.results.has(7)); assert.equal(lastBadge(log, 7), null);
  for (const url of [B, A + 'sub.html', 'https://' + git + '/']) {
    give(); log.length = 0;
    await w.moved(7, { url });
    assert.ok(!w.results.has(7), 'a move to ' + url + ' kept the verdict');
    const b = lastBadge(log, 7);
    assert.ok(b && b.text === '!' && /moved the tab/.test(b.title), 'a move to ' + url + ' left the badge ' + JSON.stringify(b));
  }
  // A tab whose page did not verify has no OK to lose.
  w.results.set(7, { url: A, status: 'failed' }); log.length = 0;
  await w.moved(7, { url: B });
  assert.equal(lastBadge(log, 7), null);
  // At another origin it was a load (a page cannot move itself there),
  // whose badge Firefox has reset: the verdict goes, and no badge is set.
  for (const url of ['https://example.com/', 'https://' + Verifier.DEFAULTS.canister + '.raw.icp0.io/site/a/']) {
    give(); log.length = 0;
    await w.moved(7, { url });
    assert.ok(!w.results.has(7), 'a load of ' + url + ' kept the verdict');
    assert.equal(lastBadge(log, 7), null, 'a load of ' + url + ' set a badge');
  }
});

// The browser ends an idle worker (Chrome after 30 seconds; Firefox its
// background page too) and keeps each tab's badge: one started again must
// still know which site a tab's OK is about, or a page that then moves its
// own address keeps an OK that is not about it.
await stepAsync('Chrome: a worker started again still knows which site a tab\'s OK is about', async () => {
  const store = {};
  const first = load('extension/background.js', ['written', 'given', 'keyOf'], store);
  const key = first.w.keyOf(Verifier.DEFAULTS.git, 'a');
  store.sites = { [key]: { repo: 'a', status: 'verified', pinnedAt: 1 } };
  first.w.given.set(7, { key, navStart: 5, written: false });
  await first.w.written(7, Verifier.DEFAULTS.git, 'a', true, 5, undefined);
  assert.equal(lastBadge(first.log, 7) && lastBadge(first.log, 7).text, 'OK', 'the page was not given OK');
  assert.equal(store['shown:7'], key, 'which site the OK is about is not kept past the worker');
  const again = load('extension/background.js', ['moved', 'given'], store);
  assert.equal(again.w.given.size, 0);
  await again.w.moved(7, { url: A + '#/r' }, { url: A + '#/r' });
  assert.equal(lastBadge(again.log, 7), null, 'a move within the entrypoint changed the badge');
  await again.w.moved(7, { url: B }, { url: B });
  const b = lastBadge(again.log, 7);
  assert.ok(b && b.text === '!' && /moved the tab/.test(b.title), 'after a restart, a move to another site left the badge ' + JSON.stringify(b));
  assert.ok(!('shown:7' in store), 'the verdict taken back is still kept');
  // A closed tab leaves nothing kept.
  store['shown:8'] = key;
  const closed = again.log.find(([p]) => p === 'api.tabs.onRemoved.addListener');
  await closed[1][0](8);
  assert.ok(!('shown:8' in store), 'a closed tab\'s verdict is still kept');
});

await stepAsync('Firefox: a background page started again still knows where a tab\'s OK was reached', async () => {
  const store = {};
  const first = load('extension-firefox/background.js', ['settle', 'latest'], store);
  const ok = () => { first.w.latest.set(7, 'r1'); first.w.settle({ tabId: 7, requestId: 'r1', url: A }, 'verified', { repo: 'a' }); };
  ok();
  assert.equal(store['shown:7'], A, 'where the OK was reached is not kept past the background page');
  let again = load('extension-firefox/background.js', ['moved', 'results'], store);
  await again.w.moved(7, { url: A + '#/r' });
  assert.equal(lastBadge(again.log, 7), null, 'a move within the entrypoint changed the badge');
  await again.w.moved(7, { url: B });
  const b = lastBadge(again.log, 7);
  assert.ok(b && b.text === '!' && /moved the tab/.test(b.title), 'after a restart, a move to another site left the badge ' + JSON.stringify(b));
  assert.ok(!('shown:7' in store));
  // A load elsewhere: the verdict goes, the badge is Firefox's.
  ok();
  again = load('extension-firefox/background.js', ['moved'], store);
  await again.w.moved(7, { url: 'https://example.com/' });
  assert.equal(lastBadge(again.log, 7), null);
  assert.ok(!('shown:7' in store));
  // A page that did not verify keeps nothing.
  ok();
  first.w.latest.set(7, 'r2');
  first.w.settle({ tabId: 7, requestId: 'r2', url: B }, 'failed', { repo: 'b' });
  assert.ok(!('shown:7' in store), 'a failed page left the OK before it kept');
});

await stepAsync('Firefox: the hosts\' other documents get the no-script policy, and every kind of call is held', async () => {
  const { w, log } = load('extension-firefox/background.js', ['HOST_DOCS', 'API_FILTER', 'BLOCK']);
  assert.ok(w.HOST_DOCS, 'no listener for the hosts\' other documents');
  assert.deepEqual([...w.HOST_DOCS.types].sort(), ['main_frame', 'sub_frame']);
  for (const h of HOSTS) assert.ok(w.HOST_DOCS.urls.includes('https://' + h + '/*'), h);
  const reg = log.find(([p, a]) => p === 'api.webRequest.onHeadersReceived.addListener' && a[1] === w.HOST_DOCS);
  assert.ok(reg, 'HOST_DOCS has no onHeadersReceived listener');
  const listener = reg[1][0];
  const out = d => listener({ responseHeaders: [{ name: 'Content-Security-Policy', value: "script-src 'unsafe-inline'" }, { name: 'Content-Type', value: 'text/plain' }], ...d });
  for (const d of [{ type: 'main_frame', url: 'https://' + git + '/' }, { type: 'main_frame', url: 'https://' + git + '/api/r/raw/main/x.svg' }, { type: 'sub_frame', url: 'https://' + git + '/site/a/' }]) {
    const h = out(d).responseHeaders;
    // A site's page in a frame keeps the canister's sandbox too.
    const want = new URL(d.url).pathname.startsWith('/site/') ? w.BLOCK + '; ' + SANDBOX : w.BLOCK;
    assert.deepEqual(cspOf(h), [want], JSON.stringify(d));
    assert.ok(h.some(x => x.name === 'Content-Type' && x.value === 'text/plain'), 'retyped ' + JSON.stringify(d));
  }
  assert.deepEqual(out({ type: 'main_frame', url: A }), {}, 'a page under /site/ is the page listener\'s');
  for (const t of ['xmlhttprequest', 'beacon', 'ping', 'main_frame', 'sub_frame', 'websocket', 'other']) assert.ok(w.API_FILTER.types.includes(t), t + ' is not held');
});

// --- the sandbox (H3b) ---

step('both extensions put back the git canister\'s sandbox, word for word', () => {
  for (const file of ['extension/background.js', 'extension-firefox/background.js']) {
    const { w } = load(file, ['SITE_SANDBOX']);
    assert.equal(w.SITE_SANDBOX, SANDBOX, file);
  }
  assert.ok(!/allow-same-origin/.test(SANDBOX), 'a sandbox with allow-same-origin keeps the shared origin');
});

const P = "script-src 'sha256-AAAA'; style-src 'sha256-BBBB'; object-src 'none'";

// A canister id that is no pinned host: a site host's.
const SITE_HOST = 'ryjl3-tyaaa-aaaaa-aaaba-cai';
// What a site sends at an origin of its own, from its _headers file.
const OWN = "connect-src 'self'; frame-ancestors 'none'", REPORT = "script-src 'none'; report-uri /r";

await stepAsync('Chrome: a pinned page keeps the sandbox on the host, where its policy replaces the response\'s; at its domain and at a site host it has none, and is added beside the site\'s own', async () => {
  const { w, log } = load('extension/background.js', ['pin', 'unpin']);
  const rules = async (fn) => {
    log.length = 0;
    await fn();
    const calls = log.filter(([p]) => p === 'api.declarativeNetRequest.updateSessionRules');
    assert.equal(calls.length, 1, 'one change of the session rules');
    return calls[0][1][0];
  };
  const csp = r => r.action.responseHeaders.find(h => h.header === 'Content-Security-Policy');
  // ic-git's site, pinned to ic-git.com (Verifier.DEFAULTS.domains).
  const pinned = await rules(() => w.pin(101, Verifier.DEFAULTS.git, 'ic-git', P));
  const at = url => pinned.addRules.filter(r => applies(r, url, 'main_frame'));
  for (const url of ['https://' + git + '/site/ic-git/', 'https://u@' + git + '/site/ic-git/index.html?x#y']) {
    const hit = at(url);
    assert.equal(hit.length, 1, url);
    assert.deepEqual([csp(hit[0]).operation, csp(hit[0]).value], ['set', P + '; ' + SANDBOX], url);
  }
  for (const url of ['https://ic-git.com/', 'https://ic-git.com/index.html?x']) {
    const hit = at(url);
    assert.equal(hit.length, 1, url);
    assert.deepEqual([csp(hit[0]).operation, csp(hit[0]).value], ['append', P], url + ' is an origin of its own: no sandbox, and the site\'s own policy stays');
  }
  // A site host, an origin of its own too.
  const hosted = await rules(() => w.pin(103, SITE_HOST, 'web', P));
  assert.equal(hosted.addRules.length, 1);
  for (const url of ['https://' + SITE_HOST + '.icp0.io/', 'https://' + SITE_HOST + '.icp0.io/index.html?x#y']) {
    assert.ok(applies(hosted.addRules[0], url, 'main_frame'), url);
    assert.deepEqual([csp(hosted.addRules[0]).operation, csp(hosted.addRules[0]).value], ['append', P], url);
  }
  assert.ok(!applies(hosted.addRules[0], 'https://' + SITE_HOST + '.icp0.io/other', 'main_frame'), 'another page there is pinned');
  // No rule a pin makes names any header but the policy's: a report-only
  // policy the site sends is left as it came, never enforced.
  for (const r of [...pinned.addRules, ...hosted.addRules]) assert.deepEqual(r.action.responseHeaders.map(h => h.header), ['Content-Security-Policy'], 'rule ' + r.id);
  // The rules under a pinned one set their no-script policy at a lower
  // priority, so they do not apply beside it (Chrome lets no rule set a
  // header a higher-priority rule appended to).
  for (const r of chromeRules.filter(r => r.action.type === 'modifyHeaders')) assert.ok(r.priority < pinned.addRules[0].priority, 'static rule ' + r.id + ' is not under a pinned policy');
  for (const r of pinned.addRules) assert.ok(pinned.removeRuleIds.includes(r.id), 'rule ' + r.id + ' is not replaced when pinned again');
  const domainRule = pinned.addRules.find(r => r.id !== 101);
  assert.ok(domainRule && domainRule.id >= 1_000_000, 'the domain\'s rule id is in a range of its own');
  // A site with no domain: the host's rule alone; a policy ending in ';' gets no empty directive.
  const lone = await rules(() => w.pin(102, Verifier.DEFAULTS.git, 'a', P + ';'));
  assert.equal(lone.addRules.length, 1);
  assert.equal(csp(lone.addRules[0]).value, P + '; ' + SANDBOX);
  // Unpinned: both rules go.
  const gone = await rules(() => w.unpin(101));
  for (const id of [101, domainRule.id]) assert.ok(gone.removeRuleIds.includes(id), 'unpin leaves rule ' + id);
});

await stepAsync('Chrome: "open anyway" on the host sets the sandbox, not no policy at all', async () => {
  const { w, log } = load('extension/background.js', ['allow']);
  await w.allow(7, Verifier.DEFAULTS.git, 'a');
  const call = log.filter(([p]) => p === 'api.declarativeNetRequest.updateSessionRules').pop();
  assert.ok(call, 'no rule installed');
  const rule = call[1][0].addRules.find(r => r.action.type === 'modifyHeaders');
  const h = rule.action.responseHeaders.find(x => x.header === 'Content-Security-Policy');
  assert.deepEqual([h.operation, h.value], ['set', SANDBOX]);
  assert.ok(applies(rule, A, 'main_frame'));
});

await stepAsync('Firefox: a verified page keeps the sandbox on the host, and has none at its domain; "open anyway" gets the sandbox alone', async () => {
  const store = {};
  const { w, log } = load('extension-firefox/background.js', ['FILTER', 'keyOf', 'applied'], store);
  const reg = log.find(([p, a]) => p === 'api.webRequest.onHeadersReceived.addListener' && a[1] === w.FILTER);
  assert.ok(reg, 'no page listener');
  const listener = reg[1][0];
  const site = repo => ({ repo, status: 'verified', checkedAt: Date.now(), policy: P, bundleHash: 'x' });
  store.sites = { [w.keyOf(Verifier.DEFAULTS.git, 'ic-git')]: site('ic-git'), [w.keyOf(Verifier.DEFAULTS.git, 'a')]: site('a') };
  const served = [{ name: 'Content-Security-Policy', value: SANDBOX }, { name: 'Content-Type', value: 'text/html' }];
  const ask = (requestId, url, headers = served) => listener({ tabId: 7, requestId, statusCode: 200, type: 'main_frame', url, responseHeaders: headers });
  let out = await ask('q1', A);
  assert.deepEqual(cspOf(out.responseHeaders), [P + '; ' + SANDBOX], 'the host\'s page');
  assert.equal(w.applied.get('q1'), P, 'the policy kept for the body\'s check is the record\'s: with the sandbox in it a verified page would never match and reload');
  out = await ask('q2', 'https://' + git + '/site/ic-git/');
  assert.deepEqual(cspOf(out.responseHeaders), [P + '; ' + SANDBOX]);
  out = await ask('q3', 'https://ic-git.com/', [{ name: 'Content-Type', value: 'text/html' }]);
  assert.deepEqual(cspOf(out.responseHeaders), [P], 'a domain is an origin of its own: no sandbox');
  assert.equal(w.applied.get('q3'), P);
  // The site's own policy there stays, with the pinned one beside it; on
  // the host what arrives is replaced. A report-only policy is another
  // header, left as it came at both.
  const own = [{ name: 'content-security-policy', value: OWN }, { name: 'Content-Security-Policy-Report-Only', value: REPORT }, { name: 'Content-Type', value: 'text/html' }];
  const reportOnly = h => h.filter(x => x.name.toLowerCase() === 'content-security-policy-report-only').map(x => x.value);
  out = await ask('q5', 'https://ic-git.com/', own);
  assert.deepEqual(cspOf(out.responseHeaders), [OWN, P], 'the domain\'s own policy was dropped, or the pinned one not added');
  assert.deepEqual(reportOnly(out.responseHeaders), [REPORT]);
  assert.equal(w.applied.get('q5'), P);
  out = await ask('q6', 'https://ic-git.com/other', own);
  assert.deepEqual(cspOf(out.responseHeaders), [OWN, BLOCK], 'a page no record covers keeps the site\'s policy and runs no script');
  out = await ask('q7', A, own);
  assert.deepEqual(cspOf(out.responseHeaders), [P + '; ' + SANDBOX], 'on the host the response\'s policy is replaced');
  assert.deepEqual(reportOnly(out.responseHeaders), [REPORT]);
  // Open anyway: run as the canister serves it, sandboxed, whatever this
  // response says (a raw host's answer is not certified).
  store.allowed = { ['7:' + w.keyOf(Verifier.DEFAULTS.git, 'a')]: true };
  out = await ask('q4', A, [{ name: 'Content-Security-Policy', value: "script-src *" }, { name: 'Set-Cookie', value: 'x=1' }]);
  assert.deepEqual(cspOf(out.responseHeaders), [SANDBOX]);
  assert.ok(!out.responseHeaders.some(h => h.name.toLowerCase() === 'set-cookie'), 'the headers that act are still stripped');
});

await stepAsync('Firefox: at a site host the site\'s own policy stays, the pinned one beside it, with no sandbox', async () => {
  const store = {};
  const known = { 'api.storage.local.get': () => ({ siteHosts: { [SITE_HOST]: { repo: 'web', since: 1, cleared: true } } }) };
  const { w, log } = load('extension-firefox/background.js', ['FILTER', 'keyOf', 'applied'], store, known);
  const listener = log.find(([p, a]) => p === 'api.webRequest.onHeadersReceived.addListener' && a[1] === w.FILTER)[1][0];
  store.sites = { [w.keyOf(SITE_HOST, 'web')]: { host: SITE_HOST, repo: 'web', status: 'verified', checkedAt: Date.now(), policy: P, bundleHash: 'x' } };
  const at = 'https://' + SITE_HOST + '.icp0.io/';
  const served = [{ name: 'Content-Security-Policy', value: OWN }, { name: 'Content-Security-Policy-Report-Only', value: REPORT }, { name: 'Set-Cookie', value: 'x=1' }];
  const ask = (requestId, url) => listener({ tabId: 7, requestId, statusCode: 200, type: 'main_frame', url, responseHeaders: served });
  let out = await ask('s1', at);
  assert.deepEqual(cspOf(out.responseHeaders), [OWN, P]);
  assert.deepEqual(out.responseHeaders.filter(h => /report-only/i.test(h.name)).map(h => h.value), [REPORT], 'a report-only policy is left as it came');
  assert.ok(!out.responseHeaders.some(h => h.name.toLowerCase() === 'set-cookie'), 'the headers that act are still stripped');
  assert.equal(w.applied.get('s1'), P);
  out = await ask('s2', at + 'elsewhere');
  assert.deepEqual(cspOf(out.responseHeaders), [OWN, BLOCK], 'another page there runs no script');
});

// What an origin kept from before it was covered (audit of 2026-12-21):
// the checked page would read it as its own.
for (const [name, file, filter, want] of [
  ['Chrome', 'extension/background.js', { origins: ['https://ic-git.com'] }, ['cacheStorage', 'cookies', 'fileSystems', 'indexedDB', 'localStorage', 'serviceWorkers']],
  ['Firefox', 'extension-firefox/background.js', { hostnames: ['ic-git.com'] }, ['cookies', 'indexedDB', 'localStorage', 'serviceWorkers']],
]) {
  await stepAsync(name + ': a pinned domain\'s storage from before it was covered is removed once, and never again; its service workers at every start', async () => {
    const local = {};
    const extra = { 'api.storage.local.get': k => (k in local ? { [k]: structuredClone(local[k]) } : {}), 'api.storage.local.set': o => { Object.assign(local, structuredClone(o)); },
      'api.tabs.query': () => [] };
    const start = async () => {
      const { log } = load(file, [], {}, extra);
      const listeners = log.filter(([p]) => p === 'api.runtime.onInstalled.addListener' || p === 'api.runtime.onStartup.addListener').map(([, a]) => a[0]);
      log.length = 0;
      for (const l of new Set(listeners)) await l();
      return log.filter(([p]) => p === 'api.browsingData.remove').map(([, a]) => a);
    };
    const whole = r => r.filter(([, types]) => types.localStorage);
    let removed = await start();
    assert.equal(whole(removed).length, 1, 'the domain\'s storage was not removed at the first start');
    assert.deepEqual(whole(removed)[0][0], filter);
    assert.deepEqual(Object.keys(whole(removed)[0][1]).filter(k => whole(removed)[0][1][k]).sort(), want);
    assert.deepEqual(local.clearedDomains, ['ic-git.com']);
    // Every start after: the service workers again, the storage never.
    for (let i = 0; i < 2; i++) {
      removed = await start();
      assert.equal(whole(removed).length, 0, 'the domain\'s storage was removed again: what the checked page keeps is its user\'s');
      assert.ok(removed.some(([, types]) => types.serviceWorkers && !types.localStorage), 'its service workers are no longer removed at a start');
    }
  });
}

// A sandboxed page's requests have an opaque initiator, which a rule
// naming initiatorDomains does not match (Chromium matches an opaque
// initiator to a rule only when its domain list excludes and never
// includes). Chrome's verdict on such a call, from its static and session
// rules: the highest priority wins, allow over block at the same.
const judge = (rules, url, type, tabId) => {
  const hit = rules.filter(r => {
    const c = r.condition;
    if (c.initiatorDomains) return false; // opaque: no domain to match
    if (c.tabIds && !c.tabIds.includes(tabId)) return false;
    if (r.action.type !== 'allow' && r.action.type !== 'block') return false;
    return applies(r, url, type);
  }).sort((a, b) => b.priority - a.priority || (a.action.type === 'allow' ? -1 : 1));
  return hit.length ? hit[0].action.type : 'pass';
};

await stepAsync('Chrome: a site\'s tab judges its pages\' calls by the tab, not by an initiator a sandboxed page does not have', async () => {
  const store = {};
  const { w, log } = load('extension/background.js', ['tabRules', 'keyOf', 'moved', 'given'], store);
  const session = new Map();
  const apply = () => {
    for (const [p, a] of log.splice(0)) {
      if (p !== 'api.declarativeNetRequest.updateSessionRules') continue;
      for (const id of a[0].removeRuleIds || []) session.delete(id);
      for (const r of a[0].addRules || []) session.set(r.id, r);
    }
  };
  const verdict = (id, tab = 7, type = 'xmlhttprequest') => judge([...chromeRules, ...session.values()], 'https://icp-api.io/api/v2/canister/' + id + '/call', type, tab);
  const key = w.keyOf(Verifier.DEFAULTS.git, 'a');
  // Before any site: nothing is judged by initiator for an opaque page (the gap).
  assert.equal(verdict('aaaaa-aa'), 'pass', 'the static block was expected not to see an opaque initiator');
  await w.tabRules(7, key, ['ryjl3-tyaaa-aaaaa-aaaba-cai']); apply();
  assert.equal(verdict('ryjl3-tyaaa-aaaaa-aaaba-cai'), 'allow', 'a judged backend is refused');
  for (const type of ['xmlhttprequest', 'ping', 'other', 'websocket', 'main_frame', 'sub_frame']) assert.equal(verdict('aaaaa-aa', 7, type), 'block', 'an unjudged canister is called by ' + type);
  assert.equal(verdict('aaaaa-aa', 8), 'pass', 'another tab is judged by this one\'s site');
  // A site that may call nothing still has its calls blocked.
  await w.tabRules(7, key, []); apply();
  assert.equal(verdict('ryjl3-tyaaa-aaaaa-aaaba-cai'), 'block');
  // The tab leaving for another origin takes the tab's rules with it, so
  // the next site's calls there are its own business.
  w.given.set(7, { key, navStart: 1, written: true });
  await w.moved(7, { url: 'https://example.com/' }, { url: 'https://example.com/' });
  await new Promise(r => setTimeout(r, 0)); apply();
  assert.equal(verdict('aaaaa-aa'), 'pass', 'the tab\'s block outlived its site');
  // Cleared outright (a failed page, a closed tab): nothing left either.
  await w.tabRules(7, key, []); apply();
  await w.tabRules(7, null, []); apply();
  assert.equal([...session.values()].filter(r => (r.condition.tabIds || []).includes(7)).length, 0);
});

await stepAsync('Chrome: "open anyway" opens a sandboxed page\'s calls too', async () => {
  const { w, log } = load('extension/background.js', ['allow']);
  await w.allow(7, Verifier.DEFAULTS.git, 'a');
  const added = log.filter(([p]) => p === 'api.declarativeNetRequest.updateSessionRules').flatMap(([, a]) => a[0].addRules || []);
  const calls = added.find(r => r.action.type === 'allow');
  assert.ok(calls, 'no allow rule for the tab\'s calls');
  assert.ok(!calls.condition.initiatorDomains, 'the calls rule names an initiator a sandboxed page does not have');
  assert.equal(judge([...chromeRules, ...added, { id: 1e9, priority: 1, action: { type: 'block' }, condition: { regexFilter: '^https://icp-api\\.io/', tabIds: [7] } }], 'https://icp-api.io/api/v2/canister/aaaaa-aa/call', 'xmlhttprequest', 7), 'allow');
});

await stepAsync('Chrome: "open anyway" is for the page it was given on: the tab leaving it takes the exception away', async () => {
  // The calls rule names the tab alone (a sandboxed page names no
  // initiator), so it would follow the tab to the next site, on either
  // host or at a pinned domain, and pass that site's calls to canisters
  // nobody judged, unless the tab leaving takes it away.
  const domain = Object.keys(Verifier.DEFAULTS.domains)[0];
  for (const away of [B, 'https://' + Verifier.DEFAULTS.canister + '.raw.icp0.io/site/a/', A + 'sub.html', 'https://example.com/', ...(domain ? ['https://' + domain + '/'] : [])]) {
    const store = {};
    const { w, log } = load('extension/background.js', ['allow', 'moved'], store);
    const session = new Map();
    const apply = () => {
      for (const [p, a] of log.splice(0)) {
        if (p !== 'api.declarativeNetRequest.updateSessionRules') continue;
        for (const id of a[0].removeRuleIds || []) session.delete(id);
        for (const r of a[0].addRules || []) session.set(r.id, r);
      }
    };
    const tabBlock = { id: 1e9, priority: 1, action: { type: 'block' }, condition: { regexFilter: '^https://icp-api\\.io/', tabIds: [7] } };
    const verdict = () => judge([...chromeRules, ...session.values(), tabBlock], 'https://icp-api.io/api/v2/canister/aaaaa-aa/call', 'xmlhttprequest', 7);
    await w.allow(7, Verifier.DEFAULTS.git, 'a'); apply();
    assert.equal(verdict(), 'allow', 'open anyway did not open the page\'s calls');
    // Its own entrypoint, another query or fragment: still the page.
    for (const url of [A + '?x=1', A + '#/r', A + 'index.html']) {
      await w.moved(7, { url }, { url }); await new Promise(r => setTimeout(r, 0)); apply();
      assert.equal(verdict(), 'allow', 'a move within the page took the exception at ' + url);
    }
    await w.moved(7, { url: away }, { url: away }); await new Promise(r => setTimeout(r, 0)); apply();
    assert.equal(verdict(), 'block', 'the exception followed the tab to ' + away);
    assert.deepEqual(Object.keys(store.allowed || {}), [], 'the exception is still stored after the tab left for ' + away);
  }
});

await stepAsync('Firefox: a sandboxed page\'s calls are judged by its tab\'s page, not passed as no page\'s', async () => {
  // Firefox names a sandboxed document by its null principal, not its
  // address, as a request's document and origin.
  const NULL = 'moz-nullprincipal:{00000000-0000-0000-0000-000000000000}';
  const tabs = { 7: A, 8: 'https://example.com/' };
  const { w, log } = load('extension-firefox/background.js', ['API_FILTER'], {}, { 'api.tabs.get': id => ({ id, url: tabs[id] }) });
  const reg = log.find(([p, a]) => p === 'api.webRequest.onBeforeRequest.addListener' && a[1] === w.API_FILTER);
  assert.ok(reg, 'no API listener');
  const listener = reg[1][0];
  const call = (tabId, url, documentUrl = NULL) => listener({ tabId, url, documentUrl, originUrl: documentUrl, type: 'xmlhttprequest' });
  // From a site's page on a host: unjudged, cancelled -- another IC host,
  // or the API off a canister call.
  for (const url of ['https://icp0.io/api/v2/canister/aaaaa-aa/call', 'https://icp-api.io/api/v2/status']) {
    assert.deepEqual(await call(7, url), { cancel: true }, url + ' from a sandboxed /site/ page went through');
    assert.deepEqual(await call(7, url, A), { cancel: true }, url + ' from a page named by its address went through');
  }
  // A sandboxed document in a tab of another site's: not ours.
  assert.deepEqual(await call(8, 'https://icp0.io/api/v2/canister/aaaaa-aa/call'), {});
  // The extension's own reads (no tab): not ours either.
  assert.deepEqual(await call(-1, 'https://icp0.io/api/v2/canister/aaaaa-aa/call', ''), {});
});

if (failed) { console.log('\n' + failed + ' failed'); process.exit(1); }
console.log('\nall passed');
