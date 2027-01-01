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
  // Each worker loads site-hosts.js and then shared.js first (Chrome's
  // importScripts, the Firefox manifest's background scripts).
  const src = read(file.replace(/[^/]+$/, 'site-hosts.js')) + '\n' + read(file.replace(/[^/]+$/, 'shared.js')) + '\n' + read(file);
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

// A worker that knows SITE_HOST as the site host of `repo`, and, with
// `domain`, that the git canister names it for that repo: a pinned domain
// of the repo's is then checked at it.
const hosted = (file, names, repo, domain = false, store = {}) => {
  const local = { siteHosts: { [SITE_HOST]: { repo, since: 1, cleared: true } }, clearedDomains: Object.keys(Verifier.DEFAULTS.domains),
    ...(domain ? { repoHosts: { [repo]: { id: SITE_HOST, at: Date.now() } } } : {}) };
  return load(file, names, store, { 'api.storage.local.get': k => (k in local ? { [k]: structuredClone(local[k]) } : {}) });
};
const [PINNED_DOMAIN, PINNED_REPO] = Object.entries(Verifier.DEFAULTS.domains)[0];

await stepAsync('Chrome: a page other than the entrypoint is pinned by a rule of its own, at its address alone; a pinned domain\'s site at a site host is pinned at both', async () => {
  const csp = r => r.action.responseHeaders.find(h => h.header === 'Content-Security-Policy');
  const rules = async (log, fn) => {
    log.length = 0;
    await fn();
    const calls = log.filter(([p]) => p === 'api.declarativeNetRequest.updateSessionRules');
    assert.equal(calls.length, 1, 'one change of the session rules');
    return calls[0][1][0];
  };
  const HOSTED = 'https://' + SITE_HOST + '.icp0.io/';
  {
    const { w, log } = hosted('extension/background.js', ['pin', 'SiteHosts'], 'web');
    await w.SiteHosts.ready;
    const page = await rules(log, () => w.pin(104, SITE_HOST, 'web', P, 'earn/%5Bpool%5D/'));
    assert.equal(page.addRules.length, 1);
    assert.deepEqual([csp(page.addRules[0]).operation, csp(page.addRules[0]).value], ['append', P]);
    for (const url of [HOSTED + 'earn/%5Bpool%5D/', 'https://u@' + SITE_HOST + '.icp0.io/earn/%5Bpool%5D/?x#y']) assert.ok(applies(page.addRules[0], url, 'main_frame'), url);
    for (const url of [HOSTED, HOSTED + 'earn/', HOSTED + 'earn/%5Bpool%5D', HOSTED + 'earn/%5Bpool%5D/more', HOSTED + 'earn/%5bpool%5d/', HOSTED + 'x/earn/%5Bpool%5D/']) assert.ok(!applies(page.addRules[0], url, 'main_frame'), url + ' is pinned by another page\'s rule');
    assert.ok(!applies(page.addRules[0], HOSTED + 'earn/%5Bpool%5D/', 'sub_frame'));
  }
  {
    // The pinned domain's repo at a site host: the entrypoint and a page,
    // each at the host's origin and at the domain.
    const { w, log } = hosted('extension/background.js', ['pin', 'siteOf', 'SiteHosts'], PINNED_REPO, true);
    await w.SiteHosts.ready;
    assert.deepEqual(w.siteOf('https://' + PINNED_DOMAIN + '/earn/'), { host: SITE_HOST, repo: PINNED_REPO, domain: PINNED_DOMAIN, path: 'earn/', siteHost: true });
    for (const [path, urls, not] of [['', ['/', '/index.html?q'], ['/earn/']], ['earn/', ['/earn/', '/earn/?q#f'], ['/', '/earn', '/earn/x']]]) {
      const r = await rules(log, () => w.pin(105, SITE_HOST, PINNED_REPO, P, path));
      assert.equal(r.addRules.length, 2, 'a rule at the host and one at the domain');
      for (const origin of [HOSTED.slice(0, -1), 'https://' + PINNED_DOMAIN]) {
        for (const u of urls) { const hit = r.addRules.filter(x => applies(x, origin + u, 'main_frame')); assert.equal(hit.length, 1, origin + u); assert.deepEqual([csp(hit[0]).operation, csp(hit[0]).value], ['append', P]); }
        for (const u of not) assert.equal(r.addRules.filter(x => applies(x, origin + u, 'main_frame')).length, 0, origin + u);
      }
      assert.equal(r.addRules.filter(x => applies(x, 'https://' + git + '/site/' + PINNED_REPO + '/', 'main_frame')).length, 0, 'the git canister\'s host is pinned for a site checked at its site host');
    }
  }
  {
    // The pinned domain's repo on the git canister: a page other than the
    // entrypoint is pinned at the domain alone.
    const { w, log } = load('extension/background.js', ['pin', 'siteOf', 'SiteHosts']);
    await w.SiteHosts.ready;
    assert.deepEqual(w.siteOf('https://' + PINNED_DOMAIN + '/earn/'), { host: Verifier.DEFAULTS.git, repo: PINNED_REPO, domain: PINNED_DOMAIN, path: 'earn/' });
    const r = await rules(log, () => w.pin(106, Verifier.DEFAULTS.git, PINNED_REPO, P, 'earn/'));
    assert.equal(r.addRules.length, 1);
    assert.ok(applies(r.addRules[0], 'https://' + PINNED_DOMAIN + '/earn/', 'main_frame'));
    assert.equal(csp(r.addRules[0]).operation, 'append');
    for (const url of ['https://' + PINNED_DOMAIN + '/', 'https://' + git + '/site/' + PINNED_REPO + '/earn/', 'https://' + git + '/site/' + PINNED_REPO + '/']) assert.ok(!applies(r.addRules[0], url, 'main_frame'), url);
  }
});

await stepAsync('Chrome: when a pinned domain\'s repo is found at a site host, every page kept for the repo is forgotten with its rules: one kept from the host has none at the domain', async () => {
  const store = { sites: {} };
  const local = { clearedDomains: Object.keys(Verifier.DEFAULTS.domains) };
  const { w, log } = load('extension/background.js', ['resolveRepo', 'keyOf', 'SiteHosts', 'domainsOf'], store, {
    'api.storage.local.get': k => (k in local ? { [k]: structuredClone(local[k]) } : {}),
    'api.storage.local.set': o => { Object.assign(local, structuredClone(o)); },
    'api.declarativeNetRequest.getDynamicRules': () => [], 'api.scripting.getRegisteredContentScripts': () => [], 'api.tabs.query': () => [],
  });
  await w.SiteHosts.ready;
  const g = Verifier.DEFAULTS.git;
  store.sites[w.keyOf(g, PINNED_REPO)] = { host: g, repo: PINNED_REPO, path: '', ruleId: 100 };
  store.sites[w.keyOf(g, PINNED_REPO, 'earn/')] = { host: g, repo: PINNED_REPO, path: 'earn/', ruleId: 101 };
  store.sites[w.keyOf(g, 'other')] = { host: g, repo: 'other', path: '', ruleId: 102 };
  // Verified at the site host's own address before the domain was its: the
  // rule is for that address alone.
  store.sites[w.keyOf(SITE_HOST, PINNED_REPO)] = { host: SITE_HOST, repo: PINNED_REPO, path: '', ruleId: 103, status: 'verified' };
  assert.deepEqual(w.domainsOf(g, PINNED_REPO), [PINNED_DOMAIN]);
  Verifier.siteHostOf = async () => SITE_HOST;
  Verifier.readSiteHost = async () => ({ siteHost: true, repo: PINNED_REPO, commit: 'c'.repeat(40), controllers: [g], checks: [] });
  try {
    log.length = 0;
    await w.resolveRepo(PINNED_REPO, true);
    assert.equal(w.SiteHosts.hostFor(PINNED_REPO), SITE_HOST);
    assert.deepEqual(w.domainsOf(g, PINNED_REPO), []);
    assert.deepEqual(w.domainsOf(SITE_HOST, PINNED_REPO), [PINNED_DOMAIN]);
    const removed = log.filter(([p]) => p === 'api.declarativeNetRequest.updateSessionRules').flatMap(([, a]) => a[0].removeRuleIds || []);
    assert.deepEqual(removed.filter(id => id >= 1_000_000).sort(), [1_000_100, 1_000_101, 1_000_103]);
    assert.ok(removed.includes(103) && !removed.includes(102));
    assert.deepEqual(Object.keys(store.sites), [w.keyOf(g, 'other')], 'a page with no rule at the domain is kept, and shown there as verified');
    // The same answer again changes nothing.
    log.length = 0;
    await w.resolveRepo(PINNED_REPO, true);
    assert.equal(log.filter(([p]) => p === 'api.declarativeNetRequest.updateSessionRules').length, 0);
  } finally { delete Verifier.siteHostOf; delete Verifier.readSiteHost; }
});

await stepAsync('Chrome: a site keeps so many pages checked, the oldest going first with its rule; a rule id freed is used again', async () => {
  const store = {};
  const { w, log } = hosted('extension/background.js', ['record', 'keyOf', 'SiteHosts', 'PAGES'], 'web', false, store);
  await w.SiteHosts.ready;
  const r = { verified: true, policy: P, bytes: new TextEncoder().encode('<p>'), record: { commit: 'c'.repeat(40), bundleHash: 'b'.repeat(64) }, hash: 'a'.repeat(64), checks: [] };
  const root = await w.record(SITE_HOST, 'web', r);
  assert.deepEqual([root.path, root.ruleId, root.status], ['', 100, 'verified']);
  const ids = [];
  for (let i = 0; i < w.PAGES + 3; i++) ids.push((await w.record(SITE_HOST, 'web', r, 'p' + i + '/')).ruleId);
  const kept = Object.values(store.sites);
  assert.equal(kept.filter(s => s.path).length, w.PAGES, 'more pages are kept than the limit');
  assert.ok(kept.some(s => !s.path && s.ruleId === 100), 'the entrypoint went with its pages');
  assert.deepEqual(kept.filter(s => s.path).map(s => s.path).sort(), Array.from({ length: w.PAGES }, (_, i) => 'p' + (i + 3) + '/').sort(), 'the pages checked last are the ones kept');
  assert.equal(new Set(kept.map(s => s.ruleId)).size, kept.length, 'two pages share a rule id');
  assert.ok(Math.max(...ids) <= 100 + w.PAGES + 1, 'rule ids grow with every page checked: ' + Math.max(...ids));
  const removed = log.filter(([p]) => p === 'api.declarativeNetRequest.updateSessionRules').flatMap(([, a]) => (a[0].addRules || []).length ? [] : a[0].removeRuleIds);
  for (const id of ids.slice(0, 3)) assert.ok(removed.includes(id), 'the rule of a page dropped (' + id + ') stays');
  // A page checked again keeps its key and its rule.
  const again = await w.record(SITE_HOST, 'web', r, 'p5/');
  assert.equal(again.ruleId, store.sites[w.keyOf(SITE_HOST, 'web', 'p5/')].ruleId);
  assert.equal(Object.values(store.sites).filter(s => s.path).length, w.PAGES);
});

await stepAsync('Chrome: at an origin of a site\'s own, a page moving its own address keeps OK anywhere there', async () => {
  for (const [name, mk, base, key] of [
    ['a site host', () => hosted('extension/background.js', ['moved', 'given', 'keyOf', 'SiteHosts'], 'web'), 'https://' + SITE_HOST + '.icp0.io/', w => w.keyOf(SITE_HOST, 'web', 'earn/')],
    ['a pinned domain', () => load('extension/background.js', ['moved', 'given', 'keyOf', 'SiteHosts']), 'https://' + PINNED_DOMAIN + '/', w => w.keyOf(Verifier.DEFAULTS.git, PINNED_REPO)],
    ['a pinned domain at a site host', () => hosted('extension/background.js', ['moved', 'given', 'keyOf', 'SiteHosts'], PINNED_REPO, true), 'https://' + PINNED_DOMAIN + '/', w => w.keyOf(SITE_HOST, PINNED_REPO, 'a')],
  ]) {
    const { w, log } = mk();
    await w.SiteHosts.ready;
    w.given.set(7, { key: key(w), navStart: 1, written: true });
    log.length = 0;
    for (const url of [base, base + 'borrow', base + 'earn/%5Bpool%5D/?a=1#b', base + 'x/y/z.html', base + 'index.html']) await w.moved(7, { url }, { url });
    assert.ok(w.given.has(7), name + ': a move within the origin took the verdict back');
    assert.equal(lastBadge(log, 7), null, name + ': the badge changed');
    // Leaving the origin is a load, and the verdict goes.
    await w.moved(7, { url: 'https://example.com/' }, { url: 'https://example.com/' });
    assert.ok(!w.given.has(7), name + ': a load elsewhere kept the verdict');
  }
  // After a restart the tab's OK is known from storage, by its page's key.
  const store = {};
  let { w } = hosted('extension/background.js', ['moved', 'given', 'keyOf', 'shown', 'SiteHosts'], 'web', false, store);
  await w.SiteHosts.ready;
  await w.shown.set(7, w.keyOf(SITE_HOST, 'web', 'earn/'));
  const again = hosted('extension/background.js', ['moved', 'shown', 'SiteHosts'], 'web', false, store);
  await again.w.SiteHosts.ready;
  again.log.length = 0;
  await again.w.moved(7, { url: 'https://' + SITE_HOST + '.icp0.io/borrow' }, { url: 'https://' + SITE_HOST + '.icp0.io/borrow' });
  assert.equal(lastBadge(again.log, 7), null, 'after a restart, a move within the origin changed the badge');
  assert.ok(await again.w.shown.get(7), 'after a restart, a move within the origin took the verdict back');
});

await stepAsync('Firefox: at an origin of a site\'s own, a page moving its own address keeps OK anywhere there', async () => {
  for (const [name, mk, base] of [
    ['a site host', () => hosted('extension-firefox/background.js', ['moved', 'results', 'SiteHosts'], 'web'), 'https://' + SITE_HOST + '.icp0.io/'],
    ['a pinned domain', () => load('extension-firefox/background.js', ['moved', 'results', 'SiteHosts']), 'https://' + PINNED_DOMAIN + '/'],
    ['a pinned domain at a site host', () => hosted('extension-firefox/background.js', ['moved', 'results', 'SiteHosts'], PINNED_REPO, true), 'https://' + PINNED_DOMAIN + '/'],
  ]) {
    const { w, log } = mk();
    await w.SiteHosts.ready;
    w.results.set(7, { url: base + 'earn/', status: 'verified', site: { repo: 'web' } });
    log.length = 0;
    for (const url of [base, base + 'borrow', base + 'earn/%5Bpool%5D/?a=1#b', base + 'x/y/z.html']) await w.moved(7, { url });
    assert.ok(w.results.has(7), name + ': a move within the origin took the verdict back');
    assert.equal(lastBadge(log, 7), null, name + ': the badge changed');
    await w.moved(7, { url: 'https://example.com/' });
    assert.ok(!w.results.has(7), name + ': a load elsewhere kept the verdict');
  }
});

await stepAsync('Firefox: a page other than the entrypoint is held and checked by its own path, against its own bytes', async () => {
  const src = read('extension-firefox/background.js');
  assert.match(src, /const \{ host, repo, path \} = at;\n\s+if \(!own\(at\) && await allowed\(d\.tabId, keyOf\(host, repo\)\)\) \{ settle\(d, 'allowed', \{ repo \}\); return bytes; \}\n\s+const site = \(await load\(\)\)\[keyOf\(host, repo, path\)\];/, 'decide() does not read the page\'s own state');
  assert.match(src, /await sha256\(bytes\) === \(site\.hash \|\| site\.bundleHash\)/, 'decide() does not compare what arrived with the page\'s own hash');
  assert.match(src, /const mine = await check\(host, repo, bytes, path\)/, 'what arrived is not checked as the page at its path');
  assert.match(src, /site = await verifySite\(host, repo, path\)/, 'the headers listener does not check the page at its path');
  const { w } = hosted('extension-firefox/background.js', ['entryUrl', 'keyOf', 'SiteHosts'], 'web');
  await w.SiteHosts.ready;
  assert.equal(w.entryUrl(SITE_HOST, 'web', 'earn/'), 'https://' + SITE_HOST + '.icp0.io/earn/');
  assert.notEqual(w.keyOf(SITE_HOST, 'web', 'earn/'), w.keyOf(SITE_HOST, 'web'));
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

await stepAsync('both: a name under a zone is the site its host certifies it for, and no site until then', async () => {
  const ZONE = Verifier.DEFAULTS.zones[0], NAME = 'app.' + ZONE, AT = 'https://' + NAME + '/';
  for (const file of ['extension/background.js', 'extension-firefox/background.js']) {
    const chrome = file === 'extension/background.js';
    const { w, log } = hosted(file, ['siteOf', 'settled', 'SiteHosts', 'Verifier', ...(chrome ? ['pin', 'keyOf', 'record'] : ['held'])], 'web', false, {});
    await w.SiteHosts.ready;
    // Which URLs are at a name under the zone: https, the default port,
    // never the zone itself or a name that only ends as it does.
    assert.equal(w.SiteHosts.zoneName(AT + 'x?y'), NAME);
    assert.equal(w.SiteHosts.zoneName('https://a.b.' + ZONE + '/'), 'a.b.' + ZONE);
    for (const not of ['https://' + ZONE + '/', 'https://x' + ZONE + '/', 'http://' + NAME + '/', 'https://' + NAME + ':8443/', 'https://' + NAME + '.example/', 'not a url']) assert.equal(w.SiteHosts.zoneName(not), null, file + ': ' + not);
    if (!chrome) assert.ok(w.held(AT + 'anything'), 'Firefox holds every page under a zone, learned or not');
    assert.equal(w.siteOf(AT), null, file + ': a name not learned is a site\'s');

    let answer, asked = 0;
    w.Verifier.siteAtDomain = async () => { asked++; return answer; };
    const yes = (repo = 'web') => ({ ok: true, unread: false, repo, siteHost: SITE_HOST, checks: [] });
    const no = (unread, detail) => ({ ok: false, unread, repo: null, siteHost: null, checks: [{ id: 'Z1', ok: false, label: 'the git canister names the site', detail }] });

    // Learned: every page there is the host's site's, by its path.
    answer = yes();
    await w.settled(AT + 'earn/');
    assert.deepEqual(w.siteOf(AT + 'earn/'), { host: SITE_HOST, repo: 'web', domain: NAME, path: 'earn/', siteHost: true }, file);
    assert.deepEqual(w.siteOf(AT), { host: SITE_HOST, repo: 'web', domain: NAME, path: '', siteHost: true }, file);
    assert.equal(w.siteOf('https://other.' + ZONE + '/'), null, file + ': another name is the site\'s');
    await w.settled(AT);
    assert.equal(asked, 1, file + ': asked again within the hour\'s tenth');
    if (chrome) {
      // Pinned at the host's address and at the name.
      log.length = 0;
      await w.pin(106, SITE_HOST, 'web', P, 'earn/');
      const added = log.filter(([p]) => p === 'api.declarativeNetRequest.updateSessionRules')[0][1][0].addRules;
      assert.equal(added.length, 2);
      assert.equal(added.filter(r => applies(r, AT + 'earn/', 'main_frame')).length, 1, 'the page is pinned at the name');
      assert.equal(added.filter(r => applies(r, AT, 'main_frame') || applies(r, 'https://other.' + ZONE + '/earn/', 'main_frame')).length, 0, 'pinned at another address');
    }
    // The answer names a site the known host does not serve: not taken.
    answer = yes('other');
    assert.equal(await w.SiteHosts.name('b.' + ZONE), null, file);
    assert.equal(w.siteOf('https://b.' + ZONE + '/'), null, file);
    // The git canister could not be asked: what was known stays.
    answer = no(true, 'get_domain_site: the node is down');
    assert.deepEqual(await w.SiteHosts.name(NAME, true), { domain: NAME, repo: 'web', id: SITE_HOST }, file);
    // It names no site for it any more: the name is nobody's, and why is kept.
    answer = no(false, 'no site holds it');
    assert.equal(await w.SiteHosts.name(NAME, true), null, file);
    assert.equal(w.siteOf(AT + 'earn/'), null, file);
    assert.match(w.SiteHosts.whyNot(NAME), /no site holds it/, file);
    assert.deepEqual(w.SiteHosts.names(), [], file);
    // Asked again soon, not after ten minutes: it may be named since.
    const before = asked;
    await w.settled(AT);
    assert.equal(asked, before, file + ': asked again at once');
  }
});

await stepAsync('Chrome: a name that becomes a site\'s, or another\'s, has the pages kept for those sites forgotten and its origin cleared once', async () => {
  const ZONE = Verifier.DEFAULTS.zones[0], NAME = 'app.' + ZONE;
  const store = {};
  const { w, log } = hosted('extension/background.js', ['nameAt', 'keyOf', 'SiteHosts', 'Verifier'], 'web', false, store);
  await w.SiteHosts.ready;
  // The site was visited at its host's own address before the name was its.
  store.sites = { [w.keyOf(SITE_HOST, 'web')]: { host: SITE_HOST, repo: 'web', path: '', ruleId: 100, status: 'verified' }, [w.keyOf(SITE_HOST, 'web', 'earn/')]: { host: SITE_HOST, repo: 'web', path: 'earn/', ruleId: 101, status: 'verified' },
    [w.keyOf(git, 'kept')]: { host: git, repo: 'kept', path: '', ruleId: 102, status: 'verified' } };
  w.Verifier.siteAtDomain = async () => ({ ok: true, unread: false, repo: 'web', siteHost: SITE_HOST, checks: [] });
  log.length = 0;
  await w.nameAt(NAME);
  assert.deepEqual(Object.keys(store.sites), [w.keyOf(git, 'kept')], 'the pages kept for the site stay, with no rule at the name');
  const removed = log.filter(([p]) => p === 'api.declarativeNetRequest.updateSessionRules').flatMap(([, a]) => a[0].removeRuleIds || []);
  for (const id of [100, 101]) assert.ok(removed.includes(id), 'rule ' + id + ' stays');
  assert.ok(!removed.includes(102), 'another site\'s rule went');
  const cleared = log.filter(([p]) => p === 'api.browsingData.remove').map(([, a]) => JSON.stringify(a[0]));
  assert.ok(cleared.some(c => c.includes('https://' + NAME)), 'the name\'s origin was not cleared: ' + cleared);
  // Asked again with the same answer: nothing is forgotten.
  store.sites[w.keyOf(SITE_HOST, 'web')] = { host: SITE_HOST, repo: 'web', path: '', ruleId: 100, status: 'verified' };
  await w.nameAt(NAME, true);
  assert.ok(store.sites[w.keyOf(SITE_HOST, 'web')], 'a name that is whose it was forgets its site\'s pages');
});

// --- one copy (shared.js) ---
// What the two workers do alike was written out in each until 2026-12, and
// had drifted in two places; the next three steps hold each to the
// behaviour chosen, and the fourth holds the one copy.

await stepAsync('Firefox: a name that becomes a site\'s, or another\'s, has the pages kept for those sites forgotten, as in Chrome, and its origin cleared once', async () => {
  const ZONE = Verifier.DEFAULTS.zones[0], NAME = 'app.' + ZONE;
  const store = {};
  const { w, log } = hosted('extension-firefox/background.js', ['nameAt', 'keyOf', 'SiteHosts', 'Verifier'], 'web', false, store);
  await w.SiteHosts.ready;
  store.sites = { [w.keyOf(SITE_HOST, 'web')]: { host: SITE_HOST, repo: 'web', path: '', status: 'verified' }, [w.keyOf(SITE_HOST, 'web', 'earn/')]: { host: SITE_HOST, repo: 'web', path: 'earn/', status: 'verified' },
    [w.keyOf(git, 'kept')]: { host: git, repo: 'kept', path: '', status: 'verified' } };
  w.Verifier.siteAtDomain = async () => ({ ok: true, unread: false, repo: 'web', siteHost: SITE_HOST, checks: [] });
  log.length = 0;
  await w.nameAt(NAME);
  assert.deepEqual(Object.keys(store.sites), [w.keyOf(git, 'kept')], 'the pages kept for the site stay');
  const cleared = log.filter(([p]) => p === 'api.browsingData.remove').map(([, a]) => JSON.stringify(a[0]));
  assert.ok(cleared.some(c => c.includes(NAME)), 'the name\'s origin was not cleared: ' + cleared);
  // Asked again with the same answer: nothing is forgotten.
  store.sites[w.keyOf(SITE_HOST, 'web')] = { host: SITE_HOST, repo: 'web', path: '', status: 'verified' };
  await w.nameAt(NAME, true);
  assert.ok(store.sites[w.keyOf(SITE_HOST, 'web')], 'a name that is whose it was forgets its site\'s pages');
  // It is no site's any more: what was kept for the site it was goes.
  w.Verifier.siteAtDomain = async () => ({ ok: false, unread: false, repo: null, siteHost: null, checks: [{ id: 'Z1', ok: false, label: 'the git canister names the site', detail: 'no site holds it' }] });
  await w.nameAt(NAME, true);
  assert.deepEqual(Object.keys(store.sites), [w.keyOf(git, 'kept')]);
});

await stepAsync('Firefox: when a pinned domain\'s repo is found at a site host, every page kept for the repo is forgotten, as in Chrome', async () => {
  const store = { sites: {} };
  const local = { clearedDomains: Object.keys(Verifier.DEFAULTS.domains) };
  const { w } = load('extension-firefox/background.js', ['resolveRepo', 'settled', 'keyOf', 'siteOf', 'SiteHosts'], store, {
    'api.storage.local.get': k => (k in local ? { [k]: structuredClone(local[k]) } : {}),
    'api.storage.local.set': o => { Object.assign(local, structuredClone(o)); },
    'api.declarativeNetRequest.getDynamicRules': () => [], 'api.scripting.getRegisteredContentScripts': () => [], 'api.tabs.query': () => [],
  });
  await w.SiteHosts.ready;
  const g = Verifier.DEFAULTS.git;
  store.sites[w.keyOf(g, PINNED_REPO)] = { host: g, repo: PINNED_REPO, path: '' };
  store.sites[w.keyOf(g, PINNED_REPO, 'earn/')] = { host: g, repo: PINNED_REPO, path: 'earn/' };
  store.sites[w.keyOf(g, 'other')] = { host: g, repo: 'other', path: '' };
  Verifier.siteHostOf = async () => SITE_HOST;
  Verifier.readSiteHost = async () => ({ siteHost: true, repo: PINNED_REPO, commit: 'c'.repeat(40), controllers: [g], checks: [] });
  try {
    await w.resolveRepo(PINNED_REPO, true);
    assert.equal(w.SiteHosts.hostFor(PINNED_REPO), SITE_HOST);
    assert.deepEqual(Object.keys(store.sites), [w.keyOf(g, 'other')]);
    assert.equal(w.siteOf('https://' + PINNED_DOMAIN + '/').host, SITE_HOST, 'the domain is not read at its site host');
    // The same answer again forgets nothing; nor does a URL being settled.
    store.sites[w.keyOf(SITE_HOST, PINNED_REPO)] = { host: SITE_HOST, repo: PINNED_REPO, path: '' };
    await w.resolveRepo(PINNED_REPO, true);
    await w.settled('https://' + PINNED_DOMAIN + '/x');
    assert.ok(store.sites[w.keyOf(SITE_HOST, PINNED_REPO)]);
  } finally { delete Verifier.siteHostOf; delete Verifier.readSiteHost; }
});

step('both: what a tab is told of a site passes on why a name is no site\'s, as Firefox\'s copy did, and nothing else of the site', () => {
  for (const file of ['extension/background.js', 'extension-firefox/background.js']) {
    const { w } = load(file, ['summary']);
    const site = { repo: 'r', commit: 'c'.repeat(40), checks: [{ id: 'R', ok: true }], via: 'two RPCs', policyError: null, backends: [], warning: '', text: 'the page', policy: 'p', hash: 'h', ruleId: 100 };
    assert.deepEqual(w.summary(site, false), { repo: 'r', commit: 'c'.repeat(40), checks: site.checks, via: 'two RPCs', policyError: null, backends: [], warning: '', openAnyway: true }, file);
    assert.equal(w.summary(site, true).openAnyway, false, file + ': "open anyway" at an origin of the site\'s own');
    assert.equal(w.summary({ ...site, openAnyway: false }, false).openAnyway, false, file);
    assert.equal(w.summary({ why: 'the git canister names the site: no site holds it' }, true).why, 'the git canister names the site: no site holds it', file);
    assert.ok(!('why' in w.summary({ ...site, why: { toString: () => 'x' } }, false)), file + ': a why that is no text');
  }
});

step('both: each worker takes what the two share from shared.js, and keeps no copy of its own', () => {
  const Shared = ['HOSTS', 'isSiteHost', 'own', 'originOf', 'PINNED_DOMAINS', 'DOMAINS', 'hostOfDomain', 'RPCS', 'REFRESH_MINUTES', 'SITE_SANDBOX', 'sandboxed', 'twoRpcs',
    'exclusive', 'load', 'save', 'PAGES', 'siteUrl', 'keyOf', 'siteOf', 'allowedKey', 'allowed', 'summary', 'shown', 'looks', 'answeredByWorker', 'checked',
    'LIVE_MINUTES', 'visited', 'inUse', 'nameAt', 'resolveRepo', 'settled', 'clearOnce', 'clearAll', 'refresh', 'setup'];
  assert.equal(read('extension-firefox/shared.js'), read('extension/shared.js'), 'the two copies differ: node tools/sync-core.mjs');
  const exported = /\n  return \{([^}]*)\};\n\}\)\(\);\n$/.exec(read('extension/shared.js'));
  assert.ok(exported, 'shared.js: what it gives was not found');
  assert.deepEqual(exported[1].split(',').map(x => x.trim()).filter(Boolean).sort(), [...Shared].sort());
  for (const file of ['extension/background.js', 'extension-firefox/background.js']) {
    const src = read(file);
    for (const name of [...Shared, 'entryUrl', 'stateQueue']) {
      assert.doesNotMatch(src, new RegExp('^(?:const|let|var|(?:async )?function) ' + name + '\\b', 'm'), file + ' defines ' + name + ' itself');
    }
    // Its own of what the shared upkeep needs, given once, as it starts.
    assert.match(src, /\nShared\.setup\(\{ clearOrigin, clearWorkers, forgetSites, verifySite \}\);\n$/, file);
    // The listeners and the alarm the two share are set in shared.js alone.
    assert.doesNotMatch(src, /runtime\.onInstalled|runtime\.onStartup|alarms\./, file + ' sets a listener shared.js sets');
    // And every check of a site goes through the one reading of the
    // registry and the one judging of the backends.
    assert.doesNotMatch(src, /Verifier\.verify\(/, file + ' calls the core\'s verify itself');
  }
  for (const file of ['extension/background.js', 'extension-firefox/background.js']) {
    const { log } = load(file, []);
    const set = p => log.filter(([q]) => q === p).length;
    assert.equal(set('api.runtime.onInstalled.addListener'), 2, file);
    assert.equal(set('api.runtime.onStartup.addListener'), 2, file);
    assert.equal(set('api.alarms.onAlarm.addListener'), 1, file);
    assert.equal(set('api.alarms.get'), 1, file);
  }
});

await stepAsync('both: at install the tabs whose page was at a domain when the worker started load again, once its workers are removed; a tab on its way there, or come there since, is left alone', async () => {
  for (const file of ['extension/background.js', 'extension-firefox/background.js']) {
    const local = {};
    const home = 'https://' + PINNED_DOMAIN + '/';
    // As Chrome answers the query: a tab navigating to the domain matches
    // by the address it is loading (pendingUrl), with no `url` when the
    // page it holds is one the worker may not read (about:blank).
    const first = [{ id: 1, url: home + 'earn/', status: 'complete' }, { id: 2, pendingUrl: home, status: 'loading' },
      { id: 3, url: 'about:blank', pendingUrl: home, status: 'loading' }, { id: 4, url: home, pendingUrl: 'https://example.com/', status: 'loading' },
      { id: 5, url: home, status: 'complete' }];
    // After the removals: 2 has arrived, under the package; 5 has left; 6 is new.
    const then = [first[0], { id: 2, url: home, status: 'complete' }, first[2], first[3], { id: 6, url: home, status: 'loading' }];
    let asked = 0;
    const { w, log } = load(file, ['SiteHosts'], {}, {
      'api.storage.local.get': k => (k in local ? { [k]: structuredClone(local[k]) } : {}),
      'api.storage.local.set': o => { Object.assign(local, structuredClone(o)); },
      'api.declarativeNetRequest.getDynamicRules': () => [], 'api.scripting.getRegisteredContentScripts': () => [],
      'api.tabs.query': q => (q.url === home + '*' ? (asked++ ? then : first) : []),
    });
    await w.SiteHosts.ready;
    const installed = log.find(([p]) => p === 'api.runtime.onInstalled.addListener')[1][0];
    log.length = 0;
    await installed();
    const at = p => log.findIndex(([q]) => q === p), last = p => log.map(([q]) => q).lastIndexOf(p);
    assert.equal(asked, 2, file + ': the tabs at the domain were asked for ' + asked + ' times');
    assert.ok(at('api.tabs.query') < at('api.browsingData.remove'), file + ': the tabs were first asked for after a removal');
    assert.ok(last('api.browsingData.remove') < at('api.tabs.reload'), file + ': a tab was reloaded before the removals were done');
    assert.deepEqual(log.filter(([p]) => p === 'api.tabs.reload').map(([, a]) => a[0]).sort(), [1, 4], file);
  }
});

// The refresh (the review of 2026-12-30): until then it checked every site
// kept, in full, every ten minutes for as long as the browser ran, asked
// about every pinned domain and every learned name, and read every known
// site host. Now only what is in use.
await stepAsync('both: the refresh checks the entrypoint of each site in use -- a tab at it, or a page of it loaded in the last half hour -- and drops what is kept of every other', async () => {
  for (const file of ['extension/background.js', 'extension-firefox/background.js']) {
    const g = Verifier.DEFAULTS.git, u = Verifier.DEFAULTS.canister;
    const NOW = Date.now(), MIN = 60_000;
    const site = (host, repo, path, ruleId) => ({ host, repo, path, ruleId, status: 'verified', checkedAt: NOW - 9 * MIN });
    const store = {
      sites: {
        // a: a page of it loaded five minutes ago, no tab at it now.
        [g + '/a']: site(g, 'a', '', 100), [g + '/a\nx/']: site(g, 'a', 'x/', 101),
        // b: loaded two hours ago, and no tab.
        [g + '/b']: site(g, 'b', '', 102), [g + '/b\ny/']: site(g, 'b', 'y/', 103),
        // c: never marked (a worker of a package before this one), a tab at it.
        [g + '/c']: site(g, 'c', '', 104),
        // d on the other host: no tab, no visit; d on this one, a visit.
        [u + '/d']: site(u, 'd', '', 105), [g + '/d']: site(g, 'd', '', 106),
        // e: its tabs cannot be asked about.
        [g + '/e']: site(g, 'e', '', 107),
      },
      visits: { [g + '/a']: NOW - 5 * MIN, [g + '/b']: NOW - 120 * MIN, [g + '/d']: NOW - 29 * MIN, [g + '/gone']: NOW - 300 * MIN },
    };
    const open = ['https://' + g + '.raw.icp0.io/site/c/?q#f'];
    const queried = [];
    const { w, log } = load(file, ['Shared'], store, { 'api.storage.local.get': () => ({}), 'api.declarativeNetRequest.getDynamicRules': () => [], 'api.scripting.getRegisteredContentScripts': () => [],
      'api.tabs.query': q => {
        queried.push(q.url);
        if (q.url.includes('/site/e/')) throw new Error('the tabs cannot be asked about');
        return open.filter(t => t.startsWith(q.url.replace(/\*$/, ''))).map((url, i) => ({ id: i + 1, url }));
      } });
    assert.equal(w.Shared.LIVE_MINUTES, 30, file);
    const alarm = log.find(([p]) => p === 'api.alarms.onAlarm.addListener')[1][0];
    const asked = [], verified = [], states = [];
    const was = { siteHostOf: Verifier.siteHostOf, verify: Verifier.verify, readSiteHost: Verifier.readSiteHost, readCanisterState: Verifier.readCanisterState };
    Verifier.siteHostOf = async repo => { asked.push(repo); return null; };
    Verifier.verify = async o => { verified.push(o.host + '/' + o.repo + ':' + (o.path || '')); return { verified: false, checks: [], host: o.host }; };
    Verifier.readSiteHost = async id => { throw new Error('the refresh read the whole of site host ' + id); };
    Verifier.readCanisterState = async id => { states.push(id); return { certified: false, checks: [] }; };
    try {
      assert.equal(await alarm({ name: 'another' }), undefined);
      assert.deepEqual([asked, verified], [[], []], file + ': another alarm refreshed');
      log.length = 0;
      await alarm({ name: 'refresh' });
      assert.deepEqual(verified.sort(), [g + '/a:', g + '/c:', g + '/d:', g + '/e:'], file + ': the entrypoint of each site in use once, no other page, no other site');
      assert.deepEqual(Object.keys(store.sites).sort(), [g + '/a', g + '/a\nx/', g + '/c', g + '/d', g + '/e'].sort(), file + ': what is kept of a site not in use was not dropped, or a site in use lost a page');
      // No pinned domain's site is in use: none is asked about.
      assert.deepEqual(asked, [], file + ': a pinned domain nobody is at was asked about');
      assert.deepEqual(states, [], file + ': a site host was read, with none known');
      assert.deepEqual(Object.keys(store.visits).sort(), [g + '/a', g + '/d'].sort(), file + ': the visits kept are those of the last half hour');
      assert.ok(queried.includes('https://' + g + '.raw.icp0.io/site/b/*') && !queried.includes('https://' + g + '.raw.icp0.io/site/a/*'), file + ': tabs are asked about for a site with no late visit, and only for one');
      if (file === 'extension/background.js') {
        // Chrome: the pinned policies of the pages dropped go with them.
        const removed = log.filter(([p]) => p === 'api.declarativeNetRequest.updateSessionRules').flatMap(([, a]) => a[0].removeRuleIds || []);
        for (const id of [102, 103, 105]) assert.ok(removed.includes(id), 'the rule ' + id + ' of a page dropped stays');
        assert.ok(!removed.includes(101), 'the rule of a page kept and not checked again was removed');
      }
    } finally { Object.assign(Verifier, was); }
  }
});

await stepAsync('both: the refresh asks again where a pinned domain is served only while its site is in use, and a tab at the domain is a tab at the site', async () => {
  for (const file of ['extension/background.js', 'extension-firefox/background.js']) {
    const g = Verifier.DEFAULTS.git;
    const store = { sites: { [g + '/' + PINNED_REPO]: { host: g, repo: PINNED_REPO, path: '', ruleId: 100, status: 'verified' }, [g + '/b']: { host: g, repo: 'b', path: '', ruleId: 101, status: 'verified' } } };
    const { log } = load(file, [], store, { 'api.storage.local.get': () => ({}), 'api.declarativeNetRequest.getDynamicRules': () => [], 'api.scripting.getRegisteredContentScripts': () => [],
      'api.tabs.query': q => (q.url === 'https://' + PINNED_DOMAIN + '/*' ? [{ id: 3, url: 'https://' + PINNED_DOMAIN + '/#/r' }] : []) });
    const alarm = log.find(([p]) => p === 'api.alarms.onAlarm.addListener')[1][0];
    const asked = [], verified = [];
    const was = { siteHostOf: Verifier.siteHostOf, verify: Verifier.verify };
    Verifier.siteHostOf = async repo => { asked.push(repo); return null; };
    Verifier.verify = async o => { verified.push(o.repo + ':' + (o.path || '')); return { verified: false, checks: [], host: o.host }; };
    try {
      await alarm({ name: 'refresh' });
      assert.deepEqual(asked, [PINNED_REPO], file);
      assert.deepEqual(verified, [PINNED_REPO + ':'], file);
      assert.deepEqual(Object.keys(store.sites), [g + '/' + PINNED_REPO], file);
    } finally { Object.assign(Verifier, was); }
  }
});

await stepAsync('both: a page of a site loading marks the site in use, and a site marked while the refresh runs is not dropped by it', async () => {
  const g = Verifier.DEFAULTS.git;
  {
    const store = {};
    const { w } = load('extension/background.js', ['visit', 'Shared'], store, { 'api.storage.local.get': () => ({}), 'api.declarativeNetRequest.getDynamicRules': () => [], 'api.scripting.getRegisteredContentScripts': () => [] });
    await w.Shared.exclusive(() => {});
    const before = Date.now();
    // Not HTML: stopped at once, and still a visit to the site.
    await w.visit(7, A, 1, 'application/json', false);
    await w.Shared.exclusive(() => {});
    assert.ok(store.visits && store.visits[g + '/a'] >= before, 'Chrome: a visit did not mark its site: ' + JSON.stringify(store.visits));
    // An address no record covers marks nothing.
    await w.visit(7, 'https://' + git + '/site/a/other.html', 1, 'text/html', false);
    await w.Shared.exclusive(() => {});
    assert.deepEqual(Object.keys(store.visits), [g + '/a']);
  }
  {
    assert.match(read('extension-firefox/background.js'), /const \{ host, repo, path \} = at;\n    \/\/ A page of the site is loading: the site is in use \(Shared\.inUse\)\.\n    visited\(host, repo\);/, 'Firefox: the page listener does not mark the site it sets the policy of');
  }
  for (const file of ['extension/background.js', 'extension-firefox/background.js']) {
    // b is not in use when the refresh tells the sites apart; a page of it
    // loads while the refresh is still asking about the tabs of the next.
    const store = { sites: { [g + '/b']: { host: g, repo: 'b', path: '', ruleId: 100, status: 'verified' }, [g + '/c']: { host: g, repo: 'c', path: '', ruleId: 101, status: 'verified' } } };
    let shared;
    const { w, log } = load(file, ['Shared'], store, { 'api.storage.local.get': () => ({}), 'api.declarativeNetRequest.getDynamicRules': () => [], 'api.scripting.getRegisteredContentScripts': () => [],
      'api.tabs.query': async q => { if (q.url.includes('/site/c/')) { await new Promise(r => setTimeout(r, 5)); await shared.visited(g, 'b'); } return []; } });
    shared = w.Shared;
    const alarm = log.find(([p]) => p === 'api.alarms.onAlarm.addListener')[1][0];
    const was = { siteHostOf: Verifier.siteHostOf, verify: Verifier.verify };
    Verifier.siteHostOf = async () => null;
    Verifier.verify = async o => ({ verified: false, checks: [], host: o.host });
    try {
      await alarm({ name: 'refresh' });
      assert.deepEqual(Object.keys(store.sites), [g + '/b'], file + ': the site a page of which loaded meanwhile was dropped, or the idle one kept');
    } finally { Object.assign(Verifier, was); }
  }
});

if (failed) { console.log('\n' + failed + ' failed'); process.exit(1); }
console.log('\nall passed');
