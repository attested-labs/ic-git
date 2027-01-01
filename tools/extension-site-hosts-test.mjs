#!/usr/bin/env node
// Holds both extension packages to what they promise about site hosts
// (extension/site-hosts.js; docs/EXTENSION.md, "Site hosts"), offline:
//   - which URLs are a site host's, and which its site's entrypoint;
//   - Chrome's rule 18: a page or frame at an icp0.io host that says it is
//     an ic-git site runs no script and keeps no header that acts, but at
//     the two hosts, whose own rules cover them; nothing else is touched;
//   - the dynamic rules a known site host gets: http asked for over https,
//     its frames and objects stopped, every other spelling of it stopped
//     (another gateway domain, the raw host, a prefix, a trailing dot, a
//     port), and with Chrome's `headers` the policy, type and stripped
//     headers of a pinned domain, and its calls to the IC's API blocked
//     but what a tab's rules open; never the host itself, nor another;
//   - learning a canister: read with the worker's registry options (the
//     module record is read as every record is); a site host is known
//     from then on, stored, its rules and content scripts made, and what
//     its origin kept from before removed, once: its open tabs loaded
//     again, then its service workers, cookies and storage, never again
//     after, across a worker's restart too; a host a package before this
//     one learned is cleared once as well, and a removal that failed is
//     tried again; one that is not one is not read again for an hour, and
//     one that could not be read is, as is one the git canister controls
//     that runs another module than the recorded one; and reading the
//     known ones again forgets one the git canister no longer controls
//     alone, and keeps covered one whose module is not the recorded one,
//     at the cost of one certified read a host, each host once a day and
//     no more than eight a run, the ones asked longest ago first;
//   - each worker's own reading of a URL: Chrome's siteOf and Firefox's
//     siteOf, held, claims and domainAt;
//   - the manifests: the permissions, and the shared file loaded first.
// The rules are read as in tools/extension-domains-test.mjs: a regexFilter
// as a regular expression, case-insensitively unless the rule says
// otherwise, against the URL as the browser presents it.
//
//   node tools/extension-site-hosts-test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = p => readFileSync(new URL('../' + p, import.meta.url), 'utf8');
const Verifier = new Function(read('core/verifier.js') + '\nreturn Verifier;')();
const PINNED = [Verifier.DEFAULTS.canister, Verifier.DEFAULTS.git];
const RAW = PINNED.map(h => h + '.raw.icp0.io');
const BLOCK = "script-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'";
const STRIP = ['Refresh', 'Link', 'Speculation-Rules', 'Set-Cookie', 'Clear-Site-Data', 'NEL', 'Report-To', 'Reporting-Endpoints', 'Content-Disposition'];
const TYPES = ['main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'];
// Two canister ids that are no pinned host.
const ID = 'ryjl3-tyaaa-aaaaa-aaaba-cai';
const OTHER = 'rrkah-fqaaa-aaaaa-aaaaq-cai';
let failed = 0;
const step = async (name, fn) => {
  try { await fn(); console.log('PASS  ' + name); } catch (e) { failed++; console.log('FAIL  ' + name + '\n      ' + e.message.split('\n')[0]); }
};

// Whether a rule applies to a request: its URL, type, the page it comes
// from and the response's headers, as declarativeNetRequest reads them.
const under = (h, list) => (list || []).some(x => h === x || h.endsWith('.' + x));
function applies(rule, url, type, { initiator = null, headers = [] } = {}) {
  const c = rule.condition;
  url = new URL(url).href;
  const types = c.resourceTypes || TYPES.filter(t => t !== 'main_frame' && !(c.excludedResourceTypes || []).includes(t));
  if (!types.includes(type)) return false;
  const host = new URL(url).hostname.replace(/\.$/, '');
  if (c.requestDomains && !under(host, c.requestDomains)) return false;
  if (c.excludedRequestDomains && under(host, c.excludedRequestDomains)) return false;
  if (c.initiatorDomains && !(initiator && under(initiator, c.initiatorDomains))) return false;
  if (c.responseHeaders && !c.responseHeaders.every(h => headers.some(x => x.toLowerCase() === h.header.toLowerCase()))) return false;
  if (c.regexFilter) return new RegExp(c.regexFilter, c.isUrlFilterCaseSensitive ? '' : 'i').test(url);
  if (c.urlFilter) return c.urlFilter.startsWith('|') ? url.toLowerCase().startsWith(c.urlFilter.slice(1).toLowerCase()) : url.includes(c.urlFilter);
  return true;
}
const setsBlock = r => r.action.type === 'modifyHeaders' && r.action.responseHeaders.some(h => /^content-security-policy$/i.test(h.header) && h.operation === 'set' && h.value === BLOCK);
const removed = r => r.action.responseHeaders.filter(h => h.operation === 'remove').map(h => h.header).sort();
const sets = (r, header) => (r.action.responseHeaders || []).find(h => h.header.toLowerCase() === header.toLowerCase() && h.operation === 'set');

// A browser API for site-hosts.js: storage.local in `store`, the calls
// that make rules and scripts recorded.
function browserApi(store = {}) {
  const calls = [], reloaded = [];
  let dynamic = [], scripts = [];
  return {
    calls, reloaded,
    // The tabs open, by id: { 7: 'https://...' }.
    open: {},
    get dynamic() { return dynamic; },
    get scripts() { return scripts; },
    tabs: {
      async query({ url }) {
        const prefix = url.replace(/\*$/, '');
        return Object.entries(this.open || {}).filter(([, u]) => u.startsWith(prefix)).map(([id]) => ({ id: Number(id) }));
      },
      async reload(id) { calls.push('reload'); reloaded.push(id); },
    },
    storage: { local: {
      get: async k => (k in store ? { [k]: structuredClone(store[k]) } : {}),
      set: async o => { Object.assign(store, structuredClone(o)); },
    } },
    declarativeNetRequest: {
      getDynamicRules: async () => dynamic,
      updateDynamicRules: async ({ removeRuleIds, addRules }) => { calls.push('rules'); dynamic = [...dynamic.filter(r => !removeRuleIds.includes(r.id)), ...addRules]; },
    },
    scripting: {
      getRegisteredContentScripts: async ({ ids }) => scripts.filter(s => ids.includes(s.id)),
      unregisterContentScripts: async ({ ids }) => { scripts = scripts.filter(s => !ids.includes(s.id)); },
      registerContentScripts: async list => { calls.push('scripts'); scripts = [...scripts, ...list]; },
    },
  };
}
// site-hosts.js, fresh, over `api`, with readSiteHost answering `answer(id)`.
// `state(id)`: what readCanisterState answers (reread); `states` and
// `stateGiven` record those reads as `reads` and `given` do learn's.
function siteHosts(api, answer = () => { throw new Error('no read'); }, state = () => { throw new Error('no state read'); }) {
  const reads = [], given = [], states = [], stateGiven = [];
  const V = { ...Verifier, readSiteHost: async (id, options) => { reads.push(id); given.push(options); return answer(id); },
    readCanisterState: async (id, options) => { states.push(id); stateGiven.push(options); return state(id); } };
  api.tabs.open = api.open;
  const S = new Function('Verifier', 'chrome', 'browser', read('extension/site-hosts.js') + '\nreturn SiteHosts;')(V, api, undefined);
  return { S, reads, given, states, stateGiven };
}
const hostAnswer = repo => () => ({ siteHost: true, repo, commit: 'c'.repeat(40), controllers: [Verifier.DEFAULTS.git], checks: [] });

await step('a site host\'s URL is https://<id>.icp0.io, at the default port, and never one of the two hosts', async () => {
  const { S } = siteHosts(browserApi());
  for (const url of ['https://' + ID + '.icp0.io/', 'https://' + ID + '.icp0.io/x/y?z#f', 'https://u@' + ID + '.icp0.io/', 'https://' + ID.toUpperCase() + '.ICP0.IO/', 'https://' + ID + '.icp0.io:443/']) assert.equal(S.idOf(url), ID, url);
  for (const url of ['http://' + ID + '.icp0.io/', 'https://' + ID + '.raw.icp0.io/', 'https://' + ID + '.ic0.app/', 'https://' + ID + '.icp0.io:8443/', 'https://x.' + ID + '.icp0.io/',
    'https://x--' + ID + '.icp0.io/', 'https://icp0.io/', 'https://example.icp0.io/', 'https://' + ID + '.icp0.io.evil.com/', 'not a url', ...PINNED.map(h => 'https://' + h + '.icp0.io/')]) assert.equal(S.idOf(url), null, url);
});

await step('a known site host\'s root is its site\'s entrypoint, with any query; every other address there is a page of the site by its path; nothing at a host not known', async () => {
  const { S } = siteHosts(browserApi({ siteHosts: { [ID]: { repo: 'web', since: 1 } } }));
  await S.ready;
  assert.equal(S.loaded(), true);
  for (const url of ['https://' + ID + '.icp0.io/', 'https://' + ID + '.icp0.io/index.html', 'https://' + ID + '.icp0.io/?q=1#/r', 'https://u@' + ID + '.icp0.io/']) {
    assert.deepEqual(S.at(url), { host: ID, repo: 'web', siteHost: true, path: '' }, url);
    assert.ok(S.covers(url), url);
  }
  // The path as the URL spells it: the core decodes it and looks for its
  // page in the recorded commit.
  for (const [url, path] of [['/x', 'x'], ['/index.htm', 'index.htm'], ['//', '/'], ['/earn/?q#f', 'earn/'], ['/earn/%5Bpool%5D/index.html', 'earn/%5Bpool%5D/index.html'], ['/a/index.html', 'a/index.html']]) {
    assert.deepEqual(S.at('https://' + ID + '.icp0.io' + url), { host: ID, repo: 'web', siteHost: true, path }, url);
    assert.ok(S.covers('https://' + ID + '.icp0.io' + url), url);
  }
  assert.equal(S.pagePath('/'), ''); assert.equal(S.pagePath('/index.html'), '');
  // A path no rule could be pinned to is no page.
  assert.equal(S.at('https://' + ID + '.icp0.io/' + 'a'.repeat(200)).path.length, 200);
  assert.equal(S.at('https://' + ID + '.icp0.io/' + 'a'.repeat(201)), null);
  for (const url of ['https://' + OTHER + '.icp0.io/', 'https://' + ID + '.raw.icp0.io/']) { assert.equal(S.at(url), null, url); assert.ok(!S.covers(url), url); }
});

await step('the site host of a pinned domain\'s repo: asked of the git canister, and taken only for a canister learned as that repo\'s site host', async () => {
  const OPTIONS = { provider: {}, providerOnly: true, providerName: 'two RPCs' };
  const make = (named, repoOfHost = 'web', store = {}) => {
    const api = browserApi(store);
    const asked = [];
    const h = siteHosts(api, hostAnswer(repoOfHost));
    const S = new Function('Verifier', 'chrome', 'browser', read('extension/site-hosts.js') + '\nreturn SiteHosts;')({ ...Verifier,
      readSiteHost: async id => hostAnswer(repoOfHost)(id),
      siteHostOf: async (repo, options) => { asked.push([repo, options]); const v = named(); if (v instanceof Error) throw v; return v; } }, api, undefined);
    S.setup({ options: () => OPTIONS });
    return { S, asked, store, api, h };
  };
  // None known before it is asked.
  let w = make(() => ID);
  await w.S.ready;
  assert.equal(w.S.hostFor('web'), null);
  assert.equal(await w.S.resolve('web'), ID);
  assert.deepEqual(w.asked, [['web', OPTIONS]], 'asked with the worker\'s options');
  assert.equal(w.S.hostFor('web'), ID);
  assert.ok(w.S.covers('https://' + ID + '.icp0.io/'), 'the host it names is covered as any site host learned');
  assert.equal(w.store.repoHosts.web.id, ID);
  // Not asked again while the answer is fresh; asked when told to.
  await w.S.resolve('web');
  assert.equal(w.asked.length, 1);
  await w.S.resolve('web', true);
  assert.equal(w.asked.length, 2);
  // Two at once ask once.
  await Promise.all([w.S.resolve('web', true), w.S.resolve('web', true)]);
  assert.equal(w.asked.length, 3);
  // Kept across a restart, with the host.
  const again = make(() => { throw new Error('asked again'); }, 'web', w.store);
  await again.S.ready;
  assert.equal(again.S.hostFor('web'), ID);
  // A canister that is a site host of another repo is not this one's.
  w = make(() => ID, 'other');
  assert.equal(await w.S.resolve('web'), null);
  assert.equal(w.S.hostFor('web'), null);
  // None named; one of the two hosts named; a name that is no canister's.
  for (const named of [null, Verifier.DEFAULTS.git, 'not-an-id']) {
    w = make(() => named);
    assert.equal(await w.S.resolve('web'), null, String(named));
    assert.equal(w.store.repoHosts.web.id, null);
  }
  // An answer that could not be had leaves what was known.
  let fail = false;
  w = make(() => (fail ? new Error('down') : ID));
  assert.equal(await w.S.resolve('web'), ID);
  fail = true;
  assert.equal(await w.S.resolve('web', true), ID);
  assert.equal(w.store.repoHosts.web.id, ID);
});

await step('a response says it is an ic-git site by X-Ic-Git-Repo, in any case', async () => {
  const { S } = siteHosts(browserApi());
  assert.ok(S.claims([{ name: 'X-Ic-Git-Repo', value: 'web' }]));
  assert.ok(S.claims([{ name: 'x-ic-git-repo', value: '' }]));
  assert.ok(!S.claims([{ name: 'x-ic-git-commit', value: 'a' }]));
  assert.ok(!S.claims(undefined));
});

const chromeRules = JSON.parse(read('extension/rules.json'));
const rule18 = chromeRules.find(r => r.id === 18);
await step('Chrome rule 18: a page or frame at an icp0.io host that says it is an ic-git site runs no script and keeps no header that acts', async () => {
  assert.ok(rule18, 'no rule 18');
  assert.ok(setsBlock(rule18), 'it sets no no-script policy');
  assert.deepEqual(removed(rule18), [...STRIP].sort(), 'it strips another list');
  assert.equal(sets(rule18, 'content-type'), undefined, 'it retypes a page no content script of ours writes');
  const claim = { headers: ['X-Ic-Git-Repo'] };
  for (const url of ['https://' + ID + '.icp0.io/', 'https://' + ID + '.icp0.io/deep/link', 'https://' + ID + '.raw.icp0.io/', 'https://u@' + OTHER + '.icp0.io/x']) {
    for (const type of ['main_frame', 'sub_frame']) assert.ok(applies(rule18, url, type, claim), url + ' (' + type + ')');
  }
  for (const [url, type, o] of [
    ['https://' + ID + '.icp0.io/', 'main_frame', {}],
    ['https://' + ID + '.icp0.io/x.js', 'script', claim],
    ['https://example.com/', 'main_frame', claim],
    ...RAW.map(h => ['https://' + h + '/site/x/', 'main_frame', claim]),
  ]) assert.ok(!applies(rule18, url, type, o), url + ' (' + type + ')');
  assert.ok(rule18.priority < 2, 'it would override a site\'s pinned policy (priority 2)');
});

await step('Chrome rule 18 is the only static rule with a response-header condition', async () => {
  assert.deepEqual(chromeRules.filter(r => r.condition.responseHeaders).map(r => r.id), [18]);
});

await step('a known site host\'s dynamic rules: http upgraded, frames stopped, every other spelling stopped; never the host, its API calls, or another', async () => {
  const { S } = siteHosts(browserApi());
  for (const headers of [false, true]) {
    S.setup({ headers });
    const rules = S.rules([ID, OTHER]);
    const ids = rules.map(r => r.id);
    assert.equal(new Set(ids).size, ids.length, 'two rules share an id');
    for (const id of ids) assert.ok(id >= 2_000_000 && id < 2_100_000, 'rule id ' + id + ' outside the site hosts\' range');
    for (const r of rules.filter(r => r.condition.regexFilter)) new RegExp(r.condition.regexFilter);
    const blocked = (url, type, o) => rules.some(r => r.action.type === 'block' && applies(r, url, type, o));
    const upgraded = (url, type) => rules.some(r => r.action.type === 'upgradeScheme' && applies(r, url, type));
    for (const id of [ID, OTHER]) {
      const at = 'https://' + id + '.icp0.io/';
      for (const type of ['main_frame', 'sub_frame']) assert.ok(upgraded('http://' + id + '.icp0.io/x', type), 'http ' + type + ' at ' + id);
      for (const type of ['sub_frame', 'object']) assert.ok(blocked(at + 'x', type), type + ' of ' + id);
      for (const url of ['https://' + id + '.raw.icp0.io/', 'http://' + id + '.raw.icp0.io/x', 'https://' + id + '.ic0.app/', 'https://' + id + '.icp-api.io/', 'https://' + id + '.example.com/',
        'https://x--' + id + '.icp0.io/', 'https://' + id + '.icp0.io./', 'https://' + id + '.icp0.io:8443/', 'https://' + id + '.icp0.io.:8443/x', 'https://u@' + id + '.raw.icp0.io/']) {
        for (const type of ['main_frame', 'sub_frame']) assert.ok(blocked(url, type), url + ' (' + type + ') is not stopped');
      }
      for (const url of [at, at + 'deep/link?q', 'https://u@' + id + '.icp0.io/']) assert.ok(!blocked(url, 'main_frame'), url + ' is stopped');
      for (const type of TYPES.filter(t => !['main_frame', 'sub_frame', 'object'].includes(t))) assert.ok(!blocked(at + 'main.js', type, { initiator: id + '.icp0.io' }), type + ' at ' + id + ' is stopped');
    }
    for (const url of ['https://' + Verifier.DEFAULTS.git + '.raw.icp0.io/site/x/', 'https://example.com/', 'https://icp-api.io/api/v2/canister/' + ID + '/query']) {
      assert.ok(!blocked(url, 'main_frame'), url + ' is stopped');
    }
    const api = 'https://icp-api.io/api/v2/canister/' + ID + '/call';
    assert.equal(blocked(api, 'xmlhttprequest', { initiator: ID + '.icp0.io' }), headers, 'a call from the host\'s page ' + (headers ? 'is not blocked' : 'is blocked by a rule Firefox\'s listener holds'));
    assert.ok(!blocked(api, 'xmlhttprequest', { initiator: 'example.com' }), 'another page\'s call is blocked');
    const pages = rules.filter(r => r.action.type === 'modifyHeaders');
    assert.equal(pages.length, headers ? 2 : 0);
    if (headers) {
      const page = pages.find(r => applies(r, 'https://' + ID + '.icp0.io/', 'main_frame'));
      assert.ok(page && setsBlock(page), 'no no-script policy on a page');
      assert.equal(sets(page, 'content-type').value, 'text/html; charset=utf-8');
      assert.deepEqual(removed(page), [...STRIP].sort());
      for (const type of TYPES.filter(t => t !== 'main_frame')) {
        const r = pages.find(r => applies(r, 'https://' + ID + '.icp0.io/x', type));
        assert.ok(r && !setsBlock(r) && !sets(r, 'content-type'), type + ' is not stripped, or is retyped');
        assert.deepEqual(removed(r), [...STRIP].sort());
      }
      for (const r of [...pages, ...rules.filter(r => r.condition.initiatorDomains)]) assert.ok(r.priority < 2, 'rule ' + r.id + ' would override a pinned policy or a tab\'s allow rules');
    }
  }
});

await step('the spellings rule takes the known hosts in groups, so each regular expression stays small', async () => {
  const { S } = siteHosts(browserApi());
  const many = Array.from({ length: 19 }, (_, i) => ID.slice(0, -5) + String.fromCharCode(97 + i) + '-cai');
  const rules = S.rules(many);
  for (const id of many) {
    for (const url of ['https://' + id + '.raw.icp0.io/', 'https://' + id + '.icp0.io:8443/']) assert.ok(rules.some(r => r.action.type === 'block' && applies(r, url, 'main_frame')), url);
  }
  for (const r of rules.filter(r => r.condition.regexFilter)) assert.ok(r.condition.regexFilter.length < 400, 'a regexFilter of ' + r.condition.regexFilter.length + ' characters');
});

await step('learning a site host: read with the worker\'s registry options, known from then on, stored, its rules and content scripts made', async () => {
  const store = {};
  const api = browserApi(store);
  const { S, reads, given } = siteHosts(api, hostAnswer('web'));
  const cleared = [];
  const OPTIONS = { provider: {}, providerOnly: true, providerName: 'two RPCs' };
  S.setup({ headers: true, scripts: [{ id: 'a', js: ['main.js'], world: 'MAIN' }, { id: 'b', js: ['content.js'] }], clear: async o => { cleared.push(o); }, options: () => OPTIONS });
  const [one, two] = await Promise.all([S.learn(ID), S.learn(ID)]);
  assert.ok(one && two);
  assert.deepEqual(reads, [ID], 'two pages at once read it twice');
  assert.deepEqual(given, [OPTIONS], 'the canister was not read with the worker\'s registry options: its module record would be read through one endpoint');
  assert.equal(store.siteHosts[ID].repo, 'web');
  assert.ok(S.covers('https://' + ID + '.icp0.io/x'));
  assert.deepEqual(cleared, ['https://' + ID + '.icp0.io']);
  assert.deepEqual(api.scripts.map(s => [s.id, s.matches, s.runAt, s.persistAcrossSessions, s.world || '']), [['a', ['https://' + ID + '.icp0.io/*'], 'document_start', true, 'MAIN'], ['b', ['https://' + ID + '.icp0.io/*'], 'document_start', true, '']]);
  assert.deepEqual(api.dynamic.map(r => JSON.stringify(r)).sort(), S.rules([ID]).map(r => JSON.stringify(r)).sort());
  // Known now: not read again.
  assert.ok(await S.learn(ID));
  assert.deepEqual(reads, [ID]);
  // A second one: one set of rules and scripts for both, made again.
  await S.learn(OTHER);
  assert.deepEqual(api.scripts.map(s => s.matches), [0, 1].map(() => [ID, OTHER].sort().map(id => 'https://' + id + '.icp0.io/*')));
  assert.equal(api.dynamic.length, S.rules([ID, OTHER]).length);
  // A worker started again knows both from storage, without a read.
  const again = siteHosts(api, () => { throw new Error('read'); });
  await again.S.ready;
  assert.ok(again.S.covers('https://' + OTHER + '.icp0.io/') && again.reads.length === 0);
});

await step('what a site host\'s origin kept from before it was covered is removed once, after its rules are made and its open tabs loaded again; never again after', async () => {
  const store = {};
  const api = browserApi(store);
  api.open[7] = 'https://' + ID + '.icp0.io/app';
  api.open[8] = 'https://' + OTHER + '.icp0.io/';
  api.open[9] = 'https://example.com/';
  const { S } = siteHosts(api, hostAnswer('web'));
  const cleared = [];
  const clear = async o => { api.calls.push('clear'); cleared.push(o); };
  S.setup({ headers: true, clear });
  assert.ok(await S.learn(ID));
  assert.deepEqual(cleared, ['https://' + ID + '.icp0.io'], 'its storage was not removed when it was first covered');
  assert.deepEqual(api.reloaded, [7], 'a tab open at the origin, which may hold an unchecked page, was not loaded again (or another tab was)');
  assert.deepEqual(api.calls.filter(c => c !== 'scripts'), ['rules', 'reload', 'clear'], 'the removal did not come after the rules and the reload');
  assert.equal(store.siteHosts[ID].cleared, true, 'that it was removed is not kept');
  // Later: the rules made again (a start, an update), another host learned,
  // the known ones read again. What the checked page kept since is its
  // user's, and stays.
  await S.cover();
  await S.learn(ID);
  await S.learn(OTHER);
  await S.reread();
  assert.deepEqual(cleared, ['https://' + ID + '.icp0.io', 'https://' + OTHER + '.icp0.io'], 'a known host\'s storage was removed again');
  // And by a worker started again, from what storage holds.
  const again = siteHosts(api, hostAnswer('web'));
  const later = [];
  again.S.setup({ headers: true, clear: async o => { later.push(o); } });
  await again.S.cover();
  await again.S.learn(ID);
  assert.deepEqual(later, [], 'a worker started again removed a known host\'s storage');
});

await step('a site host a package before this one learned, its storage never removed, is cleared once at the next start; a removal that failed is tried again', async () => {
  const store = { siteHosts: { [ID]: { repo: 'web', since: 1 }, [OTHER]: { repo: 'app', since: 1, cleared: true } } };
  const api = browserApi(store);
  const { S } = siteHosts(api);
  const cleared = [];
  let fail = true;
  S.setup({ headers: true, clear: async o => { cleared.push(o); if (fail) throw new Error('not removed'); } });
  await S.cover();
  assert.deepEqual(cleared, ['https://' + ID + '.icp0.io'], 'only the host never cleared');
  assert.ok(!store.siteHosts[ID].cleared, 'a removal that failed was taken for done');
  fail = false;
  await S.cover();
  await S.cover();
  assert.deepEqual(cleared, ['https://' + ID + '.icp0.io', 'https://' + ID + '.icp0.io'], 'tried again once, then never');
  assert.equal(store.siteHosts[ID].cleared, true);
  assert.equal(store.siteHosts[ID].repo, 'web');
});

await step('a canister that is not one is not read again for an hour; one that could not be read is read at the next page', async () => {
  let answer = () => ({ siteHost: false, controllers: ['aaaaa-aa'], checks: [] });
  const api = browserApi();
  const { S, reads } = siteHosts(api, id => answer(id));
  assert.equal(await S.learn(ID), false);
  assert.equal(await S.learn(ID), false);
  assert.deepEqual(reads, [ID], 'read again within the hour');
  assert.ok(!S.covers('https://' + ID + '.icp0.io/'));
  assert.deepEqual(api.calls, [], 'rules or scripts made for it');
  answer = () => { throw new Error('the gateway did not answer'); };
  assert.equal(await S.learn(OTHER), false);
  answer = hostAnswer('web');
  assert.equal(await S.learn(OTHER), true, 'an unreadable canister was not read again');
  // Controlled by the git canister alone, but no site host by the core's
  // reading: it runs another module than the recorded one (a canister
  // handed to the git canister, or a release under way), or gave no site
  // host's answer (one turned on just now). Not known, nothing made for
  // it, and read again at the next page.
  answer = () => ({ siteHost: false, controllers: [Verifier.DEFAULTS.git], checks: [{ id: 'H1', ok: true }, { id: 'H0', ok: false }] });
  const third = 'qoctq-giaaa-aaaaa-aaaea-cai';
  const before = api.calls.length;
  assert.equal(await S.learn(third), false);
  assert.ok(!S.covers('https://' + third + '.icp0.io/'), 'a canister running another module is covered as a site host');
  assert.equal(api.calls.length, before, 'rules or scripts made for it');
  answer = hostAnswer('x');
  assert.equal(await S.learn(third), true);
});

await step('reading the known hosts again forgets one the git canister no longer controls alone, and keeps one that could not be read or whose module is not the recorded one', async () => {
  const third = 'qoctq-giaaa-aaaaa-aaaea-cai', fourth = 'renrk-eyaaa-aaaaa-aaada-cai';
  const store = { siteHosts: { [ID]: { repo: 'web', since: 1, cleared: true }, [OTHER]: { repo: 'app', since: 1, cleared: true }, [third]: { repo: 'x', since: 1, cleared: true }, [fourth]: { repo: 'y', since: 1, cleared: true } } };
  const api = browserApi(store);
  const certified = controllers => ({ certified: true, stale: false, controllers, moduleHash: 'ee'.repeat(32), checks: [] });
  const { S, reads, states, stateGiven } = siteHosts(api, undefined, id => {
    // Deleted: nobody controls it.
    if (id === ID) return certified([]);
    // Still the git canister's, whatever module it runs: a release under
    // way, or a canister an earlier package took on the two other checks
    // alone. Covered still, so its page is checked, and stopped, at every
    // visit.
    if (id === third) return certified([Verifier.DEFAULTS.git]);
    // Another's by a certificate that is stale: an old one says nothing
    // of now, and forgets nothing.
    if (id === fourth) return { ...certified([ID]), stale: true };
    throw new Error('the gateway did not answer');
  });
  const OPTIONS = { providerOnly: true };
  S.setup({ options: () => OPTIONS });
  await S.reread();
  assert.deepEqual(reads, [], 'the whole of readSiteHost was read for what the controllers alone decide');
  assert.ok(states.length === 4 && stateGiven.every(o => o === OPTIONS), 'read without the worker\'s options');
  assert.ok(!S.covers('https://' + ID + '.icp0.io/'), 'a deleted host is still covered');
  assert.ok(S.covers('https://' + OTHER + '.icp0.io/'), 'an unreadable host was forgotten');
  assert.ok(S.covers('https://' + third + '.icp0.io/'), 'a host the git canister still controls was forgotten: its pages would load as any page does');
  assert.ok(S.covers('https://' + fourth + '.icp0.io/'), 'a stale certificate forgot a host');
  assert.deepEqual(Object.keys(store.siteHosts).sort(), [OTHER, third, fourth].sort());
  assert.ok(api.dynamic.length > 0 && api.dynamic.every(r => !JSON.stringify(r).includes(ID)), 'its rules are still there');
  // That its storage was removed once stays said, so it is not removed again.
  assert.ok(Object.values(store.siteHosts).every(h => h.cleared === true && h.readAt > 0), JSON.stringify(store.siteHosts));
});

await step('the known hosts are asked about once a day each and eight a run, the ones asked longest ago first, however many are known', async () => {
  // Forty hosts, learned at different times, the last three within the day.
  const DAY = 24 * 60 * 60_000, NOW = 100 * DAY;
  const ids = Array.from({ length: 40 }, (_, i) => Verifier.DEFAULTS.git.replace(/^...../, 'h' + String(i).padStart(2, '0') + 'aa'));
  const store = { siteHosts: Object.fromEntries(ids.map((id, i) => [id, { repo: 'r' + i, since: i >= 37 ? NOW - 1000 : NOW - (50 - i) * DAY, cleared: true }])) };
  const api = browserApi(store);
  const { S, reads, states } = siteHosts(api, undefined, () => ({ certified: true, stale: false, controllers: [Verifier.DEFAULTS.git], checks: [] }));
  assert.deepEqual([S.REREAD_MS, S.REREAD_MAX], [DAY, 8]);
  await S.reread(NOW);
  assert.deepEqual(states, ids.slice(0, 8), 'the first run reads eight, the ones asked longest ago');
  // The refresh comes every ten minutes: each run takes the next eight,
  // until every host due has been asked, and then none.
  for (let run = 1; run < 8; run++) await S.reread(NOW + run * 600_000);
  assert.deepEqual(states, ids.slice(0, 37), 'each host due was asked once, and none learned within the day');
  assert.equal(new Set(states).size, states.length);
  await S.reread(NOW + 9 * 600_000);
  await S.reread(NOW + DAY - 2000);
  assert.equal(states.length, 37, 'a host was asked about twice within a day');
  // A day on, the first are due again, and the three learned yesterday.
  await S.reread(NOW + DAY + 1);
  assert.deepEqual(states.slice(37), [...ids.slice(37), ...ids.slice(0, 5)], 'a day later, the ones asked longest ago again');
  assert.deepEqual(reads, []);
  assert.equal(Object.keys(store.siteHosts).length, 40, 'a host was forgotten for want of visits: its origin would be uncovered');
  // What is asked survives a worker started again.
  const again = siteHosts(api, undefined, () => ({ certified: true, stale: false, controllers: [Verifier.DEFAULTS.git], checks: [] }));
  await again.S.reread(NOW + DAY + 2);
  assert.deepEqual(again.states, ids.slice(5, 8), 'a worker started again asks about hosts already asked, or not about the three still due');
});

// Each worker's definitions, after site-hosts.js and shared.js, knowing ID
// as a site host.
const worker = (file, end, names) => {
  const src = read(file);
  const a = src.indexOf('const { HOSTS'), b = src.indexOf(end);
  assert.ok(a >= 0 && b > a, file + ': the definitions');
  const stub = { permissions: { contains: async () => true, onAdded: { addListener() {} }, onRemoved: { addListener() {} } },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {}, setTitle: async () => {} },
    storage: { local: { get: async () => ({ siteHosts: { [ID]: { repo: 'web', since: 1 } } }), set: async () => {} } } };
  return new Function('Verifier', 'chrome', 'browser', read('extension/site-hosts.js') + '\n' + read('extension/shared.js') + '\n' + src.slice(a, b) + '\nreturn { SiteHosts, ' + names.join(', ') + ' };')(Verifier, stub, stub);
};
await step('Chrome: a known site host\'s root is its site\'s entrypoint, an origin of its own, checked where it is', async () => {
  const w = worker('extension/background.js', '// Session rule ids: one per page', ['siteOf', 'siteUrl', 'entryRegex', 'isSiteHost', 'own', 'keyOf', 'siteKey']);
  await w.SiteHosts.ready;
  assert.deepEqual(w.siteOf('https://' + ID + '.icp0.io/?q'), { host: ID, repo: 'web', siteHost: true, path: '' });
  assert.ok(w.own(w.siteOf('https://' + ID + '.icp0.io/')));
  // Another address there is a page of the same site, by its path.
  assert.deepEqual(w.siteOf('https://' + ID + '.icp0.io/x'), { host: ID, repo: 'web', siteHost: true, path: 'x' });
  assert.deepEqual(w.siteOf('https://' + ID + '.icp0.io/earn/%5Bpool%5D/?a#b'), { host: ID, repo: 'web', siteHost: true, path: 'earn/%5Bpool%5D/' });
  assert.equal(w.siteOf('https://' + ID + '.icp0.io/' + 'a'.repeat(201)), null);
  assert.equal(w.siteUrl(ID, 'web', 'earn/'), 'https://' + ID + '.icp0.io/earn/');
  assert.equal(w.siteKey(w.keyOf(ID, 'web', 'earn/')), w.keyOf(ID, 'web'));
  assert.notEqual(w.keyOf(ID, 'web', 'earn/'), w.keyOf(ID, 'web', 'earn'));
  const page = new RegExp(w.entryRegex(ID, 'web', false, 'earn/%5Bpool%5D/'));
  for (const url of ['https://' + ID + '.icp0.io/earn/%5Bpool%5D/', 'https://u@' + ID + '.icp0.io/earn/%5Bpool%5D/?q#f']) assert.ok(page.test(new URL(url).href), url);
  for (const url of ['https://' + ID + '.icp0.io/', 'https://' + ID + '.icp0.io/earn/%5Bpool%5D', 'https://' + ID + '.icp0.io/earn/%5Bpool%5D/x', 'https://' + ID + '.icp0.io/earn/%5bpool%5d/', 'https://' + OTHER + '.icp0.io/earn/%5Bpool%5D/']) assert.ok(!page.test(new URL(url).href), url);
  assert.equal(w.siteOf('https://' + OTHER + '.icp0.io/'), null);
  assert.ok(w.isSiteHost(ID) && !PINNED.some(w.isSiteHost));
  assert.equal(w.siteUrl(ID, 'web'), 'https://' + ID + '.icp0.io/');
  const re = new RegExp(w.entryRegex(ID, 'web', false));
  for (const url of ['https://' + ID + '.icp0.io/', 'https://' + ID + '.icp0.io/index.html?q#f', 'https://u@' + ID + '.icp0.io/']) assert.ok(re.test(new URL(url).href), url);
  for (const url of ['https://' + ID + '.icp0.io/x', 'https://' + ID + '.raw.icp0.io/', 'https://' + OTHER + '.icp0.io/']) assert.ok(!re.test(new URL(url).href), url);
  // A pinned host's site is no site host's.
  assert.ok(!w.own(w.siteOf('https://' + Verifier.DEFAULTS.git + '.raw.icp0.io/site/web/')));
});

await step('Chrome: the pinned policy at a site host carries no sandbox and is added beside the site\'s own; on a host it has the sandbox and replaces', async () => {
  const src = read('extension/background.js');
  assert.match(src, /action: isSiteHost\(host\) \? csp\('append', policy\) : csp\('set', sandboxed\(policy\)\)/);
  assert.match(src, /options: \(\) => \(\{ provider: twoRpcs, providerOnly: true, providerName: 'two RPCs' \}\)/);
  assert.match(src, /importScripts\('bls12-381\.js', 'verifier\.js', 'site-hosts\.js', 'shared\.js'\)/);
  assert.match(src, /chrome\.webRequest\.onHeadersReceived\.addListener\(d => \{[\s\S]*?\}, \{ urls: \['https:\/\/\*\.icp0\.io\/\*'\], types: \['main_frame'\] \}, \['responseHeaders'\]\);/);
});

await step('Firefox: a known site host\'s pages are held, an origin of its own; a claim at a host not known is the claims listener\'s', async () => {
  const w = worker('extension-firefox/background.js', '// --- state', ['siteOf', 'held', 'claims', 'domainAt', 'own', 'entryUrl', 'FILTER', 'DOMAIN_FILTER']);
  await w.SiteHosts.ready;
  const at = 'https://' + ID + '.icp0.io/';
  assert.deepEqual(w.siteOf(at), { host: ID, repo: 'web', siteHost: true, path: '' });
  assert.deepEqual(w.siteOf(at + 'earn/?q'), { host: ID, repo: 'web', siteHost: true, path: 'earn/' });
  for (const url of [at, at + 'x', at + 'index.html']) { assert.ok(w.held(url), url); assert.equal(w.domainAt(url), ID + '.icp0.io', url); }
  assert.equal(w.entryUrl(ID, 'web'), at);
  assert.equal(w.entryUrl(ID, 'web', 'earn/'), at + 'earn/');
  for (const url of ['https://' + OTHER + '.icp0.io/', 'https://' + ID + '.raw.icp0.io/', 'https://' + Verifier.DEFAULTS.git + '.raw.icp0.io/x']) assert.ok(!w.held(url), url);
  const claim = [{ name: 'X-Ic-Git-Repo', value: 'web' }];
  assert.ok(w.claims({ url: 'https://' + OTHER + '.icp0.io/', responseHeaders: claim }));
  assert.ok(w.claims({ url: 'https://' + OTHER + '.raw.icp0.io/x', responseHeaders: claim }));
  assert.ok(!w.claims({ url: 'https://' + OTHER + '.icp0.io/', responseHeaders: [] }));
  assert.ok(!w.claims({ url: at, responseHeaders: claim }), 'a known host\'s page taken for a claim');
  for (const h of RAW) assert.ok(!w.claims({ url: 'https://' + h + '/site/x/', responseHeaders: claim }), h);
  assert.ok(!w.claims({ url: 'https://example.com/', responseHeaders: claim }));
  for (const f of [w.FILTER, w.DOMAIN_FILTER]) assert.ok(f.urls.includes('https://*.icp0.io/*'));
});

await step('Firefox: the claims listener is the first header listener, so its strip stands when the page listener redirects', async () => {
  const src = read('extension-firefox/background.js');
  const first = src.indexOf('browser.webRequest.onHeadersReceived.addListener(');
  assert.ok(src.slice(first).startsWith('browser.webRequest.onHeadersReceived.addListener(d => (claims(d) ? { responseHeaders: inert(d.responseHeaders) } : {}),'), 'another header listener comes first');
  assert.match(src, /if \(await SiteHosts\.learn\(id\)\) \{ claimed\.delete\(d\.tabId\); return \{ redirectUrl: d\.url \}; \}/);
  assert.match(src, /options: \(\) => \(\{ provider: twoRpcs, providerOnly: true, providerName: 'two RPCs' \}\)/, 'a site host is read without the two endpoints');
});

await step('the manifests: Chrome asks for icp0.io, webRequest and scripting, Firefox for scripting; both load site-hosts.js, then shared.js, before the worker', async () => {
  const c = JSON.parse(read('extension/manifest.json'));
  for (const p of ['webRequest', 'scripting', 'declarativeNetRequest', 'browsingData', 'storage']) assert.ok(c.permissions.includes(p), 'Chrome: ' + p);
  assert.ok(c.host_permissions.includes('https://*.icp0.io/*'));
  assert.ok(Number(c.minimum_chrome_version) >= 128, 'rule 18 needs Chrome 128');
  const f = JSON.parse(read('extension-firefox/manifest.json'));
  assert.ok(f.permissions.includes('scripting'));
  assert.ok(f.host_permissions.includes('https://*.icp0.io/*'));
  const s = f.background.scripts;
  assert.deepEqual(s, ['bls12-381.js', 'verifier.js', 'site-hosts.js', 'shared.js', 'background.js']);
  assert.equal(read('extension-firefox/site-hosts.js'), read('extension/site-hosts.js'), 'the two copies differ: node tools/sync-core.mjs');
  assert.equal(read('extension-firefox/shared.js'), read('extension/shared.js'), 'the two copies differ: node tools/sync-core.mjs');
  assert.equal(c.version, f.version);
});

console.log(failed ? '\n' + failed + ' failed' : '\nall passed');
process.exit(failed ? 1 : 0);
