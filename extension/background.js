// ic-git verifier -- background worker. Design: docs/EXTENSION.md.
//
// Two layers, each enough to stop injected code on its own:
//
// - The page the tab shows is never the one the network delivered. main.js
//   aborts the delivered response at document_start, and the content
//   script writes in the bytes this worker checked against the registry
//   record (cached here, so a verified page needs no network at all), or a
//   bare document under the stop page. Only an HTML document can be
//   aborted so, and rules.json types every page under /site/ as one,
//   whatever the response said. The badge says OK only once the content
//   script reports the checked bytes written.
// - Every document on an ic-git host is covered by the static rules in
//   rules.json: a Content-Security-Policy that runs no script (script at
//   any address of a host is on the checked page's origin, and could reach
//   into a checked tab). Once
//   a site's entrypoint verifies, this worker installs a higher-priority
//   session rule that replaces it with the policy derivePolicy pins for the
//   verified page: its own scripts and styles, nothing else. The written
//   document keeps that policy.
// - Every site page on a host runs in an origin of its own: the git
//   canister sends it with a sandbox (H3b of the 2026-12-05 review), and
//   since a policy set here replaces the page's, each one set on a host's
//   /site/ page carries the same sandbox (SITE_SANDBOX). A pinned domain is
//   an origin of its own already, and gets none; nor does a site host.
//   There the pinned policy is added beside the policy the site sends
//   (pin), not set in its place: a browser enforces every policy a
//   response carries, so the site's own limits on what its page reaches
//   stand, and the pinned one still admits no script but the checked
//   page's.
//
// And a third, for what the verified page talks to (docs/GOVERNANCE.md,
// section 4): session rules scoped to the tab, installed before the page
// runs, block every call the tab makes to the IC's API and open exactly
// the canisters checkBackends judged for that tab's site -- governed ones
// running their approved build, and the NNS's system canisters -- plus,
// with a warning, ungoverned ones (tabRules). By the tab, since a
// sandboxed page's calls name no initiator a rule can match; a static
// rule blocks the same calls from the hosts' other documents and the
// pinned domains, by initiator. The blocks take every kind of request (a
// beacon, a ping, a form's navigation as much as fetch); the allow rules,
// fetch and XHR only. Per tab, because the verdict is per site. A
// canister controlled by ic-git that runs no approved build fails the
// site (check G), so the stop page says which and why.
//
// Two hosts serve sites (docs/CANISTER_SPLIT.md): ic-git until the canister
// split, the git canister after, when ic-git's /site/ URLs redirect there.
// A site is a repo on one host, checked as that host serves it. The
// gateways serve the same canisters at other hosts, where nothing here
// runs: rules.json blocks every navigation to a page under /site there.
//
// A site may also be served at a domain of its own, a whole origin. The
// domains the core pins (Verifier.DEFAULTS.domains) are covered as the
// hosts are: a pinned domain's entrypoint is that site's, checked as the
// git canister serves it on its own host -- or, when the site has a site
// host, as that host serves it at its own origin (SiteHosts.hostFor) --
// and what the tab shows comes from there, never from the domain, whose
// DNS anyone who holds it can point anywhere.
//
// At an origin of a site's own (a pinned domain, a site host) every
// address is a page of the site if the recorded commit holds an HTML page
// for it: the file at that path, a directory's index.html, or the
// bundle's 200.html, which the serving answers every other address with
// (Verifier.verify with `path`). Each is checked and pinned as the
// entrypoint is, under a policy of its own, the first time a tab loads
// it. A page that moves its own address within its origin
// (history.pushState, as an app's router does) loads nothing: the checked
// page is still the one running, and its verdict stands.
// Three things of the domain's are never taken: a service worker there
// (one registered before this package covered the domain, which would
// answer the page's requests itself), "open anyway", and the headers the
// static rules strip (rules.json).
//
// A site may also have a site host (site-hosts.js): a canister of its own,
// at https://<id>.icp0.io, an origin of its own. Site hosts are learned,
// not pinned; one known is covered as a pinned domain is, but its page is
// checked where it is: verify with `siteHost`, which reads the repo from
// the host's certified answer, the page from the host, and the objects
// from the git canister. What the tab shows is still the bytes checked.
// Its other pages are checked as its root is (above).
// Its rules are dynamic (SiteHosts.rules), its content scripts registered
// (SiteHosts.cover), and rules.json's rule 18 runs no script on a page
// that says it is an ic-git site at a host not yet known, until the
// listener below has read its canister.
//
// What this worker and Firefox's do alike is in shared.js (Shared), one
// copy for both: which page of which site a URL is, the stored state, the
// registry's two endpoints, what a tab is told, the upkeep. What is here
// is Chrome's own: the rules, the tabs, and the bytes a tab is given.
importScripts('bls12-381.js', 'verifier.js', 'site-hosts.js', 'shared.js');
// Everything Chrome removes for one origin that a page there keeps and
// reads back, or that answers for it: removed once, when the origin is
// first covered (clearOrigin). A tab's sessionStorage is the tab's, and no
// extension call removes it.
const ORIGIN_DATA = { serviceWorkers: true, cacheStorage: true, cookies: true, localStorage: true, indexedDB: true, fileSystems: true };
const clearOrigin = o => chrome.browsingData.remove({ origins: [o] }, ORIGIN_DATA);
SiteHosts.setup({
  headers: true,
  scripts: [{ id: 'site-hosts-main', js: ['main.js'], world: 'MAIN' }, { id: 'site-hosts', js: ['content.js'] }],
  clear: clearOrigin,
  // The registry as verifySite reads it: both endpoints, which must agree.
  options: () => ({ provider: twoRpcs, providerOnly: true, providerName: 'two RPCs' }),
});

// From shared.js, as Firefox's worker has them.
const { HOSTS, isSiteHost, own, PINNED_DOMAINS, DOMAINS, hostOfDomain, REFRESH_MINUTES, SITE_SANDBOX, sandboxed, twoRpcs,
  exclusive, load, save, PAGES, siteUrl, keyOf, siteOf, allowedKey, allowed, summary, shown, looks, answeredByWorker, checked,
  visited, nameAt, resolveRepo, settled } = Shared;
const domainsOf = (host, repo) => DOMAINS().filter(d => d.repo === repo && hostOfDomain(d) === host).map(d => d.domain);
// The domain a URL is at, pinned or learned, or undefined.
const domainAt = href => { try { const o = new URL(href).origin; return DOMAINS().find(d => o === 'https://' + d.domain); } catch (_) { return undefined; } };
// A domain is another site's than it was, or a site's for the first time:
// every page kept for the sites it was and is goes, with its rules (two
// pinned policies at one address would each refuse the other's scripts,
// and a page kept from before the domain was the site's has no rule
// there), to be checked again at the next visit. With `host`, the sites
// of these repos on that host alone (the refresh, for a site not in use).
const forgetSites = (repos, host) => exclusive(async () => {
  const sites = await load();
  for (const [key, s] of Object.entries(sites)) {
    if (!repos.includes(s.repo) || (host && s.host !== host)) continue;
    if (s.ruleId) await unpin(s.ruleId);
    delete sites[key];
  }
  await save(sites);
});
const PINNED_PRIORITY = 2, ALLOW_PRIORITY = 3;
// Session rule ids: a site's pinned policy from 100, and at its pinned
// domains its id plus 1,000,000; a tab's backend allow rules from 10000
// (one per canister, below 50000); a tab's "open anyway" from 50000 for its
// policy and from 60000 for its calls.
const BACKEND_RULE_BASE = 10_000, ALLOW_BASE = 50_000, TAB_CALLS_BASE = 60_000, DOMAIN_RULE_BASE = 1_000_000;
// The IC's API on every host that serves it: canister calls, subnet reads
// and the status endpoint, under /api/vN/. Not a canister's own /api/
// routes on the gateway (ic-git's JSON API, whatever a repo is named).
const API_HOSTS = '^https://([a-z0-9-]+\\.)*(icp-api\\.io|icp0\\.io|ic0\\.app)/api/v[0-9]+/(canister/|subnet/|status)';
// Where a site's page can be: the hosts and the pinned domains.
const SITE_DOMAINS = [...HOSTS.map(h => h + '.raw.icp0.io'), ...PINNED_DOMAINS.map(d => d.domain)];

// A page of a repo's site, as a DNR regex. The entrypoint (`path` empty):
// /site/<repo>/ or its index.html, and the root of each domain pinned to
// it. Another page, at an origin of the site's own: that path there, as
// the URL spells it. Either with any query and fragment (a navigation's
// URL is matched with its fragment on). Other paths under /site/ are
// covered by no record and keep the static policy, as does an address at
// an origin of a site's own until its page is checked.
const escape = s => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
// A user name in the URL is no part of the origin, so it is allowed, as
// siteOf allows it. Without `domains`, the site's host only.
const entryRegexOf = (urls, path = '') => '^https://([^/?#@]*@)?(' + urls
  .map(u => escape(u.replace(/^https:\/\//, ''))).join('|') + ')' + (path ? escape(path) : '(index\\.html)?') + '(\\?[^#]*)?(#.*)?$';
const entryRegex = (host, repo, domains = true, path = '') => entryRegexOf([siteUrl(host, repo), ...(domains ? domainsOf(host, repo) : []).map(d => 'https://' + d + '/')], path);
// A rule for one page of a site. Case matters (DNR's default is that it
// does not): /site/Foo/ and /site/foo/ are different sites to siteOf.
const entryCondition = (host, repo, domains = true, path = '') => ({ regexFilter: entryRegex(host, repo, domains, path), isUrlFilterCaseSensitive: true, resourceTypes: ['main_frame'] });
// That page at the domains pinned to a site, and nothing on its host.
const domainCondition = (host, repo, path = '') => ({ regexFilter: entryRegexOf(domainsOf(host, repo).map(d => 'https://' + d + '/'), path), isUrlFilterCaseSensitive: true, resourceTypes: ['main_frame'] });
// The site's part of a page's key in state (keyOf).
const siteKey = key => key.split('\n')[0];

// Session rule ids: one per page, the lowest free from 100 up (below the
// backends' base), remembered in state.
function ruleIdFor(sites, key) {
  if (sites[key] && sites[key].ruleId) return sites[key].ruleId;
  const used = new Set(Object.values(sites).map(s => s.ruleId || 0));
  let id = 100;
  while (used.has(id)) id++;
  if (id >= BACKEND_RULE_BASE) throw new Error('no rule id is free for another page');
  return id;
}

// The pinned policy. On the host, with the canister's sandbox, in place
// of the response's own policy: every site there shares the host, the
// canister sends each page the sandbox and nothing else, and a raw host's
// header is not certified, so what arrives is replaced by what the
// canister would send (`set`).
//
// At the site's pinned domains and at a site host, origins of the site's
// own, as it is, added beside the policy the site sends (`append`): the
// site's header is its own (frame-ancestors, connect-src, whatever its
// _headers file gives), and a browser enforces every policy a response
// carries, each on its own, so nothing the pinned one refuses is let
// through by the site's, nor the other way about. The no-script policies
// the lower-priority rules set on the same response (rules.json, the site
// hosts' dynamic rule) do not apply beside it: a rule may not set a header
// a higher-priority rule has appended to (docs/EXTENSION.md,
// "Measurements", 23). A Content-Security-Policy-Report-Only header is
// another header, which no rule here names.
async function pin(ruleId, host, repo, policy, path = '') {
  const csp = (operation, value) => ({ type: 'modifyHeaders', responseHeaders: [{ header: 'Content-Security-Policy', operation, value }] });
  const addRules = [];
  // On the two hosts a site has one page, its entrypoint: a pinned
  // domain's other pages are pinned at the domain alone.
  if (isSiteHost(host) || !path) addRules.push({ id: ruleId, priority: PINNED_PRIORITY, action: isSiteHost(host) ? csp('append', policy) : csp('set', sandboxed(policy)), condition: entryCondition(host, repo, false, path) });
  if (domainsOf(host, repo).length) {
    addRules.push({ id: DOMAIN_RULE_BASE + ruleId, priority: PINNED_PRIORITY, action: csp('append', policy), condition: domainCondition(host, repo, path) });
  }
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [ruleId, DOMAIN_RULE_BASE + ruleId], addRules });
}

async function unpin(ruleId) {
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [ruleId, DOMAIN_RULE_BASE + ruleId] });
}

// A tab's rules for its calls while it shows a verified site: a block of
// every call to the IC's API from the tab, and over it an allow for each
// canister the site may call, one rule each. Replaced whenever the tab is
// given a verified site (the same site again included: the list may have
// changed), dropped when the tab shows anything else, leaves for another
// origin, or closes. Only on icp-api.io, the host pages are expected to
// use: a call through another IC API host stays blocked, as in Firefox.
// By the tab, not by who sent the call: a site's page on a host is
// sandboxed (SITE_SANDBOX), an origin of its own with no domain, and a
// rule naming initiatorDomains -- the static block in rules.json, which
// still holds the host's other documents and the pinned domains -- does
// not match its requests. A pinned policy lets the page frame nothing, so
// what the tab sends is the page's.
const ruleFor = id => '^https://icp-api\\.io/api/v[0-9]+/canister/' + escape(id) + '/';
const TAB_BLOCK_PRIORITY = 1;
// Every kind of request, as rules.json's block: a form's navigation, a
// link's, a beacon as much as fetch.
const EVERY_TYPE = ['main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'];
const tabRules = (tabId, key, ids) => exclusive(async () => {
  const { backends = {} } = await chrome.storage.session.get('backends');
  // Called on every address change of every tab that leaves a site's
  // origin: nothing held and nothing to hold is nothing to write.
  if (key === null && !backends[tabId]) return;
  const removeRuleIds = (backends[tabId] || { ruleIds: [] }).ruleIds;
  const used = new Set(Object.values(backends).flatMap(b => b.ruleIds));
  let next = BACKEND_RULE_BASE;
  const take = () => {
    while (used.has(next) || removeRuleIds.includes(next)) next++;
    used.add(next);
    return next;
  };
  const addRules = key === null ? [] : [
    { id: take(), priority: TAB_BLOCK_PRIORITY, action: { type: 'block' }, condition: { regexFilter: API_HOSTS, resourceTypes: EVERY_TYPE, tabIds: [tabId] } },
    ...ids.map(id => ({
      id: take(), priority: PINNED_PRIORITY,
      action: { type: 'allow' },
      condition: { regexFilter: ruleFor(id), resourceTypes: ['xmlhttprequest'], tabIds: [tabId] },
    })),
  ];
  if (addRules.length) backends[tabId] = { site: key, ruleIds: addRules.map(r => r.id) };
  else delete backends[tabId];
  await chrome.storage.session.set({ backends });
  if (removeRuleIds.length || addRules.length) await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds, addRules });
});

// A pinned domain's service workers and their caches, removed: one there
// answers the page's requests itself, where no rule of this package sees
// them, and it can only have been registered before the package covered
// the domain (every page there runs no script but the checked page's,
// which registers none). Done at install and at every start, for every
// pinned domain, and again whenever a page there is found controlled.
const clearWorkers = domains => chrome.browsingData.remove({ origins: domains.map(d => 'https://' + d) }, { serviceWorkers: true, cacheStorage: true });
// When each tab last had them removed, so a page that is still controlled
// after that is stopped, not reloaded again.
const clearedFor = new Map();
// What else a domain's origin kept from before it was covered is removed
// once (Shared.clearOnce, with clearOrigin above), and all of it is done
// at install and at every start (Shared.clearAll).

// --- verification ---
const inFlight = new Map();

// Full check: registry record, served bytes, object walk, reference scan,
// the policy to pin, and the backends the page may call -- all as `host`
// serves the site. Concurrent callers for one site share one run.
function verifySite(host, repo, path = '') {
  const key = keyOf(host, repo, path);
  if (inFlight.has(key)) return inFlight.get(key);
  // The core's check and its judging of the backends (Shared.checked),
  // then what it found pinned and kept.
  const run = checked(host, repo, path).then(r => exclusive(() => record(host, repo, r, path)));
  inFlight.set(key, run);
  run.finally(() => inFlight.delete(key)).catch(() => {});
  return run;
}

// Pin (or unpin) what a full check found and store it. A site's pages
// other than its entrypoint are kept up to PAGES of them: past that the
// one checked longest ago goes, its rule with it, and is checked again
// when a tab next loads it.
async function record(host, repo, r, path = '') {
  const sites = await load();
  const key = keyOf(host, repo, path);
  if (path) {
    const others = Object.entries(sites).filter(([k, s]) => k !== key && s.path && siteKey(k) === keyOf(host, repo)).sort((a, b) => a[1].checkedAt - b[1].checkedAt);
    for (const [k, s] of others.slice(0, Math.max(0, others.length - PAGES + 1))) { await unpin(s.ruleId); delete sites[k]; }
  }
  const ruleId = ruleIdFor(sites, key);
  const site = {
    host, repo, path, ruleId, checkedAt: Date.now(),
    // `hash`: the page's own bytes, which for the entrypoint is the
    // record's bundleHash.
    commit: r.record && r.record.commit, bundleHash: r.record && r.record.bundleHash, hash: r.hash || null,
    checks: r.checks, via: r.via, policyError: r.policyError || null,
    backends: r.backends || [], allowedBackends: r.allowedBackends || [], warning: r.warning || '',
  };
  if (r.verified && r.policy) {
    const was = sites[key];
    await pin(ruleId, host, repo, r.policy, path);
    site.status = 'verified';
    // A page loaded before this moment ran under an older rule (or none).
    site.pinnedAt = was && was.status === 'verified' && was.policy === r.policy ? was.pinnedAt : Date.now();
    site.policy = r.policy;
    // What the tab is given to show: the bytes just checked, as text.
    site.text = new TextDecoder().decode(r.bytes);
  } else {
    await unpin(ruleId);
    site.status = r.verified ? 'unpinnable' : 'failed';
  }
  sites[key] = site;
  await save(sites);
  return site;
}

// Quick check on every visit: is the page still the checked bytes? If not
// -- a redeploy, a new record, or something rewriting the page on its way
// here -- run the full check again.
async function recheck(site) {
  try {
    const res = await fetch(siteUrl(site.host, site.repo, site.path), { cache: 'no-store', signal: AbortSignal.timeout(15_000) });
    const bytes = new Uint8Array(await res.arrayBuffer());
    const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), x => x.toString(16).padStart(2, '0')).join('');
    // Served from the site's host still: a redirect means it moved.
    if (res.ok && !res.redirected && hash === (site.hash || site.bundleHash)) return site;
  } catch (_) { /* fall through to the full check */ }
  return verifySite(site.host, site.repo, site.path);
}

// --- tabs: what each one is showing ---
function badge(tabId, state, site) {
  // A verified page with a warning on its backends (ungoverned, or a stale
  // certificate): shown, and said in the core's words.
  if (state === 'verified' && site && site.warning) state = 'warned';
  // The states both workers show (Shared.looks), and Chrome's own: here a
  // page that did not verify is shown with its scripts blocked.
  const look = {
    ...looks(site),
    failed: ['!', '#b3261e', 'NOT verified -- its scripts are blocked'],
    unpinnable: ['!', '#b3261e', 'verified, but its scripts cannot be pinned -- they are blocked'],
    learning: ['...', '#6b6b6b', 'this page says it is an ic-git site: checking whether its canister is a site host; its scripts are blocked until then'],
    none: ['', '#6b6b6b', 'no verdict on this page'],
  }[state];
  chrome.action.setBadgeText({ tabId, text: look[0] }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: look[1] }).catch(() => {});
  chrome.action.setTitle({ tabId, title: 'ic-git verifier: ' + (site ? site.repo + ' ' : '') + look[2] }).catch(() => {});
}

const tell = (tabId, msg) => chrome.tabs.sendMessage(tabId, msg).catch(() => {});

// What visit() gave each tab of a verified site's checked bytes, while it
// is still the tab's answer: { key, navStart, written }. Set as the bytes
// are handed out, marked written when the content script of that same
// navigation reports them shown, and dropped the moment the tab is told
// anything else (a failed refresh, a reload, another page), so a report
// that comes later cannot put OK on a stop page or on another page.
const given = new Map();

// Which site a tab's OK is about, once the badge says it, is kept in
// storage.session as well (Shared.shown, here the page's key), because
// Chrome ends an idle worker (after 30 seconds) and keeps the tab's badge,
// and a worker started again has an empty `given`. moved() reads it there
// when `given` has nothing for the tab; whatever takes a tab's verdict
// back takes this too (`forget`).
const forget = tabId => { given.delete(tabId); shown.drop(tabId); };

// The badge is a verdict on the page at the address the tab shows, and
// Chrome keeps a tab's badge until it is set again. Nothing of this
// package runs on a page it does not cover, nor when a page moves its own
// address (history.pushState loads nothing), so the tab's address is
// watched and a verdict no longer about it is taken back:
// - at an origin of ours, a page that loads reports itself (content.js) and
//   visit() answers it; what is left is a page moving its own address,
//   which keeps OK at an address of the same site: on the two hosts its
//   entrypoint alone (another query or fragment), at an origin of the
//   site's own any address there, since the page still running is the
//   checked one and the whole origin is its site's. At another site's
//   address the page still running is not the one checked for it;
// - anywhere else (an address this package may not even see) the verdict
//   of the page before says nothing, and is cleared.
// The page keeps its backend rules: it is still the page they were judged
// for. A worker started again knows the tab's OK from `shown`; if a load
// has given the tab its answer meanwhile, that answer stands.
const ORIGINS = SITE_DOMAINS.map(d => 'https://' + d);
// An origin of ours: a host's, a pinned domain's, or a known site host's.
const ours = href => { try { return ORIGINS.includes(new URL(href).origin) || SiteHosts.covers(href) || Boolean(SiteHosts.named(SiteHosts.zoneName(href))); } catch (_) { return false; } };
// The tab's "open anyway" exceptions but the one for the page at `href`:
// its rules and its stored entries go.
const disallow = (tabId, href) => exclusive(async () => {
  const { allowed = {} } = await chrome.storage.session.get('allowed');
  const at = siteOf(href);
  const here = at && !own(at) ? allowedKey(tabId, keyOf(at.host, at.repo)) : null;
  const gone = Object.keys(allowed).filter(k => k.startsWith(tabId + ':') && k !== here);
  if (!gone.length) return;
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: gone.flatMap(k => [allowed[k], allowed[k] - ALLOW_BASE + TAB_CALLS_BASE]) });
  for (const k of gone) delete allowed[k];
  await chrome.storage.session.set({ allowed });
});

async function moved(tabId, info, tab) {
  if (!('url' in info) && info.status !== 'loading') return;
  await SiteHosts.ready;
  const href = info.url || (tab && tab.url) || '';
  // "Open anyway" was for the page it was given on, and goes when the tab
  // leaves it, wherever it goes.
  await disallow(tabId, href);
  // Leaving for another origin: the tab's call rules go with its site,
  // whatever it showed, so the next page's calls are not judged by them.
  if (!ours(href)) await tabRules(tabId, null, []);
  const g = given.get(tabId);
  const key = g ? g.key : await shown.get(tabId);
  if (!g && given.has(tabId)) return;
  if (ours(href)) {
    const at = siteOf(href);
    if (key && !(at && keyOf(at.host, at.repo) === siteKey(key))) {
      forget(tabId);
      badge(tabId, 'moved', { repo: siteKey(key).slice(key.indexOf('/') + 1) });
    }
    return;
  }
  forget(tabId);
  // A page that says it is an ic-git site, at a canister not known: what
  // the listener below says of it stands while the tab is at that host
  // (its answer may come before this one, for a canister already read).
  const c = claimed.get(tabId);
  if (c && c.id === SiteHosts.idOf(href)) return badge(tabId, c.state);
  claimed.delete(tabId);
  badge(tabId, 'none');
}
chrome.tabs.onUpdated.addListener(moved);

// A page under /site/ has started loading in `tabId` (its delivered bytes
// already dropped by main.js). Answer at once with what the tab should show,
// then check and tell the tab to reload if anything changes.
async function visit(tabId, href, navStart, contentType, controlled) {
  forget(tabId);
  const at = siteOf(href);
  // A page a service worker answered for (content.js has emptied it): at
  // a pinned domain the domain's workers are removed and the tab loads
  // again from the network -- once; still controlled, it is stopped.
  // Elsewhere (a canister's host, which every site there shares) nothing
  // is removed: the page is stopped.
  if (controlled) {
    // An origin of its own: a pinned domain, or a site host (at its root
    // or any other page).
    const hostId = SiteHosts.covers(href) ? SiteHosts.idOf(href) : null;
    const domain = hostId ? SiteHosts.domain(hostId) : at ? at.domain : DOMAINS().map(d => d.domain).find(d => { try { return new URL(href).origin === 'https://' + d; } catch (_) { return false; } });
    const again = domain && Date.now() - (clearedFor.get(tabId) || 0) < 60_000;
    const cleared = domain && !again && await clearWorkers([domain]).then(() => true, () => false);
    const site = answeredByWorker(at ? at.repo : '', domain, cleared);
    await tabRules(tabId, null, []);
    if (cleared) {
      clearedFor.set(tabId, Date.now());
      badge(tabId, 'checking', site);
      return { status: 'checking', reload: true, site: summary(site, true) };
    }
    badge(tabId, 'failed', site);
    return { status: 'failed', site: summary(site, true) };
  }
  if (at === null) {
    badge(tabId, 'uncovered');
    await tabRules(tabId, null, []);
    // A name under a zone that is no site's: why, as it was last asked.
    const z = SiteHosts.zoneName(href);
    return { status: 'uncovered', ...(z && !SiteHosts.named(z) ? { site: { why: SiteHosts.whyNot(z) } } : {}) };
  }
  const { host, repo, path } = at, key = keyOf(host, repo, path);
  // A page of the site is loading: the site is in use (Shared.inUse).
  visited(host, repo);
  // What the tab may hear of the site: at a pinned domain or a site host,
  // never "open anyway", which would run there what no record attests.
  const sum = site => summary(site, own(at));
  // A document that is not HTML cannot be opened, so the checked bytes
  // cannot replace it: main.js has stopped and emptied it. rules.json
  // types every page here as text/html, so a response that still is not
  // is this navigation's fault, not the site's, and is not remembered.
  if (contentType !== 'text/html') {
    // Not to be opened anyway either: main.js has emptied the document.
    const site = { repo, status: 'failed', openAnyway: false, checks: [{ id: 'X', ok: false, label: 'the page arrives as an HTML document', detail: 'it arrived as ' + contentType + ', which the checked page cannot replace' }] };
    badge(tabId, 'failed', site);
    await tabRules(tabId, null, []);
    return { status: 'failed', site: sum(site) };
  }
  if (!own(at) && await allowed(tabId, key)) {
    // "Open anyway": the bytes as served now, unchecked, as the user chose.
    badge(tabId, 'allowed', { repo });
    const res = await fetch(siteUrl(host, repo), { cache: 'no-store' });
    return { status: 'allowed', text: await res.text(), site: { repo } };
  }
  const sites = await load();
  const known = sites[key];

  const failSoft = e => {
    const site = { repo, status: 'failed', checks: [{ id: 'X', ok: false, label: 'check the site', detail: e.message || String(e) }] };
    forget(tabId);
    badge(tabId, 'failed', site);
    tell(tabId, { type: 'result', status: 'failed', reload: false, site: sum(site) });
  };

  // Loaded under this site's pinned policy: show the cached checked bytes
  // now, and refresh behind them. A new record, or a page that no longer
  // verifies, reloads the tab, which then gets the new answer.
  if (known && known.status === 'verified' && known.pinnedAt <= navStart && known.text) {
    // Not OK yet: the tab is not showing the page until it is written.
    badge(tabId, 'checking', known);
    given.set(tabId, { key, navStart, written: false });
    // This tab's calls: the site's judged backends, before the page runs.
    await tabRules(tabId, key, known.allowedBackends || []);
    const fresh = Date.now() - known.checkedAt < REFRESH_MINUTES * 60_000;
    (fresh ? recheck(known) : verifySite(host, repo, path)).then(async site => {
      const g = given.get(tabId);
      if (site.status !== 'verified' || site.policy !== known.policy || site.bundleHash !== known.bundleHash || site.hash !== known.hash) {
        forget(tabId);
        tell(tabId, { type: 'result', status: site.status, reload: true, site: sum(site) });
      } else {
        if (site.warning !== known.warning && g && g.key === key && g.written) badge(tabId, 'verified', site);
        if (JSON.stringify(site.allowedBackends) !== JSON.stringify(known.allowedBackends)) await tabRules(tabId, key, site.allowedBackends || []);
      }
    }, failSoft);
    return { status: 'verified', text: known.text, site: sum(known) };
  }
  // First visit, a stale state, or one that did not verify: check again
  // now. Only a verified result is reused -- a failure may have been a
  // proxy that is since gone, or a record since republished, and the
  // check costs seconds. Then reload under the pinned policy (this load's
  // policy is the static one, which would refuse the verified scripts
  // too), or stop.
  badge(tabId, 'checking', { repo });
  await tabRules(tabId, null, []);
  verifySite(host, repo, path).then(async site => {
    const reload = site.status === 'verified';
    // The tab's rules before the reload: its first call is already allowed.
    if (reload) await tabRules(tabId, key, site.allowedBackends || []);
    badge(tabId, reload ? 'checking' : site.status, site);
    tell(tabId, { type: 'result', status: site.status, reload, site: sum(site) });
  }, failSoft);
  return { status: 'checking', site: { repo } };
}

// The content script has written what visit() gave the tab (`ok`), or found
// it could not. Only now does a verified page's badge say OK, and only if
// those bytes are still the tab's answer and the site still in the state
// they were given under.
async function written(tabId, host, repo, ok, navStart, ownOrigin, path = '') {
  const key = keyOf(host, repo, path);
  if (!ok) {
    // The tab shows the stop page: it may call nothing.
    forget(tabId);
    badge(tabId, 'failed', { repo });
    await tabRules(tabId, null, []);
    return { ok: true };
  }
  if (!ownOrigin && await allowed(tabId, key)) return { ok: true }; // its badge already warns
  const g = given.get(tabId);
  if (!g || g.key !== key || g.navStart !== navStart) return { ok: true }; // told otherwise since
  const site = (await load())[key];
  // Read after an await: the tab may have been told otherwise meanwhile.
  if (given.get(tabId) === g && site && site.status === 'verified' && site.pinnedAt <= navStart) {
    g.written = true;
    shown.set(tabId, key);
    badge(tabId, 'verified', site);
  }
  return { ok: true };
}

// "Open anyway": run this tab's copy of the site without the pinned
// policy, until the tab closes. Behind a deliberate second click in the
// page; recorded so the badge keeps saying so. On the site's host only,
// never at a pinned domain, the origin a wallet signs at.
// Its rule ids and stored entries go through the same queue as the sites':
// two tabs allowed together would otherwise take the same id.
const allow = (tabId, host, repo) => exclusive(async () => {
  const { allowed = {} } = await chrome.storage.session.get('allowed');
  const key = allowedKey(tabId, keyOf(host, repo));
  const id = allowed[key] || Math.max(ALLOW_BASE, ...Object.values(allowed)) + 1;
  allowed[key] = id;
  await chrome.storage.session.set({ allowed });
  // Its calls too: a page run unverified is run as it is, backends
  // included. The rule names the tab alone (a sandboxed page names no
  // initiator), so it lasts only while the tab shows this page: the tab
  // moving anywhere else takes it away (moved, disallow), and a site the
  // tab goes on to is judged as its own.
  const calls = id - ALLOW_BASE + TAB_CALLS_BASE;
  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: [id, calls],
    addRules: [{
      id, priority: ALLOW_PRIORITY,
      // Run as the canister serves it: sandboxed, and nothing more. Not
      // the response's own header, which a raw host does not certify.
      action: { type: 'modifyHeaders', responseHeaders: [{ header: 'Content-Security-Policy', operation: 'set', value: SITE_SANDBOX }] },
      condition: { ...entryCondition(host, repo, false), tabIds: [tabId] },
    }, {
      id: calls, priority: ALLOW_PRIORITY,
      action: { type: 'allow' },
      // By the tab alone: the page is sandboxed, and its calls name no
      // initiator domain (tabRules).
      condition: { regexFilter: API_HOSTS, resourceTypes: ['xmlhttprequest'], tabIds: [tabId] },
    }],
  });
});

chrome.tabs.onRemoved.addListener(tabId => {
  forget(tabId);
  claimed.delete(tabId);
  tabRules(tabId, null, []);
  return exclusive(async () => {
    const { allowed = {} } = await chrome.storage.session.get('allowed');
    const gone = Object.keys(allowed).filter(k => k.startsWith(tabId + ':'));
    if (!gone.length) return;
    await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: gone.flatMap(k => [allowed[k], allowed[k] - ALLOW_BASE + TAB_CALLS_BASE]) });
    for (const k of gone) delete allowed[k];
    await chrome.storage.session.set({ allowed });
  });
});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  const tabId = sender.tab && sender.tab.id;
  if (tabId === undefined) return false;
  // Which sites are site hosts is in storage, read once a worker starts.
  const where = msg.type === 'visit' || msg.type === 'written' ? msg.url : sender.url;
  settled(where).then(() => {
    // A visit names its site by URL, and so does the report that its page
    // was written (the page's code may since have changed the address); the
    // other messages name a repo, on the host of the page that sends them.
    const at = siteOf(where);
    const here = at && (msg.type === 'visit' || at.repo === msg.repo) ? at : null;
    const work = msg.type === 'visit' ? visit(tabId, msg.url, msg.navStart, msg.contentType, msg.controlled === true)
      : !here ? Promise.reject(new Error('this page is no site\'s entrypoint'))
      : msg.type === 'written' ? written(tabId, here.host, here.repo, msg.ok === true, msg.navStart, own(here), here.path)
      : msg.type === 'allow' ? (own(here) ? Promise.reject(new Error('no page at an origin of its own is opened unchecked')) : allow(tabId, here.host, here.repo).then(() => ({ ok: true })))
      // "Check again", at a pinned domain: where its site is served is asked
      // again first, since that may be what changed.
      : msg.type === 'retry' ? (!here.domain ? Promise.resolve() : SiteHosts.zoneName(where) ? nameAt(here.domain, true) : resolveRepo(here.repo, true)).then(() => {
        const now = siteOf(where) || here;
        return verifySite(now.host, now.repo, now.path).then(site => ({ status: site.status, site: summary(site, own(now)) }));
      })
      : Promise.resolve({ error: 'unknown message' });
    const repo = msg.repo || (at && at.repo) || undefined;
    return work.then(reply, e => reply({ status: 'failed', site: { repo, checks: [{ id: 'X', ok: false, label: 'check the site', detail: e.message }] } }));
  });
  return true;
});

// A page at a canister's icp0.io host that says it is an ic-git site, at a
// canister not yet known (site-hosts.js): rules.json's rule 18 has run
// none of its script, and no content script of ours runs there. Its
// canister is read; if it is a site host, it is covered now, and the tab
// loads again under its rules. If not, the page keeps running nothing.
// `claimed`: such a tab's canister and badge, for moved().
const claimed = new Map();
chrome.webRequest.onHeadersReceived.addListener(d => {
  const id = SiteHosts.idOf(d.url);
  if (!id || !SiteHosts.claims(d.responseHeaders)) return;
  SiteHosts.ready.then(async () => {
    if (SiteHosts.known.has(id)) return;
    const say = state => { if (d.tabId >= 0) { claimed.set(d.tabId, { id, state }); badge(d.tabId, state); } };
    say('learning');
    const host = await SiteHosts.learn(id);
    if (d.tabId < 0) return;
    // Only if the tab still shows that host: it may have gone on meanwhile.
    const tab = await chrome.tabs.get(d.tabId).catch(() => null);
    if (!tab || SiteHosts.idOf(tab.url || '') !== id) return;
    if (host) { claimed.delete(d.tabId); chrome.tabs.reload(d.tabId).catch(() => {}); } else say('claims');
  });
}, { urls: ['https://*.icp0.io/*'], types: ['main_frame'] }, ['responseHeaders']);

// What both workers do at install, at every start and every ten minutes
// (shared.js): what each domain's origin kept from before it was covered
// is removed, the site hosts' rules and content scripts are made again,
// and what is pinned is kept current -- a republished record or a redeploy
// changes the policy, and the next visit should not be the one to find
// out. With this worker's own of each.
Shared.setup({ clearOrigin, clearWorkers, forgetSites, verifySite });
