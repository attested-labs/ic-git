// ic-git verifier for Firefox -- background. Design: docs/EXTENSION.md.
//
// Firefox lets an extension hold a response (webRequest.filterResponseData),
// so here the page that loads is the page that arrived, byte for byte, and
// only if it is the recorded one:
//
// - onHeadersReceived, before any body: make sure the site is verified
//   (waiting for the check on a first visit) and set the policy
//   derivePolicy pins for it -- or script-src 'none' if it did not verify.
// - onBeforeRequest's filter holds every byte of the body. If what arrived
//   hashes to the verified record, and the right policy went out with its
//   headers, the bytes are released unchanged. Otherwise those delivered
//   bytes are checked against the record themselves; if they pass (a new
//   deploy), a one-line refresh loads them again under their own policy,
//   and if not, the tab gets a bare document under the shared stop page.
//
// Nothing of a held response reaches the parser before that decision, so
// a tampered page is neither shown nor run, and makes no requests.
//
// Every other document of the two hosts runs no script at all (HOST_DOCS):
// script at any address of a host is on the checked page's origin.
//
// And what a verified page talks to (docs/GOVERNANCE.md, section 4): every
// call a /site/ page makes to the IC's API, of whatever kind (API_FILTER),
// is held in onBeforeRequest until
// the canister it names has been judged from a certified read -- a governed
// backend running its approved build, a system canister of the NNS, or,
// with a warning, an ungoverned one -- and cancelled otherwise. The judging
// is checkBackends', shared with Chrome and the loader; the known backends
// are judged with the site, so its first calls do not wait, and an
// unknown one is judged as it is called.
//
// Two hosts serve sites (docs/CANISTER_SPLIT.md): ic-git until the canister
// split, the git canister after, when ic-git's /site/ URLs redirect there.
// A site is a repo on one host, checked as that host serves it. The
// gateways serve the same canisters at other hosts, where nothing here
// runs: rules.json blocks every navigation to a page under /site there.
//
// A site may also be served at a domain of its own, a whole origin. The
// domains the core pins (Verifier.DEFAULTS.domains) are covered as the
// hosts are: a pinned domain's entrypoint is that site's, held and checked
// against the site's record as the git canister serves it on its own host,
// whose DNS no one can point elsewhere -- or, when the site has a site
// host, as that host serves it at its own origin (SiteHosts.hostFor).
//
// At an origin of a site's own (a pinned domain, a site host) every
// address is a page of the site if the recorded commit holds an HTML page
// for it: the file at that path, a directory's index.html, or the
// bundle's 200.html, which the serving answers every other address with
// (Verifier.verify with `path`). Each is held and checked as the
// entrypoint is, and goes out under a policy of its own. A page that
// moves its own address within its origin (history.pushState, as an
// app's router does) loads nothing: the checked page is still the one
// running, and its verdict stands. Never taken from the domain: a service worker
// there (one registered before this package covered the domain answers a
// navigation itself, which no filter holds), "open anyway", the headers
// STRIP names, and a redirect off the domain.
//
// A site may also have a site host (site-hosts.js): a canister of its own,
// at https://<id>.icp0.io, an origin of its own. Site hosts are learned,
// not pinned; one known is covered as a pinned domain is (held, checked,
// none of the above taken), but its page is checked where it is: verify
// with `siteHost`, which reads the repo from the host's certified answer.
// The listeners below hear every icp0.io host, and act on a known site
// host's pages, the two hosts' and a page that says it is an ic-git site
// at a host not known: that one is held while its canister is read, and
// asked for again once it is known, or given no script if it is not one.
//
// What this worker and Chrome's do alike is in shared.js (Shared), one
// copy for both, loaded before this file: which page of which site a URL
// is, the stored state, the registry's two endpoints, what a tab is told,
// the upkeep. What is here is Firefox's own: the listeners that hold a
// response, set its headers, and judge a page's calls.
// Everything Firefox removes for one host that a page there keeps and
// reads back, or that answers for it: removed once, when the origin is
// first covered (clearOrigin). Firefox removes the Cache API's storage for
// no single host, and a tab's sessionStorage is the tab's.
const ORIGIN_DATA = { serviceWorkers: true, cookies: true, localStorage: true, indexedDB: true };
const clearOrigin = o => browser.browsingData.remove({ hostnames: [new URL(o).hostname] }, ORIGIN_DATA);
SiteHosts.setup({
  scripts: [{ id: 'site-hosts', js: ['content.js'] }],
  clear: clearOrigin,
  // The registry as check() reads it: both endpoints, which must agree.
  options: () => ({ provider: twoRpcs, providerOnly: true, providerName: 'two RPCs' }),
});

// From shared.js, as Chrome's worker has them. A site's page is at
// entryUrl here (Shared.siteUrl).
const { HOSTS, own, originOf, PINNED_DOMAINS, DOMAINS, REFRESH_MINUTES, SITE_SANDBOX, sandboxed, twoRpcs,
  exclusive, load, PAGES, siteUrl: entryUrl, keyOf, siteOf, allowedKey, allowed, summary, shown, looks, answeredByWorker, checked,
  visited, nameAt, resolveRepo, settled } = Shared;
const ZONES = Verifier.DEFAULTS.zones;
const domainOrigin = d => 'https://' + d.domain;
// Every origin a site's page can be at, a zone's names as one pattern:
// what checkHosts asks the browser whether this package may reach.
const SITE_ORIGINS = [...HOSTS.map(originOf), ...PINNED_DOMAINS.map(domainOrigin), ...ZONES.map(z => 'https://*.' + z)];
const BLOCK = "script-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'";
// A policy set here on a host's /site/ page replaces the page's, so it
// carries the git canister's sandbox (Shared.SITE_SANDBOX, sandboxed); at
// a pinned domain or a site host, origins of the site's own, the policy
// the site sends stays, and this extension's is added beside it (the page
// listener).
const onHost = url => { try { const o = new URL(url).origin; return HOSTS.some(h => o === originOf(h)); } catch (_) { return false; } };
// Response headers no page under /site/ or at a pinned domain is given,
// nor any other response from a pinned domain:
// each acts after the page is checked, as the network says -- moves the
// tab (refresh), fetches or prefetches (link, speculation-rules), keeps
// state or reports at the origin (set-cookie, clear-site-data, nel,
// report-to, reporting-endpoints), or saves the body as a file of the
// origin (content-disposition). Chrome's static rules strip the same.
const STRIP = ['refresh', 'link', 'speculation-rules', 'set-cookie', 'clear-site-data', 'nel', 'report-to', 'reporting-endpoints', 'content-disposition'];
const keep = headers => headers.filter(h => !STRIP.includes(h.name.toLowerCase()));
const BARE = '<!doctype html><html><head><meta charset="utf-8"><title>ic-git verifier</title></head><body></body></html>';
const REFRESH = '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="0"><title>ic-git verifier</title></head><body></body></html>';
// A page held (`held`): under /site/ on a host, any page at a pinned domain
// or a known site host. FILTER hears every icp0.io host too, since which
// are site hosts is learned.
const FILTER = { urls: [...HOSTS.map(h => originOf(h) + '/site/*'), ...PINNED_DOMAINS.map(d => domainOrigin(d) + '/*'), ...ZONES.map(z => 'https://*.' + z + '/*'), 'https://*.icp0.io/*'], types: ['main_frame'] };
// Every response from a pinned domain or a known site host: the page's own
// requests there are answered by it too, and lose the same headers
// (STRIP).
const DOMAIN_FILTER = { urls: [...PINNED_DOMAINS.map(d => domainOrigin(d) + '/*'), ...ZONES.map(z => 'https://*.' + z + '/*'), 'https://*.icp0.io/*'] };

// Every document of the two hosts but a page under /site/ (FILTER's): no
// script either. Script at any address of a host is on the checked page's
// origin, and could reach into a checked tab it opens (a gateway lying
// about a path no record covers is enough); the hosts serve no page that
// needs any outside /site/.
const HOST_DOCS = { urls: HOSTS.map(h => originOf(h) + '/*'), types: ['main_frame', 'sub_frame'] };
// The IC's API, on every host that serves it; pages use icp-api.io. The
// others need host permissions MV3 Firefox grants on install but not on
// an update, so whether a call through them can be cancelled is checked
// at start and said on the badge.
// Every kind of request that can carry a call: fetch and XHR, a beacon or
// a ping (navigator.sendBeacon, <a ping>), a form's navigation, a frame,
// a socket -- not only XHR, which a page wanting past the judging would
// simply not use.
const API_FILTER = { urls: ['https://icp-api.io/*', 'https://icp0.io/*', 'https://*.icp0.io/*', 'https://ic0.app/*', 'https://*.ic0.app/*'],
  types: ['xmlhttprequest', 'beacon', 'ping', 'websocket', 'other', 'object', 'sub_frame', 'main_frame', 'csp_report'] };
// Canister calls, subnet reads and the status endpoint, under /api/vN/:
// not a canister's own /api/ routes on the gateway (ic-git's JSON API,
// whatever a repo is named).
const API_PATH = /^\/api\/v[0-9]+\/(canister\/|subnet\/|status)/;
const CANISTER_PATH = /^\/api\/v[0-9]+\/canister\/([a-z0-9-]+)\//;
let hostsNote = '';
browser.permissions.contains({ origins: ['https://*.icp0.io/*', 'https://*.ic0.app/*'] }).then(ok => {
  if (!ok) hostsNote = ' (calls through icp0.io or ic0.app cannot be cancelled, and no site host at icp0.io is checked: grant the extension those sites in its permissions)';
}).catch(() => {});
// The site origins this extension may not act on. On an origin it lacks,
// none of its listeners or its content script run, so a page there would
// load unchecked; an update does not grant an origin a package newly asks
// for (the git canister's host, which 0.3.0 asks for; a pinned domain).
// So a missing one is said on every tab's badge, and a redirect to it from
// an origin it holds is cancelled (onHeadersReceived).
const missingOrigins = new Set();
async function checkHosts() {
  for (const o of SITE_ORIGINS) {
    const ok = await browser.permissions.contains({ origins: [o + '/*'] }).catch(() => false);
    if (ok) missingOrigins.delete(o); else missingOrigins.add(o);
  }
  const text = missingOrigins.size ? '!' : '';
  browser.action.setBadgeText({ text }).catch(() => {});
  if (missingOrigins.size) {
    browser.action.setBadgeBackgroundColor({ color: '#b3261e' }).catch(() => {});
    browser.action.setTitle({ title: 'ic-git verifier: it cannot check sites on ' + [...missingOrigins].join(', ') + ' -- grant it that site in its permissions; until then, a redirect there is stopped' }).catch(() => {});
  }
}
const hostsChecked = checkHosts();
browser.permissions.onAdded.addListener(checkHosts);
browser.permissions.onRemoved.addListener(checkHosts);

const hex = bytes => Array.from(bytes, x => x.toString(16).padStart(2, '0')).join('');
const sha256 = async bytes => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
// The origin of its own a URL is at -- a pinned domain, or a known site
// host's <id>.icp0.io -- as a host name, or undefined.
const domainAt = href => {
  if (SiteHosts.covers(href)) return SiteHosts.domain(SiteHosts.idOf(href));
  try { const o = new URL(href).origin; return (DOMAINS().find(d => domainOrigin(d) === o) || {}).domain || SiteHosts.zoneName(href) || undefined; } catch (_) { return undefined; }
};
// Whether a URL is a page under /site/ on one of the hosts, or any page at
// a pinned domain or a known site host: a page this extension holds.
const held = href => {
  try {
    const u = new URL(href);
    return HOSTS.some(h => u.origin === originOf(h)) && u.pathname.startsWith('/site/') || PINNED_DOMAINS.some(d => u.origin === domainOrigin(d)) || Boolean(SiteHosts.zoneName(href)) || SiteHosts.covers(href);
  } catch (_) { return false; }
};
// A response at an icp0.io host, but the two hosts' and a known site
// host's, that says it is a page of an ic-git site (site-hosts.js).
const claims = d => {
  let host = '';
  try { host = new URL(d.url).hostname; } catch (_) { return false; }
  return host.endsWith('.icp0.io') && !HOSTS.some(h => host === h + '.raw.icp0.io') && !SiteHosts.covers(d.url) && SiteHosts.claims(d.responseHeaders);
};
// Its headers: no script, nothing that acts (STRIP).
const inert = headers => [...keep(headers).filter(h => h.name.toLowerCase() !== 'content-security-policy'), { name: 'Content-Security-Policy', value: BLOCK }];

// --- state (storage.session: it outlives this event page, not the browser) ---
// Read and written as in Chrome (Shared.load, Shared.exclusive). A site's
// pages other than its entrypoint are kept up to PAGES of them: past that
// the one checked longest ago goes, and is checked again when a tab next
// loads it.
const remember = site => exclusive(async () => {
  const sites = await load();
  const key = keyOf(site.host, site.repo, site.path);
  if (site.path) {
    const others = Object.entries(sites).filter(([k, s]) => k !== key && s.path && s.host === site.host && s.repo === site.repo).sort((a, b) => a[1].checkedAt - b[1].checkedAt);
    for (const [k] of others.slice(0, Math.max(0, others.length - PAGES + 1))) delete sites[k];
  }
  sites[key] = site;
  await browser.storage.session.set({ sites });
});
// What is kept of a site, whichever of its pages was checked: its
// entrypoint's entry first.
const entriesOf = (sites, host, repo) => Object.values(sites).filter(s => s.host === host && s.repo === repo).sort((a, b) => (a.path ? 1 : 0) - (b.path ? 1 : 0));
// A domain is another site's than it was, or a site's for the first time
// (Shared.nameAt, Shared.resolveRepo): every page kept for the sites it
// was and is goes, to be checked again at the next visit. Nothing else is
// held for a page here -- no rule, as in Chrome -- so this is all of it.
// Until 2026-12 this worker kept them: a page checked where the domain's
// site was served before stayed, read again by nothing but the refresh.
// With `host`, the sites of these repos on that host alone (the refresh,
// for a site not in use).
const forgetSites = (repos, host) => exclusive(async () => {
  const sites = await load();
  const gone = Object.keys(sites).filter(k => repos.includes(sites[k].repo) && (!host || sites[k].host === host));
  if (!gone.length) return;
  for (const k of gone) delete sites[k];
  await browser.storage.session.set({ sites });
  // Asked from the listeners that hold a response: one that failed there
  // would let the response through as it came. A page not dropped is
  // only checked again later than it might be.
}).catch(() => {});

// --- verification ---
// The site as `host` serves it. With `delivered`, the core checks those
// bytes -- the ones that actually arrived -- instead of fetching the page
// again.
async function check(host, repo, delivered, path = '') {
  const url = entryUrl(host, repo, path);
  const via = delivered
    ? (u, init) => (u === url ? Promise.resolve(new Response(delivered, { status: 200 })) : fetch(u, init))
    : undefined;
  // The core's check and its judging of the backends (Shared.checked):
  // they are judged with the site so its first calls find their verdicts
  // waiting.
  const r = await checked(host, repo, path, via);
  return {
    host, repo, path, checkedAt: Date.now(),
    status: r.verified && r.policy ? 'verified' : r.verified ? 'unpinnable' : 'failed',
    // `hash`: the page's own bytes, which for the entrypoint is the
    // record's bundleHash.
    commit: r.record && r.record.commit, bundleHash: r.record && r.record.bundleHash, hash: r.hash || null,
    policy: r.policy || null, policyError: r.policyError || null, checks: r.checks, via: r.via,
    backends: r.backends, warning: r.warning,
  };
}

// The verdict on one canister a page of the site is calling, from the
// site's judged backends or, for one not among them, a judgment made now.
// A verdict from a certified read is kept with the site until its next
// check; an unreadable one is not, since the next call may well read.
async function backend(host, repo, canisterId) {
  // The page that calls may have moved its own address since it loaded, so
  // the verdicts are looked for with every page kept of its site.
  const kept = entriesOf(await load(), host, repo);
  const site = kept[0];
  const key = site && keyOf(host, repo, site.path);
  const known = kept.flatMap(s => s.backends || []).find(b => b.canister === canisterId);
  if (known) return known;
  const be = await Verifier.checkBackends(repo, { provider: twoRpcs, providerOnly: true, providerName: 'two RPCs', canisters: [canisterId] })
    .catch(e => ({ backends: [{ canister: canisterId, kind: 'unreadable', ok: false, warn: false, detail: e.message || String(e) }] }));
  const b = be.backends[0];
  if (site && b.kind !== 'unreadable') await exclusive(async () => {
    const sites = await load();
    const s = sites[key];
    if (s && !(s.backends || []).some(x => x.canister === canisterId)) { s.backends = [...(s.backends || []), b]; await browser.storage.session.set({ sites }); }
  });
  return b;
}

// The site's own state, from a fresh fetch. Concurrent callers share a run.
const inFlight = new Map();
function verifySite(host, repo, path = '') {
  const key = keyOf(host, repo, path);
  if (inFlight.has(key)) return inFlight.get(key);
  const run = check(host, repo, undefined, path).then(async site => { await remember(site); return site; });
  inFlight.set(key, run);
  run.finally(() => inFlight.delete(key)).catch(() => {});
  return run;
}

const failedSite = (host, repo, e, path = '') => ({
  host, repo, path, status: 'failed', checkedAt: Date.now(),
  checks: [{ id: 'X', ok: false, label: 'check the site', detail: e.message || String(e) }],
});

// A pinned domain's service workers, removed: one there answers a page's
// requests itself, where no listener of this extension holds them, and it
// can only have been registered before the package covered the domain
// (every page there runs no script but the checked page's, which
// registers none). Done at install and at every start, for every pinned
// domain, and again whenever a page there is found controlled.
const clearWorkers = domains => browser.browsingData.remove({ hostnames: domains }, { serviceWorkers: true });
// When each tab last had them removed, so a page that is still controlled
// after that is stopped, not reloaded again; and when each was last
// reloaded for a page at a pinned domain that arrived unheld.
const clearedFor = new Map(), unheld = new Map();
// What else a domain's origin kept from before it was covered is removed
// once (Shared.clearOnce, with clearOrigin above), and all of it is done
// at install and at every start (Shared.clearAll), when the site hosts'
// rules and content scripts are made again too.

// --- tabs ---
function badge(tabId, state, site) {
  if (tabId < 0) return;
  if (state === 'verified' && site && site.warning) state = 'warned';
  // The states both workers show (Shared.looks), and Firefox's own: here a
  // page that did not verify was not loaded, a call can be cancelled, and
  // an OK says which calls cannot be (hostsNote).
  const both = looks(site);
  const look = {
    ...both,
    verified: [both.verified[0], both.verified[1], both.verified[2] + hostsNote],
    warned: [both.warned[0], both.warned[1], both.warned[2] + hostsNote],
    blockedCall: ['!', '#b3261e', 'verified, but a call it made was cancelled: ' + (site && site.blocked || '')],
    failed: ['!', '#b3261e', 'NOT verified -- the page was not loaded'],
    unpinnable: ['!', '#b3261e', 'verified, but its scripts cannot be pinned -- the page was not loaded'],
    unreachable: ['!', '#b3261e', 'moved to a site this extension has no permission for -- grant it in the extension\'s permissions; the page was not loaded'],
    learning: ['...', '#6b6b6b', 'this page says it is an ic-git site: checking whether its canister is a site host; it is held until then'],
    movedAway: ['!', '#b3261e', 'its domain answered with a move to another site, which was stopped: the site there never sends one'],
  }[state];
  // A tab's own values override the defaults checkHosts sets, so a missing
  // site host is said here too. Firefox resets them when the tab navigates,
  // so a page on a host this extension cannot see shows the defaults, not
  // the verdict of the page before it.
  const missing = missingOrigins.size ? '; and it cannot check sites on ' + [...missingOrigins].join(', ') + ' until you grant it that site in its permissions' : '';
  browser.action.setBadgeText({ tabId, text: look[0] }).catch(() => {});
  browser.action.setBadgeBackgroundColor({ tabId, color: look[1] }).catch(() => {});
  browser.action.setTitle({ tabId, title: 'ic-git verifier: ' + (site ? site.repo + ' ' : '') + look[2] + missing }).catch(() => {});
}

// What each tab's latest navigation came to, for the content script. A
// decision is bound to its request: deciding can take a network check,
// and a tab that navigated on meanwhile must not hear about the page it
// left as if it were the page it is on.
const latest = new Map();  // tabId -> requestId of its latest navigation
const results = new Map(); // tabId -> { url, status, site } of that navigation
// Where a tab's OK was reached, while the badge says it, is kept in
// storage.session as well (Shared.shown, here the page's URL), because
// Firefox ends an idle background page and keeps the tab's badge, and one
// started again has an empty `results`. moved() reads it there when
// `results` has nothing for the tab.
function settle(d, status, site) {
  if (latest.get(d.tabId) !== d.requestId) return;
  results.set(d.tabId, { url: d.url, status, site: site ? summary(site, Boolean(domainAt(d.url))) : undefined });
  if (status === 'verified') shown.set(d.tabId, d.url); else shown.drop(d.tabId);
  badge(d.tabId, status, site);
}

// --- the headers: which policy this response goes out with ---
const applied = new Map(); // requestId -> the policy set on its headers
// Tabs at a page that says it is an ic-git site, at a host not known: the
// host and what the tab's badge says of it ('learning', 'claims'), for
// moved().
const claimed = new Map();

// A page at an icp0.io host not known that says it is a page of an ic-git
// site: held here while its canister is read (SiteHosts.learn). A site
// host is known from then on, and the same address is asked for again,
// now held and checked as its pages are; anything else is given no script
// and nothing that acts, as a page no record covers.
async function unknown(d) {
  const id = SiteHosts.idOf(d.url);
  const say = state => { if (d.tabId >= 0) { claimed.set(d.tabId, { host: new URL(d.url).hostname, state }); badge(d.tabId, state); } };
  if (id) {
    say('learning');
    // Asked for again. This response's headers that act are gone already
    // (the listener before this one), a cookie above all.
    if (await SiteHosts.learn(id)) { claimed.delete(d.tabId); return { redirectUrl: d.url }; }
  }
  say('claims');
  return { responseHeaders: inert(d.responseHeaders) };
}

// First of the header listeners, and answered at once: a page or a frame
// that says it is an ic-git site, at an icp0.io host not known, loses the
// headers that act and runs no script, whatever comes of it below.
// Firefox applies the header changes of the listeners heard before one
// that redirects, and none of its own or of those after it; and it keeps
// a redirected response's cookie. Before the known hosts are read, a known
// host's page may be taken for one not known here: the page listener
// below, heard after this one, sets its headers as they should be.
browser.webRequest.onHeadersReceived.addListener(d => (claims(d) ? { responseHeaders: inert(d.responseHeaders) } : {}),
  { urls: ['https://*.icp0.io/*'], types: ['main_frame', 'sub_frame'] }, ['blocking', 'responseHeaders']);

browser.webRequest.onHeadersReceived.addListener(async d => {
  await settled(d.url);
  // An icp0.io page this extension does not hold: nothing to do, unless it
  // says it is an ic-git site.
  if (!held(d.url)) return claims(d) && ![301, 302, 303, 307, 308].includes(d.statusCode) ? unknown(d) : {};
  // A redirect (ic-git's old /site/ URLs after the cut) loads no page here:
  // the page it leads to is held and checked on its own host.
  if ([301, 302, 303, 307, 308].includes(d.statusCode)) {
    // ...unless it leads to a site host this extension may not act on,
    // where the page would load unchecked: stopped instead.
    await hostsChecked;
    const loc = (d.responseHeaders.find(h => h.name.toLowerCase() === 'location') || {}).value;
    let to = null;
    try { to = new URL(loc, d.url).origin; } catch (_) { /* no usable Location: nothing to follow */ }
    if (to && missingOrigins.has(to)) { badge(d.tabId, 'unreachable', { repo: (siteOf(d.url) || {}).repo || '' }); return { cancel: true }; }
    // ...or that leaves a pinned domain or a site host: the site there never
    // sends one elsewhere, and a hijacked one would take the tab where
    // nothing of this extension runs.
    const from = domainAt(d.url);
    if (from && to !== 'https://' + from) { badge(d.tabId, 'movedAway', { repo: (siteOf(d.url) || {}).repo || '' }); return { cancel: true }; }
    // One let through loses the headers that act (STRIP) too: a cookie or
    // Clear-Site-Data on it would act before the page it leads to is
    // checked.
    return { responseHeaders: keep(d.responseHeaders) };
  }
  const at = siteOf(d.url);
  let policy = BLOCK;
  if (at !== null) {
    const { host, repo, path } = at;
    // A page of the site is loading: the site is in use (Shared.inUse).
    visited(host, repo);
    if (!own(at) && await allowed(d.tabId, keyOf(host, repo))) {
      // Run as the canister serves it: sandboxed, and nothing more. Not the
      // response's own header, which a raw host does not certify.
      applied.set(d.requestId, null);
      const headers = keep(d.responseHeaders).filter(h => h.name.toLowerCase() !== 'content-security-policy');
      headers.push({ name: 'Content-Security-Policy', value: SITE_SANDBOX });
      return { responseHeaders: headers };
    }
    let site = (await load())[keyOf(host, repo, path)];
    if (!site || site.status !== 'verified' || Date.now() - site.checkedAt > REFRESH_MINUTES * 60_000) {
      badge(d.tabId, 'checking', { repo });
      site = await verifySite(host, repo, path).catch(e => failedSite(host, repo, e, path));
    }
    if (site.status === 'verified') policy = site.policy;
  }
  // The policy as recorded: decide() compares it with the site's. What the
  // page gets on a host has the sandbox too (FILTER's host URLs are all
  // under /site/), in place of the response's own policy, which a raw
  // host does not certify. At an origin of the site's own (a pinned
  // domain, a site host) the policy the site sends stays and this one is
  // added beside it: Firefox joins the two into one header, which a
  // browser reads as two policies and enforces each (docs/EXTENSION.md,
  // "Measurements", 24). A Content-Security-Policy-Report-Only header is
  // another header, and is left as it came.
  applied.set(d.requestId, policy);
  const shared = onHost(d.url);
  const headers = keep(d.responseHeaders).filter(h => !(h.name.toLowerCase() === 'content-type' || (shared && h.name.toLowerCase() === 'content-security-policy')));
  headers.push({ name: 'Content-Security-Policy', value: shared ? sandboxed(policy) : policy });
  // What the tab gets is HTML (decide): the recorded page, which check E
  // read as UTF-8 HTML, or a document of ours. Typed as the response
  // said, an XML type would have even the checked bytes parsed as XML,
  // and another charset would have them read as other text.
  headers.push({ name: 'Content-Type', value: 'text/html; charset=utf-8' });
  return { responseHeaders: headers };
}, FILTER, ['blocking', 'responseHeaders']);

// The rest of a pinned domain's or a known site host's responses (the
// page's are above): the same headers stripped, so that nothing it answers
// keeps state, reports or moves the tab.
browser.webRequest.onHeadersReceived.addListener(async d => {
  if (d.type === 'main_frame') return {};
  await SiteHosts.ready;
  return domainAt(d.url) ? { responseHeaders: keep(d.responseHeaders) } : {};
}, DOMAIN_FILTER, ['blocking', 'responseHeaders']);

// The hosts' other documents (HOST_DOCS): the no-script policy, whatever
// the response said; a site's page in a frame keeps its sandbox too. A page
// under /site/ is the page listener's above.
browser.webRequest.onHeadersReceived.addListener(d => {
  const site = new URL(d.url).pathname.startsWith('/site/');
  if (d.type === 'main_frame' && site) return {};
  const headers = d.responseHeaders.filter(h => h.name.toLowerCase() !== 'content-security-policy');
  headers.push({ name: 'Content-Security-Policy', value: site ? sandboxed(BLOCK) : BLOCK });
  return { responseHeaders: headers };
}, HOST_DOCS, ['blocking', 'responseHeaders']);

// --- the body: held until it is known to be the recorded page ---
browser.webRequest.onBeforeRequest.addListener(d => {
  // /site/<repo> without the slash, on a canister's host: relative URLs
  // resolve one level up there and no record's rule matches it. The
  // canister redirects it to /site/<repo>/, without the query; sending it
  // there first keeps it.
  const u = new URL(d.url);
  if (HOSTS.some(h => u.origin === originOf(h)) && /^\/site\/[^/]+$/.test(u.pathname)) { u.pathname += '/'; return { redirectUrl: u.href }; }
  // Until the known site hosts are read (the background page has just
  // started), every icp0.io page is held, and decide() lets the ones not
  // ours through as they came.
  if (SiteHosts.loaded() && !held(d.url)) return {};
  latest.set(d.tabId, d.requestId);
  const filter = browser.webRequest.filterResponseData(d.requestId);
  const chunks = [];
  filter.ondata = e => chunks.push(new Uint8Array(e.data));
  // A redirected or cancelled request ends here, never in onstop.
  filter.onerror = () => applied.delete(d.requestId);
  filter.onstop = async () => {
    const bytes = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
    let at = 0;
    for (const c of chunks) { bytes.set(c, at); at += c.length; }
    let out;
    try { out = await decide(d, bytes); } catch (e) { const at = siteOf(d.url) || {}; settle(d, 'failed', failedSite(at.host, at.repo || '', e)); out = BARE; }
    applied.delete(d.requestId);
    filter.write(typeof out === 'string' ? new TextEncoder().encode(out) : out);
    filter.close();
  };
}, FILTER, ['blocking']);

// What the tab gets for a held response: its own bytes, or a document of ours.
async function decide(d, bytes) {
  await settled(d.url);
  if (!held(d.url)) { if (latest.get(d.tabId) === d.requestId) latest.delete(d.tabId); return bytes; }
  const at = siteOf(d.url);
  if (at === null) { const z = SiteHosts.zoneName(d.url); settle(d, 'uncovered', z ? { why: SiteHosts.whyNot(z) } : undefined); return BARE; }
  const { host, repo, path } = at;
  if (!own(at) && await allowed(d.tabId, keyOf(host, repo))) { settle(d, 'allowed', { repo }); return bytes; }
  const site = (await load())[keyOf(host, repo, path)];
  const policy = applied.get(d.requestId);
  if (site && site.status === 'verified' && await sha256(bytes) === (site.hash || site.bundleHash)) {
    if (policy === site.policy) { settle(d, 'verified', site); return bytes; }
    // Verified since these headers went out: load it again under the policy.
    settle(d, 'checking', site);
    return REFRESH;
  }
  // Not what the site's state says it should be. Check what arrived itself:
  // a new deploy passes and is loaded again under its own policy; anything
  // else is stopped. A failure here is this navigation's, not the site's --
  // a targeted man in the middle can tamper with one response while the
  // record and every other fetch are honest -- so it is not remembered.
  const mine = await check(host, repo, bytes, path).catch(e => failedSite(host, repo, e, path));
  if (mine.status === 'verified') { await remember(mine); settle(d, 'checking', mine); return REFRESH; }
  settle(d, mine.status, mine);
  return BARE;
}

// --- the calls: held until the canister they name is judged ---
// The page a request comes from: its document, as Firefox names it, or --
// for a sandboxed page, every site's on a host (SITE_SANDBOX), which
// Firefox names by its null principal and not its address -- the page its
// tab shows. That is the page's own request: a pinned or no-script policy
// lets it frame nothing, and "open anyway" is judged before any call.
async function pageOf(d) {
  const named = d.documentUrl || d.originUrl || '';
  if (/^https?:/i.test(named) || !(d.tabId >= 0)) return named;
  const tab = await browser.tabs.get(d.tabId).catch(() => null);
  return (tab && tab.url) || named;
}

// A request from a /site/ page (pageOf) to the IC's API. Not ours:
// anything else, this extension's own reads among them.
browser.webRequest.onBeforeRequest.addListener(async d => {
  const page = await pageOf(d);
  await settled(page);
  if (!held(page)) return {};
  const u = new URL(d.url);
  // The gateway hosts serve other things too (a canister's own
  // /api/<repo>/... routes, say, or a site's page a link leads to), which
  // are not ours. First, so that a navigation or a reload from a page no
  // record covers is not taken for a call.
  if (!API_PATH.test(u.pathname)) return {};
  const at = siteOf(page);
  if (at === null) return { cancel: true }; // no record covers the page: it may call nothing
  const { host, repo } = at, key = keyOf(host, repo);
  if (!own(at) && await allowed(d.tabId, key)) return {};
  const m = CANISTER_PATH.exec(u.pathname);
  // Only the one host pages are expected to use, and only canister calls:
  // anything else of the IC's API is cancelled unjudged.
  if (u.host !== 'icp-api.io' || !m) { noteBlocked(d.tabId, host, repo, u.host + u.pathname + ' (not a canister call on icp-api.io)'); return { cancel: true }; }
  const b = await backend(host, repo, m[1]);
  if (b.ok) return {};
  noteBlocked(d.tabId, host, repo, 'canister ' + m[1] + ', ' + b.detail);
  return { cancel: true };
}, API_FILTER, ['blocking']);

async function noteBlocked(tabId, host, repo, what) {
  const site = entriesOf(await load(), host, repo)[0] || { repo };
  badge(tabId, 'blockedCall', { ...site, blocked: what });
}

// --- messages from the shared content script ---
browser.runtime.onMessage.addListener(async (msg, sender) => {
  const tabId = sender.tab && sender.tab.id;
  if (tabId === undefined) return { error: 'no tab' };
  await settled(msg.type === 'visit' ? msg.url : sender.url);
  if (msg.type === 'visit') {
    // A page a service worker answered for: no filter held it, and
    // content.js has emptied it. At a pinned domain the domain's workers
    // are removed and the tab loads again from the network -- once; still
    // controlled, it is stopped. Elsewhere (a canister's host, which every
    // site there shares) nothing is removed: the page is stopped.
    if (msg.controlled === true) {
      const at = siteOf(msg.url), domain = domainAt(msg.url);
      const again = domain && Date.now() - (clearedFor.get(tabId) || 0) < 60_000;
      const cleared = domain && !again && await clearWorkers([domain]).then(() => true, () => false);
      const site = answeredByWorker(at ? at.repo : '', domain, cleared);
      if (cleared) { clearedFor.set(tabId, Date.now()); badge(tabId, 'checking', site); return { status: 'checking', reload: true, site: summary(site, true) }; }
      badge(tabId, 'failed', site);
      return { status: 'failed', site: summary(site, true) };
    }
    const r = results.get(tabId);
    if (r && r.url === msg.url) return { status: r.status, site: r.site };
    // No held response for this page (one restored from history, say):
    // say what the site's state is, and let a reload settle the rest.
    const at = siteOf(msg.url);
    if (at === null) { const z = SiteHosts.zoneName(msg.url); return { status: 'uncovered', ...(z ? { site: { why: SiteHosts.whyNot(z) } } : {}) }; }
    // At a pinned domain or a site host what arrives unheld is the
    // origin's, unchecked: never "verified". Loaded again, it is held;
    // unheld once more, it is stopped.
    if (own(at)) {
      if (Date.now() - (unheld.get(tabId) || 0) > 60_000) { unheld.set(tabId, Date.now()); return { status: 'checking', reload: true, site: { repo: at.repo } }; }
      const site = { repo: at.repo, status: 'failed', openAnyway: false, checks: [{ id: 'H', ok: false, label: 'the page is held until it is checked', detail: 'it reached the tab without passing the hold, twice: what it holds was not checked' }] };
      badge(tabId, 'failed', site);
      return { status: 'failed', site: summary(site, true) };
    }
    const site = (await load())[keyOf(at.host, at.repo, at.path)];
    return site && site.status === 'verified' ? { status: 'verified', site: summary(site, own(at)) } : { status: 'checking', site: { repo: at.repo } };
  }
  // The other messages name a repo, on the host of the page that sends them.
  const at = siteOf(sender.url);
  if (!at || at.repo !== msg.repo) return { error: 'this page is no site\'s entrypoint' };
  if (msg.type === 'allow') {
    if (own(at)) return { error: 'no page at ' + domainAt(sender.url) + ' is opened unchecked' };
    await exclusive(async () => {
      const { allowed = {} } = await browser.storage.session.get('allowed');
      allowed[allowedKey(tabId, keyOf(at.host, at.repo))] = true;
      await browser.storage.session.set({ allowed });
    });
    return { ok: true };
  }
  if (msg.type === 'retry') {
    // At a pinned domain, where its site is served is asked again first,
    // since that may be what changed.
    if (at.domain) await (SiteHosts.zoneName('https://' + at.domain + '/') ? nameAt(at.domain, true) : resolveRepo(at.repo, true));
    const now = siteOf(sender.url) || at;
    const site = await verifySite(now.host, now.repo, now.path).catch(e => failedSite(now.host, now.repo, e, now.path));
    return { status: site.status, site: summary(site, own(now)) };
  }
  return { error: 'unknown message' };
});

// A page moving its own address (history.pushState) loads nothing, so no
// listener above hears of it, and Firefox keeps a tab's badge over such a
// move. A verdict holds at an address of the same site: on the two hosts
// its entrypoint alone (another query or fragment), at an origin of the
// site's own any address there, since the page still running is the
// checked one and the whole origin is its site's. At another site's
// address the page still running is not the one checked for it. (A real navigation is held and settled
// anew; Firefox resets the badge for it.) A background page started again
// knows the tab's OK from `shown`; if a navigation has settled meanwhile,
// its answer stands.
async function moved(tabId, info) {
  // A page that says it is an ic-git site, at a host not known: what
  // unknown() said of it stands while the tab is at that host.
  const c = claimed.get(tabId);
  if (c) { let h = ''; try { h = new URL(info.url).hostname; } catch (_) {} if (h === c.host) badge(tabId, c.state); else claimed.delete(tabId); }
  await SiteHosts.ready;
  const r = results.get(tabId);
  const url = r ? (r.status === 'verified' ? r.url : null) : await shown.get(tabId);
  if (!url || (!r && results.has(tabId))) return;
  // At another origin it was a load, which a page cannot do by moving its
  // own address: Firefox has reset the badge for it, and only the verdict
  // goes.
  let same = false;
  try { same = new URL(info.url).origin === new URL(url).origin; } catch (_) {}
  if (!same) { results.delete(tabId); shown.drop(tabId); return; }
  const was = siteOf(url), now = siteOf(info.url);
  if (was && now && keyOf(was.host, was.repo) === keyOf(now.host, now.repo)) return;
  results.delete(tabId);
  shown.drop(tabId);
  badge(tabId, 'moved', { repo: was ? was.repo : '' });
}
browser.tabs.onUpdated.addListener(moved, { properties: ['url'] });

browser.tabs.onRemoved.addListener(tabId => {
  latest.delete(tabId);
  claimed.delete(tabId);
  results.delete(tabId);
  shown.drop(tabId);
  return exclusive(async () => {
    const { allowed = {} } = await browser.storage.session.get('allowed');
    const gone = Object.keys(allowed).filter(k => k.startsWith(tabId + ':'));
    if (!gone.length) return;
    for (const k of gone) delete allowed[k];
    await browser.storage.session.set({ allowed });
  });
});

// What both workers do at install, at every start and every ten minutes
// (shared.js): what each domain's origin kept from before it was covered
// is removed, the site hosts' rules and content scripts are made again,
// and verified state is kept current, so the next visit does not wait.
// With this worker's own of each.
Shared.setup({ clearOrigin, clearWorkers, forgetSites, verifySite });
