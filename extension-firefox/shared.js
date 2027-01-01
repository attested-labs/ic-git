// ic-git verifier -- what the Chrome and Firefox workers share.
// tools/sync-core.mjs copies it into extension-firefox/, as it does
// site-hosts.js and content.js: edits go to extension/shared.js. Loaded
// after site-hosts.js and before background.js (Chrome's importScripts,
// the Firefox manifest's background scripts).
//
// The two workers are different designs -- Chrome replaces the delivered
// page with the checked bytes and pins a policy by rules, Firefox holds
// the response and sets its headers -- and what differs stays in each
// background.js. What does not differ is here, once: which page of which
// site a URL is, the pinned domains and the names under a zone, the two
// registry endpoints, the sandbox, the stored state and its queue, what a
// tab is told of a site, the words of the badge both show, and the upkeep
// (what an origin kept from before it was covered, whose a name is, the
// refresh, and which sites are in use, so that the refresh reads those
// again and no others). Until 2026-12 each worker kept its own copy of
// all of it, a third of each file, held to the other by nothing, and the
// copies had drifted: Firefox passed a name's `why` through to the page
// (summary) and Chrome's copy did not; Chrome dropped what it kept of a
// domain's sites when the domain changed hands (forgetSites) and Firefox
// kept it.
//
// What each worker adds is passed in (setup), as site-hosts.js is given
// its own: how an origin's data and service workers are removed, how the
// pages kept of a site are dropped, and its full check of a site.
const Shared = (() => {
  'use strict';
  // Firefox's `browser`, or Chrome's `chrome`, as the worker sees them.
  const api = typeof browser !== 'undefined' ? browser : chrome;

  const HOSTS = [Verifier.DEFAULTS.canister, Verifier.DEFAULTS.git];
  // A site's host is one of HOSTS, or a site host's id.
  const isSiteHost = host => !HOSTS.includes(host);
  // A page at an origin of its own: a pinned domain's, or a site host's.
  const own = at => Boolean(at && (at.domain || at.siteHost));
  const originOf = host => 'https://' + host + '.raw.icp0.io';
  // The pinned domains, each the site of one repo. Where its page is
  // checked: at the repo's site host, when the git canister names one and
  // it is known for that repo's (SiteHosts.resolve); else on the git
  // canister's own host.
  const PINNED_DOMAINS = Object.entries(Verifier.DEFAULTS.domains).map(([domain, repo]) => ({ domain, repo }));
  // And the names learned under a zone (Verifier.DEFAULTS.zones; site-
  // hosts.js `name`), each the site its site host certifies it for: `id` is
  // that host. Read after SiteHosts.ready.
  const DOMAINS = () => [...PINNED_DOMAINS, ...SiteHosts.names()];
  const hostOfDomain = d => d.id || SiteHosts.hostFor(d.repo) || Verifier.DEFAULTS.git;
  // The registry is read through both; they must return the same answer.
  const RPCS = ['https://ethereum-sepolia-rpc.publicnode.com', 'https://sepolia.gateway.tenderly.co'];
  const REFRESH_MINUTES = 10;
  // The sandbox the git canister sends, certified, on every page of its /site
  // family (crates/git/src/site.rs SITE_SANDBOX; H3b of the 2026-12-05
  // review): an origin of its own for each page, so one tenant's script
  // cannot reach another's pages, storage or the canister's own. A policy a
  // worker sets replaces the page's, so each one set on a host's /site/
  // page carries the same; a pinned domain is an origin of its own
  // already, and gets none, nor does a site host. Never allow-same-origin,
  // which would undo it. tools/extension-hosts-test.mjs holds it to the
  // canister's, word for word.
  const SITE_SANDBOX = 'sandbox allow-scripts allow-forms allow-modals allow-popups allow-popups-to-escape-sandbox allow-downloads';
  const sandboxed = policy => policy.replace(/[\s;]*$/, '') + '; ' + SITE_SANDBOX;

  const twoRpcs = {
    async request({ method, params = [] }) {
      const answers = await Promise.all(RPCS.map(async url => {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
          signal: AbortSignal.timeout(15_000),
        });
        const body = await res.json();
        if (body.error) throw new Error(new URL(url).host + ': ' + (body.error.message || JSON.stringify(body.error)));
        return body.result;
      }));
      if (answers[0] !== answers[1]) throw new Error('the two registry endpoints disagree on ' + method);
      return answers[0];
    },
  };

  // --- state (storage.session: it outlives the worker, not the browser) ---
  // Each read-modify-write of stored state runs alone: two that overlapped
  // would write back each other's stale copy and lose an update (in
  // Chrome, two repos finishing together would take the same rule id).
  let stateQueue = Promise.resolve();
  const exclusive = fn => {
    const p = stateQueue.then(fn);
    stateQueue = p.catch(() => {});
    return p;
  };
  const load = async () => (await api.storage.session.get('sites')).sites || {};
  const save = async sites => api.storage.session.set({ sites });
  // A site's pages other than its entrypoint are kept up to PAGES of them:
  // past that the one checked longest ago goes, and is checked again when
  // a tab next loads it.
  const PAGES = 16;

  // A site's page: under /site/ on a host, or at a site host's own origin.
  const siteUrl = (host, repo, path = '') => (isSiteHost(host) ? SiteHosts.origin(host) + '/' : originOf(host) + '/site/' + encodeURIComponent(repo) + '/') + path;
  // A page's key in state: its site's (host and repo), and for a page other
  // than the entrypoint its path after a line feed, which no URL's path
  // holds.
  const keyOf = (host, repo, path = '') => host + '/' + repo + (path ? '\n' + path : '');

  // Which page of which site a URL is -- { host, repo, path, domain,
  // siteHost } -- or null. `path` is empty for the entrypoint. On the two
  // hosts only a site's entrypoint is a page of it. A pinned domain's pages
  // are its site's, the same site as on the host that serves it (the git
  // canister's, or the repo's site host: `siteHost`), with the same checked
  // state; `domain` says the page is at the domain. A known site host's
  // pages are its site's, a site of its own (`siteHost`; its host is the
  // site host's id). Reads the known site hosts, and which of the pinned
  // domains' repos have one: after SiteHosts.ready, and for a URL at a
  // pinned domain after settled().
  function siteOf(href) {
    if (SiteHosts.covers(href)) return SiteHosts.at(href);
    try {
      const u = new URL(href);
      const d = DOMAINS().find(d => u.origin === 'https://' + d.domain);
      if (d) {
        const path = SiteHosts.pagePath(u.pathname), host = hostOfDomain(d);
        return path === null ? null : { host, repo: d.repo, domain: d.domain, path, ...(isSiteHost(host) ? { siteHost: true } : {}) };
      }
      const host = HOSTS.find(h => u.origin === originOf(h));
      if (!host) return null;
      const m = /^\/site\/([^/]+)\/(index\.html)?$/.exec(u.pathname);
      return m ? { host, repo: decodeURIComponent(m[1]), path: '' } : null;
    } catch (_) { return null; } // not a URL, or a malformed escape
  }

  // --- tabs ---
  // "Open anyway", per tab and site.
  const allowedKey = (tabId, key) => tabId + ':' + key;
  async function allowed(tabId, key) {
    const { allowed = {} } = await api.storage.session.get('allowed');
    return Boolean(allowed[allowedKey(tabId, key)]);
  }
  // What the page needs to draw, and nothing it could misuse. At an origin
  // of its own (`domain`: a pinned domain, a site host) no "open anyway",
  // which would run there what no record attests. `why`: for a name under
  // a zone that is no site's, the check that said so (SiteHosts.whyNot).
  const summary = (site, domain) => ({
    repo: site.repo, commit: site.commit || null, checks: site.checks || [],
    via: site.via || null, policyError: site.policyError || null,
    backends: site.backends || [], warning: site.warning || '',
    openAnyway: !domain && site.openAnyway !== false,
    ...(typeof site.why === 'string' ? { why: site.why } : {}),
  });
  // What a tab's OK is about, once the badge says it: kept in
  // storage.session as well as in the worker, because the browser ends an
  // idle worker and keeps the tab's badge, and one started again remembers
  // nothing. Each worker's moved() reads it when it has nothing for the tab.
  const shown = {
    get: async tabId => { const k = 'shown:' + tabId; return (await api.storage.session.get(k))[k]; },
    set: (tabId, value) => api.storage.session.set({ ['shown:' + tabId]: value }).catch(() => {}),
    drop: tabId => api.storage.session.remove('shown:' + tabId).catch(() => {}),
  };
  // The badge both workers show for a state: [text, colour, title]. Each
  // adds the states only it has, and its own words where what it does
  // differs (a page that failed has its scripts blocked in Chrome, and was
  // not loaded in Firefox).
  const looks = site => ({
    verified: ['OK', '#1a7f37', 'verified at commit ' + (site && site.commit || '').slice(0, 12) + '; its backends are approved or system canisters'],
    // A verified page with a warning on its backends (ungoverned, or a
    // stale certificate): shown, and said in the core's words.
    warned: ['OK', '#b35c00', 'verified at commit ' + (site && site.commit || '').slice(0, 12) + ', but ' + (site && site.warning || '')],
    checking: ['...', '#6b6b6b', 'checking against its registry record'],
    allowed: ['!', '#b35c00', 'NOT verified -- running anyway, as you chose'],
    uncovered: ['', '#6b6b6b', 'this page is covered by no record; its scripts are blocked'],
    claims: ['!', '#b35c00', 'this page says it is an ic-git site, but its canister could not be confirmed as a site host of the git canister: its scripts are blocked'],
    moved: ['!', '#b35c00', 'the checked page moved the tab to an address it was not checked for: what the tab shows there is not verified'],
  });
  // What a tab is told of a page a service worker answered for (check W):
  // at `domain`, an origin of the site's own, its workers were removed
  // (`cleared`) and the page loads again, or they still answer; with no
  // domain (a canister's host, which every site there shares) nothing is
  // removed. Never to be opened anyway.
  const answeredByWorker = (repo, domain, cleared) => ({ repo, status: 'failed', openAnyway: false, checks: [{ id: 'W', ok: false, label: 'the page comes from the network, not a service worker',
    detail: cleared ? 'a service worker at ' + domain + ' answered for it; it has been removed, and the page loads again'
      : domain ? 'a service worker at ' + domain + ' still answers for it after it was removed'
      : 'a service worker answers for it, which this extension cannot check: no page it may hold registers one, so it was put there some other way; remove this site\'s data in the browser\'s settings' }] });

  // --- verification ---
  // The core's check of one page of a site as `host` serves it, and for a
  // page that verifies, of the backends it may call: the core's result,
  // with `backends`, `allowedBackends` and `warning`, check G among its
  // checks, and `verified` only if G holds too. The registry is read
  // through both endpoints, which must agree. `via`, Firefox's: a fetch
  // that answers the page's own URL with the bytes that arrived.
  async function checked(host, repo, path = '', via) {
    // At a site host, the repo it serves is its own certified word, and
    // must be the one it was learned with.
    // One check, one set of reads (`reads`, the core's): what verify read
    // -- the chain the endpoints are on, a record, the site host's state,
    // a subnet's delegation -- checkBackends does not read again. Made
    // here and dropped with the check; the next one reads everything anew.
    const opts = { repo, provider: twoRpcs, providerOnly: true, providerName: 'two RPCs', reads: new Map(), ...(via ? { fetch: via } : {}), ...(path ? { path } : {}), ...(isSiteHost(host) ? { siteHost: host } : { host }) };
    const r = await Verifier.verify(opts);
    r.backends = []; r.allowedBackends = []; r.warning = '';
    // The backends only matter for a page that will run: a page that failed
    // runs nothing, and its stop page should say why it failed, not what
    // its backend is.
    if (r.verified) {
      const be = await Verifier.checkBackends(repo, { ...opts, host: r.host }).catch(e => ({ ok: false, warning: '', backends: [], allowed: [],
        check: { id: 'G', ok: false, label: 'the canisters the page may call are approved or system canisters', detail: e.message || String(e) } }));
      r.checks.push(be.check);
      r.verified = be.ok;
      r.backends = be.backends;
      r.allowedBackends = be.allowed || [];
      r.warning = be.warning;
    }
    return r;
  }

  // --- which sites are in use ---
  // A site is in use while a tab is at one of its pages, or one was
  // loaded in the last LIVE_MINUTES. The refresh keeps those current and
  // drops what is kept of every other (refresh): until 2026-12 it checked
  // every site kept, in full, every ten minutes until the browser closed,
  // whether or not a tab would ever show it again.
  // When a page of each site last loaded (storage.session, by keyOf):
  // each worker says so as a tab loads one (visited).
  const LIVE_MINUTES = 30;
  const visited = (host, repo) => exclusive(async () => {
    const { visits = {} } = await api.storage.session.get('visits');
    visits[keyOf(host, repo)] = Date.now();
    await api.storage.session.set({ visits });
  }).catch(() => {});
  // Where a site's pages are, as tabs.query matches them: on a host under
  // /site/<repo>/, at a site host anywhere on its origin, and anywhere at
  // each domain the site is served at.
  const pagesOf = (host, repo) => [siteUrl(host, repo) + '*', ...DOMAINS().filter(d => d.repo === repo && hostOfDomain(d) === host).map(d => 'https://' + d.domain + '/*')];
  // Whether a site is in use at `now`, given the visits. A tab that
  // cannot be asked about counts as one that is there.
  async function inUse(host, repo, visits, now) {
    if (now - (visits[keyOf(host, repo)] || 0) < LIVE_MINUTES * 60_000) return true;
    for (const url of pagesOf(host, repo)) {
      // Asked inside a promise: a pattern the browser refuses at the call
      // is an answer that could not be had, as one it rejects is.
      const tabs = await Promise.resolve().then(() => api.tabs.query({ url })).catch(() => null);
      if (!tabs || tabs.length) return true;
    }
    return false;
  }

  // --- upkeep: what each worker adds, and what is done with it ---
  // clearOrigin(origin): remove everything the browser removes for one
  // origin that a page there keeps and reads back, or that answers for it.
  // clearWorkers(domains): remove the service workers at each (and in
  // Chrome their caches). forgetSites(repos, host): drop every page kept
  // for the sites of these repos (on `host` only, if given), with what was
  // set for it (Chrome's rules).
  // verifySite(host, repo): the worker's full check of a site's
  // entrypoint, kept in its state.
  let worker = { clearOrigin: async () => {}, clearWorkers: async () => {}, forgetSites: async () => {}, verifySite: async () => {} };

  // Learn whose a name under a zone is (again, with `force`). When it is a
  // site's for the first time, or another's than it was, every page kept
  // for the sites it was and is goes (forgetSites), to be checked again at
  // the next visit: in Chrome two pinned policies at one address would
  // each refuse the other's scripts, and a page kept from before the name
  // was the site's has no rule there; in Firefox, which sets no rule, the
  // page kept is only a check not made again, and it is made again. Then
  // what the name's origin kept from before goes (clearOnce), and its
  // service workers. Until 2026-12 Firefox's copy forgot nothing.
  async function nameAt(name, force) {
    const was = SiteHosts.named(name);
    const now = await SiteHosts.name(name, force).catch(() => was);
    if ((was && was.id) === (now && now.id) && (was && was.repo) === (now && now.repo)) return;
    await worker.forgetSites([was && was.repo, now && now.repo].filter(Boolean));
    if (now) { await worker.clearWorkers([name]).catch(() => {}); await clearOnce().catch(() => {}); }
  }
  // Ask which host a pinned domain's repo has (again, with `force`). When
  // the answer changes, the domain is another site's in state from then on
  // (the site on the other host), and what was kept for the repo goes.
  async function resolveRepo(repo, force) {
    const was = SiteHosts.hostFor(repo);
    const now = await SiteHosts.resolve(repo, force).catch(() => was);
    if (now !== was) await worker.forgetSites([repo]);
  }
  // Before a URL at a domain is read as a site's (siteOf): at a name under
  // a zone, whose it is; at a pinned domain, which host its repo has. Each
  // asked if it is not known or the answer is old.
  const settled = async href => {
    await SiteHosts.ready;
    const z = SiteHosts.zoneName(href);
    if (z) return nameAt(z);
    let d;
    try { const o = new URL(href).origin; d = PINNED_DOMAINS.find(d => 'https://' + d.domain === o); } catch (_) { /* not a URL */ }
    if (d) await resolveRepo(d.repo);
  };

  // Once for each domain, pinned or learned, the first time a package
  // that covers it runs (storage.local keeps which): everything its origin
  // keeps (clearOrigin), which a page that ran there before could have
  // left for the checked page to read as its own. Not again after: what
  // the checked page keeps is its user's. A package from before the audit
  // of 2026-12-21 removed service workers only (in Chrome, with their
  // caches), so a domain it covered is cleared once by a later one.
  async function clearOnce() {
    const { clearedDomains = [] } = await api.storage.local.get('clearedDomains');
    await SiteHosts.ready;
    for (const d of DOMAINS().map(d => d.domain).filter(d => !clearedDomains.includes(d))) {
      if (await worker.clearOrigin('https://' + d).then(() => true, () => false)) clearedDomains.push(d);
    }
    await api.storage.local.set({ clearedDomains });
  }
  // The tabs whose page is at a domain. Chrome's query also answers with
  // a tab still on its way there (it matches the address a tab is
  // loading, before any of it has arrived), which holds no page of the
  // domain's: `url` is the address of the page the tab holds, which the
  // worker may read at a domain it covers and nowhere else.
  const hostAt = href => { try { return new URL(href).hostname; } catch (_) { return ''; } };
  async function tabsAtDomains() {
    const ids = [];
    for (const d of DOMAINS()) for (const t of await api.tabs.query({ url: 'https://' + d.domain + '/*' }).catch(() => [])) if (hostAt(t.url) === d.domain) ids.push(t.id);
    return ids;
  }
  // At install and at every start, for every domain: its service workers
  // removed (one there answers the page's requests itself, where nothing
  // of this package sees them, and can only have been registered before
  // the package covered the domain), and clearOnce.
  async function clearAll() {
    await SiteHosts.ready;
    // A tab already at a domain was loaded before this package ran there
    // (at install, or by a worker since removed): it loads again, once
    // the workers are gone. Which tabs those are is read now, before the
    // removals, which take as long as they take: a tab that comes to the
    // domain meanwhile arrives under this package, and loads once. And a
    // tab still on its way there is never one of them: to reload it is to
    // load again the page it is leaving, which ends its navigation and
    // leaves the tab where it was, at about:blank if it was new. Until
    // 2026-12 the tabs were asked for after the removals, and every one
    // the query answered with was reloaded.
    const before = await tabsAtDomains();
    await worker.clearWorkers(DOMAINS().map(d => d.domain)).catch(() => {});
    await clearOnce().catch(() => {});
    // Still at a domain: one that has left since has nothing to load again.
    for (const id of await tabsAtDomains()) if (before.includes(id)) api.tabs.reload(id).catch(() => {});
  }
  // Keep what is verified current: a republished record or a redeploy
  // changes the policy, and the next visit should not be the one to find
  // out, nor wait. For the sites in use (inUse), and no others: what is
  // kept of a site no tab is at and none has loaded for LIVE_MINUTES is
  // dropped instead (forgetSites), so its next visit is checked in full
  // before anything of it is shown as checked, as a first visit is.
  // Nothing kept is ever older than one refresh for want of this one: it
  // is read again here, or it is gone. A site host is still covered when
  // nothing is kept of its site (SiteHosts.known is not touched here).
  async function refresh() {
    await SiteHosts.reread().catch(() => {});
    const now = Date.now();
    const { visits = {} } = await api.storage.session.get('visits');
    const kept = new Map();
    for (const s of Object.values(await load())) if (s.host) kept.set(keyOf(s.host, s.repo), s);
    const live = new Set(), idle = [];
    for (const [key, s] of kept) if (await inUse(s.host, s.repo, visits, now)) live.add(key); else idle.push(s);
    const used = d => live.has(keyOf(hostOfDomain(d), d.repo));
    // Which of the pinned domains' repos have a site host, and whose each
    // learned name is: asked again for a domain whose site is in use. Any
    // other is asked at its next visit, when the answer is older than the
    // refresh's period (settled).
    for (const repo of new Set(PINNED_DOMAINS.filter(used).map(d => d.repo))) await resolveRepo(repo, true);
    for (const n of SiteHosts.names().filter(used)) await nameAt(n.domain, true);
    // The sites not in use: dropped, unless a page of one has loaded since
    // they were told apart (read behind whatever a visit has queued).
    const since = (await exclusive(() => api.storage.session.get('visits')).catch(() => ({}))).visits || {};
    for (const s of idle) if (!((since[keyOf(s.host, s.repo)] || 0) > now)) await worker.forgetSites([s.repo], s.host);
    await exclusive(async () => {
      const { visits = {} } = await api.storage.session.get('visits');
      for (const [key, at] of Object.entries(visits)) if (Date.now() - at >= LIVE_MINUTES * 60_000) delete visits[key];
      await api.storage.session.set({ visits });
    }).catch(() => {});
    // Each site in use: its entrypoint. Its other pages are checked again
    // when a tab next loads one, which is when it matters.
    for (const site of Object.values(await load())) if (site.host && !site.path && live.has(keyOf(site.host, site.repo))) await worker.verifySite(site.host, site.repo).catch(() => {});
  }
  // Called once by each worker as it starts, in its first turn (a worker
  // woken for an event must have its listeners by then).
  function setup(w) {
    worker = { ...worker, ...w };
    api.runtime.onInstalled.addListener(clearAll);
    api.runtime.onStartup.addListener(clearAll);
    // The site hosts' rules and content scripts persist, but a package
    // update may have changed what they are: made again at install and at
    // start.
    api.runtime.onInstalled.addListener(() => SiteHosts.cover().catch(() => {}));
    api.runtime.onStartup.addListener(() => SiteHosts.cover().catch(() => {}));
    // Created once: this runs on every start of the worker, and creating
    // the alarm again would restart its period, so a worker woken by
    // visits would never refresh.
    api.alarms.get('refresh').then(a => { if (!a) api.alarms.create('refresh', { periodInMinutes: REFRESH_MINUTES }); });
    api.alarms.onAlarm.addListener(alarm => (alarm.name === 'refresh' ? refresh() : undefined));
  }

  return { HOSTS, isSiteHost, own, originOf, PINNED_DOMAINS, DOMAINS, hostOfDomain, RPCS, REFRESH_MINUTES, SITE_SANDBOX, sandboxed, twoRpcs,
    exclusive, load, save, PAGES, siteUrl, keyOf, siteOf, allowedKey, allowed, summary, shown, looks, answeredByWorker, checked,
    LIVE_MINUTES, visited, inUse, nameAt, resolveRepo, settled, clearOnce, clearAll, refresh, setup };
})();
