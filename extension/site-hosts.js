// ic-git verifier -- site hosts (docs/LARGE_SITES.md, section 1). Shared by
// the Chrome and Firefox workers: tools/sync-core.mjs copies it into
// extension-firefox/, as it does content.js. Loaded after verifier.js.
//
// A site host is a canister the git canister made for one site, which
// serves it at an origin of its own, https://<id>.icp0.io: no sandbox, its
// own storage, and a wallet connects to it as to any site. Which canisters
// are site hosts is learned, not pinned, since any site may have one:
//
// - A page at a canister's icp0.io host that says it is an ic-git site
//   (X-Ic-Git-Repo, which every page a site host serves carries) runs no
//   script while its canister is unknown -- Chrome's static rule 18,
//   Firefox's listener -- and its canister is read (learn): the core's
//   readSiteHost, which takes it for a site host only if a certified
//   read_state shows the git canister its only controller and the module
//   the registry's ic-git#site-host record names (read as every record
//   here is, through the worker's two endpoints), and its own
//   certified answer at /.well-known/ic-git-site names the repo it serves
//   and that git canister.
// - A site host found so is covered from then on, across restarts
//   (storage.local), as a pinned domain is: its root is that repo's
//   entrypoint, checked as any is (Verifier.verify with siteHost), and
//   every other address there is a page of the site only as the recorded
//   commit holds an HTML page for it (verify with `path`); anything else
//   runs no script. Its other spellings (the raw
//   host, other gateway domains, a prefix, a trailing dot, a port), frames
//   of it and plain http are stopped by dynamic rules (rules); Chrome's
//   policy, type and stripped headers are dynamic rules too, Firefox's are
//   its listeners'. The tab it was found in loads again, covered.
// - What its origin kept from before it was covered is removed, once
//   (cover): service workers, cookies, and the storage a page there reads
//   back -- localStorage, IndexedDB and what else the browser lets an
//   extension remove for one origin. A page that ran there unchecked could
//   have left anything in it, and the checked page would read it as its
//   own (a saved endpoint, a saved account). Never again after: what the
//   checked page keeps is its user's.
// - A page that says it is an ic-git site at a canister that is not one
//   runs nothing, as any page no record covers.
//
// - A pinned domain's site may have a site host too, and then the domain
//   is served by it (docs/TENANCY.md, "A domain at a site host"). Which
//   repos have one is asked of the git canister (hostFor, resolve), and
//   the canister it names is learned as any site host is, so the answer
//   is taken only for a canister certified to serve that repo.
//
// What this cannot catch: a page whose header is stripped on the way, at a
// site host this browser has never seen. Nothing marks it until then. Once
// a host is known, it is covered whatever its pages say.
const SiteHosts = (() => {
  'use strict';
  // Firefox's `browser`, or Chrome's `chrome`, as the worker sees them.
  const api = typeof browser !== 'undefined' ? browser : chrome;
  // A canister id (10 bytes): 23 base32 characters, in groups of five.
  const HOST = /^([a-z2-7]{5}-[a-z2-7]{5}-[a-z2-7]{5}-[a-z2-7]{5}-[a-z2-7]{3})\.icp0\.io$/;
  // ic-git's own two canisters serve sites under /site/ on their raw hosts,
  // and are never site hosts.
  const PINNED = [Verifier.DEFAULTS.canister, Verifier.DEFAULTS.git];
  const origin = id => 'https://' + id + '.icp0.io';
  const domain = id => id + '.icp0.io';

  // The canister of a URL at https://<id>.icp0.io (the default port), a
  // site host or not; null anywhere else.
  function idOf(href) {
    try {
      const u = new URL(href);
      if (u.protocol !== 'https:' || u.port) return null;
      const m = HOST.exec(u.hostname);
      return m && !PINNED.includes(m[1]) ? m[1] : null;
    } catch (_) { return null; }
  }

  // The site hosts known: id -> { repo, since, cleared, readAt }.
  // `cleared`: its origin's storage from before it was covered has been
  // removed (cover). `readAt`: when its controllers were last asked for
  // again (reread).
  const known = new Map();
  let isLoaded = false;
  const ready = api.storage.local.get('siteHosts').then(r => {
    for (const [id, h] of Object.entries((r && r.siteHosts) || {})) known.set(id, h);
  }).catch(() => {}).then(() => { isLoaded = true; });
  // Whether `known` holds what storage does yet: for a listener that must
  // answer at once.
  const loaded = () => isLoaded;
  const save = () => api.storage.local.set({ siteHosts: Object.fromEntries(known) });
  // Whether a URL is at a known site host's origin.
  const covers = href => { const id = idOf(href); return Boolean(id && known.has(id)); };
  // The page of a site an address at an origin of its own names: '' for
  // the root (`/` or `/index.html`), else the path under it as the URL
  // spells it, which the core resolves in the recorded commit (verify with
  // `path`). null for a path too long to pin a rule to: no page.
  const PATH_MAX = 200;
  const pagePath = pathname => /^\/(index\.html)?$/.test(pathname) ? '' : pathname.length - 1 <= PATH_MAX ? pathname.slice(1) : null;
  // Which page of which site a URL is -- { host, repo, siteHost, path } --
  // at a known site host, any query; null for every other URL.
  function at(href) {
    const id = idOf(href);
    if (!id || !known.has(id)) return null;
    let path;
    try { path = pagePath(new URL(href).pathname); } catch (_) { return null; }
    return path === null ? null : { host: id, repo: known.get(id).repo, siteHost: true, path };
  }
  // Whether a response says it is a page of an ic-git site.
  const claims = headers => (headers || []).some(h => h.name.toLowerCase() === 'x-ic-git-repo');

  // What each worker adds (setup): whether the dynamic rules set the
  // policy, type and headers too (Chrome; Firefox's listeners do), the
  // content scripts to run at a site host, how to remove everything an
  // origin keeps (its service workers, cookies and storage, as far as the
  // browser removes them for one origin), and the options the core reads
  // the registry with (the worker's two endpoints, which must agree).
  let config = { headers: false, scripts: [], clear: async () => {}, options: () => ({}) };
  const setup = c => { config = { ...config, ...c }; };

  // --- the dynamic rules for the known site hosts ---
  const RULE_BASE = 2_000_000, RULE_END = 2_100_000;
  // Ids per regular expression: a regexFilter is held to a size.
  const GROUP = 8;
  const NO_SCRIPT = "script-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'";
  const STRIP = ['Refresh', 'Link', 'Speculation-Rules', 'Set-Cookie', 'Clear-Site-Data', 'NEL', 'Report-To', 'Reporting-Endpoints', 'Content-Disposition']
    .map(header => ({ header, operation: 'remove' }));
  const API = '^https://([a-z0-9-]+\\.)*(icp-api\\.io|icp0\\.io|ic0\\.app)/api/v[0-9]+/(canister/|subnet/|status)';
  const EVERY_TYPE = ['main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'];
  // rules.json's rules for a pinned domain, for these hosts: over http,
  // asked for over https (11); in a frame or an object, at any page's,
  // stopped -- no tab's page, so unchecked, yet at the site's origin (13);
  // and the same canister at another host, with a prefix, the root's
  // trailing dot or a port, stopped (6 and 12, by the id, so at every
  // domain a gateway answers). With `headers` (Chrome), the rest of what
  // rules.json gives a pinned domain: every page typed HTML with no script,
  // the headers that act after the check stripped from every response
  // (10, 15), and its calls to the IC's API blocked but what a tab's rules
  // open (3).
  function rules(ids) {
    const domains = ids.map(domain);
    let n = RULE_BASE;
    const out = [
      { id: n++, priority: 4, action: { type: 'upgradeScheme' }, condition: { urlFilter: '|http://', requestDomains: domains, resourceTypes: ['main_frame', 'sub_frame'] } },
      { id: n++, priority: 4, action: { type: 'block' }, condition: { requestDomains: domains, resourceTypes: ['sub_frame', 'object'] } },
    ];
    for (let i = 0; i < ids.length; i += GROUP) {
      const g = ids.slice(i, i + GROUP).join('|');
      out.push({ id: n++, priority: 4, action: { type: 'block' }, condition: {
        regexFilter: '^https?://([^/?#@]*@)?([^/?#@.:]*--)?(' + g + ')([.:][^/?#]*)?([/?#]|$)',
        excludedRequestDomains: domains, resourceTypes: ['main_frame', 'sub_frame'] } });
      out.push({ id: n++, priority: 4, action: { type: 'block' }, condition: {
        regexFilter: '^https?://([^/?#@]*@)?(' + g + ')\\.icp0\\.io(\\.|\\.?:[0-9]+)([/?#]|$)', resourceTypes: ['main_frame', 'sub_frame'] } });
    }
    if (config.headers) {
      out.push(
        { id: n++, priority: 1, action: { type: 'modifyHeaders', responseHeaders: [
          { header: 'Content-Security-Policy', operation: 'set', value: NO_SCRIPT },
          { header: 'Content-Type', operation: 'set', value: 'text/html; charset=utf-8' }, ...STRIP] },
        condition: { requestDomains: domains, resourceTypes: ['main_frame'] } },
        { id: n++, priority: 1, action: { type: 'modifyHeaders', responseHeaders: STRIP }, condition: { requestDomains: domains, excludedResourceTypes: ['main_frame'] } },
        { id: n++, priority: 1, action: { type: 'block' }, condition: { regexFilter: API, initiatorDomains: domains, resourceTypes: EVERY_TYPE } },
      );
    }
    return out;
  }

  // The rules and content scripts, made to match the known set. One at a
  // time: two that overlapped would each remove what the other added.
  let queue = Promise.resolve();
  function cover() {
    const run = queue.then(async () => {
      await ready;
      const ids = [...known.keys()].sort();
      const old = (await api.declarativeNetRequest.getDynamicRules()).map(r => r.id).filter(id => id >= RULE_BASE && id < RULE_END);
      await api.declarativeNetRequest.updateDynamicRules({ removeRuleIds: old, addRules: ids.length ? rules(ids) : [] });
      const names = config.scripts.map(s => s.id);
      const have = (await api.scripting.getRegisteredContentScripts({ ids: names })).map(s => s.id);
      if (have.length) await api.scripting.unregisterContentScripts({ ids: have });
      if (ids.length && names.length) {
        const matches = ids.map(id => origin(id) + '/*');
        await api.scripting.registerContentScripts(config.scripts.map(s => ({ ...s, matches, runAt: 'document_start', persistAcrossSessions: true })));
      }
      // Covered now. What each origin kept from before goes, once: a host
      // just learned, and one a package before this one learned and left
      // its storage (0.7.0 and earlier removed service workers and cookies
      // only). Its open tabs first, which may hold an unchecked page still
      // running there: each loads again, covered. One whose removal failed
      // is tried at the next start.
      for (const id of ids) {
        const h = known.get(id);
        if (!h || h.cleared) continue;
        for (const t of await api.tabs.query({ url: origin(id) + '/*' }).catch(() => [])) await api.tabs.reload(t.id).catch(() => {});
        const done = await config.clear(origin(id)).then(() => true, () => false);
        if (done && known.get(id) === h) { known.set(id, { ...h, cleared: true }); await save(); }
      }
    });
    queue = run.catch(() => {});
    return run;
  }

  // Read `id`'s canister: true once it is known as a site host, false if it
  // is not one. A canister whose certified state shows it is not one is
  // not read again for an hour; one that could not be read is read at the
  // next page that asks. Concurrent callers share one read.
  const learning = new Map();
  const notHosts = new Map(); // id -> when it was found not to be one
  const AGAIN_MS = 60 * 60_000;
  function learn(id) {
    if (learning.has(id)) return learning.get(id);
    const run = (async () => {
      await ready;
      if (known.has(id)) return true;
      if (Date.now() - (notHosts.get(id) || 0) < AGAIN_MS) return false;
      const r = await Verifier.readSiteHost(id, config.options()).catch(() => ({ siteHost: false, controllers: null }));
      if (!r.siteHost) {
        // Controlled by the git canister alone, and still not one: its
        // module is not the recorded one (a canister handed over, or a
        // release under way), its record or its answer could not be read.
        // Read again at the next page.
        if (r.controllers && !(r.controllers.length === 1 && r.controllers[0] === Verifier.DEFAULTS.git)) notHosts.set(id, Date.now());
        return false;
      }
      known.set(id, { repo: r.repo, since: Date.now() });
      await save();
      // Its rules, and then what its origin kept from before them: its
      // service workers, which would answer the page's requests
      // themselves, where no rule sees them; its cookies, which no
      // response of it may set once it is covered; and its storage, which
      // the checked page would read as its own. Until now only its pages
      // and frames lost their headers that act, not what they load (a
      // favicon's cookie stays).
      await cover();
      return true;
    })();
    learning.set(id, run);
    run.finally(() => learning.delete(id)).catch(() => {});
    return run;
  }

  // Ask who controls the known hosts again (the refresh alarm): one whose
  // certified state shows it is no longer the git canister's (deleted, its
  // site's host turned off) is forgotten. One that serves no commit, runs
  // another module than the recorded one, or could not be read, stays
  // covered: its page is checked at every visit (verify with siteHost,
  // which reads its state, the module record and its certified answer)
  // and is stopped while any of them fails, where a host forgotten would
  // load as any page does.
  //
  // This is housekeeping, and costs what it must and no more. Only the
  // controllers decide it, so only the canister's certified state is read
  // (one request; until 2026-12 the whole of readSiteHost, seven, of
  // which the rest was thrown away). A host is asked about once a day
  // (REREAD_MS), counted from when it was learned or last asked, and at
  // most REREAD_MAX hosts a run, the ones asked longest ago first: the
  // list only grows -- forgetting a host for want of visits would uncover
  // its origin -- and until 2026-12 every host ever seen was read in full
  // every ten minutes for as long as the browser ran, which also told the
  // IC's API and both registry endpoints, each time, every site host this
  // browser had been to. A host that could not be read is asked about
  // again in a day, like any other. A certificate that is stale forgets
  // nothing: an old one, replayed, is the IC's word about another moment.
  const REREAD_MS = 24 * 60 * 60_000, REREAD_MAX = 8;
  async function reread(now = Date.now()) {
    await ready;
    const last = h => h.readAt || h.since || 0;
    const due = [...known.entries()].filter(([, h]) => now - last(h) >= REREAD_MS).sort((a, b) => last(a[1]) - last(b[1])).slice(0, REREAD_MAX);
    if (!due.length) return;
    let gone = false;
    for (const [id, h] of due) {
      const st = await Verifier.readCanisterState(id, config.options()).catch(() => null);
      if (known.get(id) !== h) continue; // forgotten or learned again meanwhile
      if (st && st.certified && !st.stale && !(st.controllers.length === 1 && st.controllers[0] === Verifier.DEFAULTS.git)) { known.delete(id); gone = true; }
      // In place: cover() knows an entry it is clearing by the object.
      else h.readAt = now;
    }
    await save();
    if (gone) await cover();
  }

  // --- the site hosts of the pinned domains' repos ---
  // repo -> { id, at }: the site host the git canister names for the repo
  // (null: none), and when it was asked. Kept across restarts, so a worker
  // started again knows where a pinned domain's page is checked before it
  // has asked.
  const repoHosts = new Map();
  const hostsReady = api.storage.local.get('repoHosts').then(r => {
    for (const [repo, h] of Object.entries((r && r.repoHosts) || {})) repoHosts.set(repo, h);
  }).catch(() => {});
  // The known site host of `repo`, or null: read after `ready`.
  const hostFor = repo => { const h = repoHosts.get(repo); return h && h.id && known.has(h.id) && known.get(h.id).repo === repo ? h.id : null; };
  // Ask again past this age, or when told to (`force`).
  const RESOLVE_MS = 10 * 60_000;
  const resolving = new Map();
  // Ask the git canister which site host `repo` has, and learn it. The
  // answer is a query's, so a node's word: the canister it names counts
  // only once learn() has certified it a site host that serves this repo;
  // any other answer leaves the repo with none, and its domain is checked
  // as the git canister serves the site. An answer that could not be had
  // leaves what was known.
  function resolve(repo, force) {
    if (resolving.has(repo)) return resolving.get(repo);
    const run = (async () => {
      await ready;
      await hostsReady;
      const was = repoHosts.get(repo);
      if (was && !force && Date.now() - was.at < RESOLVE_MS) return hostFor(repo);
      let id;
      try { id = await Verifier.siteHostOf(repo, config.options()); } catch (_) { return hostFor(repo); }
      if (id && !(HOST.test(domain(id)) && !PINNED.includes(id) && await learn(id) && known.get(id) && known.get(id).repo === repo)) id = null;
      repoHosts.set(repo, { id, at: Date.now() });
      await api.storage.local.set({ repoHosts: Object.fromEntries(repoHosts) }).catch(() => {});
      return hostFor(repo);
    })();
    resolving.set(repo, run);
    run.finally(() => resolving.delete(repo)).catch(() => {});
    return run;
  }

  // --- names under a zone (Verifier.DEFAULTS.zones) ---
  // A name there is a site's when its site host's certificate says so
  // (Verifier.siteAtDomain); none is pinned. domain -> { repo, id, at,
  // why }: the site and its host (null: none), when it was asked, and for
  // a name that is no site's, the check that said so. Kept across
  // restarts, so a worker started again knows whose a name is before it
  // has asked.
  const ZONES = Verifier.DEFAULTS.zones;
  // The name a URL is at, if it is under a zone (https, the default
  // port); null anywhere else, the zone's own name included.
  function zoneName(href) {
    try {
      const u = new URL(href);
      return u.protocol === 'https:' && !u.port && ZONES.some(z => u.hostname.endsWith('.' + z)) ? u.hostname : null;
    } catch (_) { return null; }
  }
  const zoneNames = new Map();
  const namesReady = api.storage.local.get('zoneNames').then(r => {
    for (const [d, n] of Object.entries((r && r.zoneNames) || {})) zoneNames.set(d, n);
  }).catch(() => {});
  // The site a name is, as last learned: { domain, repo, id }, or null.
  // Its host must still be known for that repo. Read after `ready`.
  const named = d => { const n = zoneNames.get(d); return n && n.id && known.has(n.id) && known.get(n.id).repo === n.repo ? { domain: d, repo: n.repo, id: n.id } : null; };
  const names = () => [...zoneNames.keys()].map(named).filter(Boolean);
  // Why a name is no site's, as last asked: the failed check's words.
  const whyNot = d => { const n = zoneNames.get(d); return n && !n.id ? n.why || '' : ''; };
  // No more names are kept than this: the oldest asked go first. A name
  // is anything a link spells, so the list is bounded.
  const NAMES_MAX = 64;
  const naming = new Map();
  // Learn whose the name `nm` is (again past RESOLVE_MS, or with `force`). An
  // answer that could not be had leaves what was known.
  function name(nm, force) {
    if (naming.has(nm)) return naming.get(nm);
    const run = (async () => {
      await ready;
      await namesReady;
      const was = zoneNames.get(nm);
      // A name that was no site's is asked again sooner: it may have been
      // named since, and "Check again" there is a reload.
      if (was && !force && Date.now() - was.at < (was.id ? RESOLVE_MS : 30_000)) return named(nm);
      const r = await Verifier.siteAtDomain(nm, config.options()).catch(() => null);
      if (!r || r.unread) return named(nm);
      const ok = r.ok && HOST.test(domain(r.siteHost)) && !PINNED.includes(r.siteHost)
        && await learn(r.siteHost) && known.get(r.siteHost) && known.get(r.siteHost).repo === r.repo;
      const bad = r.checks.find(c => !c.ok);
      zoneNames.set(nm, ok ? { repo: r.repo, id: r.siteHost, at: Date.now() }
        : { repo: null, id: null, at: Date.now(), why: bad ? bad.label + ': ' + bad.detail : 'its site host could not be learned' });
      for (const d of [...zoneNames.entries()].sort((a, b) => b[1].at - a[1].at).slice(NAMES_MAX).map(e => e[0])) zoneNames.delete(d);
      await api.storage.local.set({ zoneNames: Object.fromEntries(zoneNames) }).catch(() => {});
      return named(nm);
    })();
    naming.set(nm, run);
    run.finally(() => naming.delete(nm)).catch(() => {});
    return run;
  }

  return { ready: Promise.all([ready, hostsReady, namesReady]).then(() => {}), loaded, known, idOf, origin, domain, covers, at, pagePath, claims, setup, cover, learn, reread, REREAD_MS, REREAD_MAX, rules, hostFor, resolve,
    zoneName, named, names, whyNot, name };
})();
