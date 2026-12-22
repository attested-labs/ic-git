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
//   every other page there runs no script. Its other spellings (the raw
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

  // The site hosts known: id -> { repo, since, cleared }. `cleared`: its
  // origin's storage from before it was covered has been removed (cover).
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
  // Which site a URL is the entrypoint of -- { host, repo, siteHost } -- at
  // a known site host's root (`/` or `/index.html`, any query); null for
  // every other URL, its other pages among them.
  function at(href) {
    const id = idOf(href);
    if (!id || !known.has(id)) return null;
    let path;
    try { path = new URL(href).pathname; } catch (_) { return null; }
    return /^\/(index\.html)?$/.test(path) ? { host: id, repo: known.get(id).repo, siteHost: true } : null;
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

  // Read the known hosts again (the refresh alarm): one whose certified
  // state shows it is no longer the git canister's (deleted, its site's
  // host turned off) is forgotten. One that serves no commit, runs another
  // module than the recorded one, or could not be read, stays covered: its
  // page is checked at every visit (verify with siteHost, which makes the
  // same reads) and is stopped while any of them fails, where a host
  // forgotten would load as any page does.
  async function reread() {
    await ready;
    let gone = false;
    for (const id of [...known.keys()]) {
      const r = await Verifier.readSiteHost(id, config.options()).catch(() => null);
      if (r && r.controllers && !(r.controllers.length === 1 && r.controllers[0] === Verifier.DEFAULTS.git)) { known.delete(id); gone = true; }
    }
    if (gone) { await save(); await cover(); }
  }

  return { ready, loaded, known, idOf, origin, domain, covers, at, claims, setup, cover, learn, reread, rules };
})();
