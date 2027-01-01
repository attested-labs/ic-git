#!/usr/bin/env node
// Writes what each extension package says of the hosts it covers, from the
// one place they are pinned, Verifier.DEFAULTS (core/verifier.js): the two
// canisters (`canister`, `git`), the pinned domains (`domains`) and the
// zones (`zones`).
//   - extension/rules.json and extension-firefox/rules.json, whole: the
//     static declarativeNetRequest rules (docs/EXTENSION.md);
//   - in each manifest.json, `host_permissions` and every content script's
//     `matches`, and nothing else of it.
// The output is committed: a package is loaded, and reviewed, as its files
// are, with no build step. This only keeps them from being written by
// hand. Until 2026-12 they were: the canister ids and the domain sat in
// six places, Chrome's rules held each canister's rule once a canister,
// and Firefox's seven rules were Chrome's 6, 7, 8, 9, 11, 12 and 13 again
// under other ids, held to them by nothing.
//
//   node tools/extension-rules.mjs           # write them
//   node tools/extension-rules.mjs --check   # exit 1 if a file differs
//
// After a write, each package's SHA256SUMS is stale:
// `node tools/extension-sums.mjs --write <dir>`.
//
// A rule's id is its name in docs/EXTENSION.md and in the workers'
// comments ("rule 18"), so ids are fixed here, not counted: a canister's
// rules keep theirs, and the rules for the domains hold every domain in
// one expression each, however many are pinned.
import { readFileSync, writeFileSync } from 'node:fs';

const read = p => readFileSync(new URL('../' + p, import.meta.url), 'utf8');
const D = new Function(read('core/verifier.js') + '\nreturn Verifier.DEFAULTS;')();
const die = msg => { console.error('tools/extension-rules.mjs: ' + msg); process.exit(2); };

// --- what is pinned ---
const ID = /^[a-z2-7]{5}(-[a-z2-7]{5}){3}-[a-z2-7]{3}$/, NAME = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const CANISTERS = [D.canister, D.git];
for (const id of CANISTERS) if (!ID.test(id)) die(`${id} is no canister id`);
const PINNED = Object.keys(D.domains), ZONES = [...D.zones];
for (const d of [...PINNED, ...ZONES]) if (!NAME.test(d)) die(`${d} is no domain name`);
// A zone's own name is a pinned domain, or it is not covered
// (core/verifier.js, DEFAULTS.zones). Rules for a zone whose own name is
// not pinned have never been written or measured in a browser: written
// here they would be untested, so the tool stops instead.
for (const z of ZONES) if (!PINNED.includes(z)) die(`the zone ${z} is not also a pinned domain: no rule has been written for a zone alone`);

// --- the pieces of a rule ---
const NO_SCRIPT = "script-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'";
// Response headers that act after a page is checked, as the network says:
// removed from every covered page and every response at a domain.
const STRIP = ['Refresh', 'Link', 'Speculation-Rules', 'Set-Cookie', 'Clear-Site-Data', 'NEL', 'Report-To', 'Reporting-Endpoints', 'Content-Disposition'];
const strip = STRIP.map(header => ({ header, operation: 'remove' }));
const csp = { header: 'Content-Security-Policy', operation: 'set', value: NO_SCRIPT };
const html = { header: 'Content-Type', operation: 'set', value: 'text/html; charset=utf-8' };
// The IC's API on every host that serves it.
const API = '^https://([a-z0-9-]+\\.)*(icp-api\\.io|icp0\\.io|ic0\\.app)/api/v[0-9]+/(canister/|subnet/|status)';
const EVERY_TYPE = ['main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'];
const PAGES = ['main_frame', 'sub_frame'], FRAMED = ['sub_frame', 'object'];
const esc = s => s.replace(/\./g, '\\.');
const USER = '([^/?#@]*@)?'; // a user name in the URL is no part of the origin
const raw = id => id + '.raw.icp0.io';
const RAW = CANISTERS.map(raw);
const ids = '(' + CANISTERS.join('|') + ')';
// The domains, as one expression: a pinned domain alone, or with every
// name under it when it is a zone too. One name is written bare, as the
// rules always had it.
const one = names => (names.length === 1 ? names[0] : '(' + names.join('|') + ')');
const UNDER = '([^/?#@.:]+\\.)';
const domains = one(PINNED.map(d => (ZONES.includes(d) ? UNDER + '*' : '') + esc(d)));
// The pinned domains that are no zone: nothing is covered under them.
const closed = PINNED.filter(d => !ZONES.includes(d));

const rule = (id, priority, action, condition) => ({ id, priority, action, condition });
const modify = responseHeaders => ({ type: 'modifyHeaders', responseHeaders });
const block = { type: 'block' }, upgrade = { type: 'upgradeScheme' };

// --- the rules both packages hold, by their Chrome ids ---
// 6: a page under /site at another host of one of the canisters (another
//    gateway domain, a prefix): stopped, where nothing of a package runs.
// 7: a canister's host over http: asked for over https.
// 8: the canister's host spelled as another origin (the root's dot, a port).
// 9: a page under /site in a frame or an object, of anyone's page.
// 11, 12, 13: the same three for the domains. 14: every name under a
//    pinned domain that is no zone, where the same DNS answers and
//    nothing of a package runs.
const both = {
  6: [block, { regexFilter: '^https?://' + USER + '([^/?#@.:]*--)?' + ids + '([.:][^/?#]*)?/site([/?#]|$)', excludedRequestDomains: RAW, resourceTypes: PAGES }],
  7: [upgrade, { urlFilter: '|http://', requestDomains: RAW, resourceTypes: PAGES }],
  8: [block, { regexFilter: '^https?://' + USER + ids + '\\.raw\\.icp0\\.io(\\.|\\.?:[0-9]+)/site([/?#]|$)', resourceTypes: PAGES }],
  9: [block, { regexFilter: '^https?://' + USER + ids + '\\.raw\\.icp0\\.io(:[0-9]+)?/site([/?#]|$)', resourceTypes: FRAMED }],
  ...(PINNED.length ? {
    11: [upgrade, { regexFilter: '^http://' + USER + domains + '(:[0-9]+)?([/?#]|$)', resourceTypes: PAGES }],
    12: [block, { regexFilter: '^https?://' + USER + domains + '(\\.|\\.?:[0-9]+)([/?#]|$)', resourceTypes: PAGES }],
    13: [block, { regexFilter: '^https?://' + USER + domains + '\\.?(:[0-9]+)?([/?#]|$)', resourceTypes: FRAMED }],
  } : {}),
  ...(closed.length ? {
    14: [block, { regexFilter: '^https?://' + USER + UNDER + '+' + one(closed.map(esc)) + '\\.?(:[0-9]+)?([/?#]|$)', resourceTypes: PAGES }],
  } : {}),
};

// --- Chrome ---
// A canister's own three, under the ids each has had since it was
// covered: every page under /site typed HTML with no script and the
// headers that act stripped (a session rule then pins a checked page's
// policy over it); /site/<repo> sent to /site/<repo>/, keeping its query;
// and no script in any other document of the host.
const PER_CANISTER = [[1, 2, 16], [4, 5, 17]];
const chrome = [];
CANISTERS.forEach((id, i) => {
  const [page, slash, host] = PER_CANISTER[i], at = '^https://' + USER + esc(raw(id));
  chrome.push(
    rule(page, 1, modify([csp, html, ...strip]), { regexFilter: at + '/site/', resourceTypes: ['main_frame'] }),
    rule(slash, 3, { type: 'redirect', redirect: { regexSubstitution: 'https://' + raw(id) + '/site/\\2/\\3\\4' } },
      { regexFilter: at + '/site/([^/?#]+)(\\?[^#]*)?(#.*)?$', resourceTypes: ['main_frame'] }),
    rule(host, 1, modify([csp]), { regexFilter: at + '/', resourceTypes: PAGES }),
  );
});
chrome.push(
  // 3: every call to the IC's API from a document of the hosts or the
  //    domains, by its initiator; a tab's session rules open what its
  //    site may call.
  rule(3, 1, block, { regexFilter: API, initiatorDomains: [...RAW, ...PINNED], resourceTypes: EVERY_TYPE }),
  ...Object.entries(both).map(([id, [action, condition]]) => rule(Number(id), 4, action, condition)),
);
if (PINNED.length) chrome.push(
  // 10, 15: at the domains, every page typed HTML with no script, and the
  //    headers that act stripped from every response.
  rule(10, 1, modify([csp, html, ...strip]), { regexFilter: '^https://' + USER + domains + '/', resourceTypes: ['main_frame'] }),
  rule(15, 1, modify(strip), { regexFilter: '^https://' + USER + domains + '/', excludedResourceTypes: ['main_frame'] }),
);
// 18: a page or a frame at a canister's icp0.io host that says it is an
//     ic-git site (a site host not yet known): no script until its
//     canister is read.
chrome.push(rule(18, 1, modify([csp, ...strip]), { requestDomains: ['icp0.io'], excludedRequestDomains: RAW, resourceTypes: PAGES, responseHeaders: [{ header: 'x-ic-git-repo' }] }));
chrome.sort((a, b) => a.id - b.id);

// --- Firefox ---
// Its listeners do the rest; these are the rules both hold, numbered from
// 1 in the order of their Chrome ids. The first three have priority 1
// there, as they always had; no other rule of the package meets them.
const firefox = Object.keys(both).map(Number).sort((a, b) => a - b)
  .map((id, i) => rule(i + 1, id <= 8 ? 1 : 4, ...both[id]));

// --- the manifests' host lists ---
// The registry's two endpoints, as the workers read them (shared.js).
const rpcs = (/\n  const RPCS = (\[[^\]]*\]);\n/.exec(read('extension/shared.js')) || [])[1];
if (!rpcs) die('extension/shared.js: RPCS not found');
const RPCS = JSON.parse(rpcs.replace(/'/g, '"'));
if (RPCS[0] !== D.rpc) die(`extension/shared.js reads the registry at ${RPCS[0]} first, the core at ${D.rpc}`);
const all = origin => origin + '/*';
const covered = [...RAW.map(h => all('https://' + h)), ...PINNED.map(d => all('https://' + d)), ...ZONES.map(z => all('https://*.' + z))];
const reads = [all(D.icApi), ...RPCS.map(all)];
const HOSTS = {
  // Every icp0.io host: a site host is learned, not pinned.
  extension: [...covered, 'https://*.icp0.io/*', ...reads],
  // And the other hosts the IC's API is served at, whose calls Firefox
  // cancels itself.
  'extension-firefox': [...covered, ...reads, 'https://icp0.io/*', 'https://*.icp0.io/*', 'https://ic0.app/*', 'https://*.ic0.app/*'],
};
// Where a content script runs: under /site/ on the two hosts, and at
// every address of a domain or of a name under a zone.
const MATCHES = [...RAW.map(h => 'https://' + h + '/site/*'), ...PINNED.map(d => all('https://' + d)), ...ZONES.map(z => all('https://*.' + z))];

// --- the same words, where a worker holds them itself ---
// The workers set at run time what these rules set statically (the site
// hosts' dynamic rules, Firefox's listeners, Chrome's tab rules), in the
// same words. Each is compared with the word here, so one changed alone
// fails the check instead of covering a learned host otherwise than a
// pinned one.
const text = JSON.stringify;
const jsq = v => text(v).replace(/"/g, "'").replace(/,/g, ', ');
const held = [
  ['extension/site-hosts.js', '  const NO_SCRIPT = ' + text(NO_SCRIPT) + ';\n'],
  ['extension/site-hosts.js', '  const STRIP = ' + jsq(STRIP) + '\n'],
  ['extension/site-hosts.js', '  const API = ' + jsq(API) + ';\n'],
  ['extension/site-hosts.js', '  const EVERY_TYPE = ' + jsq(EVERY_TYPE) + ';\n'],
  ['extension/background.js', '\nconst API_HOSTS = ' + jsq(API) + ';\n'],
  ['extension/background.js', '\nconst EVERY_TYPE = ' + jsq(EVERY_TYPE) + ';\n'],
  ['extension-firefox/background.js', '\nconst BLOCK = ' + text(NO_SCRIPT) + ';\n'],
  ['extension-firefox/background.js', '\nconst STRIP = ' + jsq(STRIP.map(h => h.toLowerCase())) + ';\n'],
];

// --- write, or compare ---
const json = v => JSON.stringify(v, null, 2) + '\n';
const files = [['extension/rules.json', json(chrome)], ['extension-firefox/rules.json', json(firefox)]];
for (const pkg of ['extension', 'extension-firefox']) {
  const m = JSON.parse(read(pkg + '/manifest.json'));
  m.host_permissions = HOSTS[pkg];
  for (const cs of m.content_scripts) cs.matches = MATCHES;
  files.push([pkg + '/manifest.json', json(m)]);
}
const stale = files.filter(([name, want]) => read(name) !== want);
const adrift = held.filter(([name, line]) => !read(name).includes(line));
for (const [name, line] of adrift) console.error(`${name} no longer holds what the static rules are written with:${line.trimEnd().slice(0, 100)}...`);
if (process.argv.includes('--check')) {
  for (const [name] of stale) console.error(`${name} is not what Verifier.DEFAULTS gives: run node tools/extension-rules.mjs`);
  if (stale.length || adrift.length) process.exit(1);
  console.log('written from Verifier.DEFAULTS, and unchanged: ' + files.map(f => f[0]).join(', '));
} else {
  for (const [name, want] of stale) { writeFileSync(new URL('../' + name, import.meta.url), want); console.log('wrote ' + name); }
  if (!stale.length) console.log('every file already as Verifier.DEFAULTS gives it');
  else console.log('now each package\'s SHA256SUMS: node tools/extension-sums.mjs --write extension, and extension-firefox');
  if (adrift.length) process.exit(1);
}
