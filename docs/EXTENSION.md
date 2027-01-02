# The verifier extensions

Two browser extensions check every page they open on an ic-git canister's
sites against the page's registry record, before anything on it runs, and
stop the page if it is not the recorded one. They check the page where it
is, so it runs as on the live site: at a site's own domain, its own
origin, where wallets and sign-in work; on the shared host, sandboxed in
an origin of its own, as the git canister serves it (below, "Both") --
which the loader (docs/LOADER.md), running the page on the loader's
origin, cannot offer. This is the F2 rung of VISION.md.

- `extension/` -- Chrome (Manifest V3).
- `extension-firefox/` -- Firefox (Manifest V3). The stronger of the two;
  recommended where the guarantee matters most (operators, observers).

Scope: pages under `/site/` on `umobs-yiaaa-aaaab-agyrq-cai.raw.icp0.io`
(ic-git) and `34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io` (its git canister),
which covers the console (`ic-git`) and ic-vote, every page at the
domains the core pins (`ic-git.com`, the console's home), and every page
of a site host, a site's own canister at `<id>.icp0.io` (below, "Site
hosts"). Nothing to do when a page verifies; an unmissable stop when it
does not.

Two hosts because of the canister split (docs/CANISTER_SPLIT.md): ic-git
serves the sites until the cut, the git canister after, and ic-git then
answers a site's old URL with a permanent redirect to the git canister. A
site is a repo on one host, checked as that host serves it -- the core's
`verify` with `host`, which fails a page that host only redirects -- and
its objects are read from that host. With no host (the loader), `verify`
fetches ic-git's URL and takes the host from where the page came from, one
of the two pinned ids or the check fails. Both ids are pinned in the core
(`DEFAULTS.canister`, `DEFAULTS.git`); a redirect cannot add a third.

A site may also be served at a domain of its own, a whole origin
(docs/TENANCY.md, "Custom domains"). Whoever holds a domain's DNS can
serve anything there, with a certificate of its own -- as the Curve
frontend's hijack of 2022 did -- so a domain is pinned in the core too,
with the repo whose site it serves (`DEFAULTS.domains`: `ic-git.com` is
`ic-git`'s). A pinned domain's root (`/` or `/index.html`) is that site's
entrypoint: the same site, with the same checked state, as at
`/site/<repo>/` on the git canister's host, and checked there, where no
DNS can point elsewhere. When the site has a site host, the domain is
served by that host (docs/TENANCY.md, "A domain at a site host"), and
its page is checked there, at the host's own origin ("A pinned domain
at a site host", below). Chrome writes into the tab the bytes it checked
there, never the body the domain delivered; Firefox holds that body and
releases it only if it is those bytes. A hijacked domain's page is not
shown or run: Chrome shows the recorded page in its place, at the
domain, and Firefox stops it. Every other address at the domain is a
page of the site only if the recorded commit holds an HTML page for it
("Pages other than the entrypoint", below), and is stopped otherwise.
What else the domain sends is not the record's
either, so it is held to less than a page on the git canister's host:

- The response's headers are the domain's. Those that act after the
  check are stripped from every page there, as from every page under
  `/site/` -- `Refresh` (a move elsewhere), `Link` and
  `Speculation-Rules` (fetches), `Set-Cookie`, `Clear-Site-Data`, `NEL`,
  `Report-To`, `Reporting-Endpoints` and `Content-Disposition` -- and
  the policy and type are the extension's. The rest (caching, say) stay.
  A redirect the extension lets through (one that stays on the domain,
  or on a canister's host) loses them too, since a cookie or
  `Clear-Site-Data` on it would act before the page it leads to is
  checked. The page's own requests at the domain (the console reads its
  provenance there) are answered by the domain as well, and lose the
  same headers; what they answer is the domain's (Next).
- A service worker at the domain would answer the tab's navigation
  itself, where no rule of Chrome's applies and no listener of Firefox's
  holds it, and the page's requests too. No page the extension lets run
  there can register one (the pinned policy names scripts by hash, which
  a worker's URL never matches), so one there was registered before the
  package covered the domain. Each pinned domain's workers (and, in
  Chrome, their caches) are removed at install and at every start, and
  again when a page there is found controlled by one, which then loads
  again from the network; a page still controlled after that is stopped.
  This is the `browsingData` permission. A page under `/site/` found
  controlled is stopped too, unremoved, since every site on that host
  shares it.
- No "open anyway" at a domain: it is the origin a wallet signs at, and
  the bytes it would run are what no record attests. One given in a tab
  on the git canister's host does not carry to the domain.
- A redirect that leaves the domain is cancelled by Firefox. Chrome blocks
  one to the domain's subdomains or other spellings (below), but not one
  to another site: that takes the tab off the domain, where nothing of
  the extension runs, and the address bar shows where it went.

A domain that is neither pinned nor under a zone (below) is not covered:
nothing of the extension runs there. Pinning one takes a package release
(the manifest's host permission and content scripts, and the static
rules below, which `node tools/extension-rules.mjs` writes from the
core's lists and `tools/extension-domains-test.mjs` holds to them).

### Zones: names learned from their site hosts

A zone (`DEFAULTS.zones`: `ic-git.com`) is a domain every name under
which is covered, at any depth, with no name pinned and no release for
a new one. The zone's own name is not one of them: `ic-git.com` is
pinned, above. Whose a name is, the extension learns
(`Verifier.siteAtDomain`):

- **Z1, Z2: where to look.** The git canister is asked which repo's
  site holds the name (`get_domain_site`) and which site host that repo
  has (`get_site_host`). Both are queries, a node's word, and neither
  is taken for more than where to look. The name itself is asked
  nothing: what answers there is whoever holds its DNS.
- **H1, H0, H2, H3: what is taken.** The canister named is read as any
  site host is: the git canister is its only controller, it runs the
  recorded module, its certified `/.well-known/ic-git-site` names the
  repo -- and its certified `/.well-known/ic-domains` lists the name
  (H3). A list that its certificate does not cover, that is malformed,
  or that is older than five minutes is no list.
- **Why that list can be trusted.** A site host's list is written by
  the git canister alone, for the names the authority took for that
  site: each proved by the domain's DNS, and, under a domain a site
  already holds, named only by that holder's account or an operator
  (docs/TENANCY.md, "Whose a held domain is"). `ic-git.com` is held by
  ic-git's own site, so no name under it is anyone's to make but
  ic-git's, and none moves by a DNS proof: a hijacker of the zone's DNS
  can point a name at a server of their own, which is then stopped, but
  cannot have a site of theirs verified at any name under it.
- **A lying node** can name no site (the name is then not covered, and
  stopped), or a host whose certificate does not list the name (the
  same). It cannot have a name taken for a site whose host does not
  certify it.

A learned name is then a domain of its site as a pinned one is: the
same checked state as at the host's own address, every page by its path
("Pages other than the entrypoint"), the checked bytes written into the
tab (Chrome) or the response held to them (Firefox), no "open anyway",
its headers stripped, its service workers and what its origin kept
removed the first time it is learned.

- **Until it is learned**, and at a name that is no site's, the page is
  stopped and runs nothing: Chrome's static rules give every page under
  a zone the no-script policy, and Firefox holds it. The stop page says
  what the lookup found ("no site holds it", or the check that failed).
- **How long an answer is kept.** Ten minutes for a name that is a
  site's, then asked again behind the next visit, and at each refresh
  while its site is in use ("Both");
  thirty seconds for one that is not, so a name just given to a site is
  found at the next reload. An answer that could not be had (the git
  canister not reached) leaves what was known. At most 64 names are
  kept, the oldest asked going first.
- **When a name becomes another site's**, the pages Chrome kept for
  either site are forgotten with their rules, and checked again at the
  next visit.
- **Only a site with a site host.** A site the git canister serves
  itself certifies no list of its names that says which repo they are,
  so a name of such a site under a zone is not learned, and is stopped.
  A site at a name under a zone turns its site host on
  (docs/LARGE_SITES.md).
- **Permissions.** The packages ask for `https://*.ic-git.com/*` from
  0.9.0. Chrome keeps an updated extension disabled until its user
  accepts the wider permission; Firefox does not grant it at an update,
  and says so on the badge until it is given (`checkHosts`).

What the zone does not cover: a tenant's own domain elsewhere
(`app.example.com`) is still pinned or not covered. The same reading
would hold for it -- the certified list, the authority's rule -- but
the packages may not reach a domain they do not name.

## Site hosts

A site may also have a site host (docs/LARGE_SITES.md, section 1). This
is a canister of its own that the git canister creates, installs and
alone controls. It serves the site at `https://<id>.icp0.io`, an origin
of its own with no sandbox, as an app needs. Any site may have one, so
site hosts are not pinned: each extension learns them, from 0.5.0
(`site-hosts.js`, shared by both workers).

- **Found.** Every page a site host serves says what it is
  (`X-Ic-Git-Repo`). A page or frame that says so, at an icp0.io host
  the extension does not know, runs no script and keeps no header that
  acts. In Chrome this is static rule 18, a rule on a response header
  (Chrome 128 and later); in Firefox, the first header listener. Its
  canister is then read with the core's `readSiteHost`. It is a site
  host only if all three hold:
  - a certified `read_state` shows the pinned git canister as its only
    controller (H1);
  - the module that state shows is the one the registry's
    `ic-git#site-host` record names (H0, from core 1.5.0), the record
    read as every record here is, through the two endpoints that must
    agree;
  - its own answer at `/.well-known/ic-git-site` names a repo, a commit
    and that git canister (H2). The core checks that answer's
    certificate itself, so a gateway cannot pass one site off at
    another's host.

  The module is what the other two rest on. Anyone can make a canister,
  install a module of their own that certifies any repo's name and the
  git canister's id, and set its controllers to the git canister: the
  IC then certifies of it exactly what it certifies of a site host, but
  for the module (the audit of 2026-12-21; packages before core 1.5.0
  took such a canister for a site host and ran the repo's recorded page
  at its origin, where every other answer is its maker's). ic-git's own
  module takes the git canister's name from whoever installs it and its
  content from its controllers alone, so a canister running it that
  names the git canister was installed by the git canister. With no
  record read, no canister is a site host.
- **Covered.** A site host found so is known from then on, across
  restarts (`storage.local`), and covered as a pinned domain is:
  - its root (`/` or `/index.html`) is its repo's entrypoint, and every
    other address there is a page of the site only if the recorded
    commit holds an HTML page for it ("Pages other than the entrypoint");
    anything else runs no script;
  - it gets the same stripped headers;
  - there is no "open anyway".

  But the page is checked where it is: `verify` with `siteHost` reads
  the repo from the host's certified answer, the page from the host,
  and its objects from the git canister. Its pinned policy carries no
  sandbox, so the page keeps its origin, and is added beside the policy
  the site itself sends ("Both").

  What its origin kept from before is removed when it is found, once
  ("What an origin kept from before"). Until then only its pages
  and frames lose the headers that act, not what they load (a favicon's
  cookie stays), and once it is covered no response of it may set one. Its other spellings are stopped, as the two hosts' are: the raw
  host, another gateway domain, a prefix, a trailing dot, a port. Frames
  of it are stopped too, and plain http is asked for over https. These
  are dynamic rules in both browsers, and its content scripts are
  registered (`scripting`).

  The tab it was found in loads it again, covered. Chrome reloads the
  tab. Firefox holds the first answer and asks for the same address
  again, so nothing of that answer reaches the tab.
- **Not one.** A canister that says it is an ic-git site but is not a
  site host (another controller, another module than the recorded one,
  no record, or no certified answer) keeps running
  nothing, with a "!" badge. A canister another controller holds is not
  read again for an hour; any other is read at the next page.
- **Gone.** The refresh asks who controls the known ones again: each
  once a day, counted from when it was learned or last asked, eight a
  run at most, the ones asked longest ago first, by one certified read
  of the canister's state (`readCanisterState`). Until 2026-12 it read
  every known host in full (`readSiteHost`, seven requests) every ten
  minutes, for as long as the browser ran, and used only the
  controllers; the list of known hosts only grows, since a host
  forgotten for want of visits would be uncovered, so that cost grew
  with every site host ever visited, and told the IC's API and both
  registry endpoints the whole list each time. It
  forgets one the git canister no longer controls alone (the host was
  deleted, or its site's host turned off), by a certificate that is not
  stale. One the git canister still
  controls that no longer runs the recorded module stays covered: its
  page is checked at every visit by the same three checks, and is
  stopped while any fails, where a host forgotten would load as any
  page does. So a canister a package before core 1.5.0 took for a site
  host on two checks alone is stopped by this one, not released.
- **A release.** A git canister release is a site host release: after
  its own upgrade the git canister upgrades each host to the module it
  carries, one at a time, and the authority sends the new
  `ic-git#site-host` record once `ic-git#git` has gone out
  (docs/LARGE_SITES.md, section 1). Between the two a genuine host
  fails H0: upgraded before the record names its module, or not yet
  upgraded when it does. Its page is stopped for that long, with the
  stop page naming both hashes; nothing tells such a host from a
  foreign one, so nothing is let through. How long: from a host's own
  upgrade to the record being mined, whichever comes first. In the two
  releases so far the record was mined one Sepolia block after
  `ic-git#git` (VERIFIED.md), and the hosts' upgrades start as the git
  canister's ends; the time between was not measured, and is expected
  in minutes. It is longer when a record's send fails (tried again
  after one minute, doubling to an hour, for about a day, then left to
  an operator), when a host's upgrade fails (tried again each minute),
  or when a host waits behind other hosts' copies. A page verified in
  the last ten minutes stays as it is until its next check.

What this cannot catch: a page whose header was stripped on the way, at
a site host this browser has never seen. Nothing marks it, so it loads
as any page does. Once a host is known, it is covered whatever its pages
say.

A site host's backends are judged as any site's ("What the page talks
to"), with the site host among them. `judge` takes a canister that the
git canister alone controls for a site host only by its module: approved
when it runs the module the `ic-git#site-host` record names, blocked
when it runs another or there is no record, and unreadable when the
record cannot be read. Until core 1.5.0 the last two were allowed with a
warning, as a release under way; that let a foreign canister handed to
the git canister through. The module hashes come from records, so
a site host release needs no extension release.

### Pages other than the entrypoint

A record names a commit and the hash of one file, the entrypoint. Until
0.9.0 (core 1.6.0) that one page was all an extension took for a site's:
a deep link into an app was stopped, a reload anywhere but the root was
stopped, and a page that moved its own address lost its badge. But the
commit attests every file in it, so at an origin of a site's own (a
site host, a pinned domain) every address is now checked as the page it
is:

- **Which file.** The core finds the file the serving answers the
  address with, in the recorded commit (`verify` with `path`; `pageAt`
  follows `site.rs` `resolve_blob` and the site host's lookup): the
  file at that path, percent-decoded; for a directory, with or without
  its slash, its `index.html`; and for an address with no file, the
  bundle's `200.html`, which the serving answers every miss with
  (docs/LARGE_SITES.md, section 4). With no `200.html`, an address with
  no file is no page. A file is read only once it is known to be the
  page: one on the way to an address, or one that is no HTML page, is
  told from a directory by its tree's mode and not fetched (it may be
  larger than a query answers). `tools/e2e-local.sh` holds this to what
  a real site host serves.
- **Checked as the entrypoint is.** The file is read from the git
  canister's objects, each checked against its SHA-1 on the way from
  the recorded commit, and compared with what was served (check D);
  check E and the pinned policy are of that page. Two checks stand
  where B stood, which is of the entrypoint alone:
  - **P**, the address is an HTML page of the site: the file is named
    `.html` or `.htm`, in any case, the names the serving types as HTML. A script or
    a data file of the commit is no page. Opened as one, markup inside
    it would run as the site's own, at the site's origin.
  - **B**, the site root holds the recorded entrypoint: the root the
    canister names (`get_site`, a query, so a node's word) is the
    directory whose `index.html` hashes to the record's `bundleHash`.
    Without it a node could name another directory of the commit (test
    fixtures, say) and have its pages taken for the site's.
- **A policy of its own.** Each page is pinned under the policy the core
  derives for it, by a rule for its address alone (Chrome: one session
  rule a page, a pinned domain's beside the host's; Firefox: the policy
  set on that response). A framework that inlines a different script in
  every page (Next.js does) is pinned page by page.
- **When.** The first time a tab loads the address: Chrome shows
  "Checking" for a few seconds, then loads it again under its policy;
  Firefox holds it. After that the page is kept as the entrypoint is,
  shown at once and checked again behind (Chrome), up to sixteen pages
  a site, the one checked longest ago going first. The ten-minute
  refresh reads only entrypoints again, of the sites in use ("Both"); a
  kept page is checked again when a tab next loads it.
- **A page that moves its own address** (`history.pushState`, as an
  app's router does on every link) loads nothing: the page running is
  still the checked one, and at an origin of the site's own every
  address is the site's. Its OK stays. Before, any such move took the
  badge to "!".
- **Not on the two shared hosts.** Under `/site/<repo>/` a site still
  has one page, its entrypoint: every page there is sandboxed, an
  origin of its own with no storage, which no app can run as. A page
  that moves its address there keeps OK only at its entrypoint, as
  before.
- **The paths an address may have.** At most 200 characters, as the URL
  spells them: a session rule's expression is held to a size. A longer
  one is no page. A site host's own two answers under `/.well-known/`
  are never a site's page.

What a lying node can still do: answer an address with a page of the
same commit other than the one the serving would give it. Check D
compares what was served with the one file the address resolves to, so
that is refused; the 200.html is taken only for an address the commit
has no file at.

### A pinned domain at a site host

A pinned domain names a repo, not a canister. When the repo's site has a
site host, the host serves the domain, and the git canister serves
nothing there. So the page at the domain is checked where it is served:

- The extension asks the git canister which site host the repo has
  (`Verifier.siteHostOf`, the query `get_site_host`). That is a node's
  word, so the canister it names is then learned as any site host is
  (H1, H0 and H2, above), and counts only if its certified answer names
  the same repo. A node that names no host, or another site's, sends
  the check to the git canister's own serving of the site, which is
  checked as ever.
- The answer is kept across restarts and asked again every ten minutes
  while the domain's site is in use ("Both"), at "Check again", and
  whenever it is older than that at a visit. When
  it changes, Chrome forgets every page kept for the repo, and its
  rules: one left at the domain by the host it was at before, and a
  page checked at the site host's own address before the domain was its,
  which has no rule at the domain. Each is checked again at its next
  visit.
- The domain's pages are then the site host's site: the same checked
  state at `https://<id>.icp0.io` and at the domain, a rule at each.
  What the tab shows at the domain is the bytes checked at the host's
  own origin, never the domain's (Chrome), or the domain's only if they
  are those bytes (Firefox).

Before 0.9.0 a pinned domain was always checked at `/site/<repo>/` on
the git canister, so a domain of a site too large for it could not be
verified.

### What an origin kept from before

A page that ran at an origin before the extension covered it could have
left anything there, and the checked page would read it back as its own:
a saved RPC endpoint, a saved account, a cached answer. So when an
origin of a site's own is first covered, what it keeps is removed, once:

- **A site host**, when it is found (learned): after its rules and
  content scripts are in place, every tab open at it loads again,
  covered, and then its storage is removed.
- **A pinned domain**, the first time a package that pins it runs:
  at install or at the update that brings the pin.
- **An origin a package before this one covered** (through 0.7.0 only
  service workers, their caches and a site host's cookies were removed):
  once, at the first start of a package with this change. So an update
  to it signs the console out at `ic-git.com` once, and empties what a
  site host's app kept.

Removed: service workers, cookies, `localStorage` and IndexedDB in both;
in Chrome also the Cache API's storage and the origin's file systems
(`browsingData.remove` with `origins`); Firefox removes the Cache API's
storage for no single host (`hostnames`). That it was done is kept in
`storage.local` (`clearedDomains`, and `cleared` on each known site
host), and it is never done again: what the checked page keeps after is
its user's. A removal that fails is tried at the next start. Service
workers at a pinned domain are still removed at every start, and when a
page is found controlled, as before.

Not removed: a tab's `sessionStorage`, which is the tab's and which no
extension call reaches. A tab that held an unchecked page at the origin
keeps it over the reload. And nothing is removed on the two shared
hosts, where every site page is sandboxed and keeps nothing.

Permissions: from 0.5.0 Chrome asks for `https://*.icp0.io/*`,
`webRequest` (to hear a page's header) and `scripting`, so the update
asks the user to approve it again. Firefox has asked for `*.icp0.io`
since 0.2.0, and asks for `scripting` from 0.5.0. Where `*.icp0.io` is
not granted, Firefox's badge says that no site host is checked.

## What it checks

The shared verification core (`core/verifier.js`, the same code the
loader runs): the `<repo>#site` record from the registry, read through
two public RPC endpoints that must agree; sha256 of the page against the
record's `bundleHash`; the recorded commit walked to the page through the
canister's `get_object` query, every object checked against its own
SHA-1; and check E, that everything the page loads is inline or
SRI-pinned. The record attests one file, the entrypoint, and SRI covers
what it loads, so a page needs exactly one response checked: its own.
A page other than the entrypoint, at an origin of the site's own, is
checked against the recorded commit in the same way, with checks P and
B in place of the hash ("Pages other than the entrypoint").

From the verified page, `derivePolicy` builds the Content-Security-Policy
that admits only that page's scripts and styles: inline ones by the
sha256 of their text, external scripts by their `integrity` hashes, each
integrity an inline import map gives (from core 1.4.0), and an empty
`<style>` by the hash of the empty text, plus `object-src 'none'`,
`frame-src 'none'`, `base-uri 'none'` and, from core 1.5.0,
`form-action 'self'`: markup put into a verified page cannot send a
form, and what the user typed in it, to another origin (measurement 25;
under the hosts' sandbox `'self'` is still the page's own address). The
policy says nothing of what the page reads as data (`connect-src`,
`img-src`, `default-src`): a verified app calls hosts of its own
choosing, and which is not in its record (SECURITY.md, "Known
residuals"). External
stylesheets cannot be pinned (Chrome takes no hash for one, and a URL pins
nothing once the markup can be altered), so a site inlines its CSS --
ic-vote does at staging. Check E and `derivePolicy` are one walk over the
page (`readPage`), which follows the browser's HTML parser and refuses
wherever it cannot say what the parser will do: a page the policy could
not pin exactly fails check E, at publish and here, rather than being
guessed at.

## What the page talks to: the backend check

A verified page's code is known; what it calls is not, unless that is
judged too (docs/GOVERNANCE.md, section 4). So the extensions judge the
canisters a page may call and enforce the verdict on the wire. The
judgment is the core's `checkBackends(repo)`, shared with the loader, and
every verdict rests on a certified read (`readCanisterState`,
docs/CERTIFIED.md): the IC's own word on a canister's module hash and
controllers, never ic-git's. For each canister:

- **system** -- its one controller is the NNS root (`r7inp-...`): the ICP
  ledger, the cycles ledger, the cycles minting canister. Allowed.
- **approved** -- its one controller is ic-git and its certified module
  hash is the repo's `<repo>#app` record, read from the registry through
  the same two RPCs that must agree: a governed backend running a build
  the voters approved. Allowed. Or ic-git itself: its one controller is
  the governor pinned in the core (`kdnwp-...` since 2026-12-09, in
  place of `egbya-...` and `7kkwl-...` before it; docs/GOVERNOR.md),
  whose certified state shows no controllers and the module
  `verified.json` records for it, and ic-git's certified module hash is the
  `ic-git#canister` record. ic-git's code then changes only by its
  approvers' vote, and the chain says which build it runs. Or the git
  canister, when it serves the site: likewise under its own governor,
  pinned in the core (`DEFAULTS.gitGovernor`, `b53er-...` since
  2026-12-09, in place of `eba6u-...` and `3hps4-...` from step 15 of
  the split; a client without the pin, or with an older one, judges the
  git canister ungoverned), and running what `ic-git#git` records.
- **governed** -- ic-git (or the git canister) under that governor, but running a module the
  `ic-git#canister` record does not name (yet: the record follows an
  upgrade by a block or two, and a failed publish leaves it behind until
  the next). Allowed, warned: the change was still voted. ic-git is never
  blocked -- every page is served by it -- so each way its governor
  could fall short is a warning that says which.
- **blocked** -- its one controller is ic-git, but no record approves the
  module it runs, or there is no record. The one case a verified page
  must not reach, since governance promised otherwise: the site fails
  check G and the stop page names the canister and the two hashes. Or
  its one controller is the git canister, but it does not run the module
  `ic-git#site-host` records ("Site hosts"): a canister handed to the
  git canister, or a host in a release under way.
- **immutable** -- nobody holds it: its code can never change. Allowed.
- **ungoverned** -- anyone else holds it (an owner, ic-git among others;
  ic-git under a governor other than the pinned one, or one that has
  controllers or runs another module). Its code is not tampered, but its
  holder can change it without a vote.
  Allowed, and said: the badge stays OK but turns amber, and its hover
  text says the site's owner can change its backend without approval.
  A stale certificate (over five minutes) on an allowed backend turns the
  badge amber too, with its own words.
- **unreadable** -- no certified answer. Not allowed.

Which canisters are judged: ic-git itself (every page reads it), the
three system canisters, and the site's app canister as `/api/<repo>/info`
names it -- the one thing taken from ic-git's API, and the judgment of
that id is certified, so a lie there buys only a different canister
allowed on its own merits. They are judged with the site, so a page's
first calls do not wait, and a stale certificate (over five minutes)
warns without blocking.

Enforcement:

- **Chrome:** session rules scoped to the tab, installed before the tab
  is given a verified page -- on a first visit, before it is told to
  reload under the pinned policy -- so no first-visit reload is spent on
  them (decision 4 of docs/GOVERNANCE.md, settled: derive the list, do
  not reload): one blocks every call the tab makes to the IC's API
  (`icp-api.io`, `icp0.io`, `ic0.app` and their subdomains;
  `/api/vN/canister/`, `/subnet/` and `/status`, not a canister's own
  `/api/` routes on the gateway), and over it one allows each allowed
  canister, on `icp-api.io` only. By the tab, not by who sent the call:
  a site's page on a host is sandboxed, an origin of its own with no
  domain, and a rule naming `initiatorDomains` does not match its
  requests; the pinned policy lets it frame nothing, so what the tab sends
  is the page's. They go when the tab shows anything else, leaves for
  another origin, or closes. A static rule in `rules.json` blocks the
  same calls from the hosts' other documents and the pinned domains, by
  initiator. Per tab, because the verdict is per site: a canister
  approved for site A is not thereby open to site B. A call to a canister
  nobody judged is blocked with no feedback but the badge text; "open
  anyway" opens that tab's calls along with its scripts.
- **Firefox:** the request listener holds each call from a `/site/` page
  to an IC API host, finds the canister in the site's judged backends or
  judges it on the spot (a verdict from a certified read is kept with
  the site; an unreadable one is not, so a transient failure costs one
  call), and releases or cancels it. A sandboxed page, as every site's
  on a host is, sends its calls under no address of its own (Firefox
  names its document by a null principal), so such a call is the page
  its tab shows: the pinned policy lets the page frame nothing. A
  cancelled call turns the badge red
  and says what was cancelled on hover. Only `icp-api.io` is released; a
  call through another IC host is cancelled unjudged -- which needs host
  permissions on `icp0.io` and `ic0.app` that MV3 Firefox grants on
  install but not on an update; when they are missing the badge's hover
  text says so, and such calls go through unjudged.
- **The git canister's host, on an update (Firefox).** 0.3.0 is the first
  version to ask for `34koz-...raw.icp0.io`, and an update to it is not
  granted that host either. Without it nothing of the extension runs
  there, so a page on it would load unchecked: the badge says on every
  tab which site host is missing, and a redirect to that host from
  ic-git's (every site's old URL after the cut) is cancelled, with the
  tab's badge saying why, until the user grants it. Chrome instead
  disables an extension whose update asks for a new host, until the user
  accepts the new permission: nothing is checked anywhere meanwhile, and
  the toolbar says the extension is off. A pinned domain is a new host in
  the same way: the first package to pin `ic-git.com` asks for it, and
  until the user grants it the console there loads unchecked in Firefox,
  which every tab's badge says. The same package adds `browsingData`
  (service workers at a pinned domain, above): Firefox holds an update
  that adds it until the user accepts it; Chrome's waits for the user
  anyway, for the host.

Two edges. A page run through the loader (`/site/ic-git-loader/`) under
an extension calls as the loader's site, whose own list has no app
canister, so its backend's calls are blocked: open a site directly under
the extensions; the loader is for a browser without them. And a site's
backend list is refreshed with the site, every ten minutes while it is
in use: an app canister created since is blocked until then, or until
the next visit after a page change.

What this cannot see: a call the page asks the wallet to make. OISY sends
it from its own window, which neither extension observes; OISY's consent
screen names the target canister and method, and the user reads it. A
page-world shim that refuses wallet calls to unapproved canisters is
defence in depth the extensions could add; it is not watertight (a page
can sometimes reach an unwrapped copy of the messaging function) and is
not built.

## How each browser enforces it

### Firefox: the page that loads is the page that arrived

Firefox lets an extension hold a response (`webRequest.filterResponseData`):

1. Before the body (`onHeadersReceived`), the site is verified -- awaiting
   the check on a first visit -- and the response gets its pinned policy,
   or `script-src 'none'`.
2. The body is held, every byte. If it hashes to the verified record, it
   is released unchanged. Otherwise those delivered bytes are checked
   against the record themselves: a new deploy passes and is loaded again
   under its own policy; anything else becomes a bare page under the stop
   page. A failed delivery is that navigation's, not the site's -- a
   targeted proxy can alter one response while everything else is honest
   -- so it does not undo the site's verified state.

The parser never sees a held page that fails, so it is not shown, not run,
and makes no requests.

### Chrome: only the checked bytes, under the pinned policy

Chrome gives an extension no access to response bodies, so it never uses
the page the network delivered:

1. A static rule (`extension/rules.json`) sets `script-src 'none'` and
   `frame-src 'none'` on every page under `/site/`. Once a site verifies, a higher-priority session rule
   replaces it with the site's pinned policy, with the canister's sandbox
   on the host; at a pinned domain and at a site host the rule appends
   the pinned policy, with no sandbox, beside the site's own ("Both"). Unchecked or failed pages run
   no script, and the static rule outlives a browser restart. The same rule
   sets every such page's type to `text/html; charset=utf-8`, whatever the
   response said (measurement 15).
2. At `document_start`, `extension/main.js` (in the page's world) calls
   `document.open()`, which discards the delivered response unparsed; the
   content script then writes in the bytes the background checked against
   the record -- cached since the check, so a verified page needs no
   network -- or a bare page under the checking screen or the stop page.
   The document keeps its origin and the response's policy.
   `document.open()` throws on a document that is not HTML (one typed as
   XML, XHTML or SVG), which would leave the delivered page to be parsed
   and shown, and keeps the delivered charset (measurement 16): hence the
   type in step 1. Should the type still not be `text/html`, or `open()`
   throw or do nothing, `main.js` stops the load and empties the document
   instead, and the tab gets the stop page, with no "Open anyway": the
   page it would open is gone.
3. The badge says OK only once the page is written: `main.js` acknowledges
   the write, and the content script reports it to the background.
4. A first visit loads under the static rule, so once the site verifies
   the tab reloads once under its pinned policy.

What Chrome cannot stop: its preload scanner reads ahead in the delivered
response and requests the images, stylesheets and scripts it names before
any extension code runs. Nothing it fetches is shown or run, but a
tampered page can make the browser send those GETs. Firefox has no such
residue. (`chrome.debugger` could close it, at the cost of a permanent
"is debugging this browser" bar; not built.)

Firefox sets the type too, in the same listener as the policy: a held page
goes out as `text/html; charset=utf-8`, which is how check E read it. Typed
as the response said, even the recorded bytes could be parsed as XML, or
decoded as other text.

### Both

- What the two workers do alike is one file, `shared.js`, which each
  loads before its own `background.js` (after `verifier.js` and
  `site-hosts.js`): which hosts and domains are covered and what URL is
  a site's, the one reading of the registry and judging of the backends,
  what a tab is told, the badge states both have, where a name or a
  pinned domain is served, the clearing of an origin once, and the
  refresh. Each worker hands it what only its browser has
  (`Shared.setup`). It is written in `extension/` and copied to
  `extension-firefox/` by `tools/sync-core.mjs`, whose `--check` CI
  runs. Until 2026-12 each worker had its own copy, and the two had
  drifted: Chrome's did not pass on why a name is no site's, and
  Firefox's did not forget the pages kept for a site when a name or a
  pinned domain changed hands. Both now do both.
- Verified state is refreshed every ten minutes and rechecked on each
  visit; a failure is never reused -- the next visit checks again.
- The refresh keeps current the sites in use, and no others. A site is
  in use while a tab is at one of its pages (on a host under
  `/site/<repo>/`, anywhere at its site host or at a domain it is served
  at), or a page of it loaded in the last thirty minutes
  (`Shared.inUse`; each worker marks a site as a page of it loads, in
  `storage.session`). For each, every ten minutes: its entrypoint is
  checked in full, and where its pinned domain or its name under a zone
  is served is asked again. What is kept of any other site is dropped
  at the refresh (in Chrome with its pinned rules), so its next visit is
  a first visit: checked in full before anything of it is shown as
  checked. Until 2026-12 every site kept was checked in full every ten
  minutes until the browser closed, and every pinned domain and learned
  name asked about, whether or not a tab would show any of them again.
- How old a result a page may be shown on is unchanged, and no page is
  shown on an older one for the refresh doing less. Chrome: a kept page
  is shown at once and checked behind -- its bytes fetched again and
  compared when its full check is under ten minutes old, checked in
  full when it is older -- and any difference loads the tab again.
  Firefox: a kept result over ten minutes old is not used; the page is
  held and checked in full. While a site is in use the refresh keeps
  its entrypoint's full check under ten minutes old, as it did for
  every site; once it is not, nothing is kept of it to be old.
- One check of a page reads a thing once. The core's `verify` and
  `checkBackends` are given one set of reads between them (`reads`, core
  1.9.0; `Shared.checked` makes it and drops it with the check): the
  chain the two endpoints are on, each registry record, each canister's
  certified state and each subnet's delegation are asked for and checked
  the first time and answered from there after, and what does not wait
  on another answer is asked for with it. Nothing is kept from one check
  to the next. Measured by `tools/site-host-test.mjs`, which fails if a
  read is made twice again: a page at a site host with its backends was
  27 fetches and 8 signature checks, and is 20 and 4. On mainnet, where
  the two governors, their records and an app canister are read as
  well, counted on 2026-12-30: ic-vote at its site host 43 fetches
  before and 30 now, the console as the git canister serves it 26 and
  22.
- `/site/<repo>` (no slash) is redirected to `/site/<repo>/` before it
  loads, query and fragment kept. The canister redirects it too, since
  relative URLs only resolve at the second (docs/TENANCY.md, "Custom
  domains"), but its redirect is certified and so drops the query.
- A site is checked at one host, `<canister>.raw.icp0.io`, and the
  gateways serve the same canister at others: the certified host
  (`<canister>.icp0.io`), every other domain of theirs (`ic0.app`,
  `icp1.io`, `icp.net`, and whatever they add), and the same with a
  prefix, `x--<canister>`, which a gateway drops. A page there is another
  origin's, with none of the extension on it, so it would load unchecked.
  Both extensions block any navigation, of a tab or of a frame, to a
  path under `/site` at a host whose first label is one of the two
  canisters' ids, with or without a prefix, under any domain, except the
  checked host itself, and that host too when it is spelled as another
  origin (with the root's trailing dot, where the gateways answer, or at
  a port): static rules (`rules.json`, in both packages),
  which go by the id and so need no list of the gateways' domains and
  no permission for them (measurement 14). The tab shows the browser's
  own "blocked" page, with no word from the extension: nothing of it may
  run on that host. The checked host over `http` is asked for over
  `https` by the same means. What the rule leaves alone at those hosts
  is what is not under `/site`: the canister's index, its API, the git
  protocol, none of them a site's page. The checked host itself is
  blocked in a frame and in an object, at any page's, with or without a
  user name in the URL (a static rule, in both packages): a page of it
  there is no tab's page, so neither extension checks it, and it would
  run as that host -- the origin of every checked page, which it could
  then reach, by `window.open` or as a checked page's opener. A checked
  page frames nothing (`frame-src 'none'`).
- A pinned domain is covered as the checked host is, by static rules in
  both packages: over `http` it is asked for over `https`; spelled as
  another origin (the root's trailing dot, a port) it is blocked; and it
  is blocked in a frame and in an object, at any page's, with or without
  a user name, for the same reason as the host. Chrome's no-script policy
  and HTML type cover every page there; the headers above are stripped
  from those pages and from every other response there; and its pages'
  calls to the IC's API are blocked but for what the tab's rules open
  (Firefox does all of this in its listeners, which hold the domain's
  pages as they hold `/site/`'s). Its subdomains (`www.`, any
  depth) are blocked as pages and frames: the same DNS answers there, a
  hijacked domain could send the tab there, and nothing of the extension
  runs there. A site is never served at a pinned domain's subdomain; one
  that is to be is pinned itself. A user name in the URL
  (`https://u@ic-git.com/`) is no part of the origin, and the page is the
  entrypoint all the same.
- Every other document of the two hosts -- the canister's index, its API
  opened as a page, anything a gateway answers at a path no record covers
  -- runs no script, in a tab or in a frame (Chrome's static rules,
  Firefox's `HOST_DOCS` listener), with or without a user name in the
  URL. Script at any address of a host is on the origin every checked
  page there shares, and from there it could open a checked tab and
  rewrite it under OK; the hosts serve no page that needs script outside
  `/site/`. Under `/site/` the pages are typed HTML as well; elsewhere
  their type is left alone (a blob read as `text/plain` stays text).
- Every site page on a host runs in an origin of its own (H3b of the
  review of 2026-12-05): the git canister sends each answer of its
  `/site/` family with `Content-Security-Policy: sandbox allow-scripts
  allow-forms allow-modals allow-popups allow-popups-to-escape-sandbox
  allow-downloads`, certified (crates/git/src/site.rs `SITE_SANDBOX`), and
  never `allow-same-origin`. One site's script then cannot reach another
  site's page in another tab, its storage, or the canister's own pages;
  nor the page keep anything at the shared origin -- cookies, storage, a
  service worker. Both
  extensions replace a page's policy, so each puts the same directive
  back on what it sets for a host's `/site/` page: the pinned policy,
  "open anyway" (the sandbox alone, not the response's header, which a
  raw host does not certify), and Firefox's no-script policy on a site's
  page in a frame. Chrome's static no-script rules are left as they
  were: a page under them runs nothing, and a second value for the same
  header at the same priority would leave which applies to the order
  Chrome happens to take them in. A pinned domain is an origin of its
  own already and gets no sandbox. `SITE_SANDBOX` in each worker is held
  to the canister's, word for word (`tools/extension-hosts-test.mjs`).
- At an origin of a site's own (a pinned domain, a site host) the
  policy the site sends stays, and the extension's is added beside it,
  from the packages that carry core 1.5.0. A site host serves the
  site's own headers from its `_headers` file (a policy among them,
  with its `connect-src` or `frame-ancestors`), and a browser
  enforces every policy a response carries, each on its own, so the
  site's limits stand and the pinned policy still admits no script but
  the checked page's. Before, both extensions replaced the header, and
  a site's own limits were lost under the extension. Chrome: the pinned
  rule's operation there is `append`, and the no-script policies the
  lower-priority rules `set` on the same response do not apply beside it
  (measurement 23). Firefox: the listener keeps the response's
  `Content-Security-Policy` headers there and adds its own (measurement
  24). On the two hosts the response's policy is still replaced: every
  site there shares the host, the canister sends the sandbox and
  nothing else, and a raw host's header is not certified. A
  `Content-Security-Policy-Report-Only` header is another header, which
  neither extension touches: it stays report-only. The extension does
  not check the site's policy against the site's certified headers, so
  on a lying path it is the liar's: it can stop part of the checked
  page (a request, a script), as a liar can by refusing the request,
  and can never admit what the pinned policy refuses.
- The badge is a verdict on the page at the address the tab shows. When
  that address changes without a new load -- the page's own
  `history.pushState`, which loads nothing -- the verdict stands only at
  the same site's entrypoint (another query or fragment); anywhere else,
  another site's address above all, the badge says the page moved and is
  not verified there. Chrome keeps a tab's badge until it is set again,
  so a tab that leaves for an address the extension does not cover has
  it cleared; Firefox resets it on such a load itself. Which site a tab's
  OK is about is kept in `storage.session` as well as in the worker: the
  browser ends an idle worker (Chrome after 30 seconds, Firefox its
  background page too) and keeps the badge, and a worker started again
  still takes back an OK that is no longer about the address.
- A page's calls to the IC's API are judged whatever kind of request
  carries them: fetch and XHR, `navigator.sendBeacon`, `<a ping>`, a
  form's navigation, a frame, a socket. Chrome's static block takes every
  kind; its allow rules open fetch and XHR only, so a beacon to even an
  allowed canister is blocked. Firefox holds every kind in its listener.
- Check E refuses what the pinned policy would refuse or could not pin:
  inline event handlers (any `on...` attribute), `style=` attributes,
  `javascript:` URLs, external stylesheets, `@import` in an inline
  `<style>`, and a script or style it cannot say the browser will run as
  written (inside `<svg>` or `<math>`, a running script inside
  `<template>`, anything after markup whose parse it does not follow) --
  in the canister, at publish, and in the shared scanner the extensions
  and tools run. So a page that publishes is a page the extensions load
  under a policy that admits everything in its markup.
- What the page's own code does once it runs is out of a markup scan's
  reach, and the policy still governs it. Admitting by hash and nothing
  else, it refuses (measurement 10): `eval`, `new Function` and string
  timers; compiling WebAssembly; workers and service workers; `import()`,
  and a module's static imports, unless a `<link rel=modulepreload>` or
  the page's import map pins the file (measurement 20) -- a pinned module
  with an unpinned import does not run at all; a script or `<style>` the
  code adds, unless its text is one the
  page was published with or it carries a pinned `integrity`; an added
  stylesheet link; `style=` and `on...` attributes however they are set
  (`setAttribute`, `innerHTML`); frames and `<base>`. It leaves alone the
  CSSOM (`el.style`, `insertRule`, constructed sheets), handlers set as
  functions, `fetch`, and images. Nothing announces a refusal: the page
  loads, the call throws or does nothing, and the browser's console names
  the directive. A site that needs one of these does not work under the
  extensions until it stops needing it. A build that loads its code by
  `import()` or by a loader is made to work by pinning it ("Building a
  site to be checked", below).

## Building a site to be checked

A modern app's build loads most of its code after the page. Vite loads
it by `import()`, and webpack (so Next.js) adds `<script>` tags as it
needs them. Its page gives none of those files an `integrity`, so check
E refuses the page ("no enforceable integrity"), or the policy refuses
what it loads. Nor can the policy pin a stylesheet linked from the page.
`node tools/pin-site.mjs <dist>`, run on the build output before it is
committed, rewrites each `.html` file in place so that every file the
page can load is pinned:

1. **An import map** gives the integrity of every `.js` file of the
   build, by the URL the page asks for it at. A module loaded by
   `import()`, or imported by one, takes its integrity from there, and
   core 1.4.0 pins each. A file the map does not list stays refused, and
   SRI refuses any other bytes at a listed URL.
2. **Integrity on tags.** Every `<script src>`, `<link
   rel=modulepreload>` and `<link rel=preload as=script>` naming a file
   of the build gets that file's integrity.
3. **Stylesheets inline.** Every stylesheet of the build goes inline, in
   every page, as a `<style>` naming the file it came from (`data-href`),
   with its relative `url()`s made absolute. All of them in every page,
   since a page may add another page's stylesheet when it navigates.
4. **A script for loaders**, first in the page and pinned like any other:
   - a `<script>` or script preload that code inserts, naming a file of
     the build, gets its integrity from the import map;
   - a stylesheet link or preload of the build, already inline, is not
     inserted, and is reported loaded.

   It changes nothing else, and gives nothing to a file the build does
   not hold.

Measured on real builds, each served under the policy core 1.4.0 derives
for its pages, in Chrome for Testing 159:
- **Curve's frontend** (Vite; 366 modules, upstream d01f521e6b). Its
  swap, pools and lending pages hydrate whole, with live data. The only
  refusal is the clone detector's string `eval`.
- **Liquity V2's frontend** (Next.js static export; 147 scripts, upstream
  d262669ef3). Every page tried hydrates as the unpinned build does, with
  no refusal.

Still refused, as before: `eval` and `new Function`, WebAssembly,
workers, `@import`, and any file of another host. `node
tools/pinned-policy-test.mjs` checks what `pin-site.mjs` writes, and,
given `--chrome` and `--firefox`, every case below in each browser.

## What the user sees

- Verified: the page, as published. The toolbar badge says OK, with the
  commit on hover -- green when every backend it may call is approved or
  a system canister, amber when one is ungoverned (hover says so).
- Not verified: a stop page naming each check that failed, the record and
  what was served, with "Check again" and "Open anyway" -- the second
  armed by a first click and then running the page as served, for that
  tab only, with the badge still warning.
- Not yet checked (Chrome's first visit): a neutral "Checking" screen for
  a few seconds, then the page. Firefox simply waits.
- A page no record covers (anything under `/site/` but an entrypoint;
  a name under a zone that no site holds, with what the lookup found):
  stopped. At a pinned domain or a site host, an address the recorded
  commit holds no HTML page for is stopped as not verified, with the
  check that failed (P, D, or the fetch).
- A deep link into an app at its own origin: "Checking" once (Chrome),
  then the page, with OK. Moving about inside the app keeps OK.

## Testing

- `node tools/extension-test.mjs --browser <Chrome for Testing>` and
  `node tools/extension-firefox-test.mjs` drive each extension against
  the live canister and registry, with a real TLS-intercepting proxy as
  the man in the middle: first and second visits, the slash-less address,
  ic-vote, tampering of only the page's response (script injected, text
  changed), only the page's response typed as XML, XHTML or SVG (Chrome
  also with its static rules off; Firefox also in another charset),
  tampering of everything, recovery once tampering stops,
  "Open anyway" (Chrome), a page no record covers, and the same sites at
  the gateways' other hosts, which must not load. On Firefox the
  tampered page's injected script and image are shown never to be
  requested. The console's home, `ic-git.com`, is played by a local
  server the domain resolves to: honest, serving what the canister
  serves there (the checked page is written and its calls are judged;
  and, once the recorded `ic-git#site` is a console that knows its home,
  it offers a wallet and reads the git canister across origins -- a
  case said as SKIP until then), and hijacked: serving a page of its own
  at the root, at another path and (Chrome) typed as XML -- never shown
  or run; the recorded bytes with headers that act after the check (a
  `Refresh` elsewhere, a cookie, a preload) -- none of them acts; a
  redirect to its own `/index.html` with a cookie -- followed, and the
  cookie never set; a redirect to `www.` -- stopped; a failed check -- no "open anyway", and
  one from the git canister's host does not carry over (Firefox presses
  the button where the stop page draws it); and a service worker
  registered before the extension was installed (and, in Chrome, after,
  through DevTools) -- removed, and the page loaded from the network.
  Both also check the domain over `http`, under other spellings, in a
  frame and an object, and (Chrome) with a user name. The domain's
  stand-in answers for `www.` too, so no case reaches the real host.
  At a site host, ic-vote's (`jbylq-daaaa-aaaab-ahhla-cai`, the first
  on mainnet): found on a first visit and its tab loaded again covered
  (Chrome also shows it kept), its page checked and its own script run
  at its own origin, a second visit, another page there stopped, its
  other spellings (the raw host, `ic0.app`, a trailing dot) stopped,
  `http` asked for over `https`; behind a man in the middle, the stop
  page with no "open anyway", since a site host's page is checked as the
  host serves it; and a canister that says it is an ic-git site but is
  not a site host (the proxy answers for the ICP ledger's id) runs
  nothing (Chrome: not kept, badge "!").
- `--strict` makes a SKIP a failure; the last line counts the SKIPs.
  Before a release, both suites run with `--strict`.
- `node tools/extension-domains-test.mjs` holds both packages to the
  core's domains, offline: host permissions, content scripts, and every
  static rule above, which it matches as the browsers do (case-insensitive
  unless a rule says otherwise, against the URL as the browser presents
  it) against each spelling of each domain and its subdomains; the
  stripped headers, in Chrome's rules and Firefox's listeners alike, on
  pages and on every other response at each domain; each
  worker's own `siteOf`, run against Chrome's entrypoint rule; and the
  console's home to the domain pinned to `ic-git`.
- `node tools/extension-rules.mjs --check` holds each package's
  `rules.json`, and its manifest's `host_permissions` and content
  script `matches`, to what the tool writes from `Verifier.DEFAULTS`
  (the two canisters, the pinned domains, the zones); it also fails
  when a worker's own copy of a word the rules use (the no-script
  policy, the stripped headers, the IC's API) differs. The files are
  committed as written, so a package still loads and is read with no
  build step. `node tools/extension-rules-test.mjs` holds the tool
  itself, on a scratch copy: a file edited by hand or a pin changed in
  the core fails the check, a second domain and a domain that is no
  zone get the rules they should, and Firefox's rules are Chrome's 6,
  7, 8, 9, 11, 12 and 13.
- `node tools/extension-site-hosts-test.mjs` holds both packages to
  what they promise about site hosts, offline. It covers:
  - which URLs are a site host's, and which its entrypoint;
  - Chrome's rule 18, on every page and frame that says it is an ic-git
    site, and on nothing else;
  - the dynamic rules for a known host, against each spelling of it,
    with and without Chrome's header rules;
  - learning one, over stubbed browser APIs: read with the worker's two
    endpoints, stored, its rules and content scripts made, one read for
    two pages; what its origin kept removed once, after its rules are
    made and its open tabs loaded again, never again after, and once for
    a host an earlier package learned; one that is not a site host not
    read again for an hour, and an unreadable one, or one running
    another module, read again;
  - reading the known ones again, which forgets one the git canister no
    longer controls alone, and keeps covered one whose module is not the
    recorded one;
  - each worker's own reading of a site host's URLs, and Firefox's
    claims listener coming first;
  - and the manifests.
- `tools/e2e-local.sh`, section "site hosts", reads the local site host
  that the git canister made with the core's `readSiteHost`, against
  the replica's root key, and a registry of its own that records the
  module the build made (the local network has none). The core takes it
  for a site host of that git canister, of no other, and not when the
  record names another module.
- The browser suites run their site host cases (above) at the first
  site host on mainnet, live since 2026-12-14, ic-vote's
  `jbylq-daaaa-aaaab-ahhla-cai`, which the core's `verify({ siteHost })`
  reads VERIFIED. The cases came on 2026-12-18. On 2026-12-15
  0.5.0, unpacked, read it by hand in Chrome for Testing 159 and Firefox
  162: found on a first visit (Chrome's badge: the claim, then the
  record check, then OK), the page run at its own origin, OK again with
  no reload, the raw spelling stopped, http upgraded. Before it was
  live, each step was checked by hand on 2026-12-11, in Chrome
  for Testing 159 and Firefox 162, headless, with a local server answering
  for a mainnet canister that is not a site host, the ICP ledger
  (`ryjl3-tyaaa-aaaaa-aaaba-cai`):
  - its page, claiming the header, ran no script, and the canister was
    read and refused;
  - marked known, its root was checked and stopped, its other pages were
    covered, its raw host was stopped, and http was upgraded;
  - with `readSiteHost` stubbed, it was learned, and the tab loaded it
    again, covered, with no cookie kept;
  - with `verify` stubbed too, the written page ran its pinned script at
    its own origin (not `null`), and Chrome's badge said OK.
- `node tools/extension-own-origin-test.mjs --chrome <Chrome for
  Testing> --firefox <firefox>` drives each package in its browser with
  no network at all: every host resolves to the test's own server, and
  no site verifies. At a site host and at the pinned domain (Chrome,
  through the worker's own `pin()`, with `readSiteHost` stood in for so
  that a host is learned): the pinned script runs and no other, a
  request the site's own policy refuses is refused, its report-only
  policy is only reported, a page no record covers runs nothing, and on
  the shared host the response's policy is replaced. And the storage:
  what the domain and the site host kept before they were covered is
  gone, what is kept after stays, across a restart too. Firefox, whose
  background a test cannot reach: the pinned domain's storage removed at
  install, and the no-script policy beside the domain's own on a page
  that does not verify. And, in Chrome, with the core's `verify` stood
  in for (no record can be read with no network), the worker's own
  handling of a page other than the root: at a site host, a deep link
  checked by its path, written and run under its own policy at its own
  address, OK on the badge, OK kept while the page moves its own address
  three times, another page loaded there checked as itself, the first
  shown again from what was kept, one session rule a page, and an
  address that is no HTML page of the site stopped; and at the pinned
  domain with its repo at a site host, the page checked at the host and
  written at the domain, OK kept over a move, and its root. 30 cases in
  Chrome and 5 in Firefox. Firefox's handling of a page by its path is
  held offline (`tools/extension-hosts-test.mjs`) and by the live suite
  once a site with more than one page has a site host on mainnet.
- `node tools/extension-hosts-test.mjs` holds both packages to the two
  hosts, offline: the no-script policy on every page and frame of each,
  at every path, with or without a user name in the URL, and HTML typing
  only under `/site/`; Chrome's slash redirect with a user name; the IC
  API block over every request type (Chrome) and every kind of call held
  (Firefox); and each worker's own address-change handler, run over
  stubbed browser APIs: OK kept at the site's entrypoint, taken back
  anywhere else, by a worker started again too. And the sandbox: each
  worker's `SITE_SANDBOX` is the git canister's; the policy pinned for a
  host's page carries it and a domain's does not (Chrome's rules, Firefox's
  rewritten headers, the policy Firefox keeps for the body's check left
  as recorded); "open anyway" sets it alone; Chrome judges a tab's
  calls with the initiator taken as opaque, as a sandboxed page's is: its
  judged canisters allowed, every other blocked, nothing left once the
  tab leaves for another origin; and Firefox takes a call from a
  null-principal document for one from the page its tab shows. And the
  origins of a site's own: the pinned policy appended (Chrome) or added
  beside the response's (Firefox) at a domain and a site host, set in
  its place on the hosts, a report-only policy left as it came; and a
  pinned domain's storage removed once by each worker, never again.
- `node tools/loader-test.mjs` covers the core, check E and `derivePolicy`
  on fixed pages (the canister's test cases, mirrored), that the two agree
  on every one, and that every copy of the core is in step with
  `core/verifier.js`.
- `node tools/walk-fuzz.mjs` puts pages to the walk. `--browser` (Chrome,
  or Firefox with `--firefox`) checks it against the browser's own
  parser, on random pages and on every context of up to two structural
  tags; `--rust` checks that the canister's port gives each random page
  the same verdict. Run both after any edit to the walk.
- Real browsers, macOS, with NordVPN Threat Protection (a TLS-inspecting
  proxy that injects a script into every page): Chrome on 2026-09-30 and
  Firefox 153 on 2026-10-01 both stopped the console while it was on, ran
  the console and ic-vote once it was paused, and carried an OISY
  sign-in and a push token minted and revoked through the verified page.

## Measurements

What the design rests on, measured in Chrome for Testing (Chromium 1243)
and Firefox 153, headless, against the live sites or an instrumented
local page:

1. Chrome enforces a CSP added by an extension rule, `append` or `set`.
2. A `script-src` hash admits an external script by its `integrity`; a
   script with a copied hash then fails SRI on its contents.
3. Chrome takes no hash source for an external stylesheet.
4. Both live sites run under their full derived policy; injected scripts
   are refused under it, and run without it.
5. Of two rules setting the CSP, the higher priority wins outright.
6. `document.open()` at `document_start`, in the page's world, discards
   the delivered page and the written one keeps the response's CSP.
   `window.stop()` does not work: it makes `document.open()` a no-op.
   From the isolated world the write does nothing.
7. Chrome's preload scanner requests what the delivered page names before
   any extension code runs.
8. Firefox can hold a response and replace it after an async check; a held
   page requests nothing; an async `onHeadersReceived` can set the CSP.
   Match patterns must not name a port (they fail silently).
9. A rule without host permission for the page silently does nothing.

Measured on 2026-10-02, in the same Chromium (153.0.8010) and Firefox 157:

10. Under a derived policy, in both: `eval` and `new Function` throw, a
    string timer does not run, WebAssembly does not compile; a worker
    (from a URL or a blob), a service worker and `import()` are refused; a
    pinned module with an unpinned static import does not run, and runs
    once a `<link rel=modulepreload>` pins the import; an added script
    runs only with the text of a pinned inline script or carrying a
    pinned `integrity` (the URL of a pinned script is not enough), an
    added `<style>` only with the text of a pinned one; an added
    stylesheet link, `setAttribute('style')`, `style=` and `on...` through
    `innerHTML`, `setAttribute('onclick')`, a followed `javascript:` URL,
    an added frame and an added `<base>` do nothing; `el.style`,
    `insertRule`, a constructed sheet, a handler set as a function,
    `fetch` and an image work.
11. Both discard an `integrity` whose algorithm is not in lower case: a
    script with `integrity="SHA384-..."` and the wrong hash runs. Check E
    reads the attribute as the page wrote it.
12. Chrome prerenders a page named by an inline
    `<script type=speculationrules>`, running its scripts on the origin
    with no user action; Firefox does not. Check E refuses the script.
13. The walk reads pages as both browsers' parsers do
    (`tools/walk-fuzz.mjs`, at its defaults). Of 100,000 random pages
    check E accepted 37,260, and on each the parsed document held nothing
    check E refuses and exactly the scripts and styles the policy pins --
    3,000 of them also by a navigation with scripting on. And in none of
    9,049,755 pages -- every context of up to two structural tags, then
    text the walk skips -- did the parser build an element the walk had
    skipped. The canister's port gave the 100,000 the same verdicts.

Measured on 2026-11-18, in Chrome for Testing 158.0.8127 and Firefox 160:

14. A static `block` rule, and an `upgradeScheme` one, act on a host the
    manifest names no permission for, in both (contrast 9, which is of a
    rule that changes headers): `tools/extension-test.mjs` and
    `tools/extension-firefox-test.mjs`, the last case of each. In Chrome
    a blocked tab is `net::ERR_BLOCKED_BY_CLIENT` and a blocked frame an
    error page inside it; in Firefox the navigation ends in
    `NS_ERROR_ABORT`. Firefox needs the `declarativeNetRequest`
    permission for it, which Chrome's package had; the tests load each
    package unpacked, so neither has shown how a store update that adds
    it is offered to the user.

Measured on 2026-11-25, in Chrome for Testing 158.0.8127.88 and Firefox 160.0.1:

15. A rule that sets a main-frame response's `Content-Type` decides the
    document's type and charset: a page served as `text/xml`,
    `application/xhtml+xml`, `image/svg+xml` or `text/html;
    charset=iso-2022-jp` under a rule setting `text/html; charset=utf-8`
    is a UTF-8 HTML document, which `document.open()` replaces. Firefox's
    `onHeadersReceived` does the same for its type and charset; without
    it, Firefox parsed even the recorded bytes as the response typed them:
    as XML (the console came out blank) or in the charset it named
    (ISO-2022-JP).
16. Without that rule, in Chrome, such a response is an XML document:
    `document.open()` throws, the page the network delivered is parsed
    and shown, and the extension as it was before this measurement put
    its green OK on it. `window.stop()` and `document.replaceChildren()`
    at `document_start` leave it empty, and a stop page built of elements
    in the HTML namespace shows there. And a page served as HTML in
    another charset keeps it through `document.open()`: the checked page
    was written into an ISO-2022-JP document.

Measured on 2026-12-11, in Chrome for Testing 159.0.8154.59 and Firefox
162, headless, with a local server answering for a canister's icp0.io
host:

17. A static rule with a `responseHeaders` condition (Chrome 128 and
    later) acts on a main frame's response: rule 18 set the no-script
    policy and stripped the page's `Set-Cookie`, though not a cookie on
    the page's favicon, which it does not cover.
18. In Firefox, a blocking `onHeadersReceived` listener that answers
    `redirectUrl` drops its own header changes, and those of every
    listener heard after it. The response's cookie is still stored.
    Header changes from a listener heard before it do apply (Firefox's
    `WebRequest.sys.mjs`, `applyChanges`, which applies results in
    listener order and returns at a redirect). Hence the claims listener
    comes first.
19. `scripting.registerContentScripts` with `persistAcrossSessions`, and
    dynamic `declarativeNetRequest` rules with `requestDomains`,
    `excludedRequestDomains` and `regexFilter`, work in both.

Measured on 2026-12-21, in Chrome for Testing 159.0.8154.59 and Firefox
162.0.1, headless, each case a page served under a policy of hash
sources only, shaped as `derivePolicy` shapes it
(`tools/pinned-policy-test.mjs`):

20. An import map's `integrity` admits a module under a hash source in
    both browsers. A module loaded by `import()`, the static import of
    such a module, and the entry's own static import (with no
    modulepreload) all run when the map gives their integrity and the
    policy pins it. With no map, a file with other bytes than the map's
    hash, or a hash the policy does not pin, the load fails. A
    modulepreload added by code without an integrity does not keep the
    import from running. A classic script added by code runs when its
    `integrity` is set and pinned, and fails when it is not, or when its
    bytes differ: pin-site's loader script sets it from the map.
21. An empty `<style>`, admitted by the hash of the empty text, gets a
    sheet: a rule added by `insertRule` applies. Text set as its
    `textContent`, or appended as a text node, does not. Refused, the
    element has no sheet, and styled-components throws (its error 17).
22. A Content-Security-Policy of 37,083 bytes, set by a
    `declarativeNetRequest` session rule (`modifyHeaders`, `set`), is
    taken and enforced in Chrome: a pinned inline script runs, and an
    unpinned one does not. Curve's pinned page derives a policy of about
    36 KB.

Measured on 2026-12-21, in Chrome for Testing 159.0.8154.59 and Firefox
162.0.1, headless, each package unpacked, every host answered by a local
server (`tools/extension-own-origin-test.mjs`; 25 with
`tools/pinned-policy-test.mjs`):

23. In Chrome, a `modifyHeaders` rule that appends a
    `Content-Security-Policy` to a main frame's response leaves the
    response's own policy in place, and both are enforced: under a
    session rule appending a policy of one script hash, on a response
    carrying `connect-src 'self'`, the hashed inline script runs,
    another does not (the violation names the appended policy), and a
    fetch to another origin is refused (the violation names the
    response's). Rules of lower priority that `set` the same header do
    not apply beside it, in any ruleset: static rule 10 (at the pinned
    domain), static rule 18 and the site hosts' dynamic rule (at a site
    host) each set the no-script policy on that response at priority 1,
    and the hashed script still runs. Where
    only they match (another page of the origin) no script runs. A
    `Content-Security-Policy-Report-Only: script-src 'none'` on the same
    response is reported (`disposition: report`) and not enforced. A
    rule that sets the header, as on the hosts, replaces the response's:
    a `connect-src 'none'` sent there is gone.
24. In Firefox, a blocking `onHeadersReceived` listener that returns the
    response's own `Content-Security-Policy` header and one more has
    both enforced: on a page at the pinned domain that does not verify,
    an inline script is refused (the violation names the no-script
    policy) and a fetch to another origin is refused (it names the
    domain's `connect-src 'self'`); the domain's report-only policy is
    not enforced.
25. `form-action 'self'` in both: a form the page's code adds and sends
    to its own origin goes, and one to another origin is refused
    (`securitypolicyviolation`, `form-action`). Under the hosts'
    sandbox, where the page's origin is opaque, `'self'` is still the
    page's address: the same two results.
26. `browsingData.remove` for one origin (Chrome, `origins`) or host
    (Firefox, `hostnames`) removes what a page there kept:
    `localStorage`, an IndexedDB database and a cookie set before the
    extension was there are gone at the first visit after. In Chrome,
    `localStorage` set after that is still there when the extension's
    rules are made again and after the browser is started again.

## The extension's own package, on chain

Each package is checked against the chain the way the loader is: its file
list is published as a site record, and users compare the hash of what
they installed with it.

- Each package is a directory in this repo with no build step, so the
  files a store installs are the files in git.
- `<package>/SHA256SUMS` lists every file as `<sha256>  <path>`, in byte
  order of path, except itself and what a store adds (`_metadata/`,
  `META-INF/`). `manifest.json` is listed by the sha256 of its canonical
  JSON (keys sorted, no whitespace, without `update_url` and `key`),
  because Chrome's installer re-serializes it and adds those two. They
  are checked, not ignored: `update_url` must be the Chrome Web Store's,
  and `key` must give the id passed as `--id`, since the same files under
  another key would be another extension. The Firefox package carries its
  id in its manifest.
- `node tools/extension-sums.mjs <dir>` prints a listing; `--digest` its hash,
  `--write` and `--check` keep `SHA256SUMS` current
  (tools/extension-sums-test.mjs tests the rules). It needs only node.
- The records: `ic-git-extension#site` and `ic-git-extension-firefox#site`,
  each repo's site root being its package's `SHA256SUMS`, so each record's
  `bundleHash` is the hash of that listing.
- A user, once per release: run `--digest` on the installed copy (Chrome:
  `.../Extensions/<id>/<version>_0/` with `--id <id>`; Firefox: the `.xpi`,
  unzipped) and compare with the record, read as for the loader
  (docs/LOADER.md). docs/STORE.md has the paths.
- Auditors can skip the stores: clone at the recorded commit and load the
  package directory unpacked.

A release's record is published before the package reaches a store, since
stores update installs automatically. Submitting: docs/STORE.md.

### Publishing a release (operator, mainnet)

From `main` with the release merged, for each package -- `extension` with
repo `ic-git-extension`, `extension-firefox` with `ic-git-extension-firefox`.
Push main to these repos only as part of a release: a push moves the served
commit away from the recorded one, and `tools/verify.mjs` check A then
fails until the next publish.

```sh
# the authority: the repo, its site, its record
C=umobs-yiaaa-aaaab-agyrq-cai
# the git canister: the token, the push, the served listing
G=34koz-jyaaa-aaaab-ahejq-cai
# or extension-firefox, ic-git-extension-firefox
PKG=extension; REPO=ic-git-extension

# the listing is current
node tools/extension-sums.mjs --check $PKG
# and every browser case ran against what is live (no SKIP): Chrome for
# Testing and Firefox, docs/EXTENSION.md, "Testing"
node tools/extension-test.mjs --browser "$CHROME_FOR_TESTING" --strict
node tools/extension-firefox-test.mjs --strict

# First time only: the repo, with its site root at the listing.
dfx canister --network ic call $C create_repo "(\"$REPO\")"
dfx canister --network ic call $C set_site "(\"$REPO\", \"$PKG/SHA256SUMS\")"

# Push main.
TOKEN=$(dfx canister --network ic call $G create_push_token "(\"$REPO\", opt (1 : nat32), null)" \
  | sed -n 's/.*Ok = "\([0-9a-f]*\)".*/\1/p')
: "${TOKEN:?create_push_token returned no token}"
git push "https://ic:$TOKEN@$G.raw.icp0.io/$REPO.git" main

# The canister serves the listing in git: from a terminal, not a browser.
git show main:$PKG/SHA256SUMS | shasum -a 256
curl -s "https://$G.raw.icp0.io/site/$REPO/" | shasum -a 256

# Publish, then confirm once the transaction is mined: wait for the
# receipt as for the loader, docs/LOADER.md step 5, or verify.mjs still
# reads the old record.
dfx canister --network ic call $C evm_registry_publish_site "(\"$REPO\")"
node tools/verify.mjs $REPO / --record site
```

Then add a row to Releases.

### Releases

The newest row per package is the record on chain. 0.1.0 was published
but never submitted to a store; 0.1.1 superseded it, and was submitted
to both stores on 2026-10-01. Users pass the Chrome store id to `--id`.
0.2.0 -- the tightened check E in the shared scanner (0.1.2, never
published on its own), the certified reader, and the backend check --
was published on 2026-10-09 and submitted to both stores. Firefox's
0.2.0 asks for host permissions on `icp0.io` and `ic0.app` too, to cancel
a page's calls through those hosts. 0.2.1, published on 2026-10-15,
judges ic-git itself by the governor rule ("approved" since the handover
of 2026-10-14, where 0.2.0 still says "ungoverned"), so a site whose
backends are all governed or system gets a green badge.
0.3.0, published on 2026-11-16, holds the canister split's clients
(docs/CANISTER_SPLIT.md, step 14): both pinned canisters as hosts, state
keyed by host and repo, and the git canister's governor pinned beside
ic-git's (step 15); both packages ask for the git canister's host
permission, which an update does not grant in Firefox until the user
accepts it ("The git canister's host, on an update").
0.4.0, published on 2026-12-09, carries the core as package 1.1.0
(core/RELEASES) and what the packages gained since 0.3.0: a site's page
blocked at every host but the checked one (#160), and always HTML, OK
only once written (#203); no site in a frame (#206); the console at
`ic-git.com`, its first pinned domain (#208); the certified reader
taking a hash tree only in the spec's shape (#231) and no script on
either host but a checked page's (#240), both audit highs of 2026-12-05;
every site page on the shared host sandboxed (#249); and the governors
of 2026-12-09 pinned (kdnwp for ic-git, b53er for the git canister),
where 0.3.0 still pins the first two and, since the handover of
2026-11-29, judges both canisters "ungoverned". It asks for three
permissions more: the `ic-git.com` host and `browsingData` in both, and
`declarativeNetRequest` in Firefox (docs/STORE.md).
0.5.0, published on 2026-12-13 with the release that brought site hosts
(v0.3.28, VERIFIED.md), carries the core as package 1.2.0 and learns
site hosts ("Site hosts"). It asks for `scripting` in both, and in Chrome
for `webRequest` and the `*.icp0.io` host, and needs Chrome 128. The
live suites passed against that release, strict: Chrome 71/71, Firefox
54/54. Submitted to both stores on 2026-12-15.
0.6.0, published on 2026-12-20, carries the core as package 1.3.0, with the release that fixed
the residuals SECURITY.md marked fix (v0.3.29, VERIFIED.md): a registry
record read through the RPC endpoint, as it is when no wallet on the
pinned chain is there, is read only once the endpoint says it is on
that chain (`eth_chainId`), as a wallet's chain already was. Nothing
else in the packages changed, and it asks for no new permission. The
live suites passed against that release, strict: Chrome 79/79, Firefox
61/61.
0.7.0, which was not recorded on chain (0.8.0 followed it within two
days), carries the core as package 1.4.0 (#293): the policy also pins
each integrity a page's import map gives, and an empty `<style>`, so a
whole app built with `tools/pin-site.mjs` runs under it ("Building a
site to be checked"). Check E accepts and refuses the same pages as in
0.6.0. Nothing else in the packages changed, and it asks for no new
permission. The live suites passed, strict: Chrome 79/79, Firefox
61/61.
0.8.0, published on 2026-12-23, carries the core as package 1.5.0
(#298), after the audit of
2026-12-21. A canister is a site host only if it runs the module the
`ic-git#site-host` record names: 0.5.0 to 0.7.0 took any canister the
git canister alone controls that certified a repo's name. Every pinned
policy has `form-action 'self'`. At a site's own origins (a site host,
a pinned domain) Chrome keeps the policy the site sent beside the pinned
one, as Firefox did, and both remove what the origin kept from before
it was covered, once ("What an origin kept from before"): the update signs
the console out at `ic-git.com` once and empties what a site host's app
kept. It asks for no new permission. The live suites passed, strict,
against v0.3.30 and the `ic-git#site-host` record of 2026-12-22: Chrome
79/79, Firefox 61/61.
0.9.0 carries the core as package 1.9.0 (#304 to #306, #328, #332),
after the review of 2026-12. A name under a zone (`ic-git.com`) is the
site its site host certifies it for, and a link to a repo's page at the
console is followed (core 1.6.0, 1.7.0). The readers of the IC's
answers know where their bytes end: an answer cut short, or with bytes
after it, is refused, and the registry's answer is three ABI words or
no record (1.8.0). One check of a page reads a thing once (1.9.0). What
the two workers do alike is one file, `shared.js`. The refresh every
ten minutes checks again the sites in use (a tab open, or a visit
within 30 minutes) and no longer every site ever visited; a known site
host is asked for its state once a day. At install a tab still on its
way to a covered domain is not reloaded, which left it blank. It asks
for no new permission. The live suites passed against v0.3.30: Chrome
79/79, Firefox 61/61; and again, strict, on 2027-01-01 against v0.4.0
and the console of `10d0729`, the same counts. Its record was published
on 2027-01-02 from this repository's history, at the commit of v0.4.0;
the packages are, file for file, those of the history before it. 0.7.0
was never recorded.

| Date | Package | Version | Commit | sha256 of SHA256SUMS | Registry tx | Chrome store id |
|---|---|---|---|---|---|---|
| 2026-10-01 | Chrome (`ic-git-extension`) | 0.1.0 | `0e80cf60a1e6530bd2565260f98c809f67551f53` | `c766bcb27281c20c5564eb322d63e094beaefd970b56e16b315ec740410a8a3a` | [`0xe1ad2e00...f8bb`](https://sepolia.etherscan.io/tx/0xe1ad2e004523fba7f117c0eb65cc06b76f38621eae4fcf3655efdb8fa898f8bb) (Sepolia 11822489) | -- |
| 2026-10-01 | Firefox (`ic-git-extension-firefox`) | 0.1.0 | `0e80cf60a1e6530bd2565260f98c809f67551f53` | `6df0039686c702bff3207feaed50acfdedf257ef0016797a1805a8acb06d77f7` | [`0x4ddb7587...593a`](https://sepolia.etherscan.io/tx/0x4ddb7587547dd46fdcdc18e99138ffbaed945c73c4617d90dc9f9ece5a92593a) (Sepolia 11822495) | n/a |
| 2026-10-01 | Chrome (`ic-git-extension`) | 0.1.1 | `848be9dd48c1db879884076f0e71f8ae1d52e010` | `70696452d02ef89721051b78e73d385e1c557436c65670f659dc57c8475d0cef` | [`0x757dd912...7d1b`](https://sepolia.etherscan.io/tx/0x757dd912d7a416ffbbdd4c84abadd7c0f88db547d3f01183bc11051cd5cc7d1b) (Sepolia 11824283) | `fdcegfanhmpdnbcalfjdlboebhknkhco` |
| 2026-10-01 | Firefox (`ic-git-extension-firefox`) | 0.1.1 | `848be9dd48c1db879884076f0e71f8ae1d52e010` | `44aa3e1d6b860c20be70dc57a91d197290c07efb5cb4c076378fba9bd1323174` | [`0x44169d53...7209`](https://sepolia.etherscan.io/tx/0x44169d53f85a8dcb5ca064f0557ec9feac3ac171f7a2ad366896dd0ade6c7209) (Sepolia 11824285) | n/a |
| 2026-10-09 | Chrome (`ic-git-extension`) | 0.2.0 | `3850d185eb713c96106ead6bbdc49ec9be3f1b23` | `883446f310ef7b732c86f0eab5f6c20af7d694772e5d8329dbf62901ec52be8c` | [`0x0b5cc068...2780`](https://sepolia.etherscan.io/tx/0x0b5cc068d0dcb547eddcc06cac1bac8933da5beb07068307946393009e4c2780) (Sepolia 11878294) | `fdcegfanhmpdnbcalfjdlboebhknkhco` |
| 2026-10-09 | Firefox (`ic-git-extension-firefox`) | 0.2.0 | `3850d185eb713c96106ead6bbdc49ec9be3f1b23` | `fd899007641fc1ee13733bf4f08d2f1cc60c809eaeae6cdf80a459a2539636f7` | [`0x9d61795d...3174`](https://sepolia.etherscan.io/tx/0x9d61795de41de61cfaa7e0151a6950eb57492650b1fb81e28f1ebf6526683174) (Sepolia 11878302) | n/a |
| 2026-10-15 | Chrome (`ic-git-extension`) | 0.2.1 | `51616b86a89743ce6e1e8303e2f44c99e1752f78` | `ad388dea1c25657fca8fdc398afc1fc8ea4fe30ad7a8a5a28c48179e75bcf5dc` | [`0x87ab3f2e...6d26`](https://sepolia.etherscan.io/tx/0x87ab3f2e9931a4886449a3265e616ebc46bfa35b5aca00a29f80ecf4df9e6d26) (Sepolia 11917681) | `fdcegfanhmpdnbcalfjdlboebhknkhco` |
| 2026-10-15 | Firefox (`ic-git-extension-firefox`) | 0.2.1 | `51616b86a89743ce6e1e8303e2f44c99e1752f78` | `f97b5b07b5277f8d384c65c184c9e0c9f8a9701c0237f2016fe9749003a436ea` | [`0x787a49d5...f47c`](https://sepolia.etherscan.io/tx/0x787a49d554e74f0109f5e47b2f37ac2f9f14bcccc31fcc3a65df4d5791d6f47c) (Sepolia 11917693) | n/a |
| 2026-11-16 | Chrome (`ic-git-extension`) | 0.3.0 | `64a6c75730a9586598d18a171e7f9146faf19f0f` | `46039e8185bf0c4f4f0e5985527edfc548790cdf63340b8aad40e0406545bd88` | [`0x548a16cc...5aa1`](https://sepolia.etherscan.io/tx/0x548a16cc29fb3fc60756cff94bfd4eb031a2dc15dbfd22059c1c2e5863045aa1) (Sepolia 12147959) | `fdcegfanhmpdnbcalfjdlboebhknkhco` |
| 2026-11-16 | Firefox (`ic-git-extension-firefox`) | 0.3.0 | `64a6c75730a9586598d18a171e7f9146faf19f0f` | `fd84d305d45e434acb6c9babb829f75c5ea0e1d25665501ec58516ba0c6a9d7d` | [`0x61ffae38...1a0e`](https://sepolia.etherscan.io/tx/0x61ffae38f014fc79dc5009cf68cf04729a2c4c06d538ad5ddf3a01c0aeb31a0e) (Sepolia 12147966) | n/a |
| 2026-12-09 | Chrome (`ic-git-extension`) | 0.4.0 | `8145691fd23c4adf63ecfae51dee3fb1025c0134` | `8b471aa240ca8f1ae193ad99121f38463e1131ee837080115b9c5b600ee804f8` | [`0x27f82536...b48f`](https://sepolia.etherscan.io/tx/0x27f8253652eb80cc17d940d06b9864569c9782bb8fe1f901a33a26f02da3b48f) (Sepolia 12304456) | `fdcegfanhmpdnbcalfjdlboebhknkhco` |
| 2026-12-09 | Firefox (`ic-git-extension-firefox`) | 0.4.0 | `8145691fd23c4adf63ecfae51dee3fb1025c0134` | `0fe053a3feb096b7f17798b3bab4977ab067438e020781416d880711b8ad9ed1` | [`0x027a0788...6772`](https://sepolia.etherscan.io/tx/0x027a07884dc0966cb901792cd594bfe5c0a9441fa3e7a88f4a3bb02217fd6772) (Sepolia 12304462) | n/a |
| 2026-12-13 | Chrome (`ic-git-extension`) | 0.5.0 | `20f52b60ba92519d1237b6a6fc30334ff31f1267` | `a3213684e27a360a551189e5f891abccbf1d05bd9ba74fc35a02a9c33b560980` | [`0x28f37e9c...18c8`](https://sepolia.etherscan.io/tx/0x28f37e9cdc431e2f969ea4be42a5d765409fe6824f1346a815d8bf5c47a018c8) (Sepolia 12332574) | `fdcegfanhmpdnbcalfjdlboebhknkhco` |
| 2026-12-13 | Firefox (`ic-git-extension-firefox`) | 0.5.0 | `20f52b60ba92519d1237b6a6fc30334ff31f1267` | `417e3e62ba7976970c96decb76154c913676341a2844e208347d2b6669551750` | [`0xb40f5d4a...08ef`](https://sepolia.etherscan.io/tx/0xb40f5d4a5aced76854130849d547746dd1fa26f104ad8353e4d28acac9ab08ef) (Sepolia 12332576) | n/a |
| 2026-12-20 | Chrome (`ic-git-extension`) | 0.6.0 | `ec23b91ab9f9a672027fbcf1441d88e4bc1cae0b` | `710aaf4c688aee7b1c57c891364e5ac8c4876691ea91d0df47a3f2826acc53d4` | [`0x1d923530...26e2`](https://sepolia.etherscan.io/tx/0x1d9235305f419159730bd1d15423ef586f218ab20ad3ad76e38f7e9fd68326e2) (Sepolia 12380031) | `fdcegfanhmpdnbcalfjdlboebhknkhco` |
| 2026-12-20 | Firefox (`ic-git-extension-firefox`) | 0.6.0 | `ec23b91ab9f9a672027fbcf1441d88e4bc1cae0b` | `aba87cc15782a5b78cfdc5b45436f857a98ee2843d008933d5107dfd9d98d492` | [`0x4cc2db30...a4c7`](https://sepolia.etherscan.io/tx/0x4cc2db30057b7e266fa6cf8a28b4db1fd435b08388e8b700e7c44f335f64a4c7) (Sepolia 12380033) | n/a |
| 2026-12-23 | Chrome (`ic-git-extension`) | 0.8.0 | `4b8fb4c053766e0f4ad53842e589c7db2d76dafe` | `f21d5ed8d892fd83dba05d58cfa4bf8f14c5760cd4be3becfaa99dc2c622b3a3` | [`0xd35a5bd1...8861`](https://sepolia.etherscan.io/tx/0xd35a5bd1a76fcf774135ca140ed798fae33b77d3628804ada9ed5042e0518861) (Sepolia 12394492) | `fdcegfanhmpdnbcalfjdlboebhknkhco` |
| 2026-12-23 | Firefox (`ic-git-extension-firefox`) | 0.8.0 | `4b8fb4c053766e0f4ad53842e589c7db2d76dafe` | `0305b5bf2f57844a69624a1e19db38315b5472477f7bffe36c03e62bccdfe551` | [`0x50d6cf54...4521`](https://sepolia.etherscan.io/tx/0x50d6cf54b48b63e846ebc93d02a82994ab109a6fb676f99409a1b3bbcb3e4521) (Sepolia 12394760) | n/a |
| 2027-01-02 | Chrome (`ic-git-extension`) | 0.9.0 | `10d0729895156b9608d024a3690f0a4732d1b0c4` | `f0260f52156e32e658f8553a9d59b904eeea2411dec3449dfaf7ae3ed7820628` | [`0x1ddf63b0...d85a`](https://sepolia.etherscan.io/tx/0x1ddf63b0cdb13240f4086977bbce946d283ce3e8e492ea56a6eac4841adcd85a) (Sepolia 12458984) | `fdcegfanhmpdnbcalfjdlboebhknkhco` |
| 2027-01-02 | Firefox (`ic-git-extension-firefox`) | 0.9.0 | `10d0729895156b9608d024a3690f0a4732d1b0c4` | `de42766a31c50c504944bce955e81ad24c74742cde22a810872b98887cc47c7f` | [`0x9cd7c349...3031`](https://sepolia.etherscan.io/tx/0x9cd7c349c8555b503136a8df7ccbf2d2cccbd6e0653a01523e81c24c17a63031) (Sepolia 12459005) | n/a |

## Next

- Check each store-installed release with `--digest` before users are
  told to rely on it (docs/STORE.md). 0.5.0: done 2026-12-16 for both.
  Chrome: the copy the Chrome Web Store installed (id
  `fdcegfanhmpdnbcalfjdlboebhknkhco`, `0.5.0_0`) digests to
  `a3213684...0980`, the record's `bundleHash`. Firefox: the signed
  `verifier@ic-git.dev.xpi` Mozilla approved, installed into Firefox and
  unzipped, digests to `417e3e62...1750`, the record's `bundleHash`. So
  neither store changed anything the tool's rules do not account for.
  Earlier: Chrome 0.2.1 checked 2026-10-27 (`ad388dea...f5dc`).
- The extension hashing its own files and showing whether they match the
  record: catches an unpublished update, not a tampered extension, which
  would lie about itself.
- A successor governor (a Handover vote, docs/GOVERNOR.md) needs a new
  pin in the core and a package release; until then the old pin judges
  ic-git "ungoverned", which is the safe direction. Twice so far: the
  handovers of 2026-11-29 and 2026-12-09, both pinned by 0.4.0.
- The K-of-N attestations (docs/ATTESTATION.md) behind the same stop page.
- Safari (no `filterResponseData`; CSP injection unexamined), other
  hosting, and pages outside `/site/`.
- A tenant's own domain (docs/TENANCY.md, "Custom domains") outside a
  zone is covered once the core pins it and a package carries it; until
  then it loads unchecked, and a hijacked one shows no badge at all.
  Pinning is a release for every domain added. Learning it as a name
  under a zone is learned ("Zones") needs only that the package may
  reach it: an optional permission the user grants at the domain is the
  design question. The loader needs no list: it reads a site by its
  repo, from the pinned host.
- At a pinned domain, Chrome cannot cancel a redirect to another site by
  where it leads (a rule sees the request it leads to, not the redirect),
  and keeps the domain's headers but those it strips. Writing the
  recorded page's headers in place of the domain's would take the git
  canister's response headers into the check. The same holds of the
  policy a site sends at an origin of its own, kept beside the pinned
  one unchecked ("Both"): checking it against the commit's `_headers`
  file would bind it to the record.
- The console at its home trusts what its origin keeps (the principal in
  `localStorage`) and reads its provenance from its own origin: at the
  domain both are the domain's. A hijacked domain never runs the console
  under the extension, and what the origin kept from before the
  extension covered it is removed once ("What an origin kept from
  before"). What is left: a tab's `sessionStorage`, and a browser
  profile the extension was taken out of and put back. The console
  should keep nothing at its home it does not check again.
- What a verified page reads as data is not bound to its record
  (SECURITY.md, "Known residuals"): a manifest of the hosts a page may
  reach, named by the record and written into the pinned policy, is the
  design question.
