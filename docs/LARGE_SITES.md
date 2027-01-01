# Large sites: serving a whole web app from ic-git

Status: design, 2026-12-10. Built: leg 1, uploads (#266), leg 2,
serving (2026-12-11: range chunks and the fallback page, sections 2
and 4), leg 3, site hosts (2026-12-11, section 1, "The site host"), and
leg 4, the verifier (2026-12-11, "The verifier"); all four live on
mainnet since v0.3.28 (2026-12-13, VERIFIED.md), the first site host
ic-vote's (2026-12-14). Leg 5's domains on site hosts are built
(2026-12-20, docs/TENANCY.md, "Site hosts"); names through
ic-name-service and the rest are design. The benchmark is
Curve's frontend (github.com/curvefi/curve-frontend, MIT, upstream
commit d01f521e6b), built and tried locally only. Its bundle carries a
clone detector that reports every copy served anywhere but
www.curve.finance; every local load below had canarytokens.com and
sentry.io resolved to nowhere, and none of it goes on mainnet without
Curve's consent. The numbers would be the same for any app of its size.

## What stops a whole app today

Measured on the benchmark (section "Measurements"), against ic-git as
of aedb959:

1. **No origin of its own.** At the git canister's host a site lives at
   `/site/<repo>/`, under a sandbox with an opaque origin (site.rs
   `SITE_SANDBOX`): no localStorage, cookies or service workers, and the
   app's root-relative asset paths (`/assets/...`) miss. All 117 module
   scripts of the benchmark fail there. A custom domain gives an origin,
   for one DNS edit and one domain per site.
2. **Bodies past 1.9 MB.** `site::MAX_BODY` answers 413 above 1,900,000
   bytes. The benchmark's upstream build has one 2.41 MB chunk, and its
   history holds a 3.11 MB video.
3. **Pushes past one request.** A push is one HTTP request, and an
   ingress message is at most 2 MiB. The benchmark's history is 86.5 MiB
   packed, and one commit of it alone (the one that adds
   `apps/dao/public/images/error-404.webm`, 3.12 MB deflated) cannot fit
   any push, however the history is cut.
4. **No single-page fallback.** A reload of a deep link is a 404. The
   benchmark's own host serves `index.html` for every miss
   (`apps/main/wrangler.jsonc`: `"not_found_handling":
   "single-page-application"`).
5. **Server routes.** `/api/router` and `/api/merkl` are a worker beside
   the static files (`apps/main/_api/`), not files.

None of this is a ceiling of the IC. The sections below take each in
turn; the recommendation is at the end, with the work in legs.

## 1. An origin for each site

### What the gateways give

A browser gives an origin to a hostname. The IC's gateways give one to
every canister, `<canister-id>.icp0.io`, with no DNS edit, and to a
custom domain after a DNS edit and a registration per name (docs/TENANCY.md,
"Custom domains"). A label under `icp0.io` that is not a canister id can
come from a list the gateway operator loads (ic-gateway
`--domain-custom-provider`); that list is DFINITY's, and nothing here
relies on it.

### Three ways, compared

**A canister per site ("site host").** ic-git creates a canister for a
site, installs a module of its own into it, and copies the site's
bundle there at each served commit. The site is at
`<site-canister>.icp0.io/`, from its root, with an origin of its own and
no sandbox. Nothing per site touches DNS.

- Cost: creating a canister is 500B cycles (about $0.68; dfinity/portal
  `docs/references/cycles-cost-formulas.mdx`). Storage is 127k cycles a
  GiB a second, about 4T cycles ($5.35) a GiB a year (same page;
  `docs/building-apps/essentials/gas-cost.mdx`): the benchmark's bundle,
  14.25 MB with the module and the tree beside it, is about 0.1T cycles
  ($0.10) a year. Query calls, which serve every page, are free (same
  page). Copying the bundle in is an inter-canister call per chunk, 260k
  cycles a call and 1k a byte: 0.015T cycles for all 14.25 MB.
- One site per canister ends a class of problems the shared host has:
  there is nothing at the same path for another site to pass off, so the
  Host-covering, shadows and crosses of crates/git/src/certify.rs are not
  needed there. A domain attached to a site host is the same site.
- The page's canister becomes something the verifier judges (below).

**Names through ic-name-service.** The 2026-12-09 direction
(HANDOFF-ic-name-service-hostnames.md, "Direction") resolves a name to a
canister and its provenance through the loader, the extensions, and a
302 link. It gives no origin by itself: a name that resolves to the git
canister lands on the shared host. A name that resolves to a site host
lands on that site's own origin. So names and site hosts are one design,
not two: the name service names, the site host gives the origin. The
hostname zone of that handoff stays parked: it needs a zone of DNS
answering by pattern, a registration per name, and certificates, which
are scarce per registered domain.

**Custom domains, as today.** They work now and give the address bar a
memorable name. They cost a domain and a DNS edit per site, so they do
not scale past the operator's own sites, and on the git canister they
carry the shared host's certification edges and caps
(`DOMAIN_ENTRY_CAP`, `CROSS_CAP`). With site hosts a domain points at
the site host instead (its `_canister-id` record names the site host,
which answers `/.well-known/ic-domains`), and keeps the same DNS proof.

**Recommended: site hosts**, with custom domains and names pointing at
them. The git canister's `/site/<repo>/` stays, sandboxed, for previews
and for pages that use relative paths.

### The site host

- **One module, ic-git's.** A small canister in this workspace
  (`canisters/site`), built by the same reproducible build as the others
  and recorded on each release, like `ic-git#git`. It shares the serving
  and certification code with `crates/git` (factored into a crate both
  use): the same bundle rules, the same `X-Ic-Git-Repo`, `X-Ic-Git-Commit`
  and `X-Ic-Git-Path` headers, the same certification, one site's worth.
- **Its controller is the git canister, and only its controllers write.**
  The module takes content only from its controllers, which a certified
  `read_state` shows. With the git canister its only controller, what it
  serves is what the git canister copied there, and nothing in the init
  arguments (which no module hash covers) decides who may write. It takes a signed message from its controllers alone (its `inspect_message`): in service everything it is sent is the git canister's call or a query, and until 2026-12 a stranger's `put` of 2 MiB cost the host its ingress before the write was refused, as often as it was sent. This is
  the module's doing, so it holds only of a canister that runs it: the
  verifier checks the module before it takes the rest (below, "The
  verifier", step 2).
- **The git canister carries the module** and installs it, so one git
  canister release is one site host release, and after its own upgrade
  the git canister upgrades its site hosts in timer steps. Created on the
  git canister's subnet, as a canister a canister creates is.
- **Content.** At each change of the served commit the git canister
  compares the new bundle with the site host's manifest (path, size,
  sha256), sends what changed in chunks under 2 MiB (the cross-net
  request limit; dfinity/portal
  `docs/building-apps/canister-management/resource-limits.mdx`), then
  calls `commit(commit, manifest_hash)`. The site host switches at that
  call and not before, and certifies in steps if the site is large (as
  certify.rs `rebuild` does). It keeps bodies stored raw, so a range is
  a slice and needs no inflate.
- **What it serves at `/.well-known/ic-git-site`**, certified: the repo,
  the commit, and the git canister's id, for the verifier.
- **Cycles.** Creation and a deposit are charged to the site's owner,
  like any of the owner's fees, and the git canister tops its site hosts
  up from the owner's balance as it watches its own. A site turned off
  is stopped and deleted, and its cycles return. (As built, the
  authority tops them up and credits what returns by its own record,
  and the owner pays for each copy's bytes: docs/TENANCY.md, "Site
  hosts".)
- **Headers.** No sandbox: the origin is the site's own. The site's
  headers (a CSP among them) come from a file in the repo, as certified
  headers.

Built 2026-12-11 (leg 3; docs/TENANCY.md, "Site hosts"), as above
except:

- The manifest is the commit's pages as the git canister walks them:
  each URL, tree path, git blob id and size, hashed in order
  (`ic_git_serve::host::manifest_hash`). Blobs are named by their git id
  and checked against it by the site host once whole, so the git side
  hashes nothing; the host keeps each chunk's sha256 as it takes it, so
  certifying reads no body.
- The host does not switch at `commit`: it certifies the next commit
  beside the one it serves, in steps of 20 billion instructions (100
  billion in an upgrade), and switches when that is done. Until then
  the commit before is served whole, never a mix.
- Top-ups are the authority's: its rent timer reads each host's
  balance and sends cycles, charged to the owner, to one under the
  floor. The git canister spends nothing of its own on a host; the
  creation's cycles come with the authority's call.
- The site's headers come from a `_headers` file at its root, in the
  form static hosts use, for an allow-list of names
  (`ic_git_serve::headers::SETTABLE`), over the one header every answer
  has unasked (`X-Content-Type-Options: nosniff`, `DEFAULTS`).
  docs/TENANCY.md, "Site hosts", has the block an app that signs
  transactions should set.
- A file of the commit at `/.well-known/ic-git-site` or
  `/.well-known/ic-domains`, or under either, is no page at a host:
  those are the host's own answers (`ic_git_serve::host::reserved`),
  left out by the git canister when it copies and by the host when it
  serves and certifies.
- Who may turn one on: the owner or an operator, on governed repos too,
  as `set_site_domains`: it chooses where the site is served, not what.
- The record is `ic-git#site-host`, asked by the git canister after its
  own `ic-git#git`, with the hash its code computes of the module it
  carries, and sent once `ic-git#git` has gone out for the module the
  git canister runs (REPRODUCIBLE_BUILD.md, "The site host module").

Considered and set aside:

- **DFINITY's asset canister.** Mature, with chunked bodies, encodings
  and a fallback. But its writers are a permission list in its state, not
  only its controllers, and no certified read shows that list; its content
  model knows nothing of commits, so the verifier's binding (these bytes
  are blob X of commit C) would be rebuilt beside it; and its module
  changes on DFINITY's schedule. A second content model is more to trust
  than a thin canister on ic-git's own serving code.
- **A thin site host that reads bytes from the git canister at each
  request**, by composite query. A composite query reaches only canisters
  on its own subnet, and the certificate is available only before its
  first call (IC interface spec, `ic0.data_certificate_*`, "not available
  in composite query method callbacks"). It would work, held carefully,
  and saves about $0.10 a year per site of the benchmark's size. Not worth
  the coupling.

### The verifier

Built 2026-12-11, in core 1.2.0 and extensions 0.5.0 (docs/EXTENSION.md,
"Site hosts"); the module check came with core 1.5.0 (2026-12-21). A
site host is read as one, and its page checked, in four steps:

1. `read_state` (certified): its only controller is the pinned git
   canister. Otherwise it is not an ic-git site host (`readSiteHost`,
   check H1).
2. The module that same certified state shows is the one the
   `ic-git#site-host` record names (H0). Otherwise it is not one, and
   with no record read no canister is.
3. `/.well-known/ic-git-site`: the repo and commit it serves, and the
   git canister that copied them, which must be the pinned one (H2).
   The core checks this answer's IC-Certificate itself (HTTP
   certification v2, against the IC's root key), rather than taking the
   gateway's word. A lying gateway could otherwise run one recorded site
   at another site's host, on that host's origin.
4. The `<repo>#site` record, and the page the host serves, checked as at
   any host: the page must be the record's. If the host serves another
   commit, whose page is the same, the check says so (a copy under way
   after a push). The page's objects are read from the git canister.

Step 2 is what steps 1 and 3 rest on. "Its controller is the git
canister, and only its controllers write" (above) is a property of
ic-git's module, not of every canister the git canister controls: the
module takes the git canister's name from whoever installs it and its
content from its controllers alone, so a canister that runs it and names
the git canister was installed by the git canister, and serves what the
git canister copied there. Any other module says what its author wrote.
Anyone can make a canister, install a module that certifies any repo's
name, a commit and the git canister's id at `/.well-known/ic-git-site`,
and set the canister's controllers to the git canister alone: steps 1
and 3 then hold of it, and until core 1.5.0 the verifier took it for
that repo's site host, ran the repo's recorded page at its origin, and
judged it a backend to be allowed with a warning (the audit of
2026-12-21). Every answer at that origin but the page is its maker's.
The git canister cannot refuse to be named a controller, so the
verifier refuses the module.

The same rule judges it among the site's backends (`judge`): a canister
the git canister alone controls is approved when it runs the module the
`ic-git#site-host` record names, blocked when it runs another or there
is no record, and unreadable when the record cannot be read. No new
pin: the module hashes come from records, so a site host release needs
no extension release.

**The release window.** A git canister release changes the module. After
its own upgrade the git canister upgrades its hosts in timer steps, one
at a time, starting at once; the authority sends `ic-git#site-host`
once `ic-git#git` has gone out for the module the git canister runs
(crates/authority/src/own_records.rs). The registry holds one record,
the newest, so for a while a genuine host runs a module the record does
not name: the new one before the record is mined, or the old one after
it. For that long the host is not verified: its page is stopped under
the extensions, with both hashes said, and it is blocked as a backend.
A release under way and a foreign canister show the verifier the same
thing, so the check fails closed, as every other does, and does not
warn and go on as it did. The window for one host runs from its own
upgrade to the record being mined, or the other way about: in the two
releases so far the record was mined one block after `ic-git#git`
(VERIFIED.md), and the time from the upgrade to it was not measured. It
is longer when the record's send fails (tried again after a minute,
doubling to an hour, about a day in all), when a host's upgrade fails
(tried again each minute), or when a host waits its turn behind other
hosts' copies. Narrowing it would take the registry naming the module
before the hosts change (a record of the module to come, sent before
the upgrade), or the git canister certifying its own list of hosts for
the verifier to read; neither is built.

The extensions learn which canisters are site hosts: a page at an icp0.io
host that says it is an ic-git site is held or runs no script until its
canister is read, and a site host found so is covered from then on.
Nothing in the loader changed: it runs a page on its own origin, which a
site host exists to give up.

A whole app's page did not pass check E until core 1.4.0 (2026-12-21):
its build loads its code by `import()` or a loader, with no `integrity`
for any of it. `tools/pin-site.mjs` pins such a build before it is
committed, and the core pins what its import map lists. Curve's and
Liquity V2's builds run whole under the pinned policy (docs/EXTENSION.md,
"Building a site to be checked").

## 2. Bodies past the reply limit

### What the gateway verifies

- A query's reply is at most 3 MiB, a replicated one 2 MiB (dfinity/portal
  `resource-limits.mdx`); DFINITY's gateway takes at most 3 MB from the IC
  (dfinity/ic-gateway `src/cli.rs`, `ic_response_max_size`, at c493668).
- **Callback streaming** (`streaming_strategy`): the gateway library
  verifies a streamed body only if all of it arrives within 4 callbacks
  (dfinity/ic-http-gateway-protocol
  `packages/ic-http-gateway-protocol/src/response/response_handler.rs`,
  `MAX_VERIFIED_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT = 4`, at 58b35f4);
  past that it streams the rest unverified, and ic-gateway refuses such a
  response on a verifying host ("response could not be verified",
  `src/routing/ic/handler.rs`, `response_verified`). So callback
  streaming is no way to serve a large page at a verifying host.
- **Range chunks** (a 206 with `Content-Range`): the gateway fetches the
  rest with `Range: bytes=<n>-` and verifies every chunk on its own, up
  to 1,000 calls (`create_206_stream`, `validate` per chunk;
  `MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT = 1000`). ic-gateway
  accepts it when the verification is v2.

### How the asset certification does it

dfinity/response-verification `packages/ic-asset-certification/src/
asset_router.rs` (at 938e30b): chunks of `ASSET_CHUNK_SIZE = 2_000_000`
bytes. The first is answered 206 to a request without `Range`; each next
chunk is certified with `range` among the certified request headers, its
`Content-Range` in the certified response. Each chunk is one leaf at the
file's path.

### For ic-git

The same scheme, in the shared serving code: a body over `MAX_BODY` is
answered in chunks of `MAX_BODY`, the first as 206, each certified as
above (with `host` too where the entries cover the Host, certify.rs
`full_cel`). Each chunk is one more entry per host and method.

Built in leg 2 (site.rs `CHUNK`, `chunk_asked`; certify.rs `chunk_cel`):
the first chunk has the path's own entry, in the full form with
`Content-Range` now among every entry's certified response headers;
each next chunk an entry in the chunk form, `host` and `range` in the
request hash, answered only to `Range: bytes=<n>-` at a chunk's start
(any other `Range` is the first chunk's request, which the first
chunk's entry covers, since `range` is not in its hash). Each chunk
counts as a file against `SITE_FILE_CAP` and as a page against
`DOMAIN_ENTRY_CAP`; a blob's size is known only once it is read, so
a site its chunks take past a cap is found out part-way through its
certification and dropped, as a site of that many files is. A chunk is
no new path, so `CROSS_CAP` is unchanged. A file of `MAX_FILE` (32 MiB)
or less is served; a larger one 413, without being inflated. The
verifying gateway joins the chunks and answers 200 with the whole
body; a client's own `Range` gets the chunk as a 206.

- **At a site host** bodies are stored raw, so a chunk is a slice. A
  file may be as large as the git canister's `pack::MAX_OBJECT`, 64 MiB
  (`ic_git_serve::MAX_OBJECT`, which both read): the host checks a
  blob's git id in the update that completes it, over the blob whole,
  which a blob of 64 MiB fits and one of 1,000 chunks (about 1.9 GB, what
  the gateway would read) would not. Raising both needs the id hashed
  across updates.
- **At the git canister** blobs are stored deflated, and a chunk near the
  end of a file means inflating all of it before: at the measured 15 to 80
  instructions a byte (store.rs, "What a page costs"), 64 MiB would pass a
  query's 5 billion. So the git canister's `/site/` caps a file at 32 MiB
  (at most 2.7 billion), and larger files are for site hosts.

## 3. Pushes past the ingress limit

### What the limits are

An ingress message is at most 2 MiB (dfinity/portal
`resource-limits.mdx`); ic-gateway would take 10 MB from a client
(`ic_request_max_size`), but a push reaches the canister as one ingress
message. `pack::MAX_PACK_INFLATED` (256 MiB) bounds one push's read; the
benchmark's history inflates to 1,317 MB.

### The options

**Pushes in increments** (ARCHITECTURE.md, "Push size", answer 1):
pushing history forward a few commits at a time. Fails on the benchmark
at the commit that adds a 3.12 MB object, and would on any repo with one
object over about 1.9 MB deflated.

**A staged pack** (ARCHITECTURE.md answer 2): the client uploads git's
ordinary pack in chunks to a staging area, and the canister reads it in
metered steps across messages. Ingress is the pack, 86.5 MiB for the
benchmark. The read has to carry state between messages (the offset of
each entry, for deltas against earlier ones) and staging to clean up if
an upload is left.

**Objects uploaded whole** (recommended): the client sends objects, each
on its own, in batches of under 1.9 MB, over the same authenticated HTTP
path as a push (`POST /<repo>.git/ic-objects`, a push token). The
canister inflates each, checks its id by SHA-1, deflates it afresh as a
push does (store.rs `stored_value_metered`: no stream a client sent is
kept), charges for it, and stores it. A batch
stands alone, so an upload resumes after any failure: the client asks
which of its objects the canister lacks (a query) and sends those.

The ref moves the usual way. The client asks the canister to stage the
tip (`POST /<repo>.git/ic-stage`): the canister checks its closure in
metered steps from a timer and sets `refs/ic-staged/<name>`, which
receive-pack advertises to the repo's writers. Then an ordinary `git
push` finds nothing to send, and every check a push has runs as it does
now: the token, a signed push, approvals, fast-forward, the charge. The
connectivity walk stops at the staged tip, which the refs already reach
(receive.rs `Walk::known`). The staged ref goes when the push lands.

A tool (`tools/ic-upload.mjs`, no dependencies) does the client side,
and a `git-remote-ic` helper (ARCHITECTURE.md answer 3) can later hide
it behind `git push`.

Cost for the benchmark's whole history, by dfinity/portal
`cycles-cost-formulas.mdx` (1 cycle an instruction and 2,000 cycles an
ingress byte on a 13-node subnet) and the costs measured in store.rs and
pack.rs:

| path | ingress | canister work, of 1,317 MB of objects | total |
|---|---|---|---|
| objects uploaded whole, deflated as a push is | 451.5 MB: 0.90T | inflate (at most 80 a byte) and about 800 a byte to hash and deflate (pack.rs `MAX_READ_INSTRUCTIONS`): about 1.16T | about 2.1T cycles, $2.8 |
| the same, deflated at the fastest level | 451.5 MB: 0.90T | inflate 80, SHA-1 40, deflate at most 250 a byte (store.rs): at most 0.49T | about 1.4T cycles, $1.9 |
| staged pack | 90.7 MB: 0.18T | about 800 a byte of objects built from deltas: about 1.05T | about 1.2T cycles, $1.7 |

Each is a few dollars, once. The whole-object path is chosen for being
simpler and resumable by construction. The fastest level stores this
history 9.8% larger with the reference zlib (495.9 MB against 451.5 MB);
miniz, which the canister uses, is to be measured. The whole-object path
takes about 240 messages where the staged pack takes about 46, so how
fast a replica takes them is to be measured on a local replica in the
leg.

### What a history costs to keep

ic-git keeps every object deflated on its own, with no deltas (store.rs,
ARCHITECTURE.md "Data model"). The benchmark's 308,590 objects:

| | bytes |
|---|---|
| git's pack (with deltas) | 86.5 MiB |
| all objects inflated | 1,316.5 MB |
| each deflated (level 6) with ic-git's 5-byte header | 451.5 MB |
| in the store's `StableBTreeMap` (ic-stable-structures 0.7.2) | 493.2 MB of stable memory |

That is 5.7 times the pack, about 1.8T cycles ($2.50) a year. A git
canister's 500 GiB of stable memory holds about a thousand histories
this size.

### Shallow, squashed, and fetched histories

- **Shallow**: the commits keep their ids but their parents are missing,
  which the connectivity check refuses. Accepting declared shallow roots
  is possible, and the history before the root could then not be checked
  against upstream.
- **Squashed**: new commit ids. The property "the commit on ic-git is the
  commit on GitHub" is lost.
- **Build output only**: a repo, or a branch, holding the built bundle,
  whose commits name the upstream commit and the build recipe in
  trailers (`Source-Commit:`, `Build-Recipe:`). The served bytes are still
  bound to an ic-git commit; their link to upstream's source is a
  reproducible build, checked by rebuilding (the benchmark's build was
  identical twice: install 142 s, build 77 s, 1.15 GiB of dependencies).
  This is the fallback when the source history does not matter, and it
  is how a site is built in any case: ic-git does not build JavaScript.
- **Fetched by the canister over HTTPS outcalls**: in the replicated mode
  the subnet must agree on the response (dfinity/portal
  `references/https-outcalls-how-it-works.mdx`, step 8), and GitHub
  generates a pack per request, so replicas would not agree; no transform
  can reduce a pack to a canonical form within the response's 2,000,000
  bytes (IC interface spec, `http_request`, "the upper limit on the
  maximal size for the response"). The non-replicated mode
  (`is_replicated = false`) is marked EXPERIMENTAL in the spec, and gives
  no integrity; content addressing would give it back (the canister checks
  every object id), but no single response can carry an object over 2 MB,
  and each costs about 20.8B cycles reserved for its 2 MB (49.14M a call
  plus 10,400 a reserved byte). A later, optional "pull mirror" for
  repos whose objects are all small; not the way large histories come in.

## 4. A single-page fallback

A per-site setting, `fallback` (a page of the bundle, usually
`index.html`). Where the site's miss is certified today (the
`/site/<repo>` wildcard at the git canister, the root wildcard at a
domain, the root wildcard at a site host), the fallback page is certified
instead, with status 200. Every miss gets it, a missing `.js` among them;
the certification is by path prefix and cannot tell a page from an asset.
Unset, a miss stays the certified 404. This is the asset certification's
`fallback_for` (asset_router.rs), one scope per site.

Built in leg 2 as a page of the bundle rather than a setting: a
`200.html` at the site's root is the fallback (site.rs
`FALLBACK_PAGE`), answered with 200 and its own `X-Ic-Git-Path`; a build
copies `index.html` there, which git stores once. Why not a setting:

- On a governed repo a setting that picks which approved page users
  load is the voters' (the site root is, `PolicyChange::SiteRoot`, with
  its rounds of application to the git side, tenancy.rs
  `apply_site_root`). A fallback setting would be one more such change,
  with its own rounds, consent text and console form. A page in the
  commit is approved with the commit.
- A verifier (leg 4) reads the fallback from the commit it already
  checks, as it reads any page; a setting it would have to read from
  the canister besides the record.
- A site host (leg 3) copies the bundle and nothing else.
- No interface changes: a field on `SiteConfig` would also have had to
  sort after `root` (its Candid hash) or the published core's
  `get_site` reading, which takes the record's first field as the root,
  would have read the fallback there instead.

What it costs: the name is fixed, and a site that already had a
`200.html` for another purpose now answers its misses with it; the
convention is Surge's for single-page apps. A `200.html` larger than one answer is not a fallback.

Paths (2026-12-21). A file is found at its path percent-decoded, the
path at which the verifying gateway checks its certificate
(ic-http-certification `HttpRequest::get_path`; `ic_git_serve::request_path`),
at a site host and at the git canister's `/site/` and domains. Next.js
names a dynamic route's folder `[param]`, and a browser asks for the
files in it as `%5Bparam%5D`. Before this, such a request missed: 404 at
the raw host, 503 at the verifying gateway (found serving Liquity V2's
frontend, 2026-12-21). A path whose escapes are not UTF-8 is no file.

## 5. Server routes

ic-git serves files. A route whose answer is computed per request is the
app's backend, and the honest options are the app's:

- The benchmark's `/api/router` refuses any browser fetch not from its
  own origin: its server answers 403 unless `Sec-Fetch-Site` is
  `same-origin` (`packages/api-server/src/server.ts`, `requireSameOrigin`;
  `{"error":"Forbidden"}` to a request with a foreign `Origin`,
  2026-12-10). So a copy of the frontend elsewhere cannot use Curve's
  router, whatever ic-git does.
- The router is open source (`apps/router-api`, fastify) and calls
  api.0x.org, api.enso.finance and Curve's per-chain router hosts. Whoever
  runs a copy of the frontend can run it, at a host of their own, with
  the frontend built to call it (an absolute base for `/api/`). That
  backend is not verified by ic-git, and the extensions can say which
  hosts a page talks to.
- A backend as a governed canister (docs/GOVERNANCE.md, section 2) is how
  ic-git verifies backends. The router as a canister would need HTTPS
  outcalls to those services and to RPC nodes on every request, which a
  query cannot make. Out of scope.
- ic-git does not proxy: a query cannot make an outcall, and an answer
  fetched from elsewhere cannot be certified ahead.

## 6. Scale, cost, and the next ceilings

Per site host, at the benchmark's size (411 files, 5 directories, 14.25
MB, 5.33 MB gzipped, largest 1.13 MB with the chunks split):

- Certification: about 420 URLs times two methods is about 840 entries,
  at about 1.1 million instructions each (certify.rs, measured with
  canbench), under a billion instructions, plus hashing 14.25 MB. One
  message holds it with room to spare (40 billion an update, 300 billion
  an upgrade; dfinity/portal `resource-limits.mdx`).
- Serving: a page is a query, free, at most 5 billion instructions; a
  slice of a raw body costs little.

The ceilings, nearest first:

| ceiling | where | value | past it |
|---|---|---|---|
| files in a site at the git canister | site.rs `SITE_FILE_CAP` | 2,000 | site hosts certify in steps, with no file cap but stable memory |
| entries one message makes | 40B / 1.1M | about 36,000 | steps across messages, as certify.rs `rebuild` |
| a push's walk of the repo's commit history | pack.rs `history_in`, within the read's 30 billion (`MAX_READ_INSTRUCTIONS`) | what the refs gained since the last walk: each commit and tag a walk reads is marked shown whole (store.rs `WHOLE`) and the next walk stops at a mark. Measured in leg 1 (PR #266), before the marks and before the walk read first lines alone: about 9.5 billion instructions a push for the benchmark's 19,990 commits, almost all of it the walk | the first walk of a repo after the marks began (2026-12) is of its whole history, once; one the meter stops keeps its marks, and the next ends at them |
| a push's walk of what its tip reaches | pack.rs `connected_in`, within the read's 30 billion | what the push brings and changes: the walk stops at a directory or a file marked shown whole as it stops at a commit. A push's walk is marked once its pack is stored (pack.rs `show_whole`, up to 10 billion instructions of the message, nearest the tip first), and an upload's walk marks as it reads (upload.rs `stage`). Before the marks (2026-12) every directory of the tip was inflated and every file's stored value loaded to learn its type: 2.8 MB read by a push changing one small file beside 50 files of 2.9 MB; none of it with them (receive.rs tests). Each directory the walk reads is held to git's form there (object.rs `tree_entries`, one pass over bytes already inflated), stored before or brought by the push, and a mark on a directory says it was: the form is asked of a directory once | the first push to a repo after the marks began walks its tip's whole tree, once; where that is past the read's bound, an `ic-stage` of a new tip walks it over several requests. A clone's walk is not helped by the marks: it lists every object, where a push asks only whether each is there |
| a clone or fetch of a whole history | the pack is built in one query, at most 5 billion instructions | measured in leg 1: a clone of the benchmark's history answers 503; no shallow fetch | a fetch over several requests, and shallow fetches |
| one file at the git canister's `/site/` | site.rs `MAX_FILE`, a chunk's answer inflating the whole file | 32 MiB, about 3.7 billion instructions a chunk of a query's 5 billion | site hosts, where a chunk is a slice of a raw body |
| one file | gateway, 1,000 range calls | about 1.9 GB | none at the verifying gateway |
| one object in a push or upload | pack.rs `MAX_OBJECT` | 64 MiB | raise it with a chunked object read |
| one canister's stable memory | resource-limits.mdx | 500 GiB | about 1,000 histories of the benchmark's size per git canister; more git canisters |
| one subnet | resource-limits.mdx | 2 TiB shared; reserved-cycles pricing above 750 GiB (gas-cost.mdx) | site hosts and git canisters on other subnets |
| heap, where the certification tree lives | resource-limits.mdx | 4 GiB | far past any site above |

## Recommendation

Site hosts for every site that is an app: one canister per site, running
ic-git's own module, controlled by the git canister alone, holding a
copy of the served bundle, judged by the verifier from a certified
`read_state` and a record. Histories of any size come in as objects
uploaded whole, with the ref moved by an ordinary push. Bodies of any
size are served in certified range chunks. A fallback page is a
`200.html` in the bundle. Backends stay the app's.

The work, each leg one pull request, each usable alone:

1. **Uploads.** `ic-objects` and `ic-stage` on the git canister,
   `tools/ic-upload.mjs`, e2e with a repo holding a 3 MB object, and the
   benchmark's whole history pushed into a local replica.
2. **Serving.** Built 2026-12-11: the fallback page (a `200.html` in
   the bundle, section 4) and range chunks in the serving code (the git
   canister's `/site/` capped at 32 MiB a file), e2e through the local
   gateway.
3. **Site hosts.** Built 2026-12-11: `canisters/site` on shared serving
   code (`crates/serve`); create, copy, commit, upgrade and delete from
   the git canister; cycles from the owner; the `ic-git#site-host`
   record from the release.
4. **The verifier.** Built 2026-12-11: `readSiteHost` and `verify` with
   `siteHost`, which check `/.well-known/ic-git-site`'s certificate in
   the core, and `judge` for site hosts (core 1.2.0); both extensions
   learn site hosts and cover them as pinned domains (0.5.0, to be
   released). The loader needed nothing.
5. **Domains and names on site hosts.** Domains built 2026-12-20: a
   site with a host has its domains served, certified and listed at
   `/.well-known/ic-domains` by the host, sent with each copy, and the
   git canister serves nothing at them (docs/TENANCY.md, "Site hosts").
   Still design: ic-name-service resolving to site hosts.
6. **History at scale**, found by leg 1's measurements: a persisted
   record of the commits known whole, so a push walks only the commits
   it brings; and fetches of a large history over several requests,
   with shallow fetches, so a history of the benchmark's size can be
   cloned and verified from the canister. The upload prices too: leg 1
   charged 2.42T cycles for an upload that cost the canister 2.51T.
7. **Later.** Pre-compressed encodings (the benchmark is 2.7 times
   smaller gzipped); a pull mirror over non-replicated outcalls once they
   are not experimental; more git canisters past a thousand large
   histories.

## Measurements

All 2026-12-10, on this machine.

- Benchmark repository, upstream d01f521e6b: 20,217 commits (19,990 on
  the default branch), 201,077 trees, 87,296 blobs; git's pack 86.54
  MiB; inflated 15.0 + 88.9 + 1,212.6 MB. Each object deflated at zlib
  level 6 plus 5 bytes: 451.5 MB. Those values in a
  `StableBTreeMap<[u8; 20], Vec<u8>>` over the memory manager, keys in
  random order as SHA-1 ids are: 493.2 MB (7,526 pages of 64 KiB). Eight
  objects are over 1 MB deflated; the largest, 3.12 MB, is
  `apps/dao/public/images/error-404.webm`.
- Benchmark build with the overlay config that splits the largest chunk
  (local commit 8b30f5484a, `apps/main/vite.mirror.config.ts`): 411 files
  in 5 directories, 14.25 MB, 5.33 MB at gzip -9, largest 1.13 MB.
  Without it one chunk is 2.41 MB. Two clean builds were identical.
- Leg 2, 2026-12-11 (canbench 0.6, the release profile, a canister
  holding Gitcoin Grants Stack's unsplit `main.js`, 9,957,475 bytes,
  deflated at level 6 to 3.36 MB, six chunks): serving any chunk, its
  witness included, is 1.09 billion instructions, the first chunk and
  the last alike, since each inflates the whole file; a small page is
  3.5 million. Certifying a site of that file and two small pages at
  the canister host is 2.30 billion the first time (inflating and
  hashing the file; 14 million for the same site with a small
  `main.js`) and 1.18 billion at each later change (its hashes kept,
  the file inflated again), naming a domain among them. The file is
  12 entries at the canister host (6 chunks, GET and HEAD) and 12 more
  at each domain.
- Leg 2, the same build whole in a local replica (dfx 0.31, the split
  canisters): Gitcoin's grant-explorer build at cfa37381 without its
  source maps, 238 files, 35.0 MB, with a `200.html` copied from
  `index.html`, uploaded with `tools/ic-upload.mjs` (29.7 MB sent in
  51 s) and served at `/site/gitcoin/`. Loaded through the local
  verifying gateway in Chrome for Testing, every host but the local
  ones resolved to nowhere: `main.js` arrived with 200 and all
  9,957,475 bytes, its sha256 the build's, and the 8.8 MB wasm module
  likewise with curl; a deep path answered `200.html`. The app then
  stopped at its first `localStorage` read, which the sandbox of the
  canister host refuses: it needs an origin of its own (leg 3).
- Leg 3, 2026-12-11, a local replica (dfx 0.31, the combined canister
  of the site-hosts branch, whose creation fee there is the 13-node
  subnet's 500 billion). Each build committed whole in one commit,
  uploaded with `tools/ic-upload.mjs`, served with `set_site`, then
  given a site host with `set_site_host`:
  - Curve's upstream build at d01f521e6b with no overlay (rebuilt, byte
    for byte the earlier upstream build): 762 files, 57.8 MB with its
    source maps, one chunk 2.41 MB; a `200.html` copied from
    `index.html` beside them. Uploaded in 45 s. Of the 1.5 trillion
    charged, the creation and install took 504 billion (the host held
    995.6 billion after). The copy, 762 blobs and 57.8 MB, was served 62
    s after `set_site_host`: 10.6 billion instructions and about 73
    billion cycles at the git canister, 21.8 billion at the host (its
    puts and the certification of 764 URLs, in steps). Memory 93.7 MB:
    about 350 billion cycles a year.
  - Gitcoin's grant-explorer build at cfa37381 (`mirror-build.sh`), with
    its source maps: 300 files, 63.2 MB, the largest the 22.2 MB map of
    the 9.96 MB `main.js`. Uploaded in 98 s; creation and install 502
    billion; the copy, 295 blobs, served 72 s after: 12.6 billion
    instructions and about 78 billion cycles at the git canister, 19.7
    billion at the host. Memory 105 MB: about 392 billion cycles a year.
  - Each loaded at `<host>.localhost`, through the local verifying
    gateway, in Chrome for Testing, with canarytokens.com, sentry.io,
    the telemetry hosts (Datadog, PostHog, Intercom, Google Tag Manager
    and Analytics, New Relic) and WalletConnect's resolved to nowhere.
    Curve: `/` went to `/dex/ethereum/swap` ("Swap - Curve") with live
    figures from Curve's own APIs (prices.curve.finance,
    api2.curve.finance, an Ethereum RPC). All 185 requests to the host
    answered 200, the 2.41 MB chunk whole, `localStorage` worked, and no
    exception was thrown. A deep link, `/dex/ethereum/pools`, loaded the
    pool list from `200.html`. The clone banner shows, and its beacon
    request to canarytokens.com found no host. The swap form's quote
    fails: `/api/router` is a server route (section 5), answered with
    `200.html`. No wallet was tried. Gitcoin: "Gitcoin | Explorer"
    rendered its home page; all 16 requests to the host answered 200,
    `main.js` and the 8.8 MB wasm module whole, and `localStorage`
    worked, where leg 2 stopped. Rounds and projects stay empty: its
    indexer (beta.indexer.gitcoin.co) no longer resolves. The 2.41 MB
    chunk, `main.js` and the 22.2 MB map, fetched through the gateway
    with curl, are the builds' bytes.
  - The e2e's site, a 6 MB script and two small pages: the copy took
    1.42 billion instructions at the git canister and about 8 billion
    cycles besides the 1.5 trillion it attached; a push that changed two
    small files sent those two blobs alone (3.3 million instructions).
- The router's origin rule: a GET of
  `https://www.curve.finance/api/router/v1/tokens?chainId=1` with an
  `Origin` header of another site, and one without, both answered 403
  `{"error":"Forbidden"}`.

## Sources

- dfinity/portal at ed74223 (2026-08-24):
  `docs/building-apps/canister-management/resource-limits.mdx`,
  `docs/building-apps/essentials/gas-cost.mdx`,
  `docs/references/cycles-cost-formulas.mdx`,
  `docs/references/https-outcalls-how-it-works.mdx`,
  `docs/references/ic-interface-spec.md` (`http_request`,
  `ic0.data_certificate_*`).
- dfinity/ic-gateway at c493668 (2026-12-10): `src/cli.rs`,
  `src/routing/ic/handler.rs`.
- dfinity/ic-http-gateway-protocol at 58b35f4:
  `packages/ic-http-gateway-protocol/src/protocol/handler.rs`,
  `src/response/response_handler.rs`.
- dfinity/response-verification at 938e30b (2026-11-13):
  `packages/ic-asset-certification/src/asset_router.rs`.
- ic-management-canister-types 0.5.0, `HttpRequestArgs::is_replicated`.
- This repository: crates/git/src/site.rs, certify.rs, pack.rs,
  store.rs, receive.rs; ARCHITECTURE.md; docs/GOVERNANCE.md;
  core/verifier.js.
