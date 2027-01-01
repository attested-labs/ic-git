# Submitting the extensions to the stores

Both stores take the package as a zip of the package directory, exactly as
committed. Build it from git, not from the working tree, so nothing local
(Chrome's `_metadata/`, a `.DS_Store`) gets in:

```sh
V=$(git show main:extension/manifest.json | node -p 'JSON.parse(require("fs").readFileSync(0, "utf8")).version')
git archive --format=zip -o ic-git-verifier-chrome-$V.zip main:extension
git archive --format=zip -o ic-git-verifier-firefox-$V.zip main:extension-firefox
git archive --format=zip -o ic-git-verifier-firefox-$V-source.zip main extension-firefox extension core tools/vendor-bls.mjs tools/extension-rules.mjs store/README-SOURCE.txt
```

The third zip is the Firefox source upload ("Firefox source code",
below). Its comment is the commit it was taken from (`unzip -z`).

Order, every release: the package's record is published on chain first
(docs/EXTENSION.md, "Publishing a release"), then the zip is submitted,
then the first store-installed copy is checked against the record (below)
before users are told to check theirs. Stores update installs
automatically, so a version must never reach a store before its record.

The packages carry no icons on purpose: Chrome re-encodes images the
manifest names, which would make an honest install hash differently. The
store icon is uploaded in the listing instead, outside the package; the
toolbar shows the browser's default icon.

## What to enter

The same text serves both stores.

**Name:** ic-git verifier

**Summary (short description):** Checks ic-git sites against their
on-chain record, runs only the verified page, and lets it call only
approved canisters.

**Description:**

> Sites served by ic-git (a git host on the Internet Computer) publish a
> record of each page they serve to a public registry contract on chain.
> This extension checks every page it opens on those sites against that
> record before anything on it runs: the page's hash, the git commit it
> came from (every object checked against its own hash), and that
> everything it loads is pinned. If the page is not the recorded one --
> because a proxy, gateway or anyone in between changed it -- the page is
> stopped and you are told which check failed. If it is, only the
> verified page's own scripts are allowed to run.
>
> It also checks what the page talks to. Before the page may call a
> canister, the extension reads that canister's code hash and controllers
> from the Internet Computer's signed state certificate, verified against
> the network's public key. A backend that only ic-git controls, running
> the build its voters approved and recorded on chain, is allowed; so are
> the Internet Computer's own system canisters (its ledgers and the
> cycles minting canister), and a canister nobody controls, whose code can
> never change. A backend whose owner can change it without a vote is
> allowed with a warning. A backend ic-git controls that runs no approved
> build, or a canister whose state cannot be certified, is blocked; so, in
> Chrome, is any canister not judged with the site (Firefox judges one the
> first time the page calls it). The extension says which canister and
> why.
>
> It covers ic-git.com, the ic-git console's own domain, the same way:
> the page there must be the recorded one, checked where the git
> canister serves it, so whoever controls the domain's DNS cannot serve
> another page in its place.
>
> It reads public records only: the page itself, the ic-git canister's
> public queries, and the registry through two public Ethereum RPC
> endpoints that must agree. To look a site's record up it has to name
> the site (and, for the backend check, the canisters it calls), so the
> operators of those endpoints -- the Internet Computer's public API
> gateway and the two RPC providers -- see which ic-git site is being
> checked and from which network address, when you open it and every ten
> minutes after while the browser stays open (and, in Firefox, when the
> page first calls a canister not yet checked). That is all it
> sends: no page content, nothing you type, no identifier, and nothing to
> the extension's authors, who run no server and collect nothing.
>
> Its source, and the hash of every file in this package, are public and
> recorded on chain, so you can check the copy you installed: see
> docs/EXTENSION.md in the ic-git repository.

**Category:** Developer Tools (Chrome) / Privacy & Security (Firefox).

**Single purpose (Chrome):** Verify pages served from the ic-git canister
against their on-chain record before they run, block pages that do not
match, and let a verified page call only the canisters judged for it.

**Permission justifications (Chrome):**

- `declarativeNetRequest`: to set a Content-Security-Policy on pages of
  the ic-git canister -- no scripts until a page verifies, then only that
  page's own scripts -- and to send `/site/<repo>` to `/site/<repo>/`, the
  address its record covers; and to block calls from those pages to the
  Internet Computer's API except, per tab, to the canisters judged for
  the site the tab shows.
- `storage`: to remember, for the browser session, which sites verified,
  with which policy, and which canisters each may call, so a verified page
  needs no second check.
- `alarms`: to re-check the verified sites in use (a tab at one, or a
  page of one loaded in the last half hour) every ten minutes, so a new
  record takes effect without waiting for a visit.
- `browsingData` (new in 0.4.0): to remove the service workers, and their
  caches, that a page at `ic-git.com` registered before the extension
  covered it. A worker there would answer the page's requests itself,
  where the extension's checks cannot see them. It removes nothing else,
  at no other site: once at install and at each browser start, and again
  if a page there is found controlled by a worker.
- Host permissions `34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io` and
  `umobs-yiaaa-aaaab-agyrq-cai.raw.icp0.io`: the git canister whose pages
  are verified, and ic-git's own host, which redirects to it (0.3.0 added
  the first; docs/CANISTER_SPLIT.md).
- Host permission `ic-git.com` (new in 0.4.0): the console's own domain,
  whose page is held to the `ic-git` site's on-chain record, checked at
  the git canister's host, and stopped or replaced by the recorded page
  if the domain serves anything else.
- `webRequest` (new in 0.5.0): to see whether a page at an `icp0.io`
  host says it is an ic-git site (the `X-Ic-Git-Repo` response header),
  so the extension can check whether that canister is a site's own
  canister (a site host). It reads that one response header, never a
  body, and changes nothing through this permission.
- `scripting` (new in 0.5.0): to run the extension's own content
  scripts, the same ones as on the git canister's pages, on the site
  hosts it has found, whose addresses are not known in advance.
- Host permission `*.icp0.io` (new in 0.5.0): a site host serves a site
  at `<canister id>.icp0.io`, an origin of its own. The extension sets
  the page's policy there and checks it against the site's on-chain
  record, as at `ic-git.com`. It acts only on pages that say they are
  ic-git sites, and on the site hosts it has confirmed.
- Host permission `icp-api.io`: the Internet Computer's public query
  endpoint, to read the canister's git objects for the commit check, and
  the certified code hash and controllers of each canister a verified
  page may call.
- Host permissions `ethereum-sepolia-rpc.publicnode.com` and
  `sepolia.gateway.tenderly.co`: two public RPC endpoints, read together,
  for the on-chain record (the site's, and its backend's approved build).

**Host permissions (Firefox, new in 0.2.0):** `icp0.io`, `*.icp0.io`,
`ic0.app`, `*.ic0.app`, so the extension can see and cancel a verified
page's calls to the Internet Computer through those gateways when they
name a canister that is not approved. It reads only the request's address
(which canister), never its body, and acts only on requests made by
ic-git pages. Chrome needs no new permission: its block rule is
declarative and limited to requests from the ic-git canister's pages.

**Permissions new in 0.4.0 (Firefox; also the note to reviewers):**

- `declarativeNetRequest`: two static rules (`rules.json`). One blocks a
  navigation to a site's page at any gateway host but the one the
  extension checks, which no content script covers; the other asks for
  the checked host over https when a page asks for it over http. Neither
  needs a host permission, and neither reads anything.
- `browsingData`: to remove the service workers registered at
  `ic-git.com` before the extension covered it, at install, at each start,
  and when a page there is found controlled by one; nothing else, at no
  other site.
- Host permission `ic-git.com`: the console's own domain, whose page is
  held, checked against the `ic-git` site's on-chain record at the git
  canister's host, and released only if it is the recorded page.

Firefox holds an update that adds `browsingData` or `declarativeNetRequest`
until the user accepts it, and grants a new host only when the user
does: until then the console at `ic-git.com` loads unchecked, and every
tab's badge says so (docs/EXTENSION.md, "The git canister's host, on an
update").

**Permission new in 0.5.0 (Firefox; also the note to reviewers):**

- `scripting`: to run the extension's own content script on the site
  hosts it has found (a site's own canister, at `<canister id>.icp0.io`,
  whose addresses are not known in advance), as it runs on the git
  canister's pages. The `*.icp0.io` host it acts on was asked for in
  0.2.0.

**Remote code (Chrome):** No. All code is in the package; the extension
runs none it fetches.

**Data usage (Chrome privacy tab):** tick "Web history" and no other
category -- the lookups name the site being checked, and Chrome counts
anything sent off the device as collected, whoever receives it; certify
the three disclosures (no sale, no unrelated use, no creditworthiness
use).

**Privacy policy URL:**
https://attested-labs.github.io/ic-git/privacy/ -- a page of its own
(`docs/privacy/index.html`, served by GitHub Pages from `/docs`); the
Chrome Web Store rejected the GitHub file view of PRIVACY.md as not a
privacy policy page

**Firefox data collection:** the manifest declares browsing activity as
required (`data_collection_permissions: { required: ["browsingActivity"] }`),
for the same lookups: Mozilla counts any data sent outside the browser,
and the name of the site being checked, and the ids of the canisters its
page may call, go to `icp-api.io` and the two RPC endpoints. Firefox
shows this at install. Nothing else is sent, so no other category is
declared.

**Firefox source code:** asked for, because one file is generated: the
question whether the extension uses code generators, minifiers or tools
that combine files is answered **yes**. `bls12-381.js` is `@noble/curves`
and `@noble/hashes` bundled into one unminified script by esbuild
(`tools/vendor-bls.mjs`, at pinned versions); `verifier.js` is
`core/verifier.js` copied whole; `content.js`, `site-hosts.js` and
`shared.js` are the Chrome package's, copied whole; `rules.json` and
the manifest's host lists are written, as plain JSON, by
`tools/extension-rules.mjs` from the ids and domains the core pins;
every other file is hand-written.
Upload `ic-git-verifier-firefox-$V-source.zip` (above).
`store/README-SOURCE.txt`, in it, tells the reviewer which file is
generated and how to rebuild and compare it (`node tools/vendor-bls.mjs
--check`, then `cmp` against the package). Where the form asks for
build instructions apart from the upload: "bls12-381.js is
@noble/curves + @noble/hashes bundled unminified by esbuild
(tools/vendor-bls.mjs); run node tools/vendor-bls.mjs --check (Node 20+
and npm), then cmp core/bls12-381.js extension-firefox/bls12-381.js.
rules.json and the manifest's host lists are plain JSON written by
tools/extension-rules.mjs (node tools/extension-rules.mjs --check). All
other files are hand-written or copied whole; see
store/README-SOURCE.txt."

**Firefox: listed or unlisted.** Listed puts it on addons.mozilla.org
after review. Unlisted gets a signed `.xpi` back, usually within minutes,
to host and link yourself; it is the quicker first step, and the
installed-copy check below works the same on it.

**Graphics:** in `store/`, outside both packages: `store-icon-128.png`
(from `icon.svg`; Chrome requires a 128x128 store icon in the listing),
and two 1280x800 screenshots taken from the extension under test --
`screenshot-checking-1280x800.png` (a first visit) and
`screenshot-stopped-1280x800.png` (a page altered in transit, stopped).

## Checking the first store-installed copy

Install from the store into a normal browser profile, then point the tool
at the installed files and compare with the record's `bundleHash`:

- Chrome (macOS):
  `~/Library/Application Support/Google/Chrome/Default/Extensions/fdcegfanhmpdnbcalfjdlboebhknkhco/<version>_0/`
  -- the id is on `chrome://extensions` with Developer mode on. The
  installed manifest carries the store's `key`, so the tool needs the id
  it must give (`--id`), and refuses the copy without it.
  ```sh
  node tools/extension-sums.mjs --digest --id fdcegfanhmpdnbcalfjdlboebhknkhco "$HOME/Library/Application Support/Google/Chrome/Default/Extensions/fdcegfanhmpdnbcalfjdlboebhknkhco/<version>_0"
  ```
- Firefox (macOS): the signed `.xpi` in
  `~/Library/Application Support/Firefox/Profiles/<profile>/extensions/verifier@ic-git.dev.xpi`.
  ```sh
  mkdir /tmp/ffx && unzip -q ".../extensions/verifier@ic-git.dev.xpi" -d /tmp/ffx
  node tools/extension-sums.mjs --digest /tmp/ffx
  ```

The digest must equal the package's `bundleHash` (docs/EXTENSION.md,
"Releases"). If it does not, `node tools/extension-sums.mjs <dir>` lists
the installed files; compare with the package's `SHA256SUMS` to see which
file the store changed, and extend the tool's rules (and its tests) for
that change before users are told to rely on the check.
