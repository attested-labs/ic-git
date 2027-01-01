# Security

## Reporting a vulnerability

Report it privately, not in a public issue or pull request:

    https://github.com/attested-labs/ic-git/security/advisories/new

That form opens a draft advisory only the maintainer and you can see. Say
what you found, how to reproduce it, and which piece it is in (below).
Expect an acknowledgement within a week.

A bug that is not a security problem is an ordinary issue:
https://github.com/attested-labs/ic-git/issues/new/choose

## What counts

ic-git's promise is that what a user runs is what was recorded, and that
nobody but the recorded owners can change what is recorded. Anything that
breaks that promise is in scope, in particular:

- the canister on `umobs-yiaaa-aaaab-agyrq-cai`: push authentication
  (tokens, signed pushes, `set_require_signed_push`), repo membership and
  votes, tenant balances and charging, the deploy queue and its provenance
  log, the admin and `/api/...` surfaces;
- the governor (`canisters/governor`, docs/GOVERNOR.md): any way to change
  the canister's code without a K-of-N vote;
- the verification core (`core/verifier.js`) and everything built on it:
  the loader (`loader/index.html`), the Chrome and Firefox extensions
  (`extension/`, `extension-firefox/`), `tools/verify.mjs`. A served page
  that passes the check without matching its record is the worst case;
- the reproducible build (REPRODUCIBLE_BUILD.md): a way to make a module
  whose hash matches the attested source but whose behaviour differs.

## What does not

- The `.raw.icp0.io` domain carries no response certification. That is the
  documented trust model (ARCHITECTURE.md, "Trust model"): the verifiers
  check the bytes, not the transport. That holds only where something
  does check the bytes: a served site against its record, a clone against
  its ids, and in the console the commit a voter is asked to approve,
  which the page reads as git objects and hashes to the id the ballot
  names (docs/TENANCY.md, "Console"). An answer the page shows unchecked
  and a signature is then asked on is in scope; what the console still
  shows unchecked is listed below.
- The registry is on Sepolia. Testnet reorganisations and testnet ether
  are not vulnerabilities.
- A dependency advisory with no reachable path in this code. Dependabot
  files those (`.github/dependabot.yml`); if you believe a path exists,
  that is a report.
- Resource exhaustion of a canister by paid, metered calls: the tenant
  pays for them (docs/TENANCY.md).

## Known residuals

Two whole-repository reviews (2026-11-23 on 3ca2980, 2026-12-05 on
859dd7e) were worked through in #202-#264. What they found that is still
true of main, checked against the code on 2026-12-18, is listed here by
what it takes to use it. Each stays, for the reason given. The fifteen
marked "fix" on that date were fixed in #282-#285 and left the table;
anything else not listed was fixed before.

### With nobody misbehaving

| Residual | Where | Plan |
|---|---|---|
| Rebuilds after a ballot or a config change are built and sent uncharged, and one large job delays every repo's outbox items behind it | crates/git/src/jobs.rs, outbox.rs | accept for now: bounded by the job cap (#242); charge them with the next deploy change |
| Each push walks every commit its refs reach; past the 30 billion instruction cap a very long history refuses every push | crates/git/src/pack.rs | accept: refused, not trapped; docs/LARGE_SITES.md gives the ceiling |
| A push's certification is updated after its awaits, so the verifying gateway refuses the new pages until it catches up | canisters/git/src/lib.rs | accept: availability only, seconds |
| Any repo's URL serves any stored object | canisters/git/src/lib.rs, pack.rs | accept: every repo is public; attribution, not confidentiality |
| The hourly refill tick scans every gas account | crates/authority/src/gas.rs | accept until accounts number in the thousands |
| After an upgrade in the middle of a send, the next send can sign over a pending transaction until an operator resets the nonce | crates/evm-signer/src/signer.rs | accept: stated in the code; the operator path exists |
| A git canister that never imported may still freeze and import | crates/git/src/transfer.rs | accept: controller-only, and a successor needs it |
| The eight upload walks and the 256 MiB of parts are the canister's: writers of four repos who pay for a request every five minutes for each (a new object and a step, or a byte of a part) hold them, and no other repo stages a tip or sends a large object meanwhile | crates/git/src/upload.rs | accept: two walks and 64 MiB a repo, every request charged, and what stops moving gives way within five minutes (docs/TENANCY.md, "Large histories"); until 2026-12 eight requests an hour from one repo did it |
| A site host sends `X-Content-Type-Options: nosniff` and no other security header unasked; framing, HSTS and the content policy are the site's `_headers` to set, and its fallback answer takes the rules of `/200.html` | crates/serve/src/headers.rs, canisters/site/src/serve.rs | accept: a default that refused framing would break apps a wallet frames; docs/TENANCY.md, "Site hosts", has the block to set |
| Between a git canister upgrade and the `ic-git#site-host` record that follows it, a site host runs a module the record does not name, and the verifiers stop its page and block it as a backend | core/verifier.js `siteHostModule`; crates/git/src/site_hosts.rs, crates/authority/src/own_records.rs | accept: availability only, and the price of telling a site host from a canister handed to the git canister; docs/LARGE_SITES.md, "The release window", says how long and what would narrow it |
| A tab's `sessionStorage`, and in Firefox the Cache API's storage, from before the extension covered an origin are not removed | extension/background.js, extension-firefox/background.js | accept: no extension call removes either for one origin; docs/EXTENSION.md, "What an origin kept from before" |

### With a compromised git canister

The authority is meant to hold even then (docs/CANISTER_SPLIT.md). A
third review (2026-12-21 on 5b5a44f) found it did not for the cycles of
site hosts: the hourly top-up deposited a trillion cycles to every
canister the git canister listed, and a turn-off credited whatever the
git canister answered. Since 2026-12-22 the authority tops up and
credits by its own record (docs/TENANCY.md, "Site hosts"): a cycle goes
only to the canister on record for a repo, which the IC shows the git
canister alone controlling, once a day at most, and an owner is credited
what arrives, up to what they paid in. What is left:

| Residual | Where | Plan |
|---|---|---|
| The git canister says what a site host holds (only a controller can read it), so it can have each recorded host topped up once a day, 1T from its owner's balance, into a canister it controls; for exempt repos' hosts, two a tick from the authority's own cycles | crates/authority/src/site_hosts.rs | accept: bounded per repo and per day, visible in the owner's balance and `get_site_host_record`; the authority cannot read a canister's balance it does not control |
| It can keep the cycles of a host it is asked to create (1.5T of the owner's) or to delete (what the host held) | crates/git/src/site_hosts.rs | accept: the owner's own host, nobody else's balance; nothing is credited that did not arrive |
| Its charges for copies to site hosts are its word, as its push charges are | crates/authority/src/tenancy.rs `charge_copy` | accept: out of the same hourly allowance of push fees, so the bound of #216 holds |
| At the one adoption of hosts made before the record (the first tick after the upgrade), the list of hosts is its word: a host it listed for a repo that had none is adopted if it alone controls it, and topped up as above | crates/authority/src/site_hosts.rs `adopt` | accept: once; after it a host comes on record only through its owner's `set_site_host` |

### With a lying replica, boundary node or RPC provider

| Residual | Where | Plan |
|---|---|---|
| A custom domain's list of names is certified response-only | crates/git/src/certify.rs | accept (#264) |
| What a verified page reads as data is not bound to its record: its own origin's other answers (a framework's route payloads, JSON, images) and every other host it calls give what the network gives. The pinned policy binds the page's scripts and styles and where its forms go, and has no `connect-src`, `img-src` or `default-src` | core/verifier.js `derivePolicy` | accept for now: a verified app calls hosts of its own choosing, and which ones is not in its record. Binding them (a list the record names, written into the policy) is a design question |
| At a site host or a pinned domain the extensions keep the policy the response carries beside the pinned one, unchecked against the site's certified headers: a liar's policy there can stop part of the checked page, and can admit nothing the pinned one refuses | extension/background.js `pin`, extension-firefox/background.js | accept: a liar on the path can refuse any request already; checking the header against the commit's `_headers` file would close it |
| Next to a commit's ballot the console verifies the changes against the commit's id, not the choice of what they are changes from: in a pull request the merge base is the canister's unchecked answer (named in full beside the form), and so is which commit is approved or served now. A base that already holds a change hides it from the list | browser/index.html (showPull, gate) | accept for now: the form says so and an approval is of the whole commit; a certified read of the served commit would close it |
| The console's other reads are unchecked: the file browser, commit lists and messages outside the commit view, ballot counts and who cast them, the list of pending policy changes. A policy ballot signs the change itself, shown in full before the wallet is asked, so a lying list can add or hide a row, not alter what is signed | browser/index.html | accept: nothing is signed on them unseen |
| The console's own policy is in a meta element, so it cannot say who may frame the page (`frame-ancestors` is read from a header only), and the git canister sends a site at its domain no header of the site's: a browser without an extension will frame `ic-git.com` for any page | browser/index.html, crates/git/src/site.rs | accept for now: in a frame the console signs nothing (docs/TENANCY.md, "Console"); a header needs the console at a site host (whose `_headers` is certified) or the git canister sending one at a domain |
| The check is as strong as git's SHA-1 ids, which are what a ballot names: two objects made to collide would pass it | browser/index.html (objects), crates/git | accept: git's own limit |

Documented elsewhere and accepted: deploy ordering and the ingress
filter margin (docs/TENANCY.md), the console's trust in `localStorage`
(docs/EXTENSION.md), the signed-push nonce window (docs/TENANCY.md),
revoked tokens coming back on a rollback (docs/CANISTER_SPLIT.md), the
governor's inter-canister calls (docs/GOVERNOR.md), and the build image
not pinned by digest (REPRODUCIBLE_BUILD.md).

## Supported versions

Only what is running: the module on `umobs-yiaaa-aaaab-agyrq-cai`
(`tools/check-module-hash.sh` says which release that is) and the current
store versions of the extensions (docs/EXTENSION.md). Older releases are
not patched.

## How a fix ships

A fix is a release like any other: built reproducibly, its module hash
attested, and installed by a governor vote (docs/GOVERNOR.md). That path
takes days, not hours. The advisory is published, with credit to the
reporter if wanted, once the fixed module is live.
