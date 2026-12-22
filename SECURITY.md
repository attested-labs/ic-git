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
  check the bytes, not the transport.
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

### With a compromised git canister

The authority is meant to hold even then (docs/CANISTER_SPLIT.md).

| Residual | Where | Plan |
|---|---|---|

### With a lying replica, boundary node or RPC provider

| Residual | Where | Plan |
|---|---|---|
| A custom domain's list of names is certified response-only | crates/git/src/certify.rs | accept (#264) |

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
