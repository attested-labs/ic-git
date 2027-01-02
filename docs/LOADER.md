# Publishing the loader, and how a user gets it

`loader/index.html` verifies a site against its registry record before it
runs it (README, "Verifying a site in the browser"). That leaves one
question: what verifies the loader? Not the loader -- a tampered copy would
report itself fine. The first check has to use tools the user already
trusts and we do not control:

- their operating system's hash command, and
- a block explorer reading the registry contract.

So the loader's hash is published on chain, by the same canister, contract
and record type as every site: the ic-git repo is pushed to the canister a
second time as repo `ic-git-loader`, its site root is `loader/`, and
`evm_registry_publish_site` writes

    ic-git-loader#site = (commit, sha256(loader/index.html), time)

The loader has no build step, so that hash is also the hash of the file in
git at that commit: anyone can recompute it from source.

Where the user downloads the file from does not matter -- the canister,
GitHub, a USB stick. The hash check decides.

## Operator steps (mainnet)

Run from a checkout of `main` with the loader change merged, as a dfx
identity that is an operator (a controller or on the admin allowlist).
Operators are charged nothing, so no balance is needed; the publish does
spend Sepolia gas from the canister's EOA
(`0x6ad88e005f96b18e8b1c76a9da85fa8efa2c848a`), which must hold a little
Sepolia ETH.

```sh
# the authority: the repo, its site, its record
C=umobs-yiaaa-aaaab-agyrq-cai
# the git canister: the token, the push, the served page
G=34koz-jyaaa-aaaab-ahejq-cai
GW=https://$G.raw.icp0.io
```

### 1. Create the repo and point its site at loader/ (first time only)

```sh
dfx canister --network ic call $C create_repo '("ic-git-loader")'
dfx canister --network ic call $C set_site '("ic-git-loader", "loader")'
```

### 2. Push main

A one-day token is enough; it expires on its own.

```sh
TOKEN=$(dfx canister --network ic call $G create_push_token '("ic-git-loader", opt (1 : nat32), null)' \
  | sed -n 's/.*Ok = "\([0-9a-f]*\)".*/\1/p')
: "${TOKEN:?create_push_token returned no token}"
git push "https://ic:$TOKEN@$G.raw.icp0.io/ic-git-loader.git" main
```

### 3. Check the canister serves the file in git

The two hashes must be equal before anything is published.

```sh
git show main:loader/index.html | shasum -a 256
curl -s "$GW/site/ic-git-loader/" | shasum -a 256
```

Run the `curl` from a terminal, not a browser: a TLS-inspecting proxy
(some VPN "threat protection" features) rewrites pages in the browser, and
the loader, correctly, then reports NOT VERIFIED.

### 4. Publish the record

```sh
dfx canister --network ic call $C evm_registry_publish_site '("ic-git-loader")'
```

It returns the transaction hash and nonce as soon as the transaction is
broadcast. The canister refuses to publish an entrypoint that loads
anything unpinned; the loader is self-contained, so it passes. An `Err`
naming `eth_feeHistory` and `SysTransient` is the fee-history read
failing outcall consensus (the RPC cluster's nodes disagreed on the
head); nothing was signed, so publish again. With a fee fallback set
(`evm_set_fee_fallback`, an operator call) the publish goes on through
such a read instead.

### 5. Confirm on chain

Step 4 returned before the transaction was mined, and `evm_receipt`
answers `Ok = null` until it is. Poll until the receipt arrives, and stop
if it reverted: the verifier run before then reports the new record as
absent or stale.

```sh
# the tx hash step 4 returned
TX=0x...
until R=$(dfx canister --network ic call $C evm_receipt "(\"$TX\")") &&
      ! echo "$R" | grep -q 'Ok = null'; do
  sleep 15
done
echo "$R"
# prints VERIFIED
echo "$R" | grep -q 'status = "success"' &&
  node tools/verify.mjs ic-git-loader index.html --record site
```

The verifier runs only on a successful receipt. A reverted receipt (or an
`Err`) means the record did not change: find the cause and publish again
(step 4). The transaction can also be looked up on
https://sepolia.etherscan.io.

### 6. Record the release

Add a row to "Releases" below and commit it, so the hash is also in
the repo's history and in GitHub, a third place a user can compare
against. Optionally attach `loader/index.html` to a GitHub release.

Republish (steps 2 to 6) whenever `loader/index.html` changes. Push to
`ic-git-loader` only as part of a release: a push that leaves the loader
unchanged keeps the hash, so the user's check still passes, but it moves
the served commit away from the recorded one, and `tools/verify.mjs`
check A (served commit == registry commit) then fails until the record is
republished. Between steps 2 and 4 of a release, the served file and the
record disagree; a user who downloads in that window sees a mismatch.

## Verifying the registry contract on Etherscan (done 2026-10-26)

A user's easiest check is Etherscan's "Read Contract" tab, which appears
only once the contract's source is verified there. It is: Etherscan
reported a matching bytecode and ABI on 2026-10-26, from the source in
the canister's `registry` repo. For the record, or for a successor
contract, this is how:

```sh
# commit f3cd339
git clone https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/registry.git
```

On https://sepolia.etherscan.io/address/0xa1362DAda583c56a395D305a8C7A458E0B62A209#code,
"Verify and Publish" (no account needed) with:

| Field | Value |
|---|---|
| Compiler type | Solidity (single file) |
| Compiler version | v0.8.28+commit.7893614a |
| License | MIT |
| Optimization | yes, 200 runs |
| EVM version | cancun |
| Constructor arguments | none |
| Source | `ProvenanceRegistry.sol` |

These are the settings in `compile.js` and `registry.metadata.json` in that
repo. The code on chain differs from `registry.deployed.hex` in 38 bytes
and nowhere else: the `owner` immutable, which the constructor fills in
at deployment, which the verifier accounts for (checked 2026-10-23
against `eth_getCode`; the metadata hashes are identical).
Verification changes nothing on chain; it only lets the explorer
show the source and call `get` for the user.

## What a user does (once, about two minutes)

1. **Download** it, as `loader.html`, from anywhere:
   `curl -so loader.html https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/site/ic-git-loader/`,
   a GitHub release, or `git show <commit>:loader/index.html > loader.html`
   from a clone. Use `curl`, not a browser visit: the browser runs the page
   on the canister's origin (README: never open the loader from the
   canister it checks) and saves it under another name. Opened at any
   host that names a canister (its id as a label, alone or after a
   `--`, under any domain), the loader checks and runs nothing: every
   site there shares the origin, so any of them could paint its
   verdict.
2. **Hash it** with the operating system's own tool:
   - macOS, Linux: `shasum -a 256 loader.html`
   - Windows: `certutil -hashfile loader.html SHA256`
3. **Read the published hash** on a block explorer: registry
   `0xa1362DAda583c56a395D305a8C7A458E0B62A209` on Sepolia, "Read Contract",
   `get` with `ic-git-loader#site`. The second value, `bundleHash`, must
   equal step 2. For extra assurance, the contract's separate `owner`
   getter (not a value `get` returns) must read
   `0x6ad88e005f96b18e8b1c76a9da85fa8efa2c848a`, the canister's own
   address -- the only one the contract lets write a record.

   Without the explorer, the same read with `curl` (the call data is
   `get("ic-git-loader#site")`, ABI-encoded; `bundleHash` is the second
   64-hex-digit word of the result):

   ```sh
   curl -s https://ethereum-sepolia-rpc.publicnode.com -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0xa1362DAda583c56a395D305a8C7A458E0B62A209","data":"0x693ec85e0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001269632d6769742d6c6f6164657223736974650000000000000000000000000000"},"latest"]}'
   ```

4. **Keep it and bookmark it**, e.g.
   `file:///Users/you/loader.html?repo=ic-vote&run=1`. From then on every
   visit is verified, and the copy never changes under you: a new loader
   release reaches you only when you download and check it again.

An auditor can go one step further: the record's `commit` names the source
revision, and `git show <commit>:loader/index.html | shasum -a 256`
reproduces the hash from a clone of the repository.

## What this does and does not establish

- It establishes that the file you run is the one the ic-git canister
  published. The contract accepts writes only from the canister's
  threshold-ECDSA address, so the record is the canister's statement --
  and so it is as trustworthy as whoever controls the canister. Reading
  the source is what establishes that the loader does what it says.
- The registry here is on Sepolia, a testnet. For a real election the
  loader's record, like the site records, belongs on a mainnet chain
  (docs/ATTESTATION.md names Gnosis as the cheap one).
- Every loader release is a new hash and a new check. That is the price of
  a verifier that cannot change without you; an extension moves the
  distribution to a store but keeps the same first check (publish the
  package hash, compare it with what the store installed).

## Releases

The newest row is the current record. The first release's page did not run
in a browser (a comment opener in its script text; fixed in #46), so it
was republished the same day.
The 2026-11-16 release is the first since the governor and the canister
split's clients: the loader judges ic-git by the governor rule, reads a
site from whichever of the two pinned canisters serves it, and pins the
git canister's governor beside ic-git's (docs/CANISTER_SPLIT.md, steps
14 and 15). Its record, `ic-git-loader#site`, replaced one that had
named the September loader for seven weeks.
The 2026-12-09 release carries the core as a versioned package, 1.1.0
(core/RELEASES): its certificate reader takes a hash tree only in the
spec's shape (#231, audit 2026-12-05, H1), and it pins the governors of
2026-12-09 (kdnwp for ic-git, b53er for the git canister). It also runs
nowhere tenants are served (#207) and knows the console's domain
(#208). The November loader it replaced pinned the governors handed
over on 2026-11-29, so from then it judged both canisters ungoverned
(warned, never blocked).
The 2026-12-20 release carries the core as package 1.3.0, with the
release that fixed the residuals SECURITY.md marked fix (v0.3.29,
VERIFIED.md): it runs a page only under the policy it pinned, written
ahead of the page as a meta CSP, and refuses a page it has no policy
for; and a registry record read through the RPC endpoint is read only
once the endpoint says it is on the pinned chain.
That loader finds where to write the policy by a reading of comments
the browser's parser does not share: it takes a comment to end only at
`-->`, where the parser also ends one at an opener followed by `>` or
`->`, and at `--!>`. A page that begins with such a comment and then
markup has the policy written into its body, where a browser ignores
it, and runs with none (the audit of 2026-12-21; the page is still the
recorded one, checked, but markup put into it later is not held). The
file in this repo since core 1.5.0 reads comments as the core's walk
does (`pageLead`), and parses the text it is about to write and runs it
only if the `<base>` and the policy are the first two elements of its
`<head>`, as written. It is on chain since the release of 2026-12-23,
which also carries the rest of core 1.5.0: a canister is a site host
only by the module the `ic-git#site-host` record names, and every
policy has `form-action 'self'`.

| Date | Commit | sha256 of loader/index.html | Registry tx |
|---|---|---|---|
| 2026-09-29 | `050da748d33f92fd67094a694b420386973ef9b5` | `693af23578b49305b3cf6e253989a5b2b138065d60119504c4aec6dd502bd60e` | [`0x9292958231358ed4ce809cea8983c945ffdada759b9f1abb2cc2c85134d83647`](https://sepolia.etherscan.io/tx/0x9292958231358ed4ce809cea8983c945ffdada759b9f1abb2cc2c85134d83647) (Sepolia, block 11808833) |
| 2026-09-29 | `056d0bf671b8a85bbb07e3551068ce8b85080ffd` | `5e3647d3672b7ee810c14e7b389d0bbd72bdf637b0f0434f4a6294063dde3cac` | [`0x8c3db364f11560ac786be014a984ab231131d6833001517e721eb8bac45198b9`](https://sepolia.etherscan.io/tx/0x8c3db364f11560ac786be014a984ab231131d6833001517e721eb8bac45198b9) (Sepolia, block 11809493) |
| 2026-11-16 | `64a6c75730a9586598d18a171e7f9146faf19f0f` | `87cc9796953a0db99712b5bea0c5afbff4a684db639fff07c5d50b329a740061` | [`0x887d88c196966b644785ce8d1814e963b4bb3a25ec265cdef59822f416b9ad78`](https://sepolia.etherscan.io/tx/0x887d88c196966b644785ce8d1814e963b4bb3a25ec265cdef59822f416b9ad78) (Sepolia, block 12147943) |
| 2026-12-09 | `9eba15d8a0da6afbfcbac65217240cada276a89c` | `727c770581a4f7c01e6cb8ea594b806ddc1e8eaff4471ecc069b44e5815a51eb` | [`0x7e44a9194717daf09e806671c013646ee80e701023103d89140dd1df22e18da0`](https://sepolia.etherscan.io/tx/0x7e44a9194717daf09e806671c013646ee80e701023103d89140dd1df22e18da0) (Sepolia, block 12304140) |
| 2026-12-20 | `ec23b91ab9f9a672027fbcf1441d88e4bc1cae0b` | `f6c10ca629e82af2dc9e309ce881a81b41b33595db3facb43270131a0d0f4ae1` | [`0x7f054a2c7ee5bb2051254178e75b620f799075284a91c708e8bd94cea4ae6042`](https://sepolia.etherscan.io/tx/0x7f054a2c7ee5bb2051254178e75b620f799075284a91c708e8bd94cea4ae6042) (Sepolia, block 12379984) |
| 2026-12-23 | `4b8fb4c053766e0f4ad53842e589c7db2d76dafe` | `a63f53729d65dca3e9515202a78cae4f19d5beb1aebb1c67a9aa1e1cf8f79d7a` | [`0x28fa955047df234b2c99f6da5d8b61d5ee893a9b5f8a1b02a20ff091a717e000`](https://sepolia.etherscan.io/tx/0x28fa955047df234b2c99f6da5d8b61d5ee893a9b5f8a1b02a20ff091a717e000) (Sepolia, block 12394773) |
| 2027-01-02 | `10d0729895156b9608d024a3690f0a4732d1b0c4` | `4674e7bf0a1a0c09d65ae0f369ddbf227f74530f33c06082a6c3fbe6b901e8cc` | [`0x11660a0cc5f0c6c8ce6125159ecf2cfa7b0f73f79828f7784dc5a03527fd7c5f`](https://sepolia.etherscan.io/tx/0x11660a0cc5f0c6c8ce6125159ecf2cfa7b0f73f79828f7784dc5a03527fd7c5f) (Sepolia, block 12458930) |
