# Canister split: separating the key-holder from the parser

Status: **DONE on mainnet 2026-11-16 (the cut, step 16; v0.3.10): umobs is
the authority, `34koz` the git canister, each under a governor of its own.
Section 6 decided 2026-10-28 (proof-carrying jobs, votes on the authority).
The one build of both sides this document calls the combined canister
(`canisters/combined`) was retired 2026-12-29: no canister ran it after the
cut, a rollback to it would have lost every push since, and its endpoints
were a hand copy of the two canisters'. Its tests of both sides together
run in the git canister's crate (`canisters/git/src/both_sides.rs`), and
the e2e runs the two canisters only.**
This document records why ic-git
should be more than one canister, the one constraint that dictates which piece
moves, the module partition, and the order of operations.

Companion to ARCHITECTURE.md (what exists) and docs/ATTESTATION.md (what the
reviewers attest).

## 1. Why split at all

Today one canister (~6,850 lines, 5.71 MiB wasm) is a git smart-HTTP server, a
static site server, a wasm compiler, a wasm interpreter, an EVM signer, a
Solana signer, and a deploy orchestrator. Two arguments for cutting it, and
they are both security arguments rather than aesthetic ones.

### 1.1 Attestation surface

`docs/ATTESTATION.md` asks K independent reviewers to reproduce the canister's
build and attest its module hash. Today that means attesting all 5.71 MiB as
one indivisible unit, so:

- a change to pack-delta handling invalidates the attestation that covers the
  **signing** code;
- reviewer effort is spent re-verifying git plumbing that changes constantly,
  instead of concentrating on the small part that holds keys;
- the trust root is large, fast-moving, and therefore rarely fully re-reviewed
  -- which is the opposite of what a trust root should be.

The shape you want for a trust root is small, stable, and heavily scrutinized.
Today ic-git has the opposite, and the attestation work makes that concrete
rather than theoretical.

### 1.2 Blast radius

`pack.rs` and `receive.rs` parse **attacker-controlled input** -- anyone with a
push token feeds them arbitrary pack bytes, thin-pack deltas, and tree
structures. That code currently shares a trust domain, and an address space,
with threshold ECDSA and Ed25519 signing.

A logic bug in delta resolution sits next to the thing that signs EVM
transactions from an EOA holding real funds. Canister isolation is the only
boundary the IC gives us, and we are not using it.

### 1.3 Secondary benefits

- **Code-section headroom.** wasmi already took the module from 3.95 to 5.71
  MiB against a 10 MiB cap. Anything further (a bigger compiler, solc via
  wasi2ic) runs into the wall.
- **Upgrade cadence.** The git server changes weekly; the signer should change
  approximately never.

## 2. The constraint that decides which piece moves

**Threshold key derivation is bound to the calling canister's principal.**
`sign_with_ecdsa` takes `message_hash`, `derivation_path`, and `key_id` -- and
notably **no `canister_id`**. The signing key is derived from the *caller*.
`ecdsa_public_key` accepts a `canister_id` for *reading* another canister's
public key, but that does not let you sign with it.

Consequence: a new canister gets a new EOA. Unavoidably. And our EOA
`0x6Ad88e005f96B18e8B1C76A9Da85Fa8efA2C848a` is:

- baked into the deployed ProvenanceRegistry's constructor as `owner`;
- the reason the CREATE2 init code -- and therefore the registry address -- is
  identical on every chain (docs/ATTESTATION.md, "Per-chain CREATE2 registry").

Moving the signer to a fresh canister would orphan the registry on every chain
it has been deployed to, and break the one-address-everywhere property before
it is even used.

**Therefore: invert the obvious move.**

> Keep `umobs-yiaaa-aaaab-agyrq-cai` as the **signer/deploy** canister, and
> move the **git server** out to a new canister.

Same EOA, same registry ownership, same CREATE2 scheme, zero on-chain
migration. The piece that migrates is the one with no cryptographic identity
to preserve -- the git server, whose state is objects and refs that can be
re-pushed or copied.

The cost of this decision rises with every chain a registry is deployed to, so
it should be made before the multi-chain work in docs/ATTESTATION.md.

## 3. The partition

Two canisters, plus a third for builds. Not eight -- splitting further buys
latency and partial-failure states for no trust gain. **Cut where the trust
boundary is, not where the module boundary is.** Redrawn 2026-10-28 after
the decisions in section 6: the canister that stays is the authority, not
only a signer.

### authority (stays at `umobs-yiaaa-aaaab-agyrq-cai`)

`evm.rs`, `sol.rs`, `rpc_common.rs`, `kv.rs`; the deploy queue and both
deploy legs of `deploy.rs` (install, CREATE, records); `apps.rs`;
`tenancy.rs` (owners, members, policy, ballots, accounts, the governed
lock); `icp.rs` and `ledger.rs` (deposits); `names.rs`; the publishing half
of `provenance.rs`; `feed.rs`; `consent.rs` for the calls that land here;
and a new proof verifier (section 4).

Holds: the threshold keys, chain configs, the registry address, control of
every app canister (and sole control of governed ones), the governor
relationship, the accounts, the ballots and policies, the deploy configs
(phase 3, step 6), the deploy queue and provenance logs, the name-service
listing.

Properties: no hostile parsing beyond the bounded proof check; changes
rarely; governed by the existing governor. About half of today's canister
source -- larger than the signer first planned here, and the price of
keeping the vote check where installs happen.

### git (new canister)

`store.rs`, `object.rs`, `pack.rs`, `receive.rs`, `smart_http.rs`,
`site.rs`, `api.rs` (its git half), `tokens.rs`, `signed_push.rs`, the
resolving half of `provenance.rs`, and a new job builder (section 4).

Holds: objects, refs, repos, site config, push tokens and keys, and
mirrors the authority keeps current: each repo's writers, its approved
commits, and its deploy config (phase 3, step 6: the authority owns the
deploy configs, since a job's config names the canister it installs
into).

Properties: large, hostile input, changes often, **holds no keys and
controls nothing** but the site hosts it makes (docs/LARGE_SITES.md,
section 1, since 2026-12). A site host serves a copy of what the git
canister already serves at `/site/<repo>/`, so controlling one gives it
no power it did not have: it chooses what a site serves either way, and
a site's commit is still the one the authority's ballots approve. The
cycles a site host is made with are the owner's, charged by the
authority and attached to its call, and the bytes of each copy are the
owner's to pay, charged by the authority before they are sent
(2026-12-22; until then nobody paid for a copy). What the git canister
spends of its own on a host is what begins a copy, the walk of the
bundle and the asks, at most 96 times a day a repo (docs/TENANCY.md,
"Site hosts"). A second instance of the governor module governs it.
For a repo with no votes required it decides what deploys (the tip); for
any other repo it can only propose, and the authority checks.

### compiler (third)

`compile.rs`, `lang.rs`, `fleet.rs`, `interp.rs`.

Builds `.wat` and `.lang` sources for repos that are not governed; a
governed repo deploys committed `.wasm` only, so nothing the compiler
produces reaches a governed backend. Compilation is a pure function of its
input, which makes it the natural place for K-of-N adversarial
verification (ROADMAP.md, "Fault tolerance for the fan-out"). It holds no
keys, so it is the least urgent cut.

Until that cut the compiler is linked into the authority. From 2026-12 a
release carries only what the deploy path calls (`compile.rs`, `lang.rs`):
`fleet.rs`, `interp.rs` (wasmi) and the build spike's own methods are in a
build with the authority's `bench` cargo feature alone
(canisters/authority/src/bench.rs), which no release is, nor the module
tools/e2e-local.sh installs.

## 4. The interface, and why it is the real prize

Before phase 1, `evm.rs` reached back into git state in exactly two places
(kept here because the shape of the fix is the shape of the interface):

    evm::registry_publish_commit(repo, commit_oid)
        -> deploy::get_evm_config(repo)
        -> deploy::evm_artifact_hex(commit_oid, path)   // reads the object store

    evm::registry_publish_site(repo)
        -> site::resolve_entry(repo, "")                // reads the object store

Phase 1 turned those into one call that takes scalars. Section 6 adds what
that alone did not give: the authority no longer has to believe the bytes.
**The git canister resolves and proves; the authority verifies, decides and
acts.**

    // git -> authority
    submit_job(repo, commit: blob(20), artifacts: vec Artifact)   // staged in chunks
    notify(repo, event)                    // e.g. a push awaiting votes, for the feed
    charge_push(repo, bytes: nat64, read: opt nat64, payer: opt principal,
                refused: opt bool)         // read: what reading the pack cost;
                                           // payer: who the git side's policy
                                           // names; refused: a push refused
                                           // once taken in, which pays what
                                           // the balance holds, up to its fee,
                                           // and counts no rent (all 2026-11)
    publish_git_record(commit, module_sha256)   // the git canister's own module
                                                // record (phase 3, step 12)
    charge_copy(repo, seq, bytes)          // the owner pays for the bytes of a
                                           // step of a copy to the repo's site
                                           // host, before they are sent; within
                                           // the hour's allowance of push fees
                                           // (2026-12-22)
    site_host_returned(repo)               // with cycles a site host held: the
                                           // owner is credited what arrives, up
                                           // to what the authority's record says
                                           // they paid in (2026-12-22)

    Artifact = record { path: text; blob: blob; proof: vec blob }
      // proof: the raw commit object, then each tree object on the path

    // authority -> git (the mirrors, mirror.rs; each with a sequence
    // number, phase 3 step 8)
    set_push_policy(repo, PushPolicy)      // writers, require_signed_push, and
                                           // who pays (2026-11)
    set_cover(payer, Cover)                // what a payer's balance covers, by a
                                           // counter of its own (2026-11;
                                           // docs/TENANCY.md, "who pays")
    set_approved(repo, opt vec text, retry: bool)
                                           // the commits reaching the threshold,
                                           // by ballot key; null: no votes required
    set_deploy_config(repo, ...)           // the source paths a job resolves
                                           // (phase 3, step 6)
    set_site(repo, root)

    // authority -> git (asked from update calls; phase 3, steps 7 and 10)
    check_new_repo(name) -> label; create_repo(name); has_commit(repo, oid)
    standings(repo, keys)                  // where commits with ballots stand
                                           // (2026-11; docs/TENANCY.md, "Votes")
    release_job(repo)                      // deploy_now: the job, in the reply
                                           // (staged in chunks, step 12)
    record_artifact(repo, kind)            // a registry publish: Artifact + proof
    set_site_host(repo, on, cycles)        // with the cycles of its creation;
                                           // what the git side kept of them the
                                           // authority reads from the IC
    site_host_cycles(repos)                // what the hosts on the authority's
                                           // record hold, a page of 25 a call
                                           // (2026-12-22; site_hosts() before,
                                           // every host in one call)

The authority checks a proof by recomputing each object's id (SHA-1 with
collision detection over `"<type> <len>\0" + body`), the first against the
job's commit, reading the commit's `tree` line and in each tree only the
entry for the next path component, and requiring the last entry to be a
regular file whose id is the blob's. No packs, no deltas, no zlib, no
walk beyond one path. Then it checks the commit against its own ballots,
charges the account, and installs, deploys and publishes from the verified
bytes alone.

Authorization: the authority accepts these calls only from the git
canister's principal, and the git canister only the mirrors from the
authority's.

Why the approved set and not the served commit (an earlier draft had
`set_served`): which approved commit a site serves is the newest one on
the branch's first-parent history, and only the git canister has the
history. Sending the authority up to `APPROVAL_WALK` commit ids on every
push would be the price of deciding there. The approved set is what only
the authority knows, it changes only on a ballot or a policy change --
both of which happen at the authority -- and the git canister walks its
own history against it. Commits are named by their ballot key
(`ic_multisig::Subject::of_short_hash("commit", oid).key()`), because the
ballot store is keyed by that hash and the authority cannot list commit
ids from it; the git canister derives the same key for each commit it
walks. The set is recounted from every commit with a ballot whenever it
can change, which is fine at today's ballot counts and the place to look
if a repo collects thousands of voted commits.

Failure modes the queue handles (phase 3 step 8: the git side's outbox):
- authority unreachable or stopped -- the git canister keeps the job in
  its outbox and retries it;
- the call succeeds but the response is lost -- the item is sent again
  with the same sequence number, which the authority takes once (it is
  the last item taken: the outbox sends the next only once this one is
  answered, and until 2026-12 the authority kept the highest number
  seen, which one item numbered u64::MAX wedged); it
  dedupes jobs by (repo, commit) too, as the provenance log already
  dedupes deploys;
- a job whose proof fails -- refused and logged; the repo's status says why.

## 5. Order of operations

**Phase 1 -- establish the seam in-canister (no deployment risk).** DONE.

What was built:

- `provenance.rs` (new) -- the git-side resolver. Walks refs/trees/blobs to
  produce a `Record { key, commit[20], bundle[32] }`, and owns
  `SITE_KEY_SUFFIX` (record-key naming is a repo concern, not a chain one).
  Exposes `publish_commit`, `tip_record`, `served_site_record`.
- `evm.rs` -- the three git-aware publishers (`registry_publish`,
  `registry_publish_commit`, `registry_publish_site`) collapse into one
  `registry_publish_record(record_key, commit, bundle)`, which is exactly the
  planned inter-canister message from section 4.
- `kv.rs` (new) -- the narrow persistence seam; `evm.rs` and `sol.rs` now use
  `kv::get_json` / `kv::set_json` instead of `store::meta_*_json`.
- Callers rewired: `deploy::run_evm` and the two `lib.rs` endpoints. The
  candid surface is unchanged -- `evm_registry_publish` and
  `evm_registry_publish_site` keep their names and signatures, so
  `tools/verify.mjs` and any operator scripts are unaffected.

Verified: `evm.rs` and `sol.rs` now contain **zero** references to
`crate::store`, `crate::deploy`, `crate::site`, or `crate::object`.

**Scope of that claim, stated honestly:** it covers the two signing modules
only, and section 3 also assigns the *chain half of `deploy.rs`* to the
signer. That half is not clean: `deploy::run_evm` calls
`provenance::publish_commit`, which reads the object store. Phase 1 moved that
dependency from `evm.rs` into `deploy.rs` rather than removing it, and the
completion check as originally written could not see it. Section 6 records the
resulting open design question.

59 tests pass (3 new: site-record namespacing, the missing-entrypoint error,
and deploy-record hash semantics); `cargo check --target wasm32-unknown-unknown`
is clean.

**Phase 2 -- proofs and the crate layout, still one canister.** Each step
ships as an ordinary release through the governor, and none changes which
canister does what:

1. **The proof.** DONE: `gitproof.rs`. `prove` is the git side (resolve a
   path in a commit, collecting the raw objects); `check` is the authority
   side, a pure function doing the bounded walk of section 4 with
   `sha1-checked`, and refusing a detected collision. Tests cover a wrong
   blob, another commit, a swapped or altered object, too few or too many
   objects, symlinks, submodules and trees as the last entry, a file walked
   through as a directory, a name listed twice, paths that are not plain,
   headers that do not match their bodies, malformed commits and truncated
   trees, the SHA-mbles collision, and a 20,000-round mutation fuzz in
   which every altered input is refused.
2. **Jobs carry proofs.** DONE. `enqueue` snapshots the repo's deploy
   configs and proves each leg's artifact out of the commit (`resolve`, the
   git side); the payload goes in its own stable map (memory 9), not the
   JSON meta bucket, since a module can be megabytes. `drain_one` takes it
   and `run` deploys from bytes that `Artifact::verified` has checked
   against the job's commit and the snapshot's path, reading neither the
   configs nor the object store; a refused proof is the deploy's failure
   message. `deploy_now` resolves and runs the same kind of job. A config
   edit cannot change a queued job (since phase 3 step 6 the queue
   refuses one whose configs are no longer the repo's). A job queued
   without its payload, which only a rollback could leave, is recorded as
   failed by the drain; `post_upgrade` frees any payload whose job is gone
   (step 11).
3. **Governed repos deploy `.wasm` only.** DONE. One rule,
   `SourceKind::for_repo`: `set_config` (behind `set_wasm_deploy` and an
   applied `WasmDeploy`), a `WasmDeploy` proposal, and `govern_app_canister`
   refuse a `.wat` or `.lang` source on a governed repo -- governing waits
   until the config names a `.wasm` -- and the drain checks it again as a
   job runs, since a job queued before governing carries the config of
   that time, and once more just before `install_code`, since the repo can
   be governed while the job awaits the target's status. On mainnet the
   only governed repo, ic-vote, deploys `app.wasm`, so nothing live
   changes.
4. **The crate split.** DONE. Workspace crates `types` (wire structs, record keys,
   the proof format and its checker), `authority`, `git` and `compiler`,
   still linked into one canister. The two deferred items below land here.
   First half DONE: `crates/types` (`ic-git-types`: `proof`, the checker,
   `Artifact` and `plain`; `keys`, the record keys, with a test holding
   `tools/verify.mjs` and `core/verifier.js` to them) and
   `crates/compiler` (`ic-git-compiler`: `compile`, `lang`, `interp`), both
   pure and linked into the canister crate; and both deferred items. The
   prover (`gitproof::prove`) stays with the object store. Second half,
   first the one-sided modules, DONE: inside the one crate, every module
   belongs to one side, and the authority reaches the git side only
   through `to_git.rs`.
   - `memory.rs` holds the memory manager and the table of memory ids;
     `records.rs` the authority's maps (accounts, repo metadata, ballots,
     deploy-job payloads); `store.rs` the objects, refs, repos and tokens.
     The ids are unchanged, so nothing migrates.
   - `deploy.rs` splits: `jobs.rs` (git) holds the configs and builds a
     job from a commit; `deploy.rs` (authority) queues, runs and records.
     `enqueue` takes the job lazily, so a duplicate is still not built.
   - `provenance.rs` splits: `attest.rs` (git) resolves the site and
     release records; `provenance.rs` (authority) publishes them.
   - `api.rs` splits: `api.rs` (git) serves repos, refs, commits, trees and
     blobs; `api_authority.rs` serves pricing, accounts, a repo's tenancy,
     ballots, proposals and deploys. `/api` asks the authority half first.
   - Shared, owned by neither side: `clock.rs` (`now_ns`), `kv.rs`,
     `httpjson.rs`, and in `ic_git_types` the wire structs (`deploy`), `oid`
     and `labels`.
   - `to_git.rs`, the authority's whole view of the git side: a repo's
     deploy config, the two mirror writers, whether a repo exists, the
     checks and creation of a new repo, whether a commit exists, and who
     holds a label. Each becomes a message in phase 3.
   - `feed::after_push` takes the branch and both tips from the push glue
     in `lib.rs`, which, with `consent.rs`, is the only code that calls
     both sides.
   Then the crates, DONE: the two sides are `crates/authority`
   (`ic-git-authority`) and `crates/git` (`ic-git-git`), with what neither
   owns in `crates/common` (`ic-git-common`: the memory layout, `kv`, the
   clock, the /api JSON helpers). The canister crate is the glue: its
   endpoints, `consent.rs`, the compile fleet, and the tests that run both
   sides together (`both_sides.rs`).
   - The git crate depends on neither the authority nor the canister.
     `mirror::set_push_policy` takes the operator rule from its caller.
   - `to_git.rs` is now an interface, `ic_git_types::git_side::GitSide`
     (with `PushPolicy`, its wire struct). The git crate implements it
     (`for_authority::Git`); the canister installs that into the authority
     first thing in `init` and `post_upgrade`. The authority crate does not
     depend on the git crate, so the compiler refuses any other way across,
     and phase 3 installs an implementation that sends messages.
   - Tests run against the real git side rather than a fake: the
     authority crate's tests take the git crate as a dev-dependency, and a
     `testing` feature (enabled only from dev-dependencies, never in a
     wasm build) lets the canister's tests do the same and reach the test
     hooks (the settable clock and controllers, timer stubs).
5. **The mirrors.** DONE. Site serving and push authorization read the
   approved commits and the writers through the interfaces they will have
   across the boundary, so phase 3 swaps a function call for a message.
   `mirror.rs` is the git side's copy: a repo's push policy (owner and
   writers, the signed-push flag) and its approved set, in META under
   `mirror:`. `tenancy` writes them when a repo's metadata changes in a way
   they reflect (`save_meta`) and after each commit ballot; `post_upgrade`
   fills them for every repo. `site` (gated, `advance`, `served_commit`),
   the push path, token minting and revoking read only the mirrors; the
   token sweep after a membership change moved into the push-policy
   mirror, so losing write access revokes a principal's tokens as the
   change is saved. Operators are not mirrored: each canister keeps its
   own. What the git side still read of the authority directly after this
   step -- the clock, `charge_push` and the authority's half of `/api` --
   step 4's second half moved to `clock.rs`, the push glue and
   `api_authority.rs`.

**The deploy leg's hex seam -- DONE, ahead of the crate boundary.** Phase 1 had
established the *publish* half of section 4 but not the *deploy* half:
`evm::deploy_bytecode` took `bytecode_hex: String` and decoded internally while
`provenance.rs` called the then-`pub` `evm::decode_bytecode_hex`, so hex
decoding sat on both sides of the future boundary. Now:

- `decode_bytecode_hex` lives in `ic_git_types::deploy`; the resolver
  (`jobs::evm_artifact_bytecode`, which returns decoded bytes, and
  `jobs::evm_artifact_hash`, the one derivation of the bundle hash) uses it.
  Since phase 3 step 10 the authority derives it instead, from a proven
  blob (`bytecode_of` in `provenance::checked`), and those two are gone.
- `evm::deploy_bytecode` takes `Vec<u8>`. The signer's deploy input is bytes
  and scalars, exactly as section 4 specifies.
- `lib.rs`'s operator-facing `evm_deploy` decodes on the way in; its candid
  signature `(text, nat64)` is unchanged.
- `evm::deploy_target` / `require_deploy_target` mirror the existing
  `publish_target` pair, so the EVM config setter (now `configs::set_evm`)
  and `deploy::attempt_evm`
  check config-and-gas from one definition -- and `attempt_evm` checks it
  *before* walking the tree, instead of resolving and decoding an artifact for
  a canister that turns out to have no EVM config.

Two items were deferred to phase 2, because each needed a crate boundary to be
worth doing. Both DONE in step 4:

- **META ownership.** `kv.rs` used to forward to `store::meta_*_json` while
  `deploy`/`site`/`fleet` called `store::` directly -- one bucket, two names.
  `kv.rs` now owns the `META` map (same memory id, so nothing migrates), its
  JSON codec, the auth snapshot and the raw bytes the schema marker uses;
  the memory layout lives in `memory.rs`. Every
  caller goes through `kv`.
- **Record-key construction.** `SITE_KEY_SUFFIX` was defined in
  `provenance.rs` and hardcoded in `tools/verify.mjs`. The suffixes,
  `CANISTER_KEY` and `site_record_key` / `app_record_key` /
  `artifact_record_key` now live in `ic_git_types::keys`, which
  `provenance.rs` uses; the JavaScript verifiers cannot import them, so a
  test in that crate reads `tools/verify.mjs` and `core/verifier.js` and
  fails if their copies differ.

The efficiency item that rode along with the hex seam is also done: `run_evm`
used to call `provenance::publish_commit`, which re-read, re-inflated,
re-decoded and re-hashed the artifact `evm::deploy_bytecode` had just hashed as
`bytecode_sha256`. `attempt_evm` now returns that hash alongside the outcome
and `publish_commit` takes it as a parameter. Negligible in cycles either way
against a threshold signature plus RPC outcalls -- the point is that a value
which *must* match is no longer derived twice from mutable state.

**Phase 3 -- cut the boundary.** Planned 2026-11-09; the state moves by
bulk copy (decided then; step 13). After phase 2 the two sides are crates
in one canister, and the canister crate's glue is the only code that calls
both: 17 of its 105 endpoints, plus `init`, `post_upgrade` and
`consent.rs`. Phase 3 turns that glue into messages, builds two
canisters, and moves the git side's state off umobs. The steps continue
phase 2's numbering. As in phase 2, steps 6 to 11 and 13 each ship as an
ordinary release of the one canister through the governor, and none
changes which canister does what. Step 12 builds the two canisters and
step 14 the clients; neither reaches mainnet before steps 15 and 16, the
cut.

What a message changes, against today's function calls:

- **It can fail, or succeed with its answer lost.** Every message is a
  full-state write or carries a key the receiver dedupes by, so a retry
  is always safe.
- **The caller's state can change while it waits.** Every check made
  before an await is made again after it, as `create_push_token` already
  does around `raw_rand`.
- **Guaranteed-response calls from one canister to another arrive in
  order, but a failed one can be retried after a later one.** Each mirror write carries a
  sequence number per repo, and the git canister ignores one older than
  what it holds.
- **A query cannot call another canister.** What the authority answers in
  a query (the authority's half of `/api`, `/feed`) must come from its own
  state, never from the git side.
- **The 2 MiB message limit.** Jobs and proofs are staged in chunks
  (section 6.4, item 3).
- **Each canister pays for its own cycles.** The git canister holds the
  objects, and the rent for them is collected on the authority.

The steps in one canister:

6. **The authority owns the deploy configs.** DONE. Before this step the
   git side held them, and a job carried a snapshot of the one it was
   built from. Across
   the cut that snapshot is the git canister's word: a job could name any
   canister the authority controls as its target, another tenant's app
   canister included, and the queue installs into `cfg.target`. Fix: the
   wasm and EVM deploy configs and the install mode are kept at the
   authority, which every setter already goes through (`set_wasm_deploy`,
   `set_deploy_mode`, `set_evm_deploy`, a `WasmDeploy` or `DeployMode`
   policy change). The git side gets a mirror, since it needs the source
   path to build a job. At drain time the queue installs by its own
   config: it refuses a job whose config differs from its own and takes
   nothing but the proven artifacts from the job. `to_git::deploy_config`
   goes away. A test shows that a job naming another repo's app canister
   is refused.
   What shipped:
   - `crates/authority/src/configs.rs` owns the configs, under the META
     keys they always had, so nothing migrates. Every setter writes the
     git side's mirror (`mirror::set_deploy_configs`, through
     `GitSide::set_deploy_configs`, with `DeployConfigs` in
     `ic_git_types::git_side`).
   - The git side's `jobs` reads only the mirror. `post_upgrade` fills
     the mirror by key (`configs::sync_all_mirrors`) before
     `resume_pending`, since a legacy repo can have a config and no
     tenancy metadata.
   - `deploy::run` starts with `configs::check_job`. A job whose configs
     differ is refused, and its status names both sides of the
     difference and points at `deploy_now`. Such a job is either queued
     before a config change or forged.
7. **The authority keeps what it already decides.** DONE. Repos are created
   only through the authority, which charges for them. So it records the
   label `check_new_repo` returns in the repo's metadata, and a release
   fills in metadata, label included, for every legacy ownerless repo.
   With that, `repo_exists` and `label_holder` are answered from the
   authority's own state, and the authority's queries never need the git
   side. What it still asks of the git side, besides the mirrors:
   `check_new_repo`, `create_repo`, `has_commit` (a ballot on a commit it
   does not hold is refused) and the records of step 10. Each of these is
   asked from an update call, so it can await.
   What shipped:
   - `RepoMeta` gains `label`. `tenancy::create_repo` records the label
     `check_new_repo` returns. Since audit item 7 (2026-11) it makes the
     label from the name, refuses a reply that gives another, and refuses
     a label a repo or a reservation of its own holds
     (`tenancy::label_holder`).
   - `tenancy::adopt_repos`, run by `post_upgrade` over the git side's
     repos and the labels they hold (`store::held_label`), gives a repo
     created before tenancy an ownerless record and a repo created
     before this release its label. It is idempotent.
   - `tenancy::repo_exists` is "has metadata". `configs`, `feed` and
     `api_authority` use it, and the legacy fallback that asked the git
     side is gone: a repo with no record does not exist for the
     authority.
   - `names` announces under `RepoMeta::label`. `repo_exists` and
     `label_holder` leave `GitSide`.
8. **Both directions become async traits.** DONE.
   - `GitSide`'s methods return futures.
   - A new `AuthoritySide` in `ic-git-types` carries the git side's calls:
     `charge_push`, `stage_job` and `submit_job`, `notify` (feed events)
     and `publish_git_record` (step 12).
   - The in-canister implementations stay plain function calls behind
     those futures, so behavior is unchanged; the messages start with
     step 12's two builds.
   - Every flow that awaits gets its failure rule here, and each rule is
     tested against an implementation that fails, or loses its answer, on
     the chosen call.
   - The flows:
     - **Creating a repo** reserves the name at the authority, debits,
       then awaits `create_repo`. A definite refusal refunds and releases
       the name. A lost answer is settled by asking again: the name is
       reserved, so nothing else can have taken it.
     - **The push path** checks the certificate, then awaits
       `charge_push`, then checks `may_write` again before it ingests.
       The charge is kept on a refused pack, as it is today. (Since
       2026-11 the pack is read before the charge, which is for what
       it stores; an unreadable pack is charged for its bytes.)
     - **A ballot** awaits `has_commit` before it counts: whether the
       commit is the repo's (since 2026-11; before, whether the store
       held the object).
     - **Mirror writes** are full state, sequence-numbered, and kept in a
       per-repo dirty set until the git side acknowledges them, retried
       by a timer.
     - **The git side's outbox.** `submit_job` and `notify` go into an
       outbox in stable memory, drained by a timer and retried until the
       authority acknowledges them. The authority already dedupes jobs by
       (repo, commit) (section 4). It dedupes feed events by a sequence
       number.
   What shipped:
   - `ic_git_types::side`: `Failure` (`NotDelivered`, the call never ran;
     `Lost`, it may have), `Reply<T>`, and the boxed `Fut` the trait
     objects answer with. Every `GitSide` method answers a `Reply`, and
     so does the new `AuthoritySide` (`ic_git_types::authority_side`:
     `charge_push`, `submit_job`, `notify`; `publish_git_record` comes
     with step 12). The in-canister implementations,
     `for_authority::Git` and `for_git::Authority`, answer ready futures
     and never fail, so behavior is unchanged until step 12 installs the
     ones that send messages. Each crate reaches the other only through
     `to_git` and `to_authority`, which tests can stand a failing side
     in for.
   - Creating a repo (`tenancy::create_repo`): `check_new_repo` is
     awaited, then the name is reserved and the fee taken, then
     `create_repo` is awaited. A refusal refunds and releases the name;
     a lost answer is asked again, up to `CREATE_ASKS` times, which the
     git side's idempotent `create_repo` makes safe; past that the owner
     keeps the reservation and the fee, nobody else can take the name,
     and the owner's next call finishes it without paying again. The
     owner may call again while a call waits: the reservation is read
     again after each answer, and the first answer settles it; a later
     one takes that settlement. An upgrade meanwhile does not adopt the
     reserved name as ownerless.
   - The push path (`http_request_update`): the certificate is checked,
     `charge_push` is awaited, the token and the signed-push rule are
     checked again, then the pack is read. A charge the authority does
     not answer refuses the push, and the charge is kept on a refused
     pack. (Since 2026-11 the payer's cover is checked first, and the
     fee held against it while `charge_push` is awaited: a push the
     cover does not pay for is refused unread, at the ingress filter
     before that, and one refused after it is charged for its
     request's bytes and its read, up to what the balance holds; a
     push the freeze refuses, or on a token that was never the repo's
     or ended more than 10 minutes ago, is charged nothing (the filter
     takes neither in), and so is a canister's call refused because its
     token no longer authorizes, or at its hold (it came through no
     filter). The read, and each command's checks against the pack and
     the store (connectivity, fast-forward), run before the charge,
     metered, and stop where the cover, or the message, runs out
     (docs/TENANCY.md, "Reading a pack is paid for too"); after the
     charge the objects are stored and the commands that passed applied,
     each ref matched against its old value again. The one-canister build, whose
     `charge_push` is no call, calls itself after the charge, so what
     follows runs in a message of its own there too; a call it could
     not make refuses the push, charged. A git canister from before
     covers answers no `set_cover`, so the git canister is upgraded
     first, and the authority right after it: until then the old
     authority writes no payers, so the new git canister checks no
     cover and reads any pack as far as the message allows, and it
     charges a refused push as one that stores its bytes, which rent
     then counts. An authority upgraded first
     retries the covers every 30 seconds, every other mirror goes on,
     and the push policies it writes meanwhile lose their payer at the
     old git canister: the first cover the git side answers marks every
     push policy again, once.)
   - A ballot (`tenancy::cast_ballot`) awaits `has_commit`, reads the
     policy again, then counts; one the git side does not answer for is
     not cast.
   - Mirror writes (`crates/authority/src/mirrors.rs`): whatever changes
     what a mirror reflects marks it, in stable memory; the flow that
     changed it awaits `flush`, which sends each marked mirror's whole
     state under a fresh sequence number, one counter per repo, and
     clears the mark on the answer. The git side (`mirror.rs`) ignores a
     write older than the newest it holds for that mirror, so a retry
     that lands late cannot roll it back. An unanswered write is retried
     on one timer, armed once per outage. At this step `post_upgrade`
     marked every mirror and `mirrors::resume` wrote them before the
     upgrade's first message (in one canister the writes complete at
     once), so no push found a mirror empty; a legacy job was rebuilt
     there from the authority's own configs (`jobs::resolve_with`).
     Since 2026-11 `mirrors::resume` writes nothing: it arms the retry
     timer at once, as `outbox::resume` does, and the marked mirrors are
     written when the canister is idle. With the git canister apart, a
     write is a call, which the IC refuses in post_upgrade, so a mark
     still pending trapped the upgrade; in one canister a mark is
     cleared in the message that made it, so none waits for an upgrade.
   - The outbox (`crates/git/src/outbox.rs`, stable map `MEM_OUTBOX`):
     `submit_job` and `notify` items, numbered, delivered oldest first
     and one at a time, retried on one timer, and `for_git` takes each
     number once. The push path builds the job and the push event
     there, and awaits the delivery, so in one canister nothing waits.
     Waiting jobs are indexed by (repo, commit): a commit's job is built
     once while it waits, and a deploy-config write on the git side
     rebuilds the repo's waiting jobs under the new configs, so what the
     authority gets is what the configs said when it got it. The drain
     flag is held by a guard, so a trap while the authority answers
     (step 12) does not leave the outbox stalled.
   - Each rule is tested against a side that refuses, does not run, or
     runs and loses the answer of a chosen call: `to_git::flaky` for the
     authority's flows, `both_sides::push` for the push path, and the
     outbox's own tests.
   - Not here: staging a job in chunks (`stage_job`) belongs to the
     message implementation of step 12; `set_approved`'s `retry` flag
     to step 9.
9. **Following approvals moves to the git side.** DONE 2026-11-11.
   `follow_approvals` was glue: it walked the history (git) and queued a
   deploy (authority). Now the git side runs it when the approved-set
   mirror changes, and the authority checks what it is handed.
   What shipped:
   - `jobs::follow_approvals` (git side) is the walk and the submission:
     `site::advance`, then the served commit's job through the outbox
     (`jobs::submit`, which the push path uses too) when the served
     commit moved, or on `retry` when it did not. A repo with nothing
     configured to deploy submits nothing. `for_authority::Git` runs it
     after every `set_approved` write it takes; a stale write changes
     nothing, so it moves nothing.
   - `set_approved` carries a ballot's `Retry`. A ballot marks the
     approved set with it (`mirrors::mark_ballot`), and the ask stays
     with the mark, through retries of the write, until the git side has
     taken a write that carried it; a membership, owner or threshold
     change writes without it. The ask says what the authority's app
     runs as far as its deploys say (`deploy::running`: the commit every
     configured leg last deployed successfully, the wasm leg's into the
     target configured now, else nothing it can vouch for), and the git
     side, which alone knows the served commit, retries unless that is
     it. So a ballot on a repo whose app runs what the site serves builds
     no job, while one whose app runs a commit the site has left (an
     approval withdrawn while its install ran) brings the app back. The
     comparison cannot live on the authority: it does not know what is
     served, and gating the ask on its own last deploy alone would
     withhold that retry.
   - Since 2026-12 `set_approved` also carries `Deploys`: what the authority's intake takes of the repo's jobs now (`deploy::takes`: the most bytes, none when the day's jobs are used up or the payer does not cover a deploy) and the commits it would drop a job for (`deploy::moot`). `follow_approvals` builds no job outside that, on a retry or a move, and the authority leaves the retry ask off a write that takes none. The intake asks `takes` again on arrival and charges the bytes carried (what the repo's pushes paid for first, `deploy::carry_paid`, then `tenancy::charge_carried`). `deploys` is an `opt` field at the end of the message: a git side from before it ignores it, and one from after it follows an authority that sends none as before.
   - The authority's intake, `deploy::accept` (for `submit_job`), queues
     a job unless the app already runs the commit (`is_live`, by its own
     configs: the latest successful install of that commit, into the
     target configured now) or a deploy of it is queued or running
     (`in_flight`). The check that `follow_approvals` made before the
     walk is made after the message instead, for every job: a push of a
     commit the app already runs is dropped there too, where before it
     ran the wasm leg again. An unapproved commit's job is still queued
     and refused by the drain, as before, so the status says it waits
     for votes. A deploy an upgrade interrupted (its job gone from the
     queue, its status still "deploying") is recorded as failed in
     `resume_pending`, or the commit would count as in flight forever
     and no retry of it would be taken.
   - The canister's endpoints no longer follow anything: whatever
     changes the approved set reaches the git side as the mirror's
     write, and that is the whole trigger. One less thing the canister
     glue does, and one less call the authority makes across.
   - Tests: the write followed on the git side (every way the served
     commit can move, the retry, a stale write, nothing configured); the
     intake's rule; the retry ask kept through an undelivered write; and
     both sides together, a ballot queuing the served commit's deploy
     once, again after it failed, and not once it runs.
10. **Attestations carry proofs.** DONE 2026-11-11.
    - `evm_registry_publish` and `evm_registry_publish_site` took the
      record from the git side (`attest::tip_record`,
      `attest::site_record`). Across the cut, the authority would be
      signing what the git canister says.
    - So the git side returns the artifact with its proof, the same
      `Artifact` a job carries. The authority checks the proof, hashes the
      blob itself, and, for a votes-gated repo, requires the commit to be
      approved.
    - In section 4's listing these are `record_artifact`, and
      `release_job` for `deploy_now`, which asks the git side for its job
      and runs it once it arrives. Either way, the authority acts on bytes it has checked.
    What shipped:
    - `GitSide` gains `record_artifact(repo, RecordKind)` and
      `release_job(repo)`, answering `Attested { commit, path, artifact }`
      and `Release { commit, job }` (`ic_git_types::git_side`). Both are
      read-only, so a lost answer is settled by asking again; the
      endpoints say so, and nothing is charged before the answer is
      checked.
    - The git side (`attest::record_artifact`) picks the commit -- the
      release commit, which with votes required is the approved commit
      the site serves -- proves the blob, and keeps the refusals that
      save a wasted transaction: an entrypoint over the serving limit, or
      one naming a subresource the record cannot cover. It hashes
      nothing. `jobs::release` builds `deploy_now`'s job as the push path
      builds one.
    - The authority (`provenance::checked`) reads nothing of the git
      side's state: it checks the proof against the commit and the path
      -- for a release, the source path of its own EVM config, whatever
      path the git side names -- requires the commit to be approved when
      the repo requires votes, and hashes the checked bytes itself (the
      decoded bytecode for a release, the raw bytes for a site). A forged
      answer can make a publish fail; it cannot get a record signed for
      bytes no approved commit holds. `deploy_now` runs the job through
      `run`, which already checks configs, approval and proofs.
    - The endpoints check the caller's admin right (and the publish
      target) again after the wait, before charging.
    - The reply carries the job or the artifact whole. A module can be
      megabytes, past the message limit, so step 12's message
      implementation stages `release_job`'s reply in chunks, as it does
      `submit_job`.
    - What remains the git canister's word, by design: which commit is
      the release (bounded by the approval check when votes are
      required, and since 2026-12 by the order of the approvals;
      decision 6.5.4 when they are not), and which file of
      that commit is the site's entrypoint, since the site config lives
      on the git side (step 12c moves the decision -- who may set it --
      to the authority, and the config stays where the serving is).
    - Tests: the git side's artifacts and their proofs; forged answers
      (another blob, another file's proof, another commit, a malformed
      id, a short proof) refused; an unapproved commit not attested; an
      unanswered or lost ask failing the record and `deploy_now`; a
      forged `deploy_now` job refused by the run.
11. **Retire the one-time paths.** Some paths exist only for an older
    release's state; once mainnet has run them, they go:
    - `resume_pending`'s `resolve` fallback
    - `tokens::migrate`
    - `site::record_gated_repos`
    - `store::index_repo_labels`
    `post_upgrade` then needs only its own side's state, which is what
    lets it be split in two.
    - Mainnet ran all four by v0.3.8. A job queued without its payload
      (only a rollback could leave one) is recorded as failed by the
      drain; a bare-name token is dead (unreadable, purgeable by an
      operator).
    - The one-time fills of steps 6 and 7 go too, which v0.3.8 also ran:
      `tenancy::adopt_repos` (with `store::held_label`, which only it
      read) and both `sync_all_mirrors`. `post_upgrade` now reads neither
      side's repos: it re-arms timers and resumes what the sides had not
      yet told each other.
    - The e2e upgrades only from v0.3.8 or later, the first release to
      have run all of them.

The two canisters:

12. **Two builds.**
    - **In four legs**, each its own release:
      - 12a. The one-canister build moves out of the way: `canisters/git`
        becomes `canisters/combined` (`combined_canister`,
        `combined_canister.wasm`, `combined.did`). It stays on umobs until
        the cut, carries step 13's freeze and export, and is what a
        rollback reinstalls. dfx's canister name `git` still means umobs
        until the cut (12c names the two canisters `authority` and
        `git_canister`).
      - 12b. The message layer, in the crates: both interfaces over
        inter-canister calls, `submit_job` and `release_job` staged in
        chunks, each side's caller check, unit-tested. The combined build
        keeps the in-canister sides. DONE 2026-11-13. What shipped:
        - `ic_git_types::wire`: one struct per call across the boundary,
          each naming the update method it goes to and the reply it gets
          (`Message`), and the `Transport` that carries the encoded
          bytes. A reply that does not decode is a lost answer. Both
          sides' endpoints (step 12c) take these same structs.
        - `ic_git_common::call::Canister`: the one transport, a
          bounded-wait call to whatever principal a function names at
          the time. A call the system gave up waiting on (`SysUnknown`)
          is `Lost`; anything else -- the id not set, the other canister
          stopped or trapped -- is `NotDelivered`.
        - `ic_git_common::peer::Peer`: where each side keeps the other
          canister's principal and the one rule for who may call the
          endpoints that take its messages (`check_caller`): nothing
          before it is named, only it after.
        - `ic_git_authority::peer`: the git canister (`GIT`, which an
          operator names), and `Git<T>`, the `GitSide` over messages,
          installed as `GIT_CANISTER`. `release_job` and
          `record_artifact` fetch the head and then each chunk the head
          names (`wire::Staged`, `reply_chunk`), and decode the body: a
          job is a module and its proof, and an artifact's proof carries
          whole tree objects, so either can pass the message limit.
        - `ic_git_git::peer`: the authority (`AUTHORITY`, an init
          argument), and `Authority<T>`, the `AuthoritySide` over
          messages, installed as `AUTHORITY_CANISTER`. `submit_job`
          stages every piece of the encoded job but the last
          (`stage_job`, at most `MAX_CHUNK` each, each naming the commit
          and the body's length) and sends the last with the submit that
          names them.
        - A job the authority will never run is refused for good, not
          retried: `AuthoritySide::submit_job` answers the callee's
          `Result`, its `Err` is a job the authority has recorded as the
          commit's failed deploy (`deploy::refuse_submitted`), and the
          outbox drops the item instead of holding every item behind it.
          That is a body over `wire::MAX_JOB_BYTES` (refused at its first
          chunk, before the rest is sent), chunks that outrun the length
          named, or a whole body that does not decode. A submit the
          authority cannot assemble (an upgrade dropped the chunks) is
          not delivered, and the outbox stages them again later.
        - The receivers: the authority's `for_git::stage_job` and
          `submit_staged` (one item's chunks at a time, in heap, capped
          at `MAX_JOB_BYTES`, moved into the body rather than copied);
          the git side's `for_authority::staged_release`,
          `staged_record` and `reply_chunk` (the newest `STAGED_REPLIES`
          replies' bodies, in heap, each kept once and cut as asked for;
          one that is gone is a refusal that says to ask again).
        - Tests: each message through the real receivers of the other
          crate as the endpoints will call them, with a chosen call
          refused, not delivered or lost; the chunking from both ends;
          the caller checks. What is not here: the endpoints and the
          `.did` files, `set_site` across the boundary, the id setter's
          `canister_info` check, `publish_git_record`, all of 12c and 12d.
      - 12c. The two canister crates below, with the endpoints and HTTP
        routes split between them, the git canister's id setter, and a
        local two-canister e2e. DONE 2026-11-13. What shipped:
        - `canisters/authority` (`authority_canister`) and `canisters/git`
          (`git_canister`): each endpoint is the combined canister's, body
          for body, on the side the listing below puts it; the combined
          build keeps them all and stays what umobs runs. The authority
          installs `peer::GIT_CANISTER` as its git side, the git canister
          `peer::AUTHORITY_CANISTER` as its authority, each in `init` and
          `post_upgrade` before anything can ask. `post_upgrade` resumes
          only its own side: the mirrors on the authority, the outbox on
          the git canister.
        - The git canister takes the authority's principal as its init
          argument (`InitArg { authority }`; anonymous or itself is
          refused) and says it back (`get_authority`). The authority's
          `set_git_canister` (operators) names the git canister once:
          `peer::name_git` reads `canister_info` of the canister and of
          its one controller and refuses one that runs no code, has any
          number of controllers but one, controls itself, or whose
          controller runs no code or has controllers of its own
          (`peer::governor_of`, `peer::ungoverned`); then asks the
          canister its `get_authority`, which must name this one, so
          the authority itself, an app canister or someone else's git
          canister cannot be named; the same id again is fine, another
          is refused for good (unit-tested against each refusal).
          `get_git_canister` says what is named. Until it is, every call
          across is not delivered, so no repo can be created.
        - The messages' endpoints take the `wire` structs and are guarded
          by the other side's principal: on the authority `charge_push`,
          `stage_job`, `submit_job` and `notify` (`peer::GIT.check_caller`);
          on the git canister the three mirror writes, `set_site`,
          `set_site_domains` (docs/TENANCY.md, "Custom domains"),
          `check_new_repo`, `create_repo`, `has_commit`, `standings`,
          `record_artifact`, `release_job` and `reply_chunk`
          (`peer::AUTHORITY.check_caller`). A stranger gets "only the
          authority may call this", or "only the git canister". One read
          is not a wire message: the domains a site holds, which the
          authority asks before it looks up the proof of the ones a list
          adds, come from the git canister's public `get_site` query
          (2026-12, docs/TENANCY.md, "Custom domains").
        - `set_site` crosses: `GitSide::set_site(repo, root)` is the
          whole config, so a lost answer is settled by asking again. The
          authority's endpoint checks `can_admin` and sends it; the git
          side keeps the config and serves by it, as before. It is a
          direct call, not a mirror: there is no state on the authority
          for a timer to resend, and the caller is told to try again.
          `set_site_domains` crosses the same way, with the names the
          authority proved in the call (`proven`, 2026-12; docs/
          TENANCY.md, "Custom domains"): the git side moves a domain
          another site holds to this one only when it is among them, and
          names no domain the site does not hold unless it is. A git
          side from before the field ignores it and refuses every held
          name, as before; one from after it reads an authority's
          message from before as no name proven, and refuses every name
          a list adds. So the authority is upgraded first.
        - HTTP: the git canister serves git, `/site/` and the git half of
          `/api`; the authority its half of `/api` and `/feed`. Each
          answers 404 for the other's routes; clients learn both hosts in
          step 14. The consent messages split the same way
          (`ic_git_common::consent` holds the ICRC-21 types and the
          answer; each side's `consent.rs` describes its own methods; the
          combined build asks both). `fleet.rs` moves to the authority
          crate with the compile endpoints.
        - dfx names: `authority` and `git_canister` are the two builds.
          `git` stays the combined build, since the reproducible-build
          recipe, README and `canister_ids.json` name it and umobs runs
          it until the cut; step 16 renames.
        - `E2E_SPLIT=1 tools/e2e-local.sh` runs the user flows across
          the two canisters: the git canister is governed before the
          authority names it (an ungoverned one is refused, and no repo
          can be created until then), each side refuses the other's
          messages from anyone else, every flow of the combined pass
          crosses (repos, tokens, signed pushes, the gated site, deploys
          and ballots, the governed backend), a module past the message
          limit crosses in chunks and is installed, `deploy_now` gets its
          job back staged, and each canister is upgraded in place, the
          git canister by its governor. The upgrade from the last release
          and the governor's own section run on the combined pass only.
          Both passes are green.
      - 12d. `publish_git_record`, the cycles top-up, and the
        reproducible build of both modules. DONE 2026-11-13. What
        shipped:
        - **The git canister's record**, `ic-git#git`
          (`ic_git_types::keys::GIT_CANISTER_KEY`, beside
          `CANISTER_KEY`). The git canister's `registry_publish_canister`
          takes what its controller states (the commit, the module's
          sha256), as umobs' does, and asks the authority
          (`AuthoritySide::publish_git_record`, the message
          `wire::PublishGitRecord`, waited for: the answer is the
          governor's log line). The authority's receiver
          (`for_git::publish_git_record`, from the git canister's
          principal alone) parses the stated values, reads the module
          hash the IC holds for the git canister through `canister_info`,
          refuses a record that names another module or a canister
          running none (`provenance::running`), then publishes as it
          publishes its own record, paid by itself. A controller's word
          about the commit is taken, as for `ic-git#canister`: a wrong
          one disagrees with the build anyone reproduces from it. The
          feed files it under ic-git's own, with `ic-git#canister`. In
          one canister the call is refused: its record is
          `ic-git#canister`.
        - **The cycles** (`ic_git_authority::funding`). What tenants pay
          for git-side work -- the push fee and the rent -- goes into a
          pool, kept in stable memory beside the accounts, which fills in
          the combined build already and so funds the git canister from
          the cut. Revenue only: a deposit is a liability until a charge
          spends it, so nothing a tenant could still spend crosses. The
          rent timer, after each tick (and `charge_rent_now`), asks the
          git canister what it holds (its public `cycle_balance` query,
          which the authority asks with no argument, outside `GitSide`:
          in one canister there is nothing to ask) and, under the floor
          (`Pricing::git_canister_floor`, default 1 T, in `/api/pricing`
          and `get_pricing`; optional on the way in, so a table stored or
          sent before the field still reads, and always given on the way
          out), sends the floor's worth by `deposit_cycles`, as far as
          the pool goes and never what would leave the authority's liquid
          balance (above its freezing threshold) under the floor itself.
          One tick runs at a time, and nothing is asked when nothing
          could be sent; the pool is debited before the deposit and
          credited back if it fails, and a tick that could not send is
          on record. `get_git_funding` reports the pool, the floor, what
          was sent, the last top-up and the last failure;
          `top_up_git_canister` (operators) sends the authority's own
          cycles, as an operator's repos pay nothing and cost the git
          canister all the same.
        - **The reproducible build.** `Dockerfile.build` builds
          `authority_canister.wasm` and `git_canister.wasm` (and their
          `.gz`) in the same run as the combined module, each copied out
          and hashed before the next build, with `dfx build --check`:
          neither has a canister id (the git canister does not exist
          yet; the authority's is umobs'), and the id reaches no byte of
          the module -- a `--check` build of the combined canister
          hashes the same as its `--network ic` build.
          `tools/reproducible-build.sh --docker` exports both to
          `target/reproducible/` and prints their hashes; the workflow
          checks and keeps them with the rest. `verified.json` keeps
          naming the combined module for umobs until the cut (step 16),
          when its entries name `authority_canister` and a section for
          the git canister is added (step 15).
        - The two-canister e2e covers the guards on both ends, the
          governed upgrade's record ask (the authority checks the module
          and has no registry to publish to: the module is checked
          before the registry on purpose, so a mismatch is reported even
          where there is no registry, at the price of one management
          call per upgrade; on the git canister a lost answer is told
          apart from a call that never ran, since the authority may have
          published), the pool, the tick under a
          raised floor, and the operator's top-up.
    - **`canisters/authority` (`authority_canister.wasm`, for umobs).**
      The lifecycle, the authority's endpoints and their consent
      messages. A `GitSide` that sends messages to the git canister,
      whose id is set once by an operator: the setter checks, through the
      management canister's `canister_info`, that the canister has one
      controller and that the controller runs code and itself has no
      controllers (a governor), and through the canister's own
      `get_authority` that it answers to this one.
    - **`canisters/git` (`git_canister.wasm`, for the new canister).**
      HTTP, both git services, `/site/`, the git half of `/api`, push
      tokens, the object admin calls and their consent messages. An
      `AuthoritySide` that sends messages to the authority, whose id is
      an init argument.
    - **Who may call.** Each canister accepts the other's calls only from
      the other's principal. Each keeps its own operators (phase 2, step 5: operators are not
      mirrored): controllers and its own allowlist.
    - **The record of the git canister's own module.** The second
      governor calls `registry_publish_canister` on its target after an
      upgrade, as the first governor does on umobs. The git canister holds
      no keys, so it forwards the call (`publish_git_record`). The
      authority reads the git canister's module hash itself, with
      `canister_info`, publishes only if it matches, and writes it under a
      new key in `ic_git_types::keys`, beside `CANISTER_KEY`. Since
      2026-12 a publish that fails is kept and tried again, the module
      read again before each try, as umobs' own record is
      (`own_records`).
    - **Cycles.** The authority tops up the git canister from the rent it
      collects, on a timer, above a floor it reports in `/api/pricing`.
    - **Where the endpoints land.** They land where their state is, and a
      decision lands where it is made:
      - **The git canister:** `http_request`,
        `http_request_streaming_callback`, `http_request_update`,
        `put_object`, `get_object`, `set_ref`, `list_refs`, `list_repos`,
        every push-token call and `get_site` (`put_object` and `set_ref`
        removed 2026-12: only a push moves a ref).
      - **The authority:** everything else, including every setter that
        checks `can_admin` (`set_site` too: the authority decides and
        sends the site config across), membership and ballots, accounts,
        app canisters, the signers, names, the feed, the queue and its
        statuses, and the compile endpoints until the compiler canister
        (from 2026-12 in a build with the `bench` feature only).
      - **Clients:** nothing on umobs forwards to the git canister.
        Clients change (step 14).
    - **The reproducible build.** It produces both modules. The recipe in
      REPRODUCIBLE_BUILD.md and `verified.json` name the new artifact
      paths.
13. **The copy and the freeze, in the last one-canister release.**
    - **Freeze.** An operator switch puts the git side in read-only mode:
      pushes, token minting, `create_repo`, `set_site` and the object
      admin calls are refused with a message that names the cut.
      Membership changes and ballots stay open: they reach the git side
      only through the mirrors, which the authority rewrites at the cut.
    - **Export.** Paged update calls export every git-side record:
      objects, repos and refs, push tokens (their hashes, minters, expiries
      and bound keys), site configs and labels. Operators may call them,
      and so may the one importing canister an operator names.
    - **What is not copied.** The push-certificate seed is a secret, and
      the git canister makes its own: a nonce lives for minutes. The
      mirrors are not copied either: the authority rewrites them at the
      cut. Nor is the outbox: the git canister numbers its own from 1.
      The authority keeps the mark of the items it took per git side, so
      the one the in-process git side left does not cover the git
      canister's; until 2026-12 one mark served both, and the git
      canister's items up to it were answered as taken and dropped (an
      audit medium; on mainnet no repo with votes or a deploy config was
      pushed to between the cut and the fix, so what was dropped was
      pushes the feed does not tell of).
    - **The import.** The git canister pulls the pages with its own update
      calls, so what it gets is what umobs replied, through consensus.
      An import resumes and starts over with the canister frozen
      throughout; once it thaws after an import was started, whole or
      not, reset or not, it is in service and imports no more
      (`transfer::import_closed`; 34koz is closed by its first upgrade
      after 2026-12): an import writes refs as the source holds them,
      and until then an operator could freeze the canister, import from
      any canister that named it as importer, and thaw, moving refs no
      push had moved (an audit medium).
    - **The check.** Each side computes a digest of its copy, record
      count and a hash over the records in key order. The cut proceeds
      only when the two match.
    - **The rehearsal.** The local e2e runs this whole sequence, from the
      last one-canister release.
    - DONE 2026-11-13 (`ic_git_git::transfer`; the endpoints on both the
      combined and the git canister, the import on the git canister
      alone). What shipped:
      - **The freeze.** `freeze` and `unfreeze` (operators), `frozen`
        (a query). Frozen, the canister endpoints refuse pushes (before
        the charge, in the report-status git shows), `create_push_token`,
        `put_object` and `set_ref`, and the git side's `GitSide` refuses
        the authority's `check_new_repo`, `create_repo` (a repo that
        exists is still its earlier call) and `set_site`, each with
        `transfer::FROZEN`, which names step 16; so a refused creation is
        refunded by the authority as any refusal is. Behind the endpoints,
        `store::set_ref`, `store::create_repo` and `tokens::mint` refuse
        too, so a write path the endpoints do not gate cannot move a
        store being exported. Reads, revokes and the mirrors go on.
      - **The export.** `export_page(opt Cursor)`, an update call, walks
        repos, refs, objects, tokens, labels and site configs
        (`transfer::Kind`, in that order, keys in order within each), a
        page of at most `PAGE_BYTES` (1 MiB) of keys and values, or one
        record when that is larger, each
        page naming where the next starts; values go as their maps hold
        them (an object's type code, length and zlib stream), so the copy
        is byte for byte the original. Operators read it, and the one
        importer an operator names (`set_importer`, `get_importer`); only
        a frozen store is exported. An object over `MAX_RECORD` (1.5 MiB),
        which an upload stores (docs/TENANCY.md, "Large histories"),
        crosses in slices, a page each (`Record.part`, `Cursor.offset`),
        and the importer puts it together before it applies it; an import
        resumed after an upgrade, which drops the slices held, asks for
        it from its first slice again. Until 2026-12 such a record was
        refused by name, and a store holding one could not be copied. A
        record of another kind that large is still refused by name rather
        than lost in a reply the system drops. The digest takes every
        record whole.
      - **The import.** On the git canister, `import_start(source)`
        (operators; the canister frozen, the source not itself) pulls the
        pages on a chain of zero-delay timers, one page a tick, each tick
        a message of its own, and applies each record: an object only if
        its bytes inflate to the stated length (read one byte past it,
        no further) and hash to its id, a label or site config only under
        its own META prefix, so a wrong page can write nothing else.
        Every kind but tokens only grows on a frozen exporter, so the
        copy is add-only and can be pulled again; tokens can still go (a
        revoke, or a membership change through the mirrors), so an import
        that starts over drops the tokens it holds first and rebuilds
        their index from the records. A first import drops nothing: what
        the canister holds of its own stays, and the digest says whether
        the copy is the original alone.
        `import_status` reports pages, records, bytes, whether every page
        is in, the copy's digest once it is, and the error a page failed
        with; a failed page stops the chain, and `import_start` again
        resumes from it. An import with every page starts over;
        `import_reset` forgets it (not the copy).
      - **The digest.** `digest_step` (operators and the importer; frozen
        only) folds the same walk, `DIGEST_BYTES` (4 MiB) a step, into
        `acc = sha256(acc, kind, len(key), key, len(value), value)` per
        record, with the count and bytes beside it, until it says done;
        `get_digest` is a query of it. The importer digests its copy as
        the chain's last steps, afresh from the last page in (one stepped
        earlier was of less), and shows it in `import_status`; an
        operator steps the exporter's. A thaw forgets the digest.
      - **Tests.** The crate: the freeze's refusals through `GitSide`;
        the walk the same whatever the page size, kinds and keys in
        order, a cursor that is not a key of its kind refused; the digest
        the same in one step or many and changed by one more record; an
        import into a fresh store (another thread) that digests as the
        original, lists the same tokens and holds the same labels and
        site configs, stopped by a failed page and resumed from it,
        started over once finished with its tokens dropped first;
        records the importer cannot trust refused (a mis-hashed object, a
        META key outside the prefix, a short oid); an oversize record
        refused by name. The combined e2e pass runs the rehearsal: the
        freeze's refusals, uncharged, with reads and membership open; a
        git canister installed against the combined canister, refused
        the export until named, then importing it, both digests
        agreeing, the copy listing the same repos, refs, objects, tokens
        and site config; the thaw, and a push again.
      - **Not here.** Steps 16.3 to 16.6, below. The copy holds no
        mirrors: as first shipped, a repo's site on it served its tip,
        as an ungated repo's does, until the rewrite at the cut. Step
        16.4 closed that on the git side.
14. **Clients, before the cut** (as this phase always required):
    - the console talks to both canisters
    - `tools/verify.mjs` takes the site's canister and the registry
      owner's apart
    - `core/verifier.js`, the loader and both extensions have the git
      canister in their expected list (EXTENSION.md, "What the page talks
      to") and a host rule for its `/site/`
    - the verifiers check the git canister's governor and module record
      as they check umobs'
    - docs/ATTESTATION.md gets its two-canister closure paragraph
    - docs/TENANCY.md says that a repo with no votes required trusts the
      git canister for what deploys (decision 6.5.4)
    - The git canister's id was reserved first, so the clients pin it:
      `34koz-jyaaa-aaaab-ahejq-cai`, created empty on umobs' subnet on
      2026-11-15 (`canister_ids.json`, `git_canister`). Step 15 installs
      into it.
    - 14a DONE 2026-11-15: the core, the loader and both extensions.
      The core pins the git canister (`DEFAULTS.git`) and, from step 15,
      its governor (`DEFAULTS.gitGovernor`, `null` until then: an
      unpinned git canister is judged ungoverned, never approved).
      `verify` reads a site as the host that serves it does, and only
      it: with `host` given, a page that host redirects fails S; with
      none, ic-git's URL is fetched and the host is where the page came
      from, one of the two pinned ids or S fails. `get_site` and
      `get_object` go to that host; `/api/<repo>/info` and the app
      canisters' controller stay ic-git's. `checkBackends` judges the
      host too when it is the git canister, under its pinned governor
      and `ic-git#git` (judged only there, so a site ic-git still serves
      draws no warning from a git canister it never calls). The
      extensions (0.3.0) cover `/site/` on both hosts, keep a site per
      host and repo, and scope their call rules to both site domains;
      Firefox lets a redirect through unheld. Tests: the certified
      vectors judge the git canister approved under a pinned governor
      by `ic-git#git` alone, ungoverned without a pin; the live loader
      test verifies a site redirected to the git canister with every
      query sent there, refuses a redirect to another canister or a host
      that only redirects; the live Firefox extension test passes on
      ic-git as it serves now.
    - 14b DONE 2026-11-15: `tools/verify.mjs` and the two docs.
      `--canister` stays ic-git, the registry's publisher; `--git` is the
      git canister, pinned as the core pins it; `--host` names which of
      the two to read the site from. Check S, before any other: the page
      came from one of the two pinned ids (the authority's URL fetched
      with no `--host`, redirects followed, and the host is where the
      page came from), and from the host asked for when one was; a page
      from anywhere else is refused unchecked. A and D read the host
      that answered: the clone of D goes there, not where it was asked
      for. docs/ATTESTATION.md step 5 has the two-canister closure;
      docs/TENANCY.md ("Votes") says a repo with no votes required trusts
      the git canister for what deploys (decision 6.5.4).
    - 14c DONE 2026-11-15: the console (`browser/index.html`, a `routes`
      block). Git reads stay on the page's origin, the tenancy reads go
      to the authority's host (the gateway's CORS lets a `/site/` page
      read it: `access-control-allow-origin: *` from the IC's gateway
      and the local replica's, which the e2e checks), push tokens and
      `get_site` are the serving canister's
      by query and by signed call, every other call and the ledger
      spender are the authority's. The authority is pinned for the two
      mainnet ids (a page must not learn its spender from the canister
      that served it); elsewhere it is the serving canister's
      `get_authority`, and a canister without the method is the
      one-canister build. `tools/console-routes-test.mjs` holds the
      pins to `canister_ids.json` and every routed call to the `.did`
      that has it; the e2e's console reads resolve the authority on
      both networks. docs/TENANCY.md ("Console") says the same.

The cut on mainnet, in this order:

15. **The git canister exists before anything moves.** Create it on umobs'
    subnet from the reproducible build, install the second governor with
    the git canister as its target and the same approvers, and hand the
    canister over. Its id is now fixed. Publish the step 14 clients and
    extensions with it.

    DONE 2026-11-16. The canister itself was created empty at step 14
    (`34koz-jyaaa-aaaab-ahejq-cai`, 2026-11-15, controlled by the
    operator's key); steps 1 to 6 below were run on 2026-11-15 and 16
    as written, and step 7 is the pull request that records them. What
    they left: `v0.3.9` (`28288c9`) built to `d5b5bba7...49a7` on the
    deployer's machine and on CI alike and installed into the git
    canister; the second governor `3hps4-taaaa-aaaab-ahela-cai` running
    `a71ff65d...641f` with no controllers; trial proposal 1 executed
    with the expected `record not published` (umobs, still the
    one-canister build, has no `publish_git_record`); the git canister's
    certified controllers `[3hps4...]`. The commands are kept for the
    record and for a rerun on a copy. Every step is the operator's, from
    a terminal: the identity is passphrase-encrypted, so each update
    call asks. Steps 1 to 5 can be undone; step 6 cannot. `$N` stands
    for `--network ic --identity icgit-admin-encrypt` (the network's
    name, not its URL: dfx resolves `git_canister` and `git_governor`
    through `canister_ids.json` only under a named network, and `create`
    writes the new id under that name; in zsh define it as an array,
    `N=(--network ic --identity icgit-admin-encrypt)`, so it splits into
    words); the checks read certified state (`dfx canister --network ic
    --identity anonymous info <name>`, or the core's reader through
    `tools/verify.mjs`).

    1. **A release of the git canister.** Tag main (`v0.3.9`), build it
       in the pinned container (`tools/reproducible-build.sh --docker`)
       and keep the `git` line's hash; the artifact is
       `target/reproducible/git_canister-<commit>.wasm.gz`. CI builds the
       tag on its own runner (reproducible-build.yml) and must print the
       same hash. Nothing installs into umobs: this release is the git
       canister's alone, and umobs stays on v0.3.8 until 16.3.
    2. **Install the git canister**, its authority named. The install
       argument is the only thing the git canister is ever told, and the
       cut cannot change it:
       ```sh
       dfx canister $N install git_canister --mode install \
         --wasm target/reproducible/git_canister-<commit>.wasm.gz \
         --argument '(record { authority = principal "umobs-yiaaa-aaaab-agyrq-cai" })'
       ```
       Its certified module hash must be the build's. The installer is on
       the canister's admin allowlist from init (`auth::init_with_caller`),
       which is what keeps `freeze`, `import_start`, `unfreeze` and the
       rest callable by the operator once the governor is the only
       controller: `list_authorized` names the operator's principal. Add
       the backup approver too, so that losing the operator's key cannot
       strand the cut (the backup is kept offline, and comes online for
       exactly that):
       ```sh
       dfx canister $N call git_canister authorize '(principal "s72nn-dfy5r-qz2h5-x3fcc-zfdzo-jbpon-dt27i-nqchx-ey2nc-6iupn-6ae")'
       ```
       Until 16.4 the canister holds nothing and serves
       nothing (`site::AWAITING_AUTHORITY` for every repo), `get_authority`
       says umobs, and umobs, still the one-canister build, takes no
       message from it. That is the intended state before the cut.
    3. **Create and install the second governor**, from the attested
       governor module rather than the current tree's: the module the
       first governor runs (`a71ff65d...641f`, v0.3.6's
       `governor-018bf4d.wasm.gz`, which the v0.3.7 and v0.3.8 container
       runs rebuilt byte for byte; a run of the tree after v0.3.8 gave a
       different one, `16a8df63...35f3` at 621b8e9 on 2026-11-13, the lock
       having moved). One governor module for both, already recorded, so
       the core pins one hash and nothing new needs attesting. The policy is the first governor's as it stands, 1 of 2,
       installed as such: the backup key never has to come online.
       ```sh
       dfx canister $N create git_governor --no-wallet --with-cycles 2000000000000
       dfx canister $N install git_governor \
         --wasm target/reproducible/governor-018bf4d.wasm.gz \
         --argument '(record { target = principal "34koz-jyaaa-aaaab-ahejq-cai"; approvers = vec { principal "3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe"; principal "s72nn-dfy5r-qz2h5-x3fcc-zfdzo-jbpon-dt27i-nqchx-ey2nc-6iupn-6ae" }; threshold = 1 : nat32 })'
       ```
       `create` writes the new id to `canister_ids.json` under
       `git_governor` (dfx.json names it); commit that. Its certified
       module hash must be `a71ff65d...641f`, and
       `GOVERNOR=git_governor tools/governor.sh status` must show the
       target and both approvers.
    4. **Make it immutable**: remove its only controller.
       ```sh
       dfx canister $N update-settings git_governor \
         --remove-controller 3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe --yes
       ```
       Certified controllers `[]`.
    5. **Trial, with the operator still a controller.** Add the governor
       as a second controller of the git canister and run one upgrade
       through it, to the module the canister already runs; this proves
       staging and the chunked install on the new canister while the
       operator can still repair anything. The install is paid from the
       target's cycles (its chunk store holds the module), so check
       `dfx canister $N status git_canister` first and top it up if it
       is short; the authority tops it up to its floor at 16.4.
       ```sh
       dfx canister $N update-settings git_canister --add-controller <git_governor>
       GOVERNOR=git_governor tools/governor.sh propose-upgrade target/reproducible/git_canister-<commit>.wasm.gz <commit>
       GOVERNOR=git_governor tools/governor.sh vote <id> approve
       ```
       The outcome reads `executed: ... record not published: ...`, and
       that is expected: after an install the governor asks its target
       for `ic-git#git`, which the git canister can only ask the authority
       to publish, and umobs does not take the git canister's messages
       until the cut names it (16.4). Not fatal; the record comes from
       one more install after 16.4, as 16.4's notes say. Before going
       on, read the certified state once more: the git canister's module
       hash is still the build's, and its controllers are the operator
       and the governor. The handover locks in whatever the trial left.
    6. **Hand over** (irreversible): the governor alone.
       ```sh
       dfx canister $N update-settings git_canister --set-controller <git_governor> --yes
       ```
       Certified controllers of the git canister: the governor alone; of
       the governor: none. This is exactly what umobs' `set_git_canister`
       checks at 16.4 before it names the canister.
    7. **Record and pin**, in one pull request once the id exists:
       - `verified.json` gets its `git_canister` section
         (REPRODUCIBLE_BUILD.md, "The record"): the id, the governor with
         its init and history as the first governor's are kept, and a
         `verified` list whose first entry is this release.
         `tools/check-module-hash.sh` and the six-hourly watch then ask
         the git canister and its governor the same three questions they
         ask umobs and its governor. VERIFIED.md gets "The git canister".
       - `core/verifier.js`: `DEFAULTS.gitGovernor = { id: '<git_governor>',
         module: 'a71ff65d...641f' }`, synced by `tools/sync-core.mjs` into
         the loader and both extensions; `tools/certified-test.mjs` and
         `tools/loader-test.mjs` pass.
       - Docs: this step DONE; docs/EXTENSION.md and docs/ATTESTATION.md
         drop their "until step 15" clauses; docs/GOVERNOR.md, "The
         second governor", names it.
       - Publish: push main into the canister's own ic-git repo and
         republish the site record, so the served loader carries the pin;
         submit the extensions (0.3.0 holds the step 14 clients and this
         pin) to both stores. A client without the pin judges the git
         canister ungoverned and warns, never approves, and nothing is
         served from the git canister before 16.4, so the publish can
         follow at its own pace.

    Left as is: the second governor has no feed. umobs mirrors only the
    governor that controls it (`feed_set_governor`), and the git canister
    serves no feed yet; the second governor's `proposals` and `log` are
    public queries, and `GOVERNOR=git_governor tools/governor.sh status`
    reads them.
16. **The cut.**
    1. Freeze umobs (step 13).
    2. The git canister imports, and both digests match.
    3. The governor upgrades umobs to the authority build. Its git-side
       state stays in stable memory, unread.
    4. An operator sets the git canister's id. Until then, every call
       that needs the git side is refused with a message that names the
       cut. The authority rewrites
       every mirror, tops up the git canister's cycles, and publishes both
       canister records.
    5. The git canister unfreezes and takes pushes.
    6. umobs answers the old URLs: `/site/...` and `/<repo>.git/info/refs`
       with a permanent redirect to the same path on the git canister.
       Git follows a redirect on its first request
       (`http.followRedirects`, default `initial`). curl drops the
       credentials on a redirect to another host, so a push through the
       old URL fails, but a fetch still works. A push needs the new
       remote, and the same token works there.
       Until the local e2e confirms this with a real git client, treat it
       as expected, not shown.

    RUN ON MAINNET 2026-11-16, all of it, in one afternoon (VERIFIED.md,
    "The cut", has the hashes, the digests and the transactions). What
    the rehearsal had not shown: umobs ran v0.3.8, which predates step
    13, so a step came first:

    0. **umobs to the last one-canister release** (governor proposal 7,
       the combined build `b6868caa...d45b`), so that it has the freeze
       and the export. The install failed once with umobs out of cycles,
       which only its controller can read and its controller is the
       governor: an operator deposit of 1 T and `tools/governor.sh
       execute 7` installed it. Its record publish failed on the
       fee-history read, so no record names that module (it ran an
       hour; proposal 8's record covers what runs).

    Then 16.1 to 16.5 as written, with 16.2's digest stepped three times
    (8.4 MiB, 1,999 records, 9 pages), proposal 8 for 16.3, and the
    `ic-git#git` record by the git governor's proposal 2 after 16.5.
    From the run: the authority (and the combined build, for a rollback)
    got a public `cycle_balance`, the watch a floor over both canisters,
    and `tools/governor.sh` a check that the target can pay before it
    proposes. And the fee read moved to the finalized head, with a
    fallback cap and tip the operator sets (`evm_set_fee_fallback`) for
    when the cluster's nodes still disagree: a record publish then goes
    on instead of failing where nothing but another install retries it.

    Steps 3 to 5 code DONE 2026-11-14, step 6 DONE 2026-11-15. What shipped:
    - **16.3.** No new code: the authority build reads the one-canister
      layout, and leaves the git side's maps unread. Until the git
      canister is named, every message to it fails as not delivered,
      with a reason that names step 16.4 (`ic_git_common::call`).
    - **16.4.** `set_git_canister`, once the canister passes the
      setter's rule, writes every mirror of every repo the authority
      holds (`mirrors::mark_all` then `mirrors::flush_all`: all three
      marked, then flushed, each write under a fresh number from the
      authority's counters), and tops the git canister up to its floor
      (`funding::top_up_git`, a failure on record in `get_git_funding`).
      A write the git canister does not take stays marked for the retry;
      `get_mirrors_pending` lists the repos still marked, and empty is
      the sign for 16.5. Naming the same id again writes them all again.
      The marks are made before anything is awaited, so from the naming
      on `get_mirrors_pending` is true (a poll during the top-up cannot
      read empty), and an upgrade landing before the writes are through
      leaves marks for post_upgrade's retry rather than a named git
      canister with nothing pending. The top-up comes before the writes,
      since a git canister short of cycles would refuse every one. A
      flush writes a repo's deploy configs before its approved
      set (`mirrors::ALL`): the git side follows a set it takes with the
      configs it holds then, so the other order would leave the app of a
      commit approved while the git canister was unnamed behind its site.
      An unanswered write ends its repo's flush, so the mirrors after it
      wait for the retry and go in the same order: the approved set never
      lands ahead of deploy configs the git side did not take.
      The first push policy a repo's mirror takes revokes no token
      (`mirror::set_push_policy`): the imported tokens are what umobs'
      own revocations left at the freeze, and revoking by the git
      canister's operator rule, which does not know umobs' operators,
      would delete some for good.
      Left as is: a repo the git store holds with no record at the
      authority (a creation whose answer was lost, impossible in one
      canister) gets no mirrors and serves nothing; `create_repo` again
      by its owner settles it.
      The git side no longer depends on the order: a repo whose approved
      set the authority never wrote serves nothing
      (`site::AWAITING_AUTHORITY`) and `advance` records nothing for it,
      where it used to serve the tip as if ungated
      (`mirror::approvals_written`). With no push policy, only its
      operators push.
      The records: the authority's is published by its governor when
      it installs the authority build (16.3), as every upgrade's is. The
      git canister's (`ic-git#git`) is asked for by the git canister's
      governor at an install, and the authority can check it only once
      the git canister is named, so it needs one more install after
      16.4 (a same-module upgrade proposal), not anything 16.4 does.
    - **16.5.** No new code: `unfreeze` on the git canister, after
      `get_mirrors_pending` is empty.
    - **Tests.** The authority crate: a git side holding repos with no
      mirrors serves none until `rewrite_all`, then the gated repo's
      approved commit, not the tip, and a write it does not take stays
      pending until the retry. The git crate: a repo with no approved
      set serves nothing and records nothing; its first write decides.
      The combined e2e ends with the cut: the copy pulled afresh with
      both digests agreeing, handed to a governor of its own, the
      combined canister upgraded in place to the authority build
      (accounts and repo records kept, a creation refused naming
      16.4), the copy named, every mirror taken, the gated site's
      approved commit served there, the thaw, a signed push with the
      same token at the new remote, and a repo created there.
    - **16.6.** Once the git canister is named, the authority answers a
      GET or HEAD of `/site/...` or `/<repo>.git/...` with a 308 to the
      same path and query on the git canister (`ic_git_authority::moved`).
      The new host is the request's with this canister's id swapped for
      the git canister's, under the IC's gateway domains only (icp0.io,
      ic0.app, the local replica's localhost, raw or not), so a forged
      Host cannot point it elsewhere; any other host goes to the git
      canister's raw icp0.io host. Writes, and the authority's own paths
      (`/`, `/feed`, `/api`), are not redirected. Shown in the e2e with a
      real git client: `ls-remote`, `clone` and `fetch` at the old URL
      follow to the git canister and see its refs. A push at the old URL
      arrives without its token (git does not carry the credentials to
      another host) and is refused with `push token required`, so a
      pusher needs the new remote, where the same token works.
      The git half of `/api` is not redirected: step 14's clients ask the
      git canister for it.

    **Rollback** is an upgrade of umobs back to the last one-canister
    release, which still holds every git-side record as of the freeze. The
    authority build keeps the one-canister memory layout throughout the
    retention window, so the authority state written after the cut
    (accounts, ballots, deploys) is kept too. Rollback loses only the git-side
    changes made on the git canister after the cut: pushes, tokens minted
    or revoked, site configs. That is why umobs keeps the
    git-side state for a retention window; a later release frees it.

The compiler canister follows when an ungoverned repo needs `.wat` or
`.lang` builds again.

**Phase 4 -- re-attest.** The authority's module hash changes at phase 3
and then goes quiet. That is the point of the whole exercise.

Phase 1 is the only phase that should proceed without a fresh look at
mainnet state, because it is the only one that cannot affect it.

## 6. Decided: what the authority may trust from the git canister

**Restated and decided 2026-10-28: option D, with the four decisions in
6.5. Sections 3, 4 and 5 are redrawn to match.**

### 6.1 What changed since this question was first written

When this section was first written the deploy queue's only cross-boundary
read was the EVM artifact, and the question was where to resolve it. Since
then the queue, and the canister that runs it, took on more:

- **The vote gate.** A votes-gated repo's commit deploys only once its
  ballots reach the threshold (`tenancy::approved`, checked at drain time).
  Ballots, voters and the threshold live in tenancy state.
- **Governed app canisters.** ic-git (umobs) is the *only* controller of a
  governed repo's app canister, and the wasm leg's `install_code` into it
  needs that control. Controllership is bound to the principal exactly as
  the threshold keys are (section 2): it moves only by an `update_settings`
  that umobs itself makes, on every app canister.
- **The governor.** Its `target` is set at install, its code can never
  change, and it is umobs. A new canister is outside its reach.
- **Money and records.** The queue charges the repo's account before it
  runs, publishes `<repo>#app` after a governed install, and announces to
  ic-name-service, which lists umobs as the deployer.

So umobs holds more authority than the keys: control of every governed
backend, the governor relationship, the accounts, and the name-service
listing. Section 2's conclusion stands and gets stronger: **umobs stays the
canister that acts** (call it the authority), and the git server moves.

### 6.2 The real question

GOVERNANCE.md's chain says only an approved vote can change a governed
backend. Today that holds because one canister parses the push, counts the
ballots and installs. After the split, the authority installs what the git
canister tells it to. If it believes the git canister about *what bytes a
commit contains* or *whether a commit is approved*, then a compromised git
canister -- the one fed hostile pack bytes -- can install anything into any
governed backend. The split would move the parser away from the keys and
hand it the keys' authority anyway.

So the question is not only which way the calls point. It is: **what may
the authority take on the git canister's word?**

### 6.3 Options

**A. The queue on the git canister.** Every call points git -> authority,
but the git canister would then decide what installs, and it cannot hold
the app canisters' control or the governor's oversight. Rejected.

**B. The authority reads git at drain time, trusting the replies.** This
was the earlier option 2. The authority's behavior then depends on a
second canister's unverified answers. Rejected.

**C. The git canister resolves at enqueue and hands over the bytes.** This
was the earlier preference: the authority's input is scalars and byte
arrays, and the call direction holds. But the bytes, and the claim that
the commit is approved, are still the git canister's word. It fixes the
dependency's direction, not its trust. Insufficient now that backends are
governed.

**D. Proof-carrying jobs, with the votes on the authority (recommended).**

- **Bytes come with their proof.** For each artifact the git canister
  sends the commit oid, the path, the blob, and the raw commit and tree
  objects on the path to it. The authority recomputes each object id
  (SHA-1 over `"<type> <len>\0" + body`), reads the commit's `tree` line
  and, in each tree, the one entry for the next path component. That is a
  bounded, delta-free, zlib-free parse of a handful of small objects --
  nothing like pack ingestion. A blob that is not exactly what commit C
  holds at path P is refused.
- **Votes live where installs happen.** Ballots, voters, the threshold,
  the policy lock and the accounts move to (stay on) the authority, so it
  checks approval from its own state. `cast_ballot` keeps going to umobs,
  so wallets and the consent messages (ICRC-21) do not change for voters.
- **The direction holds.** The git canister pushes a job when an approved
  commit moves or an ungated repo's branch moves; the authority verifies,
  checks its own ballots, charges, installs or deploys, and publishes.
  Resolving at enqueue also means a mid-flight config edit cannot change
  a queued job.

What a compromised git canister can then do: withhold or delay deploys,
and serve wrong bytes on `/site/` -- which the extensions catch, because
the authority signs a site record only for bytes proven to be in an
approved commit. It can also charge owners for pushes nobody made, but
no charge for more than a push comes to, and no owner more than the
hour's allowance of push fees (2T by default; docs/TENANCY.md, "Money";
2026-11, audit item 7): the charges for copies to site hosts come out
of the same allowance. Of site hosts' cycles (2026-12-22, an audit
high; docs/TENANCY.md, "Site hosts") it can have each host on the
authority's record topped up once a day, a trillion cycles from its
owner's balance into a canister it controls, by saying the host holds
less than it does, and for exempt repos' hosts two a tick from the
authority's own; it can keep the cycles of a host it is asked to make
or to delete. It cannot have a cycle sent to a canister that is not on
the authority's record for the repo, or that the IC does not show it
alone controlling, nor a repo with no host on record charged a top-up,
nor an owner credited more than arrives at the authority, nor more than
the owner paid in. Until then the authority topped up whatever it
listed and refunded whatever it answered. What it cannot do: install unapproved code into
a governed backend, make the registry attest bytes a commit does not
contain, or have a repo announced in the name service under another
repo's label, which the authority makes from the name and keeps unique
itself (audit item 7), or roll a vote-gated repo's app back to a commit
approved before one it has deployed since and that is still approved
(2026-12; docs/TENANCY.md, "Votes"). It can still deploy an approved
commit approved after the one the app runs, though it lies below it:
the authority keeps the order of the approvals, and only the git
canister sees the line.

The cost: the authority is larger than the signer section 3 first planned. It keeps
tenancy, accounts, app-canister management and the deploy queue, about
half of today's 14,700 lines of canister source, against section 1.1's
hope of something tiny. It still parses nothing hostile beyond the bounded proof check,
which is section 1.2's point.

### 6.4 What D brings with it

1. **Builds.** A `.wasm` artifact is proven bytes and installs as is. A
   `.wat` or `.lang` source must be compiled, and compiling on the
   authority would put a parser of pushed text beside the keys. Proposal:
   governed repos deploy committed `.wasm` only, so voters approve the
   exact module and `#app` records its hash; `.wat` and `.lang` builds move
   to the compiler canister (section 3's optional third) and serve
   ungoverned repos.
2. **Repos with no votes required trust the git canister.** For them the
   tip deploys on push, and only the git canister knows the tip. That is
   no weaker than today, where one canister does both, and such repos make
   no governance claim. The docs should say so.
3. **Size.** Proofs carry whole artifacts, and an app module can exceed
   the 2 MiB inter-canister message limit. Jobs are staged in chunks, as
   the governor stages upgrade modules.
4. **Governing the git canister.** The governor cannot take a second
   target. A second instance of the same reproducible governor module,
   with the git canister as its target and the same approvers, governs
   it.
5. **SHA-1.** The proofs rest on git's SHA-1 object ids -- the same ids
   voters already approve. The authority's check should use SHA-1 with
   collision detection, as git itself does.
6. **Serving and pushes.** The authority tells the git canister which
   commit each gated repo serves. Push authorization, writer roles and
   push tokens stay git-side; a push's storage charge becomes one call to
   the authority, which holds the accounts.
7. **The extensions.** The git canister becomes one of the backends a
   page on ic-git talks to, so the expected list (EXTENSION.md, "What the
   page talks to") gains it.

### 6.5 Decisions (taken 2026-10-28)

1. D over C: proof-carrying jobs, with ballots, policy and accounts on the
   authority.
2. Governed repos deploy committed `.wasm` only; `.wat` and `.lang` builds
   go to the compiler canister. On mainnet this changes nothing: the one
   governed repo, ic-vote, deploys `app.wasm`.
3. A second instance of the governor module governs the git canister.
4. Repos with no votes required keep trusting the git canister for what
   deploys, and the docs say so (TENANCY.md, when the split ships).

## 7. What this does not change

- The public git remote URL changes (new canister id). Anyone with an existing
  remote must update it to push. umobs redirects the old URLs (phase 3,
  step 16), which serves fetches and pages but not pushes: curl drops the
  credentials on a redirect to another host.
- `verify.mjs`'s `--canister` argument becomes ambiguous -- it needs to know
  which canister serves the site and which one owns the registry record. The
  F2 verifier and docs/ATTESTATION.md's step 5 ("full-stack closure") both
  assume one canister today; closure becomes a two-canister property and the
  spec needs a paragraph on it before phase 3. (Done at step 14b: `--canister`
  is the registry's publisher, `--git` and `--host` the serving side, and the
  spec's step 5 has the paragraph.)
- The `agrees()` / K-of-N logic is unaffected -- it is keyed on a canister
  string, so two canisters simply means two attestation targets.
