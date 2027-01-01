# ic-git and the SNS: provenance for what a DAO votes on

A strategy, not a design: what ic-git should do for applications governed
by an SNS (the Internet Computer's Service Nervous System), in what order,
and what it should not do. Each step gets a design of its own when it is
taken up.

## In one paragraph

An SNS decides **who** may change an application: its token holders, by
proposal and vote. ic-git answers **what** a change is: a git commit, its
reproducible build, a record of both on chain, and clients that check the
running code against the record. The two do not meet today. SNS voters
approve a wasm hash, or an asset canister's "evidence" hash, whose link to
source is whatever the proposal's text says; and ic-git's clients file
every SNS-governed canister under "ungoverned", as if one owner could
change it without a vote. The strategy is for ic-git to be the provenance
and verification layer under SNS governance: it never holds a vote, a
token or control of an SNS application, and every change stays the SNS's
decision.

## What each does today

| | SNS | ic-git |
|---|---|---|
| Who decides | token holders, by neuron voting power | a repo's approvers (K of N principals); ic-git itself, its governor |
| What is voted on | a wasm (by hash), an asset batch (by evidence hash), a custom call | a git commit; a policy change; for ic-git, a module by hash |
| Link to source | the proposal's text, by convention | the commit, in an on-chain record |
| Frontends | asset canisters, changed by `commit_proposed_batch` proposals | sites served from a commit, with a `<repo>#site` record |
| What users check | the dashboard; a voter may rebuild by hand | the extensions and the loader, on every page load |
| Code of the system itself | SNS canisters' wasms blessed by the NNS, through SNS-W | ic-git's modules, reproducible, recorded, under the governor |

## What this rests on

Read on mainnet on 2026-12-10, anonymously, with the same certified reads
the core makes (`read_state` of a canister's controllers and module
hash):

- SNS-W (`qaa6y-5yaaa-aaaaa-aaafa-cai`, controlled by the NNS) lists every
  SNS launched through the NNS: `list_deployed_snses` returned 56, each
  with its root, governance, ledger, swap and index canister ids.
- An SNS root names its application's canisters: `list_sns_canisters`
  answers `dapps`. For OpenChat's SNS (root `3e3x2-xyaaa-aaaaq-aaalq-cai`,
  governance `2jvtu-yqaaa-aaaaq-aaama-cai`), the two dapp canisters read
  had exactly one controller, the root; the root's one controller is the
  governance canister, and the governance canister's is the root.
- Upgrading a dapp canister is a proposal that carries the new wasm
  (`UpgradeSnsControlledCanister`). The convention for checking it is the
  proposal's text naming a commit and a build script, and voters who
  rebuild it and compare the hash; nothing on chain ties the hash to the
  commit.
- A frontend in an asset canister changes by a custom proposal that calls
  the canister's `commit_proposed_batch` with a batch id and an evidence
  hash, validated by `validate_commit_proposed_batch`. The evidence covers
  the batch, not the source it was built from.
- A custom proposal (a "generic nervous system function") calls a method
  of a canister the SNS registered by an earlier proposal, after a
  validator method approves the payload, under a topic chosen at
  registration. Proposals on critical topics need 20% of all voting power
  and 67% of the votes cast; others 3% and 50%.

The core today judges a canister held by an SNS root as `ungoverned`
("controlled by 3e3x2..., who can change its code without a vote"), the
verdict for a single owner. For an SNS that is false.

## The steps

Each is useful alone, and each later one assumes the earlier.

### 1. The verifier knows an SNS when it sees one

A new kind in the core's backend judgment (`core/verifier.js`, `judge`;
docs/GOVERNANCE.md, section 4), tried before `ungoverned`:

- **sns**: the canister's certified controllers are exactly one SNS root
  R; R is in SNS-W's list of launched SNSes, with governance canister G;
  R's only controller is G and G's only controller is R. Allowed. The
  detail names the SNS: "governed by the SNS at R; changed only by its
  proposals".

Every read but one is the certified `read_state` the core already makes.
The one is SNS-W's list, which a query does not certify: the core would
read it as an update call, whose answer the subnet certifies, or pin the
roots it trusts as it pins ic-git's governors. The list is what tells an
SNS launched through the NNS, with a decentralization swap, from a pair of
canisters anyone could install from the same public wasms and hold all
the votes of.

No canister changes. It is a new version of the core, with a kind its
callers have not seen, so each copy's callers learn to show it (ic-vote's
page among them, which turns RED on what it does not expect), then a
release of both extensions and the loader. Every SNS application's
backend stops being shown as one owner's.

### 2. Release records: the commit behind a hash an SNS votes on

A record per approved release of a repo: `<repo>#release`, the commit and
the module hash its reproducible build gives. It is attested the way
`verified.json` is today (an approver rebuilt the commit and compared the
hash) and published by the authority as `#app` and `#site` are. With it:

- a voter on an SNS upgrade proposal checks the proposal's wasm hash
  against the repo's record, instead of trusting the proposal's text;
- after the upgrade runs, the verifier's `sns` kind reads the canister's
  certified module hash and finds the release that built it: "governed by
  the SNS; runs the recorded build of commit X". A hash no record names is
  still `sns`, with a note that its build is not on record.

The authority gains a record kind and the call to publish it. ic-git
builds nothing on chain (the compiler track is shelved, ROADMAP.md): the
hash is the approvers' word, checkable by anyone with the commit.

### 3. Frontends an SNS approves through git

The asset canister's batch and evidence are replaced, or joined, by a
site: a repo whose approvers include the SNS. ic-git exposes an approval
method a governance canister can call and a validator that describes what
is approved (the repo, the commit, its tree, a link to the diff). The SNS
registers them once as a custom proposal; after that, each frontend
release is an SNS proposal approving a commit. The site serves only
approved commits, publishes its `#site` record, and the extensions and the
loader check every page against it, as they do for any site.

The git canister and the authority change: the approval method and its
validator, and a canister principal as a repo's approver. Open until then:
which topic such a proposal belongs under, whether a frontend should be on
a critical one, and serving at the application's own domain
(docs/TENANCY.md, "Custom domains").

### 4. Proposals drafted from approved commits

When a repo's approvers approve a commit, ic-git prepares the SNS
proposal for it: the upgrade, its wasm, its record in the summary. A
member of the project submits it. With a neuron's `SubmitProposal`
permission granted to ic-git's principal, ic-git could submit it itself.
The SNS still decides; ic-git only removes the gap between "approved in
the repo" and "on the ballot". Later, and only if step 2 is in use: the
wasm has to reach the proposal from somewhere, and ic-git holds sources,
not builds.

## What ic-git does not do

- Hold control of an SNS application's canisters, or a second vote over
  them. The SNS root stays their only controller.
- Issue a token, or count anyone's tokens.
- Replace the NNS's blessing of SNS code (SNS-W), or the SNS's own
  proposal types.
- Compete with the SNS for projects that have one. The governor
  (docs/GOVERNOR.md) is for what comes before an SNS, or a project that
  never launches one: K of N named approvers, with a handover as its way
  out.

## ic-git itself

ic-git is under its governors, and stays there for now. If ic-git is ever
governed by an SNS of its own, the path is the governor's: a launch needs
the NNS root added as a co-controller of the canisters, with control
returned to fallback controllers if the swap fails. The governor can only
hand a canister to one successor today, so that would need a proposal kind
of its own; the pins in the core would then name the SNS root instead of a
governor. Not proposed here.

## Decisions

1. **Start with step 1?** Proposed: yes. It needs no canister change, and
   it corrects what users are shown today about every SNS application.
2. **What an SNS-governed canister with no recorded build shows.**
   Proposed: allowed without a warning, with a note. A DAO's vote is what
   the warning asks for; the record is a further check, not the
   governance.
3. **ic-git under an SNS of its own.** Proposed: not now.

## Sources

- SNS framework, Internet Computer docs: https://docs.internetcomputer.org/concepts/sns-framework/
- Launching an SNS (fallback controllers): https://docs.internetcomputer.org/guides/governance/launching.md
- How to inspect an SNS and its dapp canisters (SNS-W, `list_sns_canisters`): https://learn.internetcomputer.org/hc/en-us/articles/46381576634772
- Making proposals (custom proposals, topics): https://6ke4v-3aaaa-aaaam-abc3q-cai.icp0.io/building-apps/governing-apps/managing/making-proposals
- Upgrading an SNS asset canister by proposal: https://forum.dfinity.org/t/how-to-update-asset-canister-after-sns-proposal/20808
- SNS generic function restrictions: https://forum.dfinity.org/t/sns-generic-nervous-system-function-restrictions/36239
- Failed swaps return control to fallback controllers: https://forum.dfinity.org/t/a-short-update-on-the-sns-for-sonic/20168
- Mainnet reads: SNS-W `list_deployed_snses`, root `list_sns_canisters`,
  and `dfx canister info` (certified controllers and module hash) of
  `3e3x2-xyaaa-aaaaq-aaalq-cai`, `2jvtu-yqaaa-aaaaq-aaama-cai`,
  `6hsbt-vqaaa-aaaaf-aaafq-cai` and `62rh2-kiaaa-aaaaf-bmy5q-cai`,
  2026-12-10.
