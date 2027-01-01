# The governor

ic-git's canister (`umobs-yiaaa-aaaab-agyrq-cai`) cannot move to a new id:
its threshold signing keys, and so its EVM address and the registry it
owns, are bound to its principal (docs/CANISTER_SPLIT.md). So it is not
made to govern itself. A second, small canister -- the governor,
`canisters/governor` -- becomes its only controller, and changes its code
or its controllers only when the governor's approvers have voted for
exactly that change. The design is docs/GOVERNANCE.md, section 5; this is
how it works and how it is put in place.

## What it does

Three kinds of proposal (`governor.did`):

- **Upgrade**: install a module into ic-git in upgrade mode. The proposal
  names the module's sha256, the ic-git commit it is built from, and the
  install argument (ic-git's is empty). An approver then stages the
  module's bytes in chunks; approvals are taken only once the staged
  bytes hash to the named sha256, so nobody approves a module the governor
  does not hold (rejections and objections need no module). The target
  is stopped for the install ("Stopped for the install"). After installing, the governor asks the new code to publish
  `ic-git#canister` (commit, module sha256) to the registry, so the chain
  says what ic-git runs, as `<repo>#app` does for a governed backend.
- **Policy**: replace the approvers (1 to 16) and the threshold K (1 to N).
- **Handover**: make another principal ic-git's only controller -- a
  successor governor, or whoever the approvers choose, but never ic-git
  or the governor itself. After it the governor is inert.

Ballots follow docs/GOVERNANCE.md, section 1: approve, reject, or object
with a reason; a later ballot replaces an earlier one; a proposal passes
when approvals less objections reach K. The ballot that reaches K
executes the proposal in the same call. If execution fails (an install
rejected, say), the proposal stays open with the error and any approver
can retry it with `execute`. An execution that never finishes holds its
proposal for at most a day; after that it can be executed again or
withdrawn. After an upgrade the governor waits at most five minutes for
the new code to publish its record; no reply is logged, not fatal. The
governor asks once, and a publish that fails is the new code's to try
again: it keeps the record and tries it until one lands, the first wait
a minute and doubling to an hour, about a day of tries, and a send in
flight holds it up only until that send ends, as no other starts
before it (`registry_pending_records` lists what it keeps). Until
2026-12 a failed publish waited for the next install (audit, a medium).
A ballot is bound to the governor, ic-git,
the proposal's id and everything the change would do, so it cannot be
replayed onto another change. Each proposer holds at most two open
proposals (four in all, whoever proposed them, in the governors
installed before 2026-12); the proposer can withdraw one, and so can
any approver once the approvers have turned it down (more of them
reject or object than N - K, so the rest cannot reach K alone). So no
one approver can hold the slots: the others always have their own, for
the policy that drops the one. `info`, `proposals`, `proposals_page`
and `log` (every executed or withdrawn proposal with its ballots, 100
at a time from a position) are public queries, and `review` gives an
approver one open proposal by an update, a certified answer.
`proposals` answers with every open proposal at once, which 32 of them
with large install arguments would be too much for (2 MiB of argument,
where a reply carries 2 MiB in all); `proposals_page` gives them by id,
about 1 MiB at a time, and always answers.

The governor has no controllers. Its code and rules can never change;
the way past them is a Handover, voted under them. It holds its own
cycles, which anyone can top up (`dfx cycles top-up <governor> <amount>`);
the installs themselves are paid by ic-git, whose chunk store holds the
module while it is installed.

There is no emergency path (docs/GOVERNANCE.md, open questions): at 1 of
1 every upgrade is immediate anyway, and the question returns when there
are more approvers.

### Stopped for the install

From 0.3.0 the governor stops its target before it installs and starts
it after, whatever the install came to. The governors in place on
mainnet (0.2.0, "The handover of 2026-12-09") install into their target
as it runs, and neither can be changed: a successor governor takes
over by a Handover.

A canister that is upgraded while one of its calls waits on an answer
gets that answer after the upgrade: the IC runs the new module's code,
at the place in its function table the old module named, over memory
the old module's code left as it was mid-call. Nothing checks that the
new module has the same function there. A stopped canister has no call
waiting: the IC stops it only once every one has been answered, and
takes no new call for it meanwhile. So:

1. the module is uploaded to the target's chunk store, while it runs;
2. `stop_canister`, which returns when the target has stopped;
3. `install_chunked_code`, in upgrade mode;
4. `start_canister`, asked up to three times;
5. the call after the upgrade, as before.

The target answers nobody between 2 and 4, seconds for an install, and
longer when a call of its own is slow to be answered: a push or a page
in that time fails and can be asked again.

- **It does not stop.** The IC gives up after some minutes and leaves
  the target stopping. The governor starts it again, installs nothing,
  and the proposal stays open with the reason; `execute` tries again.
- **The install fails.** The target is started with the module it had.
  The proposal stays open, as before.
- **It does not start.** The proposal stays open and says the target is
  stopped, installed or not; `execute` installs the module again (over
  itself, if it was installed) and starts it. Any approver can.
- **The execution is lost** between the stop and the start (a trap in
  the governor after one of its calls). Its proposal is held for a day,
  as any lost execution's is. Half an hour after it began any approver
  can start the target (`tools/governor.sh start`), which runs the
  module it has; not sooner, so that no one approver starts a target
  under an install in progress.

A target one of whose calls is never answered never stops, and could
never be upgraded again. For that an Upgrade can say `running = opt
true` (`RUNNING=1 tools/governor.sh propose-upgrade ...`): installed as
it runs, as 0.2.0 does. It is part of the proposal, shown by `review`,
and the ballots are cast on it; the log's entry says which way the
install went ("stopped for the install" or "it ran throughout").

### What it does not cover

The governor controls ic-git's code. Inside ic-git, the operator role
(`auth`, set at install) keeps its powers: EVM and Solana configuration,
the registry address, seeding, pricing. Those are calls the code allows,
not changes to it, and every one is visible in the code the governor
installed; putting them under a vote is later work.

### Its cycles

A canister pays for every signed message it takes in, by its bytes,
whether or not the call then does anything, and a governor has no
controllers to notice it running low. So the governor's code has an
ingress filter (`canister_inspect_message`; ic-governor's `Ingress`, on
ic-dev-kit-rs's filter), and from 2026-12 (`crates/governor`, version
0.2.0) it takes this and nothing else:

- a change (`propose`, `stage`, `vote`, `execute`, `review`) from an
  approver, while the governor is live;
- a `withdraw` from an approver, or from the proposer of the proposal
  it names, who may have been voted out since;
- each with an argument its method can read, of the size the method
  needs: 64 bytes for a call that names a proposal, 4 KiB for a ballot,
  a chunk of 1 MiB for `stage`, the install argument for `propose`;
- and only while the sender has room left in the day: 256 calls, and
  33 MiB of arguments heavier than a ballot (the largest module, staged
  once), counted by the UTC day.

A read (`info`, `proposals`, `proposals_page`, `log`, `cycle_balance`) is a query, and as
an update it is taken from no one; the refusal reads "is not an
operator", the filter's word for a method only operators send, and the
governor has none. An approver who wants a certified answer before a
ballot asks `review`. An approver also starts at most six executions a
day (the ballot that reaches K, or `execute`): each uploads the module
to the target again. The filter saves cycles and decides nothing: every
method checks its caller, the size and the day again, and counts the
call.

The governor of 2026-11 (`b404b94e...8a7d`, `egbya` and `eba6u`) took a
read sent as an update from anyone, and an approver's change of any
size, any number of times. Anyone could empty it at some six million
cycles a message, and an approver short of K at two billion for each
1 MiB of anything. Both were findings of the 2026-12-05 review, with a
third: one approver could keep all four slots filled. A governor is
immutable, so the fix reaches a governed canister by a handover to a
successor installed from the new code; both canisters had one on
2026-12-09 ("The handover of 2026-12-09", below).

What no filter reaches is a call from another canister. It passes no
filter; its sender pays to send it, and the governor pays to run it,
some five million cycles to refuse a change or answer a read. Emptying
a governor that way costs its sender a few percent of what it burns.
Nothing in a canister's code prevents that, on this or any canister, so
the hourly watch below stays.

The first two governors (`7kkwl`, ic-git's from 2026-10-14, and
`3hps4`, the git canister's from 2026-11-16) ran the module from before
it (`a71ff65d...641f`) and could not be upgraded: anyone could send
either a message of 2 MiB and have it pay. A filter reaches a governed
canister only by a handover to a governor newly installed from this
code, which the clients then pin in place of the old one; that was done
on 2026-11-29 ("The handover of 2026-11-29", below). Nor can anyone
read what a governor holds through `canister_status`, which answers
controllers alone, and a governor has none; the code from 2026-11 has a
public `cycle_balance` for that. Anyone can add cycles to a governor
(`dfx canister deposit-cycles`). One out of cycles freezes and answers
nothing, and is uninstalled once what it holds runs out, which takes
every upgrade of the canister it governs with it. So the six-hourly
watch (`tools/check-module-hash.sh`) asks each governor's `info` query,
and fails, naming the deposit, when a governor is frozen, and it holds
each governor's `cycle_balance` to the same floor as the canisters.

Six hours is too slow for a drain. The governors of 2026-11 took their
reads (`info`, `proposals`, `log`, `cycle_balance`) as updates from
anyone, and paid some six million cycles for each; a few hundred
thousand of them would empty 1.4 T, about an hour's sending from one
client. Their successors, in place since 2026-12-09, refuse those, and
a canister can still send them (above). So the hourly cycles watch
(`tools/check-cycles.mjs`, `.github/workflows/cycles-watch.yml`) reads
both governors and both canisters, keeps what it read in the Actions
cache, and fails on:

- a balance under the floor;
- a fall faster than 30 G an hour for a governor, or 100 G for a
  canister (an upgrade costs a canister some tens of G at once);
- a balance that reaches the floor within three days at the rate it
  fell over the last day;
- a canister frozen or uninstalled.

It runs apart from the six-hourly watch, which stays red while an
upgrade waits for its record and would hide a cycles failure.

A drained governor is frozen, not gone. Anyone holding cycles on the
cycles ledger can wake it (`dfx cycles top-up --network ic <governor>
<cycles>`), and its freezing reserve holds it for 30 days of idle cost
at the default threshold. Topping a governor up past what it uses buys
no time against a drain, which empties any balance within the hour; it
only raises what a drain burns. What it uses is about 12 G a proposal
and a little over 1 G a day idle, so the 1.4 T each held in
December 2026 lasts years of ordinary use. The cycles to keep at hand
are the operator's, on the cycles ledger, ready to deposit.

## Following it

The governor has no controllers, so it can never learn to serve a feed.
ic-git serves one for it: `GET /feed` on ic-git's raw domain
(`https://umobs-yiaaa-aaaab-agyrq-cai.raw.icp0.io/feed`) is an Atom
feed of every proposal opened, every ballot with its reason, each
threshold reached, each execution or withdrawal, and the
`ic-git#canister` record ic-git publishes after an upgrade. ic-git reads
the governor's public `proposals_page` and `log` queries (`proposals`,
of a governor from before the pages) every five minutes
and reports what changed since it last looked. A ballot replaced before
the next poll is never seen (the governor keeps each approver's latest),
so the feed shows the ballots that stood at each poll, not every ballot
ever cast. `feed_poll_governor`
(operator) polls now instead of at the next poll, and
`feed_set_governor` (operator) names the governor, which must be a
controller of ic-git -- the feed says who governs it, so it cannot be
pointed at a canister that does not. Approvers subscribe to it the way
they would to any feed; an objection shows up there with its reason.

## Checking a proposal (approvers)

Before approving an Upgrade:

1. `tools/governor.sh review <id>` -- the proposal's `commit`,
   `module_sha256`, `ready = true` and an empty `arg`, by an update, so
   the answer is certified (`status` asks queries, one replica's word;
   a ballot names only the proposal's id). A governor from before
   2026-12 has no `review`; there, `status`.
2. Rebuild that commit: `git checkout <commit> && tools/reproducible-build.sh --docker`.
   The `authority sha256` line (ic-git's governor) or the `git sha256`
   line (the git canister's) must equal `module_sha256`.
3. Read what changed since the commit ic-git runs now
   (`verified.json`'s newest entry).

Then `tools/governor.sh vote <id> approve`, or `object "<reason>"`. It
shows the proposal as `review` does, certified, and casts the ballot only
once you say yes (`YES=1` skips the question), so the ballot is never cast
on what one replica showed.

## Rehearsal

`tools/e2e-local.sh`, section "governor", runs the whole sequence on a
local replica against a second ic-git: the governor installed 1 of 1 and
made immutable (its own upgrade refused), the target handed to it alone
(its old controller refused), an upgrade proposed, staged in chunks and
executed by one approval, the IC's module hash and the target's state
checked after; the policy grown to 2 of 3 by vote; an upgrade held by an
objection (and not outweighed by a second approval) until the objector
approves instead; a withdrawal, and one by another approver after the
approvers turned it down; a handover to the governor itself refused;
and a handover to a successor, after
which the governor refuses everything and the successor can upgrade.

## Putting it in place (mainnet)

Done 2026-10-11 to 14 with `7kkwl-baaaa-aaaab-ag6rq-cai`, ic-git's
only controller until 2026-11-29, with two approvers at 1 of 2 (the
operator's key and an offline backup). Its successor,
`egbya-oiaaa-aaaab-ahgaq-cai`, with the same approvers and threshold,
was ic-git's only controller from 2026-11-29 to 2026-12-09 ("The
handover of 2026-11-29", below; its first release was its proposal 2,
v0.3.19, on 2026-12-02), and since then `kdnwp-tqaaa-aaaab-ahhaa-cai`
is ("The handover of 2026-12-09").
VERIFIED.md, "The governor", has the record. The steps, for a successor
or a rehearsal:

Each step is the operator's, from a terminal (the controller identity is
passphrase-encrypted). Steps 1 to 4 can all be undone; step 5 cannot.

1. **Release ic-git with `registry_publish_canister`** the usual way
   (tag, container build, install, record). The governor calls it after
   every upgrade.
2. **Create and install the governor** from the same tag's container
   build (`target/reproducible/governor-<commit>.wasm.gz`; its hash is the
   build's `governor sha256` line, and CI's):
   ```sh
   dfx canister --network https://icp-api.io --identity icgit-admin-encrypt create governor --no-wallet --with-cycles 2000000000000
   dfx canister --network https://icp-api.io --identity icgit-admin-encrypt install governor \
     --wasm target/reproducible/governor-<commit>.wasm.gz \
     --argument '(record { target = principal "umobs-yiaaa-aaaab-agyrq-cai"; approvers = vec { principal "3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe" }; threshold = 1 : nat32; after_upgrade = opt "registry_publish_canister" })'
   ```
   `after_upgrade` names the target's method the governor calls after
   each upgrade, with the commit and the module hash; a governor
   installed without it calls nothing, and the record waits for the
   operator. The cycles come from the identity's cycles-ledger balance (`dfx cycles
   balance`). `create` adds the new id to `canister_ids.json`, where
   `tools/governor.sh` finds it; commit that. Check its certified module
   hash equals the build's.
3. **Make it immutable**: remove its only controller.
   ```sh
   dfx canister --network https://icp-api.io --identity icgit-admin-encrypt update-settings governor \
     --remove-controller 3kq6u-eptpm-egjdi-5qvjv-twk23-m4ymt-qqrcs-tdkvy-ob7zx-x6qq3-wqe --yes
   ```
   Its certified controllers are then empty.
4. **Trial, with the operator still a controller**: add the governor as a
   second controller of ic-git, then run one real upgrade through it --
   the module ic-git already runs -- with `tools/governor.sh
   propose-upgrade <module> <commit>` (the commit it was built from,
   in full) and `vote <id> approve`. This proves the whole path
   on mainnet (staging, the chunked install, `ic-git#canister` on chain)
   while the operator can still repair anything. `propose-upgrade` first
   reads the target's `cycle_balance` and refuses under
   `MIN_TARGET_CYCLES` (200 G by default): the install is paid by the
   target, and once the governor is its only controller nothing else
   can see it running low (umobs did, at the cut; a deposit by anyone
   fixes it, `dfx canister --network ic deposit-cycles <amount> <id>`).
   ```sh
   dfx canister --network https://icp-api.io --identity icgit-admin-encrypt update-settings umobs-yiaaa-aaaab-agyrq-cai --add-controller <governor>
   ```
5. **Hand over** (irreversible): the governor alone.
   ```sh
   dfx canister --network https://icp-api.io --identity icgit-admin-encrypt update-settings umobs-yiaaa-aaaab-agyrq-cai --set-controller <governor> --yes
   ```
   ic-git's certified controllers are then exactly the governor. From
   here every change to ic-git's code is a governor proposal, and the
   only way to change the governor is a Handover it votes for.
6. **Point ic-git's feed at it**, so approvers hear about proposals and
   ballots ("Following it"):
   ```sh
   dfx canister --network https://icp-api.io --identity icgit-admin-encrypt call umobs-yiaaa-aaaab-agyrq-cai feed_set_governor '(opt principal "<governor>")'
   ```

Afterwards the extensions can judge ic-git itself: controllers == the
governor, the governor's controllers empty, and the module hash ==
`ic-git#canister` (docs/GOVERNANCE.md, section 4).

## The second governor

The git canister (docs/CANISTER_SPLIT.md, `34koz-jyaaa-aaaab-ahejq-cai`)
has a governor of its own: since 2026-12-09 `b53er-iyaaa-aaaab-ahg7q-cai`
("The handover of 2026-12-09", below), from 2026-11-29
`eba6u-dqaaa-aaaab-ahgaa-cai` ("The handover of 2026-11-29"). The first was
`3hps4-taaaa-aaaab-ahela-cai`, a second instance of the module 7kkwl
ran (`a71ff65d...641f`, installed again rather than rebuilt), with the
git canister as its target and the same approvers and threshold, 1 of
2, from init. It was put in place on 2026-11-16 by the split's step 15
the way the first was: installed, its controller removed, one trial
upgrade through it with the operator still a controller (proposal 1,
the module the git canister already ran), then the handover. Certified
from then: the git canister's controllers `[3hps4...]`, the governor's
`[]`. After an
upgrade it asks the git canister for `ic-git#git`, which the git
canister asks the authority to publish; before the cut (step 16.4) the
authority did not take that message, so the trial's record publish
failed as expected, and proposal 2, a same-module install after the
cut, published the first `ic-git#git` record (2026-11-16, Sepolia tx
`0x8cd09003...de7c`). Proposal 3 (2026-11-17) was its first real
release, v0.3.12, proposal 4 the next, v0.3.13, proposal 5 v0.3.14,
proposal 6 v0.3.15 (both 2026-11-18), proposal 7 v0.3.16
(2026-11-22) and proposal 8 v0.3.17 (2026-11-29), its last release
before its handover, proposal 9. Its successor's first release was
eba6u's proposal 2, v0.3.18 (2026-11-30), proposal 3 v0.3.23
(2026-12-05) and proposal 4 v0.3.26 (2026-12-09), its last before its
handover, proposal 5. `tools/governor.sh`
names the governor it was run for in the next-step hints it prints: a
vote cast without `GOVERNOR=` goes to ic-git's governor, which has no
such proposal and says so.
The clients pin it beside this one (`DEFAULTS.gitGovernor`);
`verified.json` records it under `git_canister.governor`, and
`tools/check-module-hash.sh` checks it as it checks this one.
`tools/governor.sh` drives it with `GOVERNOR=git_governor`, the name
`canister_ids.json` holds it under. It has no feed yet: its `proposals`
and `log` are the public record.

## The handover of 2026-11-29

Both governors were replaced by governors installed from v0.3.17's
build (`b404b94e...8a7d`, `governor-26ecced.wasm.gz`, which CI built to
the same bytes), with the ingress filter and `cycle_balance` ("Its
cycles"): `egbya-oiaaa-aaaab-ahgaq-cai` for ic-git and
`eba6u-dqaaa-aaaab-ahgaa-cai` for the git canister, each with the
approvers and threshold of the one it replaced, 1 of 2. Each went the
way the first was put in place, with the operator's key between the old
governor and the new, so a trial could run while the key could still
repair anything:

1. The new governor created with 2T cycles and installed with its
   target, approvers and threshold; then its only controller removed.
2. The old governor's Handover named the operator's key, `3kq6u-...`,
   the target's only controller (3hps4's proposal 9, 7kkwl's proposal
   12), on one approval. The old governor is inert since: its `info`
   says `handed_over_to`, and it takes no change.
3. The key added the new governor as a second controller, and the new
   governor's proposal 1 installed the module the target already ran
   and published its record (`ic-git#git`, Sepolia block 12240136;
   `ic-git#canister`, block 12240167).
4. The key set the new governor as the target's only controller, its
   last act as one. For ic-git, `feed_set_governor` then pointed the
   feed at it.

The git canister went first. Neither canister checks the other's
controllers once the authority has named its git canister
(`peer::name_git`), and each canister's `registry_publish_canister`
takes any controller, so the time under the key changed nothing else.
A `propose` from someone who is not an approver now traps in
`inspect_message`, before the governor pays for it. The old governors
keep their cycles and answer reads, and nothing can change them. The
clients pin the new two (`DEFAULTS.governor`, `DEFAULTS.gitGovernor`);
a client from before those pins judges both canisters ungoverned
(warned, never blocked) until it updates. `tools/governor.sh` names
them `governor` and `git_governor`, as it named the old two.

## The handover of 2026-12-09

Both governors were replaced again, by governors installed from
v0.3.26's build (`a5e48260...367c`, `governor-aba98c7.wasm.gz`, which CI
built to the same bytes): ic-governor 0.2.0, which refuses a read sent
as an update, holds each sender to a day's allowance and each proposer
to two open proposals ("Its cycles", the findings of the 2026-12-05
review), and calls `registry_publish_canister` after each upgrade
because its install argument names it (`after_upgrade`), where the
governors before it called it unasked. `kdnwp-tqaaa-aaaab-ahhaa-cai`
for ic-git and `b53er-iyaaa-aaaab-ahg7q-cai` for the git canister, each
with the approvers and threshold of the one it replaced, 1 of 2. It went
as on 2026-11-29, step for step, the git canister first:

1. Each canister was first upgraded to v0.3.26 by its old governor
   (eba6u's proposal 4, egbya's proposal 8), so the trial below
   installed a module already on chain.
2. The new governor created with 2T cycles and installed with its
   target, approvers, threshold and `after_upgrade`; then its only
   controller removed.
3. The old governor's Handover named the operator's key the target's
   only controller (eba6u's proposal 5, egbya's proposal 9), on one
   approval. The old governor is inert since.
4. The key added the new governor as a second controller, and the new
   governor's proposal 1 installed the module the target already ran.
   For the git canister the authority answered the record ask with the
   transaction that had recorded that module that morning (Sepolia
   block 12303567) and sent nothing, as it does for a record it holds;
   ic-git published `ic-git#canister` again (block 12303708).
5. The key set the new governor as the target's only controller. For
   ic-git, `feed_set_governor` then pointed the feed at it, and a poll
   read its first three events by `proposals_page`.

A `propose` from someone who is not an approver traps in the new
governors' `inspect_message`, and so does a read sent as an update
("is not an operator"), before the governor pays for either. The old
two keep their cycles and answer reads. The clients pin the new two
(`DEFAULTS.governor`, `DEFAULTS.gitGovernor`, core 1.1.0); a client
from before those pins judges both canisters ungoverned (warned, never
blocked) until it updates. `tools/governor.sh` names them `governor`
and `git_governor`, as it named the old two.
