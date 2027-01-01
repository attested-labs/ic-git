# Tenancy -- accounts, ownership, membership, votes, and who pays

ic-git started single-tenant: one allowlisted operator created repos and
minted push tokens, and the canister paid for everything out of its own
cycles. This document describes the multi-tenant model that replaces it,
implemented in `crates/authority/src/tenancy.rs`, `ledger.rs`, and `apps.rs`.

## The one rule

A tenant pays, in cycles, for what their repo costs the shared canister, and
an action that would overdraw is refused before it runs. Balances are
prepaid and held by this canister, so a deposit literally becomes canister
cycles: ic-git cannot be drained by its tenants, because the only cycles it
spends on a repo are cycles that repo's owner already paid in.

## Identity

Everything is keyed by principal. The same principal works from a wallet in
the browser (the console in `browser/index.html`, signing through the IC
signer standards, which OISY implements) and from `dfx` on the command line.
Git itself stays on HTTPS with per-repo push tokens; a canister cannot speak
SSH, and a relay that could would hold exactly the standing credential this
design refuses to have. What SSH gives -- a push authorized by a key that
never leaves your machine -- comes instead from signed pushes (below):
stock git signs a push certificate with your SSH key, over HTTPS.

### Push tokens

A push token is the password git presents; `create_push_token(repo, days)`
mints one for a writer of the repo, returns it once, and stores only its
sha256. Every token expires: `days` defaults to 30 and is capped at 365, so
a token that leaks stops working on its own even if nobody notices the
leak. Tokens minted before expiry existed were given 30 days from the
upgrade that introduced it (September 2026) and have since run out.
`list_push_tokens(repo)` shows the live ones
by id -- the first 16 hex characters of the hash, which names a token
without being usable as one, so the list is public -- with who minted
each and when it expires, and `revoke_push_token_id(id)` revokes one
without holding it (`revoke_push_token(token)` still works for a holder).
A repo holds at most 20 live tokens at once; mint past that and the
call asks you to revoke one first. Expired tokens are swept out, up to 64
at a time, whenever a token is minted, so the shared token map stays
bounded by the number of repos and no single call does unbounded work. The console shows
the list, with a revoke button on each, under the mint form, and after a
mint says when the new token expires.

A token lasts only as long as its minter may write. Removing a writer,
re-adding one as a voter, or transferring the repo revokes the tokens
minted by whoever lost write access (a previous owner keeps theirs only
if they are an operator). A token that records no minter is left to
expire instead.

A dead token record can never authorize again, and no listing shows it
or revoke can remove it: one that does not decode (only a bug leaves one),
or an old-format bare repo name, which only a rolled-back wasm could write
now. Operators list them with `dead_push_tokens` and remove one by id
with `purge_dead_push_token`, which refuses any live record.

### Signed pushes

A token can be bound to an SSH public key at mint:
`create_push_token(repo, days, opt "ssh-ed25519 AAAA...")`, or the key
field in the console's mint form. A push with a bound token must carry a
git push certificate signed by that key, so the token alone -- in a leaked
URL, a CI log, a shell history -- pushes nothing. git does the signing:

```
git config gpg.format ssh
git config user.signingkey ~/.ssh/id_ed25519.pub
git config push.gpgSign if-asked
```

The receive-pack advertisement offers `push-cert=<nonce>`, and git then
sends a certificate listing each `<old> <new> <ref>` update with the nonce,
signed with the key (OpenSSH's SSHSIG format, namespace `git`). The canister
checks, before the pack is read, that the nonce is one
it issued for this repo within the last 10 minutes (an HMAC under a secret
seed, as git's own `receive.certNonceSeed`), and that the signature is by
exactly the bound key; the updates it then runs are the ones in the
certificate. A refusal reaches git as `! [remote rejected] <ref> (<reason>)`,
the reason saying what to fix, and the push is charged for its bytes,
as every push refused once it is taken in is (since 2026-11; before, a
push refused here cost nothing). Only `ssh-ed25519` keys are accepted. `list_push_tokens` shows
each token's bound key, and the console its fingerprint.

`set_require_signed_push(repo, true)` (owner; the console's "require
signed pushes") makes the repo refuse pushes with any token that is not
bound to a key. It is off by default.

## Roles

| Role | Granted by | May |
|---|---|---|
| Owner | creating the repo, or accepting a transfer | everything below, plus manage members, config, deploys, and votes threshold; pays |
| Writer | owner, `add_member(repo, p, "writer")` | push, mint and revoke tokens |
| Voter | owner, `add_member(repo, p, "voter")` | while the repo requires votes: cast ballots on commits (what deploys and is served) and on policy changes (the threshold, the voters, the owner, the deploy and site configs) |
| Operator | controller or the legacy admin allowlist (never ic-git itself) | act on any repo; charged nothing |

What a repo keeps besides its objects is bounded, since none of it is
paid for and all of it is read whenever the repo is touched, by the
hourly rent tick for one: at most 32 writers and 32 voters besides the
owner, each role its own places (a member moves to a role that has a
place; until 2026-12 one limit of 32 held both, and an owner, who adds
writers alone even on a governed repo, could fill it with writers and
keep a vote from adding a voter); a deploy's `source_path`
and a site's root of at most 512 bytes, with no control character in
them (since 2026-12, for a path set from then on: a newline in one names
no file, and read as text of its own wherever the path was shown), in
the configs and in a pending policy change that names one; at most 8 pending policy changes for each
approver, so 264 at the very most; at most eight domains. Until 2026-11
the members and the paths had no limit, and with them neither had the
pending changes.

Repos created before tenancy existed have no owner and are treated as
operator repos: exempt from every charge, writable only by operators.

A repo is exempt while its owner is an operator, read live on every
charge: an owner removed as controller or from the allowlist pays from the
next charge on. Rent is not back-billed: the rent clock of an exempt repo
keeps moving, so rent starts when the exemption ends. Pushes to an exempt
repo are free but still count toward its stored bytes, so that rent covers
everything the repo holds. Bytes pushed before v0.3.1 to an operator-owned
repo were not counted.

## Money

`get_pricing` returns the table; operators retune it with `set_pricing`.
Defaults are round numbers above the IC's own rates so the canister runs at a
margin:

| Charge | Default | When |
|---|---|---|
| create_repo | 1B cycles | on creation; also what "positive balance" means |
| push | 100M + 5K per byte the push stores, or its read's and checks' cost if more, + 5K per byte of the deploy job it hands over (below) | after the pack is read and the push checked, and before it is stored (refused as `[remote rejected]`, with the reason); a push the owner's balance does not cover is not taken in at all (below) |
| site domains | 100M (the push base), and the DNS lookups | each `set_site_domains` by the owner that the git side takes; refunded when it refuses. The lookups of the domains a list adds (two a domain, about 92M cycles each on a 13-node subnet) are paid whatever they find |
| site host | 1.5T, then 1T top-ups | each `set_site_host` that creates one; each time the rent timer finds it under 0.5T, once a day at most. Not in `set_pricing`: they are cycles the host holds, and what it holds is the owner's again when it is deleted, up to what the owner paid in (section "Site hosts") |
| copy to a site host | 100M + 5K per byte sent (the push prices) | each step of a copy, before its bytes go: the blobs the host does not hold yet and the pages staged. Out of the hour's allowance of push fees; a copy the owner does not pay for is not made (section "Site hosts") |
| storage rent | 5K per byte-year of what the repo's pushes stored | hourly timer, pro rata |
| EVM action | 50B | each deploy or registry publish (a t-ECDSA signature plus RPC outcalls) |
| gas markup | 1% (100 bps) | on what each EVM transaction's gas cost, from the gas balance rather than cycles (below); at most 100%; optional in `set_pricing`, null keeps the default |
| job or record artifact asked for | 5K per byte carried from the git side (the push price) | each `deploy_now`, `evm_registry_publish` and `evm_registry_publish_site`, once the job or the artifact is here and before the action is charged; not refunded when the action then fails. Asked for only when the owner's balance covers the action. A push pays for its job as the push row says; a job built for an approval that no push paid for is charged at this price as it arrives (section "Votes") |
| IC deploy | 5B | each install from the deploy queue; the queue takes 24 jobs a day for a repo from its pushes and approvals (below) |
| git canister floor | 1T | not a charge: under it, the rent timer tops the git canister up (below); optional in `set_pricing`, null keeps the default |
| push fees an hour | 2T | not a charge: the most push fees one owner is charged in an hour (below); at least the most one push can be charged, 1.55T at the default prices; optional in `set_pricing`, null keeps the default |

The table also holds the float's sizes, which are not charges either:
`float_target_txs` (1000), `float_floor_txs` (500) and
`float_margin_txs` (10), how much ETH ic-git keeps in its EOA, counted
in transactions at the measured cost of one (docs/EVM_GAS.md, section
5). Each is optional in `set_pricing`, null keeping the default; a floor
over the target, or a target of 0, is refused.

A push that moves the deploy branch of a repo with a deploy config is
charged as well for the deploy job of its tip, at the price of a byte
the push stores, since the git canister reads, proves and sends every
byte of it to the authority: the artifact each configured leg deploys
and the commit and trees that prove it (they count toward no rent; the
job is not stored). With votes required the job is built once the tip
is approved, and paid for by the push all the same; a tip nobody
approves is not built, and its deploy status says it waits. A cover
that does not pay for the job refuses the push, with the reason, and it
is charged as an unreadable pack is. An artifact that, with its proof,
would take the job past 32 MiB (what the governor takes for a module)
is not read, proved or sent: its leg carries the reason, and the deploy
fails with it. A leg's reason crosses with the job, and counts toward
the 32 MiB as an artifact would. The job is measured as part of the
push's read: the commit and the trees on each leg's path are inflated
under the read's meter, held to its instruction limit and to the
balance, and charged with it. Until 2026-12 the job was built and sent
uncharged, on every push to the deploy branch, a votes-gated repo's
unapproved tips included, so a commit of a few bytes over a large
artifact cost the git canister tens of billions of cycles for a base
fee; and one over 32 MiB was built and kept whole before the authority
refused it (an audit high). The authority queues at most 24 jobs a day
for a repo (`SUBMITTED_JOBS_PER_DAY`, a UTC day): each is a deploy
charged to its owner, and nothing else bounds what a git canister that
submitted jobs for commits nobody pushed could charge for a repo that
requires no votes. One past it is refused, its status says why, and
`deploy_now` still deploys.

A push is charged for the bytes it stores, and never less than the bytes
of the request. The pack is read first: every object is inflated and
every delta resolved, nothing stored, and what its new objects come to
as the store keeps them (zlib of each whole object; the store keeps no
deltas) is what the push pays for and what the repo's rent counts.
Objects the store already has add nothing. For a pack of whole objects
that is the pack's own size, as before. A pack of deltas stores more
than it sends -- a one-line change to a large file arrives as a few
bytes and is stored as the file again -- and pays for that; until
2026-11 it paid for the few bytes, and a delta copying a base many
times over stored megabytes for the price of a hundred bytes. A pack
that cannot be read is refused and charged for its own bytes, as
before. Two limits bound the reading: no object over 64 MiB inflated,
and no pack whose objects, with the bases its deltas are applied to,
come to more than 256 MiB inflated; nothing is inflated or built past
the size its entry declares. A third bounds it in instructions
(below, "Reading a pack is paid for too").

Who pays is settled before anything is read: the git canister takes in
no push it would not be paid for (2026-11, audit item 5). Until then a
push was charged once its pack was read, and a charge the authority
refused left the git canister to pay for the message and the reading,
as often as a writer of a repo whose owner held nothing cared to send
one. The git canister now holds what each owner's balance covers, as
the authority writes it: the balance rounded down to its top four bits
(never more than it, and more than seven eighths of it), how much the
authority had charged the owner for pushes in all when it took it, and
the push prices. Both count, for each owner, the charges answered for
pushes the git canister's policy named them as paying for, and the git
canister takes those the authority had not counted when it took the
cover off it, so a charge comes off once, whichever arrives first. It refuses a push the cover does not
pay for at the request's size, and every push to a repo behind on rent,
at the ingress filter and again before the pack is read, uncharged. The
advertisement says so first, where git shows it (`remote: insufficient
balance for push: ...`); a push that gets past it to the filter gets
the gateway's own error page. While a push is being charged its fee is
held against the cover, so a second push is not paid from it too; a
hold nothing settles (its message trapped after the charge) lapses
after 20 minutes. The authority writes a cover again when the rounded
balance moves (a debit of under an eighth of it moves it seldom), at
every deposit or refund, at a price change, and when an operator is
added or removed, whose repos pay nothing; a deposit is seen a moment
after it lands. (A deposit that only put back what pushes had spent,
within one rounding, wrote no cover until 2026-11: the git side, which
counts the charges it saw off the cover it holds, went on holding the
cover spent, and refused every push though the balance was there.)

Reading a pack is paid for too. The read is the canister's work: every
object inflated, every delta built, hashed and deflated, which on a
local replica (2026-11) came to about 800 cycles a byte of a delta's
object. A few hundred bytes of delta on a stored base ask for an
object of 64 MiB, and building one took the whole 40 billion
instructions a message has, about 40 billion cycles: the message
trapped, which undid its charge, so the canister paid for all of it and
the pusher for nothing, as often as they liked. The push's checks are
the canister's work too: the walk of the repo's history that its
connectivity check stops at, the walk of what the push brings, and the
fast-forward walks, which until 2026-11 ran after the charge, unmetered,
at every push that set a ref, so a push charged for a few hundred bytes
walked the whole repo. Now both run before the charge, metered as one:
checked at every entry of the pack (an empty one inflates nothing, and
a pack of a few hundred thousand of them is work all the same), every
object a walk reads, and every step of work, 64 KiB made or 4 KiB of
zlib read (a stream can be padded with deflate blocks that hold
nothing, which cost thousands of instructions a byte and make nothing).
They stop at 30 billion (`the push takes more than ... instructions to
read and check, ...; push it in parts`), and at each check once what
the push would be charged is more than the cover has left; an object
being deflated counts what it has come to so far. The work since the
last check may take the charge past the cover by that much: the
authority then finds the fee more than the balance, and the push is
refused and charged what the balance holds. Every object is stored
with a zlib stream deflated here, never the client's (Operator notes,
"Stored streams"), so no later read pays for a padded stream's padding
again. It is deflated at zlib's default level, as git deflates, so it
stores about what the client's stream would have: measured, some 600
instructions a byte of source or wasm, and up to 2,200 for content of a
few letters (20 billion for the 12.9 MB of two letters a request of 2
MiB can bring), all part of the read the push pays for. The walks that
run after a push is charged (the approval walk of a votes-gated site) read a
commit's tree and parent lines, not its message. A push is charged the
push base and the larger of its bytes' price and its read's cost, at a
cycle an instruction (the price on a subnet of 13 nodes; a larger one
charges the canister more for each). A pack of ordinary files and
deltas reads for far less than its bytes cost, and pays as before; a
pack that inflates to much more than it stores pays for the reading.
Rent counts the bytes alone. The 30 billion leave room in the message
for the work up to the charge; what comes after it (storing the
objects, moving the refs) runs in a message of its own, in the git
canister after the authority's answer, and in the one-canister build
after a call to itself, so a trap there does not undo the charge.

The authority charges what the git canister asks it to, and checks what
it can of that (2026-11, audit item 7): a git canister that was not
reading pushes could otherwise charge any owner anything, and every
charge goes to the pool that funds the git canister. A charge for more
than 264 MiB, or for a read of more than a message's 40 billion cycles,
is more than any push comes to, and is refused: a pack's objects come
to at most 256 MiB inflated, and what storing them adds over that is
under 4 MiB (the git crate's pack tests measure it). And no owner is
charged more for pushes than `push_fees_per_hour` allows, 2T by
default: an allowance their push fees spend, each fee coming back
evenly over the hour after it, so at most 2T at once and 2T an hour
after that. The allowance must be at least the most one push can be
charged (1.38T at the default prices), so every push fits in an hour;
a table under that is refused, and one stored before is held to that
much.

The git canister holds the allowance as part of what an owner's
balance covers: the cover it hears is the lesser of the two, so it
takes in no push the allowance would not pay for, and refuses one as
it refuses a push over the balance (`insufficient balance for push`),
uncharged and unread. It counts what pushes spend of the cover, and
not what comes back of the allowance, so the authority writes the
cover again whenever the allowance holds a charge back, an hour after
that, when it is whole, and at the hourly rent tick for every owner
whose allowance is not whole (allowances are kept in stable memory, so
an upgrade forgets none). A push read on a cover written before the
allowance, or since spent, and over what is left, is refused as
`[remote rejected]` with how long the allowance takes to come back for
it, nothing stored, and charged as a push over the balance is: for its
request and its read, up to what is left.

A push the git canister takes in and then refuses is charged for its
request's bytes, which the cover was found to pay for, and its read as
far as it went: a request that is not one, a push on a token that
stopped authorizing since the filter took it in (revoked, expired, its
minter no longer a writer), a push refused for its signature, a pack
that cannot be read or was stopped while it was, a pack that stores more
than the balance pays for, a push the authority refused although the
cover paid for it. Such a charge stores nothing and counts no rent, and
takes what the balance holds when that is less than the fee, rather
than nothing. Until 2026-11 the first three cost nothing, and a writer
could send 2 MiB of them as often as they liked (the second by sending
a burst, revoking the token, and minting another). A token revoked, or
ended by a change of writers, or expired, stays on record for 10
minutes, longer than any push taken in on it can wait to run, and a
repo may have had at most 60 tokens in any 10 minutes; a push on a
token never the repo's, or ended longer ago, was not taken in, and is
refused for nothing. So is a call from another canister refused because
its token no longer authorizes, or because the cover no longer pays for
it: it came through no filter, cost this canister no ingress, and
charging for it would let anyone who once held a token charge the repo
by calling. (On a token that authorizes, such a call is charged as any
writer's push is: its token's holder may push.) A push refused while the git side is
frozen for its move is charged nothing: the pusher could not know, and
the filter and the advertisement refuse it too. Nor is one at a site's
own domain, which the filter now refuses: until 2026-11 it took one in
by its path, and its token's holder could send 2 MiB of it for
nothing.

A repo's push policy names who pays, and the authority writes the
payer's cover before it. Each charge says who the git side's policy
names, and the authority counts the charge to them, as the git side
does, whoever paid it; when that is not who pays (an operator added or
removed as a controller, which no call shows the authority, a repo
handed on, a git canister rolled back and upgraded again) it writes the
policy again, and both covers. Left over: a debit at the authority
(rent, a deploy) is not seen until its write lands; a charge whose
answer was lost (the authority stopped for an upgrade answers none) is
not seen until the next cover, and refuses its push uncharged, its fee
held for 20 minutes, so a payer has no more pushes read meanwhile than
the cover pays for (a push refused once read is held the same way, at
what its read is charged, from before the authority is asked); a
charge never delivered (the authority stopped)
leaves that read unpaid; and pushes sent together all pass the filter
before the first one's hold is seen: the filter cannot write, so it
sees the cover as it was, and a hold is seen once its push reaches its
charge, after its read. Those the cover no longer pays for when they
run are refused unread and charged as refused, what the balance holds
up to each one's fee, so a burst costs its payer the cover, and the
canister pays for the messages past it: as many as the subnet takes in
meanwhile, a few thousand small ones a round, for a round or two, or
longer while a long message holds the canister (a push's read runs for
up to 15 rounds). Each costs the canister its ingress (1.2 million
cycles and 2,000 a byte, on 13 nodes) and its refusal, some millions of
cycles, while a fee is 100 million and 5,000 a byte: it is a payer with
little more than one fee in the balance whose burst costs the canister
many times what it pays, up to some tens of billions of cycles a burst.
A margin the filter asks above the fee (some tens of billions of
cycles) would have the balance pay for that, at the price of a push
needing that much more in the balance; it is not in place. A push
refused after its repo is handed on, before the git side hears of the
new owner (moments), is charged to the new owner, though the old
owner's cover bounded its read. A push is charged the larger of its
bytes' price and its read, not both: one whose read costs about what
its bytes do costs the canister its ingress on top, so its payer pays
five sevenths of what the canister spends at the least. The pushes of
an exempt repo (an operator's) are charged nothing, their reads
included: its writers are the operators' to choose.

A branch moves forward only: a push that is not a fast-forward of the
ref it names is refused (`non-fast-forward`; `--force` does not change
that). The rule holds a ref while it exists, so a branch is rewritten by
deleting it and pushing it again, and any writer may: except the deploy
branch (the repo's HEAD, `main`), which a push cannot delete. What the
site serves and the app runs follow that branch, and with votes required
the approvals are looked for along it, so its history is the one that
is kept. Until 2026-11 it could be deleted like any other, and a delete
and a create in one push replaced its history outright. Nothing but a
push moves a ref, an operator's hand included, so what is pushed to the
deploy branch stays in its history: a commit there is undone by a commit
on top of it. Until 2026-12 an operator's hand could (an audit medium):
`set_ref` set any ref to any commit, with no fast-forward check, no feed
entry and no deploy job, and an import could be run again into a git
canister in service. `set_ref` and `put_object` are gone, and a git
canister imports no more once it has thawed after an import
(docs/CANISTER_SPLIT.md, step 13); a ref moves by a push, or by a voted
upgrade, which is public.

One call moves the deploy branch another way, and it is the owner's:
`reset_history(repo, commit)` on the authority sets the branch to a
commit that need not descend from it, one already pushed to another
branch of the repo. It is how a repo's history is replaced: begun again
from one commit, under other terms, or without something that should
never have been pushed. Moving the branch would not be enough for that.
The objects are one store for every repo, and any of them is given to
whoever names its id (the `get_object` query, a fetch that asks for it,
`/api/<repo>/commit/<id>`), so a history no ref reaches is still read by
anyone who holds an id from it, and every record made of a commit holds
one. So the reset withdraws what it leaves behind: each commit the old
tip reached that no ref of any repo reaches afterwards is marked
withdrawn, and the canister gives a withdrawn commit to no one, by any
route, and takes it in no push, to this repo or another. The answer is
how many were withdrawn. This is not undone.

A withdrawn commit is erased: its bytes are gone from the store, and
its id is kept so that it is not held again. The reset erases no tree
and no file: the new history shares what it shares, and the id of one
it does not share is learned from a withdrawn commit or from the bytes
themselves, which whoever has them needs no canister for. Those are
erased by a sweep of the store (below). A commit another ref still reaches is kept, in this repo
(a branch or a tag left on the old history: delete it first, by a push)
or in another (a repo that was pushed the same history holds it until
it is reset too). And a commit that no ref reached before the reset
either, left by a branch since deleted, is not on the walk and is not
withdrawn; a branch set at such a commit again is read through, and is
refused where it rests on one that is.

Who may: the owner, and no operator in the owner's place, which is the
one repo call an operator's hand does not reach; a repo with no owner
(the canister's own) is an operator's. Not while the repo requires
votes or is governed: voters approved commits of that history, and the
site and the app follow their approvals along the branch. A wallet
shows the call for what it is (`REPLACE THE HISTORY ... WITHDRAWN`).
Nothing is charged. The walk is of every ref's history in the store,
within one message; a store too large for that refuses the reset
whole. Afterwards the site is the new tip's, a site host is sent the
new copy, and no deploy is begun: `deploy_now`, or the next push. Open
pull requests stay open and compare as sharing no history. Records on
chain that name a withdrawn commit name one the canister no longer
gives out, and `tools/verify.mjs` fails on them until the record is
published again at a commit of the new history.

    dfx canister --network ic call <authority> reset_history '("<repo>", "<commit>")'

A sweep erases everything in the store that no ref of any repo reaches
(`sweep_objects` on the git canister, an operator's; crates/git/src/
sweep.rs): the trees and files a replaced history left, what a deleted
branch or tag held, what an upload stored and never landed. It is the
one thing that takes objects out of the store, and it can take nothing
a repo has: it first walks from every ref of every repo to everything a
clone of it would be sent, and only then goes through the store and
erases what that walk did not meet, each object's mark with it. It runs
on a frozen store, so that nothing lands between the two parts: pushes
and uploads are refused while it runs (minutes), reads and sites go on.
A page a call, until it answers `done`; a thaw or an upgrade before
then drops the walk, and the next call begins again. Afterwards a
commit only a deleted branch or a closed pull request held is gone, as
after `git gc`, and a link to one answers that there is no such object.
A repo's `storage_bytes`, and the rent counted on it, is of what was
pushed and does not go down.

    dfx canister --network ic call <git> freeze
    dfx canister --network ic call <git> sweep_objects
    dfx canister --network ic call <git> unfreeze

A commit is read as git reads it, and only so: its tree on its first
line, its parents on the lines right after it (crates/types/src/
commit.rs, which every reader here goes through, the proof checker on
the authority's side included). git takes no `tree` or `parent` line
from anywhere else in the header, and a push that brings a commit with
one is refused (`a commit names a parent out of its place` or `more
than one tree`): such a commit would be one history to git and another
to a reader that took the line. Until 2026-12 one reader here did (an
audit finding): it took the last tree line and every parent line, so a
commit whose history to git was an older commit's, with the tip named
on a line after its author, passed the fast-forward check and moved the
deploy branch back, and a site could serve a tree git did not show its
reviewers.

A tree likewise has git's form or no reading (crates/types/src/tree.rs): each name once, the entries in git's order, each mode one git writes. A push that brings a tree that has not is refused, in a pack or in an upload's parts (`tree <id>: it names 'index.html' twice`). And a tree is read only in that form, by everything that reads one (crates/git/src/object.rs `tree_entries`): a path in a commit, the site and the pages it certifies, a site host's copy, the API's listing and its files, the diff, a deploy's proof, and the walk that says a pushed tip is whole. So no two of them can take different entries of one tree. The form is asked where a tree is read, not only where its bytes arrive, because the store is one for every repo and keeps everything: until 2026-12 a tree was not checked at all, one with a name twice was one file to the diff (the last of the name) and another to the site (the first), and after the check of what a push carries (2026-12) a tree stored before it could still be named by a commit pushed later, which brings no tree (an audit finding, twice). What that means for a tree stored before:

- A push whose new tip comes to rest on one is refused, by the tree's id and what is wrong with it (`tree <id>: it names 'page' twice; it was stored before trees were held to git's form, and no new commit may rest on it: commit its directory written afresh`). So is an `ic-stage` of such a tip. "New" is a commit no walk of any repo's refs has read: its own tree and every directory under it are read in git's form, a directory its parent holds and it left unchanged included, unless a walk has marked that directory as read so.
- History is left as it is. A commit the refs already reach is not read again for its trees, so a repo with such a tree in an old commit keeps its refs, is cloned whole (a clone sends a stored tree as it is, every object it names with it) and takes pushes on top; a ref may be set to a commit of that history. The marks are of the store, so a commit another repo's refs reach is history here too. A push on top is taken when the directories of the new commit are in git's form: git writes a directory afresh when anything in it changes, so the one that is not must be changed (or removed) in the new commit.
- Nothing is served, listed, compared or deployed from one. A site has no directory there: no path under it answers and no page of it is certified or copied to a site host, the rest of the site is served; `/api/<repo>/tree`, `/blob` and `/diff` refuse a commit at that tree by what the tree is; a deploy leg whose source path runs through it has no proof and is refused. A site served from a commit of old history loses what is under such a tree at the release that carries this.
- `unformed_trees` (operators) lists them: it walks the store a page at a time, from `(null)` and then after the oid each page names as `next`, and names each stored tree that is not in git's form as `<oid>: <what is not>`. It changes nothing. Run it before the release that carries this, and after.

An annotated tag likewise: its object is the one on its first line
(crates/types/src/tag.rs, which every reader here goes through), and a
push that brings a tag not in git's form is refused, in a pack or in an
upload's parts: a first line that is not `object` and an id (`a tag
does not start with its object`, `a tag's object id is malformed`), no
`type` line after it or no `tag` line after that, or a second `object`,
`type` or `tag` line in the header (`a tag names more than one
object`). What follows the header's empty line is the message, a
signature with it, and is free text. Until 2026-12 a tag was not
checked, and one reader took the first `object` line of the header
wherever it stood while another took the first line alone, so the walk
of what a push must bring and the walk of what the refs reach could
follow one tag to two places (an audit finding). A tag stored before
then is read the same one way: the object on its first line, or, where
that line names none, nothing at all; such a tag is an object that
leads nowhere (a clone is sent the tag alone, and a rev that names it
is refused as naming no commit).

A push's checks cost what the push brings. Every command is checked for
objects it reaches that the store does not hold, and an update for being
a fast-forward; the commands of one push share that work: the history
the refs reach is read once, and the fast-forward checks may load
100,000 commits between them, past which a command is refused with that
as its reason (a fast-forward is found within the commits it adds, so
one push adding more than that to a ref is pushed in steps). Until
2026-11 each command walked every object the repo holds, so a push
naming a thousand refs, charged as the few kilobytes it is, was a
thousand walks of the repo.

A push sets or deletes at most 500 refs (receive.rs `MAX_COMMANDS`); one
that names more is refused where it is read, and a mirror of a repo with
more branches and tags than that is pushed in several. Every command is
asked of the read's meter before anything is read for it, and a tip is
read once however many commands name it: the type a branch's tip must
have (a commit) is the one the connectivity walk read it as. Until
2026-12 each command naming a branch read its tip's whole stored value
again to learn that type, and a command whose tip an earlier one had
walked never reached the meter: a few kilobytes naming hundreds of new
branches at one large commit read it hundreds of times over, uncounted,
and could run the message to its limit before the charge (an audit
high). The store reads a value whole or not at all (ic-stable-structures
0.7 has no read of part of one), so what a walk has read is kept rather
than read again.

A submodule is pushed as git pushes it: its entry in a tree names a
commit of another repo, which is not asked for in the push and not sent
in a fetch (`git clone --recurse-submodules` fetches it from the URL in
`.gitmodules`, wherever that is). A site does not serve what is under
one. Until 2026-11 the entry's commit was asked for with the tree's
files, so a repo with a submodule could not be pushed.

A push whose request cannot be read is refused and charged for its
bytes, and a command naming a ref outside `refs/` (`HEAD`, a bare
`main`) is such a request: the whole push is refused with the reason.
Until 2026-11 that name was found only when the ref was written, after
the charge, and the canister trapped there: the pusher paid and was told
nothing. (For a while after, such a request was charged nothing; see
"who pays" above.) A ref the
store refuses at that point is now that ref's refusal (`! [remote
rejected]`), beside whatever else the push did.

The gas of an EVM transaction is paid on the other chain by the
canister's EOA, and each tenant pays it back from a gas balance held in
that chain's asset on the IC side (docs/EVM_GAS.md): ckETH for Ethereum,
ckSepoliaETH for Sepolia, deposited with `deposit_gas` (Funding,
below). Before a
transaction is signed, the most it may cost, its gas limit at the fee
cap with the markup (`gas_markup_bps`, 1% by default and at most 100%)
on it, is reserved from the balance of the principal who pays the
repo's cycles, and the send is refused if the balance is short. It is
refused too when ic-git's own EOA could not cover it with every other
open hold and a margin of ten transactions (`get_gas_float`); the
operators refill the EOA, and the send can be retried then. The receipt
then charges the gas it used at the price it paid, with the markup, and
gives back the rest. What the markup collects beyond what refilling the
EOA costs is credited back to the balances it came from
(`gas_credit_surplus`). A deploy's gas limit, which is its owner's to set (`set_evm_deploy`; on a
governed repo the voters', `EvmDeploy`), is at least 53,000 and at most
10,000,000: enough for a contract of the largest size the chain takes,
with room for its constructor. At the deploy it must also cover what the
init code uses before it runs (21,000, 32,000 for the creation, and what
its bytes cost, by EIP-2028, EIP-3860 and EIP-7623), or the deploy is
refused before anything is signed. A tighter limit holds less of the balance
while the transaction is out, and costs no less once it is mined. The
cycles charge, `evm_action`, pays for the signature and the outcalls
alone. Until 2026-11 the limit had a floor and no ceiling, and from then
until the gas balance a cycles rate per unit of gas limit, `evm_gas`,
stood for the gas; it defaulted to 0 and charged nothing.

A deploy's EVM leg is two actions when a registry is set: the deploy,
and the registry record of it that follows, each a signature and a
transaction, each charged an `evm_action` and each holding the gas
balance for its own gas limit. The record's charge
comes back whole when the deploy is skipped or fails, since nothing is
published then. Until 2026-11 the leg was charged the deploy alone and
the record's transaction, a million gas of limit, came free with it.

An EVM action is charged up front, and a failed one gives back what it did
not use:

- **Failed before any outcall** (no config, no registry, the send lock
  held or kept for ic-git's own record, artifact would not decode, or is
  more init code than a chain takes: 49,152 bytes) or a deploy skipped
  as already deployed: the whole charge comes back, and nothing is held
  of the gas balance. A record of ic-git's own that had to wait for the
  lock goes before any other send (docs/GOVERNOR.md). So does a send
  whose payer's gas balance is under what it would hold at the lowest
  fee a send is signed at (the tip floor, 1 gwei unless the operators
  set another), unless a hold of theirs is open: it is refused before
  the send lock is taken. The lock is one for every repo and is held
  through the chain reads; until 2026-12 a caller with no gas balance
  held it for those seconds as often as it asked, and another repo's
  send that began meanwhile failed.
- **No provider can hold the transaction** (a nonce, fee or balance read
  failed, the gas balance or the float could not cover it, the signature
  failed, or a provider refused it: nonce too high,
  insufficient funds, a JSON-RPC error, a 429): the owner pays the cycles
  attached to the outcalls made (3B per RPC call, 30B for the signature),
  and gets the rest back. The worst case is 45B, under the price; a
  tenant's send also reads the EOA's balance for the float, which can
  bring it to 51B, and one that stale holds would refuse reads up to
  seven more (21B, below), and the owner pays at most the price, ic-git
  the rest. The hold on the gas balance comes back whole.
- **A provider may hold it** (lost consensus on the broadcast reply, a nonce too low, which says a transaction of the address holds the nonce and does not say it is another one: every replica of the RPC canister's subnet posts the transaction, and where the first is mined before the rest arrive, the rest are told the nonce is used; a 5xx,
  providers disagreeing, the call to the RPC canister failing): the full
  charge stays, and so does the hold on the gas balance, until a receipt
  settles it or the operators release it (`gas_release_hold`) for a
  transaction that never landed, or settle it (`gas_settle_hold`) for
  one that landed with a receipt too large to read, which since 2026-12
  also settles itself (below). A hold still open after its receipt
  polls (about 28 minutes) is looked at again when it would refuse the
  owner's next send, or anyone's for the float: a receipt found then
  settles it, and one that can no longer be mined (a finalized
  transaction has used its nonce) gives it back whole. One whose receipt
  cannot be read, once its nonce is finalized, is settled from its
  transaction and its block (docs/EVM_GAS.md, section 4).

Rent is charged on the bytes a repo's pushes ingested. Objects are
content-addressed and shared, so two repos pushing the same blob are both
charged for it: attribution, not a measure of unique storage. An owner who
cannot cover rent pays what they have and the repo goes **delinquent**:
everything the owner would be charged for is refused (pushes, deploys,
copies to a site host, naming the site's domains, funding the app
canister), and serving continues. Until 2026-12 the last two were still
taken, each charge having its own copy of the rule. What was not paid
stays owed: the repo's rent clock moves only as far as the payment
reached, so the debt grows with the time the bytes are held, and the
tick after a deposit takes it. The repo is cleared when a tick is paid
in full, not by any deposit: one short of the debt is taken whole and
the repo stays delinquent. `get_repo_info` and `/api/<repo>/info` say
what is owed (`rent_owed`), and the console shows it. The debt is the
repo's, so whoever accepts a transfer of a delinquent repo takes it
over. Until 2026-11 the clock moved to now at every tick whatever was
paid: a delinquent repo was held for nothing, and the smallest deposit
cleared it.

The push fee and the rent pay for git-side work, which after the canister
split (docs/CANISTER_SPLIT.md, step 12d) the git canister does. Both go
into a **pool** the authority keeps apart from the accounts: revenue, not
balances, so nothing a tenant could still spend leaves. After each rent
tick (the hourly timer, or `charge_rent_now`) the authority asks the git
canister what it holds and, when that is under the **git canister floor**
in the pricing table, sends the floor's worth from the pool, as far as the
pool goes and never what would leave its own liquid balance under the
floor. `get_git_funding` reports the pool, the floor, what has been sent,
the last top-up and the last tick that could not send; `top_up_git_canister(cycles)` lets an operator send the
canister's own cycles, since an operator's repos pay nothing and cost the
git canister all the same. The pool fills in the one-canister build
already, so what tenants paid before the cut funds the git canister from
it.

### Funding

- `deposit()`: credit the cycles attached to the call. Works from a cycles
  wallet canister and from other canisters, and from nothing else: a
  signed message carries no cycles, and one sent to `deposit` or
  `deposit_for` is refused before the canister pays for it.
  Either takes at least 100,000,000 cycles (`tenancy::MIN_DEPOSIT`) and
  accepts none of a smaller amount: a deposit makes the account's row,
  which is kept for good, and `deposit_for` names any principal, so with
  no minimum a canister made rows without end for the price of a call.
- `deposit_from_cycles_ledger(amount)`: the tenant first approves this
  canister on the cycles ledger (`icrc2_approve`), then calls this; ic-git
  pulls the cycles with `icrc2_transfer_from` and `withdraw`s them into
  itself, crediting the amount net of the withdraw fee. Three ledger fees
  are paid in all. `icrc2_approve` charges the first, straight from the
  wallet. Two more come out of the allowance: `transfer_from` charges its
  fee on top of `amount`, and `withdraw` charges the third out of what was
  moved. The allowance must therefore be `amount` plus one fee; the console
  approves the wanted deposit plus two fees and names it plus one, so the
  balance gains exactly what was typed, and the wallet needs that deposit
  plus three fees. Each deposit is recorded in `pending_cycles_deposits`
  before anything moves, under an id that is also the transfer's
  `created_at_time`, and leaves the list when the transfer is settled. A
  transfer whose outcome is unknown (the reply was lost, or an upgrade
  came before it was handled) stays pending, and
  `finish_cycles_deposit(id)` (the depositor or an operator) replays it:
  the ledger takes the same transfer only once, and answers the replay
  with the first one's block, which credits it. Once an outcome has been
  unknown a refused replay settles nothing, since the first transfer may
  have landed; past the ledger's dedup window the deposit goes to
  `failed_cycles_deposits`, and an operator settles it by what the ledger
  shows (`cycles_resolve_failed(id, happened)`: the transfer from the
  depositor to this canister whose `created_at_time` is the id). If the
  withdraw fails after the transfer, the tenant is still credited (the
  cycles are ours, just parked on the ledger) and the event is listed in
  `stranded_deposits` for the operator to sweep. It is listed before the
  withdraw goes out and taken off when it delivers, so a withdraw whose
  reply is never handled stays listed.
- `deposit_from_icp(e8s)`: the route OISY users hold funds on. The tenant
  approves this canister on the ICP ledger for `e8s` plus one fee (the
  approve costs a second, from the wallet), then calls this. ic-git moves
  the ICP with `icrc2_transfer_from` straight to the cycles minting
  canister's top-up account for ic-git (memo `TPUP`), then calls the CMC's
  `notify_top_up`, which converts it at the current rate and deposits the
  cycles into ic-git; the tenant is credited exactly what the CMC reports.
  At least 0.01 ICP. Each deposit is recorded in `pending_icp_deposits`
  before anything moves, under an id that is also the transfer's
  `created_at_time`, so the ICP ledger treats a replay of the transfer as
  a duplicate and returns its block rather than moving the ICP twice.
  `finish_icp_deposit(id)` (the depositor or an operator) takes a pending
  deposit the rest of the way: it replays a transfer whose outcome was
  unknown, and retries a notify that failed, crediting the depositor once;
  a finish that arrives after the credit reports the balance, and one
  that arrives while an earlier call is still waiting on the ledger or
  the CMC is refused and asked to come again: two at once could drop a
  deposit whose ICP had moved. A definite
  transfer refusal drops the deposit (nothing moved), but only while no
  attempt's outcome has been unknown: after a lost reply, or an attempt
  an upgrade cut off before its reply (each deposit's `in_flight` mark),
  or on any finish of a deposit still waiting for its block (a refusal
  would have dropped it), the deposit is `uncertain`, a refused replay
  drops nothing, and only
  the transfer's block settles it (past the dedup window it goes to
  the operator, below). A CMC refund
  returns the ICP to the tenant less a fee, uncredited. Errors no retry
  can fix (the CMC's TransactionTooOld or InvalidTransaction, or a replay
  past the ledger's 24-hour dedup window) move it to `failed_icp_deposits`
  for the operator. The
  console's "deposit from ICP" does the approve and the call in one wallet
  session, estimates the cycles from the CMC's rate, and lists any pending
  deposit with a finish button. `set_icp_ledgers(ledger, cmc)` (operators)
  repoints both for local testing; a deposit keeps the pair it started
  with, so repointing never redirects one already under way.
- `deposit_gas(amount)`: the gas balance (docs/EVM_GAS.md, section 3),
  held in the EVM chain's own asset on the ledger `get_gas_ledger`
  names: ckETH for Ethereum, ckSepoliaETH for Sepolia. The tenant
  approves this canister on that ledger for `amount` plus one fee (the
  approve costs a second, from the wallet), then calls this; ic-git
  pulls the amount with `icrc2_transfer_from` and credits it whole. At
  least ten of the ledger's fees. `withdraw_gas(amount)` sends what is
  not held back to the caller's own account on the ledger, less one
  fee; it is refused, costing nothing, during the few seconds an hour
  ic-git reads its own balance there to refill its EOA (docs/EVM_GAS.md,
  section 5), and goes through when asked again. Each transfer is
  recorded in `pending_gas_transfers` before anything moves, under an
  id that is also its `created_at_time`, and
  `finish_gas_transfer(id)` (the one it is for, or an operator) replays
  one whose outcome was unknown, which the ledger takes only once; past
  its dedup window it goes to `failed_gas_transfers` for the operators,
  who read the ledger for the transfer whose `created_at_time` is its id
  and settle it with `gas_resolve_failed(id, happened)`: a deposit that
  happened is credited, a withdrawal that did not is given back.
  `get_gas_account(p)` gives the balance (`available`, what open
  transactions hold as `reserved`, and what has gone in and out), and
  `get_gas_charges(p)` what each recent transaction cost on the chain,
  with its markup. The console's gas section does the approve and the
  deposit in one wallet session, the withdrawal, and a finish button for
  each transfer not yet settled, and lists the recent charges.

The balances, the holds on them and the transfers in flight (gas,
cycles and ICP deposits alike) are stored values, and one that does not
decode is never read as an empty one: every call that reads it is
refused with an error naming the key it is under, and writes nothing
over it, until an operator has put it right. The queries that list them
(`gas_holds`, `pending_gas_transfers`, `failed_gas_transfers`, and
those of the cycles and ICP deposits) reject with the same error. Until
2026-12 such a value read as no holds or no transfers, and the next
write forgot what was there.

A cycles balance is not refundable yet; that needs the reverse of the
ledger flow. A gas balance is, being the same asset going back.

A transfer is an offer. `transfer_repo(repo, p)` names who the repo is
offered to and changes nothing else: the owner still owns, pays and
administers. It is theirs when they call `accept_transfer(repo)`, and
from then they pay, the old owner has no right over it (their push
tokens are revoked), and the members keep their roles. Its app canister,
if it has one and is not governed, follows: its controllers become the
new owner and ic-git, in one management call as the offer is taken, and
should that call fail the new owner calls `accept_transfer(repo)` again
to finish it (the repo cannot be governed until it is). Until 2026-12
the old owner stayed a controller of the app canister and the new owner
was none. Until then the
one it was offered to can decline and the owner can withdraw
(`cancel_transfer(repo)`); a new offer replaces the last, and naming the
owner withdraws it. Governing the repo withdraws an offer too: from then
a new owner is offered by a vote the owner approves (see Governed app
canisters). `get_repo_info` and `/api/<repo>/info` show a
standing offer as `pending_owner`. A caller who names themself has
agreed by calling, which is how an operator takes a repo over. Until
2026-11 a transfer applied at once and asked nobody: a repo handed to a
funded stranger billed them its rent, and one handed to an operator went
exempt with its writers still pushing.

## Votes

`set_required_votes(repo, k)` makes the deploy queue hold a commit until `k`
voters (the owner counts as one) have approved it with
`cast_ballot(repo, commit, Approve, null)`. The id is what is approved:
a voter reads the commit in a clone of their own (`git fetch`, `git show
<id>`), or in the console, which checks what it shows against the id
before it offers the approval ("Console", below). Ballots can be changed; a
removed voter's ballot stops counting. A `k` above the owner plus voters is
refused, and so is removing a voter, making one a writer, or
transferring the repo when that would leave `k` out of reach: lower `k`
first. `k = 0`, the default,
deploys on push as before.

A ballot is on a commit of the repo: a commit object that one of the
repo's refs reaches, among the 20,000 nearest them, which the git side
is asked before the ballot counts. Every repo's objects are in one
store, and until 2026-11 the question was only whether the store held
the object: a ballot was taken on any blob or tree and on any other
repo's commit, each a record kept for good and, with one vote required,
an entry in the approved set the git side is sent whole. A commit a
forced push left behind takes no new ballots; the ones it has stay on
record. Ballots are still kept for as long as the repo is: on a commit of
the repo, which a push paid for. The one end is to the ballots of
principals who vote no longer: past 132 ballots on one commit
(`MAX_BALLOTS`) the oldest of theirs are dropped, and none of an
approver's.

What the ballots are counted for has an end. A ballot moves its own
commit in the approved set (`note_ballot`); a change of the threshold or
the voters, and a ballot that finds the list below full, counts the set
again and
sends it to the git side whole; until 2026-11 that was over every commit
the repo had ever taken a ballot on, so one ballot's work grew with the
repo's whole past. A repo now counts at most 200 commits: the 100
approved commits on the deploy branch nearest its tip, and the 100
others (one still being voted on, one on another branch) with the newest
ballots. Nothing leaves while there is room. When the list is full and a
ballot comes on a commit not on it, the git side is asked where each
commit stands, and the ballot is not cast until it answers; a commit no
ref reaches any more leaves first. So a withdrawn approval falls back as
far as the 100th approved commit behind the tip and no further, and an
approval given to a commit further back than that is recorded and serves
nothing. Leaving the list is not leaving the record: `votes` shows the
ballots as before, and the next ballot on the commit counts them all
again if the list keeps it.

With `k` at 0 a repo trusts the git canister for what deploys. After the
canister split (docs/CANISTER_SPLIT.md, decision 6.5.4) the git canister
holds the branches and the authority holds the accounts, the ballots and
the keys; a deploy is a job the git canister sends with proofs that the
artifact is in the commit it names, and the authority checks the proofs
and hashes the bytes itself. Which commit is the tip, only the git
canister knows, so for a repo with no votes required its word on that is
final: the same trust such a repo placed in the one canister before the
split, and no governance claim is made by it. With `k` above 0 the git
canister can only propose: the authority deploys and attests nothing its
ballots have not approved, and the git canister serves only a commit the
authority has told it is approved, however the git canister answers.

A ballot is one of three. `Approve` counts 1. `Reject` counts 0: it says
"no", or withdraws an earlier approval or objection, and raises the bar
for nobody.
`Object` counts -1 and must give a reason (up to 1 KB, shown to the other
voters): a commit passes when approvals minus objections reach `k`. An
objection is not a veto. It costs one more approval to overcome, and it
puts a reason in front of the people who would cast it. That holds while
the policy has an approval to spare: an objector cannot also approve, so
with `k` at the number of voters or one below it a single objection
holds the commit until its author changes their ballot or leaves the
policy. Keep `k` lower where no one voter should be able to do that.
`vote(repo, commit, approve)` is the older two-way form, kept for clients
that predate objections; it maps onto `Approve` and `Reject`.

`cast_ballot` returns the count it left behind -- approvals, objections,
the threshold, and whether it is reached -- and
`GET /api/<repo>/votes/<commit>` reports the same count with the ballots,
each with its decision, reason and time, and `counts`: false for a ballot
whose caster has since left the policy, which stays on record and is left
out of the count. `get_votes` carries the same flag. The wallet's consent
message for an objection quotes the reason, so the signer sees what the
other voters will read. The one for a rejection says that it replaces the
signer's earlier ballot: after an objection that withdraws the -1, and the
commit may deploy.

With `k > 0` the repo has one approved commit, and both the app and the
site follow it: the newest commit on the deploy branch's first-parent line
that has reached the threshold, looking back up to 10,000 commits from
the tip. The canister records it after every call that can move it -- a
ballot, `set_required_votes`, adding or removing a member, a transfer, a
push -- and when it moves, `/site/<repo>/` serves it from then on and its
deploy is queued. That holds whichever way it moves: approving a commit
below the tip deploys and serves it, and withdrawing the approval on the
served commit, or objecting to it, rolls both the site and the app back to
the approved commit before it. An unapproved push is not served and does
not deploy.

A push only ever moves the approved commit forward, to one that descends
from it. The first-parent line is the pusher's to draw: a merge whose
first parent is an old approved commit and whose second is the tip (`git
merge -s ours`, from the old commit) is a fast-forward any writer may push,
and the line then leads back to the old commit. Such a push moves nothing
and deploys nothing; going back is the voters' to do, by withdrawing
approvals. What a withdrawal falls back to is the site's own history, not
the line a push draws. The site keeps the last 64 commits it moved forward
to and falls back through them, newest first: each one still approved,
and after each, an approved commit between it and the one before it on
its first parents (only when its first parents do lead there). Before the
oldest it falls back along that commit's own first parents, unless more
than 64 moves have pushed older ones off, and then nothing older is
served. Those commits keep their place while the site is down, so it
comes back only forward of where it was. Forward is proven by the pushes
themselves: each push to the deploy branch is a checked fast-forward, so
the site knows the tips pushed since it last moved, each pushed from the
one before (the last 64 of them), as coming after where it stands. An
approval of one of them moves the site however far the pushes went; any
other commit has to lead to one of them, or to the commit the site moved
to, within 10,000 commits. A site from before this was kept starts with
the tip of its branch at its first update. Only a commit on the
branch counts: deleting the branch serves nothing, and replacing it with
history nobody approved serves nothing rather than leaving an old commit
live. Unapproved pushes never bury an approved commit: past 10,000 of
them the site stays where it is. Every site request re-checks the
recorded commit's ballots, so a site never serves a commit that is not approved now; with nothing
approved it answers 404. Approvals on history a merge brought in through
its second parent are not seen.

If the approved commit's deploy fails (the balance ran out, the install
was refused), the site is ahead of the app until it is retried: any
ballot on the repo re-queues the approved commit when the app is not
running it, and `deploy_now` deploys the approved commit, not the tip.
Pushes do not retry, so a deploy that keeps failing is not charged again
on every push.

A ballot costs its caster nothing, so it has no job built that nobody pays for. The approved set's write tells the git canister what the authority takes of the repo's deploy jobs now (`deploy::takes`, the one rule, which the intake asks again when a job arrives): none when the day's 24 jobs are used up or the repo's payer does not cover a deploy at its current price (or is behind on rent), and otherwise as many bytes of job as the repo's pushes paid to carry and no job has used, with what the balance past the deploy pays for at the push price. It also names the commits a job for which would be dropped (a deploy of it queued or running, or the app runs it). The git canister builds no job the authority would not take: what the site serves moves all the same, the commit's deploy status says why nothing was asked for (`no deploy job was asked for: ...`), and the next ballot once the payer covers it, or `deploy_now`, deploys it. A job that comes to more bytes than the authority said it has carried is not built either, and its status says that too: the git canister sends a few bytes in its place (each leg's message begins `not carried: `), which the authority writes as the deploy's status (`the deploy job comes to N bytes, and what is paid or held to have one carried covers M`), queues nothing for, charges nothing for and does not count among the day's jobs. A job that does arrive is paid for as it arrives, whatever becomes of it: first from what the repo's pushes paid to carry, the rest from the payer's balance at the push price, not refunded; a balance short of it pays what it has and the job is refused. It takes its place among the day's 24 before it is charged, queued or not, so the carrying is charged for 24 jobs a day at most, whatever the git canister sends. Until 2026-12 a ballot's job was built, proved and carried across (up to 32 MiB) before anything was asked, and the day's count was read only once it was there, so an account whose deploy kept failing for balance could have the git canister spend its cycles on every ballot, for nothing.

The authority holds the deploys to a direction of its own, whatever
commit the git side names: a vote-gated repo deploys its approved
commits in the order they were approved. It records when each commit
enters the approved set it sends the git side, and when a deploy of one
starts. A deploy of a commit that entered the set before another that
has deployed since, and is still in the set, is refused, with that as
its status and nothing charged. Until 2026-12 approval was all the
authority checked, so a git canister that broke its own rule could
install any approved commit over a newer one (audit item 7). The
voters' way back is unchanged: withdrawing the newer approval takes
that commit out of the set. A commit that leaves the set (its approvals
withdrawn, or the threshold raised past them) and is approved again
enters it anew. The order is the approvals', not the line's, which only
the git side sees: a commit approved after the one deployed may deploy
though it lies below it, and one approved before it may not though it
lies above, as when a branch's tip is approved before the commit under
it and the deploy branch then moves to the tip; that tip deploys once
it has left the set and been approved again. Commits that enter the set
at once (the threshold lowered) have no order among them. A repo
approved before the record starts from its ballots: each commit entered
when its ballots, in the order they were cast, reached the threshold,
and the commits it last installed and last deployed on its chain, as
its deploy history says, count as deployed.

Setting `k` above 0 on a live site takes the site down until a commit is
approved, so approve the tip right after. Setting it back to 0 serves the
tip and deploys it if the held pushes never did. `evm_registry_publish_site`
attests the served commit, never an unapproved tip; `evm_registry_publish`
likewise attests the approved commit's artifact, and both charge only
once the record resolves.

This is the same K-of-N shape as the release
attestations in docs/ATTESTATION.md, applied one level down: the people
expected to approve a release are named on the repo, and the canister
enforces the count.

The rules live in the `ic-multisig` crate
(https://crates.io/crates/ic-multisig, source at
https://github.com/attested-labs/ic-multisig), shared with ic-vote:
`tenancy.rs` only supplies the policy (owner plus voters, threshold =
required votes), the subject (`Subject::of_short_hash("commit", oid)`), and
a `Store` over the VOTES stable map scoped by repo. Ballots are keyed by
the subject, so nothing written under the earlier per-commit key is read;
no votes had been cast on mainnet when the adapter landed. Objections
came with the crate's 0.2.0; ballots recorded before it read as having no
reason, which is what they had. A signed flavor of the same record type is
what the module-hash attestations will use.

## Large histories

A push is one request: at most 2 MiB at the gateway, read in one
message (above, "Reading a pack is paid for too"). A history larger than
that -- a site's whole history, a large file -- is uploaded first, over
as many requests as it takes, and then pushed with a push that sends
nothing (docs/LARGE_SITES.md, section 3):

    node tools/ic-upload.mjs https://ic:<token>@<canister>.raw.icp0.io/<repo>.git main

The tool lists what the ref reaches beyond what the canister's refs do,
asks which of those objects the canister lacks, sends them whole (no
deltas) in batches of up to 1.8 MB, four requests at a time (`--jobs`),
and an object too large for one request in parts. It then has the tip
staged and runs `git push`. Run again after any failure, it sends only
what is still missing. It waits when the owner's hourly allowance holds
a charge back (for as long as the answer says, an hour at most at a
time), and for up to an hour when the cover does not stretch to a
request (`insufficient balance for push`); `--no-push` stops once the
tip is staged.

Only what the commit being pushed reaches leaves the repository. Staging can find objects missing and name them, and the tool sends those; the answer is the network's (the canister's, or a gateway's in its place), so a name is taken only if it is an object's id, forty hex digits, and the commit reaches that object. An answer that asks for anything else -- a ref, a revision such as `<branch>:<path>`, an object of another branch, an id cut short or with more after it -- stops the run with `ic-stage: refused: the answer asks for "<name>", which is not an object <commit> reaches`, exit 1, and nothing that answer asks for is sent. The other answers are held the same way: `ic-have` picks among the ids it was asked about, and a part goes on from a place within its object. A refusal of this kind is not a fault to run again through: check the remote's URL first.

The token can be given in `IC_GIT_TOKEN` in place of the URL, which
keeps it out of the tool's command line as `ps` shows it; either way
`git push` is given the URL without it, and the token as an
`Authorization` header for that URL in git's environment
(`http.<url>.extraHeader`). An `http:` URL is taken only for this
machine (`localhost`, a name under `.localhost`, `127.0.0.1`, `[::1]`):
anywhere else the token would go in clear, and the tool refuses before
it sends anything. What the canister or a gateway answers, and what git
prints, is printed with its control characters escaped (`\u001b`).

Every request is a receive-pack request (`POST /<repo>.git/git-receive-pack`)
with no commands, so it is a push in all but moving a ref: the same
token, the same writers, the same freeze, the ingress filter's size and
cover checks, the read metered and held to the cover, and the charge (the
push base and the larger of its bytes' price and its read's cost),
refused or not. The bytes it stores count toward rent as a push's do.
What each asks is its first pkt-line, followed by a flush and a payload:

| First line | Payload | Answer (after `unpack ok`) |
|---|---|---|
| none (a flush) | a pack | none: the pack's objects are stored, no ref moves |
| `ic-have` | up to 50,000 object ids, 20 bytes each | `ic-have <n> <hex>`: bit i (low bit first) is set when the store lacks the i-th |
| `ic-part <oid> <type> <size> <offset>` | the object's content from `offset` | `ic-part <oid> held <n>`, or `stored` once the last part is in |
| `ic-stage <tip>` | none | `ic-stage <tip> staged`, `walking <seen> <queued>`, `missing <oid> ...`, or `refused: <why>` |

A part follows the last one held, or starts the object afresh at offset
0; any other offset is refused, naming what is held. The last part's
content is hashed against the id it was sent under, a commit checked as
a push's are, and the object deflated at zlib's fastest level, so an
object of up to 64 MiB is read in one message: at most 250 instructions
a byte to deflate and 40 to hash (store.rs), about 20 billion for 64
MiB, inside the read's 30 billion, where the default level takes up to
2,200 a byte. The parts are charged as
they come, for their bytes; the last also for what the object stores
beyond the parts before it.

Staging shows a tip whole: every object it reaches, in the store. The
walk starts from the history the repo's refs (and tips staged before)
reach, which was whole when each was set, reads each commit, tag and tree
it has not seen, and probes each blob for presence without reading it.
It goes as far as about 20 billion instructions take it in one request
and on from there at the next; when it meets objects the store lacks,
it names up to 1,000 of them, the client sends them, and the walk goes
on. A tip shown whole is staged for a day: the receive-pack
advertisement, which only the repo's writers get, offers it as a
`<tip> .have` line, so git sends none of what it reaches, and a push's
connectivity check takes it as history the walk may stop at, as it does
the refs. The ref moves by that push alone, with every check a push has:
fast-forward, signing, the deploy branch, votes. A push that sets a ref
to a staged tip unstages it.

Caps, each for a repo and for the canister (upload.rs):

| What | A repo | The canister |
|---|---|---|
| Parts held | 64 MiB (`PARTS_PER_REPO`) | 256 MiB (`PARTS_HELD`) |
| Walks in progress | 2 (`WALKS_PER_REPO`) | 8 (`WALKS`) |
| Objects the walks hold as seen | 2 million (`WALK_OBJECTS_PER_REPO`) | 4 million (`WALK_OBJECTS`) |
| Staged tips | 8 (`STAGED_PER_REPO`; a ninth drops the oldest) | |

What is the canister's is shared, so none of it is kept by asking for
it. A walk is kept an hour from when it last walked an object, and an
object's parts an hour from when the last was added (`IDLE_NS`): a step
that finds the same objects missing renews nothing. `ic-stage` of a tip
the store does not hold is answered (`missing <tip>`) and no walk is
kept for it. Within a repo the walk asked for now wins: a third walk, or
walks past the repo's 2 million objects, put out the repo's own walk
that has gone longest without walking. Across repos, when the eight
walks or their 4 million objects are taken, a walk that has walked
nothing for five minutes (`YIELD_NS`) gives way to the one that asks,
the longest idle first, and parts with none added for five minutes give
way the same when the 256 MiB are taken; a walk or parts that are
moving are not put out, and the newcomer is told to try again in a few
minutes (the tool waits and does). A walk put out starts over when it
is next asked for, at the price of its steps; a tip that reaches more
than 2 million objects beyond what the repo's refs reach is staged in
two goes, an earlier commit pushed first. Until 2026-12 the eight walks
were anyone's and were kept an hour from each request, so one writer of
one repo held them all with eight requests an hour naming ids nothing
holds, and no other repo could stage a tip (an audit medium). What
remains: whoever pays for requests that keep eight walks moving (a new
object and a step each, every five minutes, from four repos) holds the
slots for as long as they pay (SECURITY.md, "Known residuals").

Staged tips are dropped after a day.
All of it is heap state: an upgrade drops it, and the tool, run again,
stages afresh and sends again the parts of an object not yet stored.
Objects stored stay stored, as a push's do when its commands are
refused, and are charged for as stored. An object larger than a reply
can carry is copied with the rest when a git canister's store moves: the
export carries it in slices (docs/CANISTER_SPLIT.md, step 13).

A repo that requires signed pushes, and a token bound to a key, take
none of these requests: a push certificate signs commands, and they
have none (signed_push.rs refuses an unsigned request before it is
read). Uploads to such a repo wait on a certificate for them.

A push's connectivity check reads what the push brings and what it
changes, and stops at what an earlier walk showed whole (store.rs
`shown_whole`, a stable map of marks, of the store and not of a repo,
since nothing a ref reaches is taken out of the store): a commit and its
history, a directory the push left as it was, a file it left as it was.
The marks are made of objects the store holds, never of ones a push
only carries: for the commits and tags the refs reach, as a push's
check reads them (pack.rs `history_in`); for what a push's check
walked, once its pack is stored (pack.rs `show_whole`); and for what an
upload's walk reads, a file as it is read and anything else once every
object it names is marked (upload.rs `stage`). Marking what a push
walked is work after its charge, a stable write an object, and stops
once the message has taken 10 billion instructions
(`MARK_INSTRUCTIONS`), the tip and what is nearest it first; what it
leaves unmarked is read again by the next push that meets it, and
marked then. An object with no mark lacks nothing for that: it is
walked. Until 2026-12 each push walked the repo's whole commit history,
inflated every directory of its tip and loaded every file's stored
value to learn its type: a push that changed one small file beside 50
files of 2.9 MB read 2.8 MB of the store. The first push to a repo
after the marks began still does, once, within the read's 30 billion
instructions; a repo whose tip is more than that is walked by an
upload's `ic-stage` of a new tip, which goes on over as many requests
as it takes and keeps its marks from each.

A mark on a directory says one thing more than that it is whole: it was read in git's form, and every directory under it was, by the walk that marked it (pack.rs `children`). So a walk that stops at a marked directory leaves no tree unasked, and the form is asked of a directory once, not at every push that keeps it. The walk of the refs reads no tree and marks none: a mark on a commit or a tag says nothing of its trees, and a tree a ref names itself is walked by the push that comes to rest on it. A tree's mark has a value of its own (store.rs `TREE_IN_FORM`). The marks main made of trees for a few weeks of 2026-12, before the form was asked at the walk, used the tree's type code and were made of trees followed as stored; no release carried that code, so only a canister that ran main in between (a local one) holds any, and such a mark is read as none: the tree is walked again and marked anew if it passes.

Measured 2026-12-10 on a local replica, the split canisters, with the
benchmark of docs/LARGE_SITES.md (curve-frontend's default branch:
19,990 commits, 303,435 objects, 1.29 GB inflated):

- The upload, with nothing there before: 435.3 MB sent in 1,712 s,
  four requests at a time, then staged in 6 steps; 1,940 s in all. The
  owner was charged 2.42T cycles, and the git canister spent 2.51T (the
  authority 1.8B): at the default prices the charge for whole objects
  is about what they cost the canister, a little under it here.
- The push of nothing that followed, and each ordinary push after it
  (one commit): 9.56B to 9.57B cycles charged, almost all of it the
  read, about 9.5 billion instructions of which are the walk of 19,990
  commits; 9 to 10 seconds each. A history about three times as long
  takes the whole 30 billion, and no push to it is read.
- A clone of the history is refused (HTTP 503): upload-pack builds the
  pack in one query, and 303,435 objects take more than one query has.
  No shallow fetch is offered either. Fetches of a history this size
  wait on a later leg.

## Pull requests

A pull request asks that one branch of a repo be merged into another
branch of the same repo: `open_pull(repo, head, base, title, description)`
on the git canister, which answers with the request's id, counted from 1
in the repo. A writer of the repo opens one (the owner is a writer), and
no one else: there are no forks, so a head is a branch someone with the
right to push put there. The title is one line of at most 200 bytes and
the description plain text of at most 4 KiB; a page shows both as text.
A request is public, like the branches it names.

Opening one changes no branch, and neither does anything else here: the
canister makes no merge and writes no ref for a request. A writer merges
on their own machine and pushes the base branch. The push after which
the base's tip has the head's tip in its history marks the request
merged, with the base's tip at that push: a merge commit, a
fast-forward, or any history that keeps the head's commits. A merge that
keeps none of them (a squash, a rebase) is not seen, and the request is
closed by hand: `close_pull(repo, id)`, by a writer of the repo or by
the request's author, who keeps that after losing the right to write.
The git canister holds who may write to a repo and not which of them
owns it, so closing is not the owner's alone. A closed or merged request
is not opened again; a new one for the same branches can be. Each keeps
the head's tip it was merged or closed at, and a read gives that tip
whatever the branch does afterwards.

Its reviews are the ballots on the head's tip ("Votes", above):
`cast_ballot(repo, commit, ...)` on the authority, by the repo's voters,
counted against the repo's required votes as for a deploy. The request's
page shows them under it. A ballot is on a commit, so a head that moves
has a new tip with no ballots yet, and what was approved is exactly what
the voters read. Nothing ties a merge to the count: a writer can push
the base branch whatever the ballots say, as before. What the votes gate
is still the deploy, and on a repo with required votes the merged tip
deploys once it is approved in its turn.

A request follows its head: while the branch is there, the head's tip is
the branch's. A head branch that is deleted leaves the request open at
the tip the branch had, so a merge pushed with the deletion, or after
it, is still seen.

The bounds are the repo's. At most 100 requests are open at once, and
one for a pair of branches. The merged and closed ones are kept, the
newest 100; the oldest is dropped as another finishes, and ids are not
used again. A push looks for merged requests only when it moved the head
or the base of an open one, from each such base's tip, 2000 commits
and 64 MiB of them at most for the whole push (`PUSH_WALK`,
`WALK_BYTES`), a commit the bases share read once, each read by its
first lines. A request whose
merge lies further back than that stays open until a later push to
either branch; its page says the base already holds the head
(`head_in_base`, from a walk of the read's own, 2000 commits at most, the compare view's bound).

Reads: `list_pulls(repo, open, from, max)` (the open ones, or with
`open` false the finished ones kept; newest first, at most 50 a call)
and `get_pull(repo, id)`, and the same as JSON at `/api/<repo>/pulls`
(`?state=done`, `&from=`) and `/api/<repo>/pull/<id>`. The repo
browser's pages are `#/<repo>/pulls` and `#/<repo>/pull/<id>`; the
console opens and closes them there, for a signed-in writer.

Not here yet: requests from another repo (forks), comments, a request's
events in the repo's feed, and a merge made by the canister. Pull
requests are not part of the git side's copy to another canister
(docs/CANISTER_SPLIT.md, step 13).

## Feeds

Every repo has an Atom feed at `GET /feed/<repo>` on the canister's raw
domain, and ic-git itself has one at `GET /feed`
(docs/GOVERNANCE.md, section 6). Any feed reader subscribes, or a
feed-to-email service; the canister stores nothing about who reads it.

A repo's feed carries, newest first:

- a push to the deploy branch of a votes-gated repo whose tip nobody has
  approved yet (`awaiting`), with the count it needs;
- every ballot on a commit (`ballot`), with who cast it, the decision,
  the reason when there is one, and the count it left behind, and the
  moment a commit reaches the threshold (`reached`);
- every ballot on a policy change (`policy`), and the change taking
  effect;
- a deploy's outcome, wasm or EVM (`deployed`, `deploy-failed`), with the
  target and the module hash;
- a registry record broadcast for the repo (`published`): `<repo>`,
  `<repo>#site` or `<repo>#app`, with the transaction hash. Broadcast,
  not mined: `evm_receipt` says when the chain has it.

The kind is each entry's `<category>`; the actor, when there is one, its
`<author>`. ic-git's own feed carries the governor's proposals, ballots
and outcomes (docs/GOVERNOR.md, "Following it") and the `ic-git#canister`
record. Each feed keeps its newest 200 events; the records themselves are
elsewhere (`get_deploy_history`, the registry, the governor's `log`), so
a feed tells you to look, it is not what you check. A feed is served as
at most 1.5 MB of Atom: one whose events, escaped, come to more (reasons
and paths full of `&` or `"`) is served as its newest entries that fit.

## App canisters

An app deployed to the IC should burn its own owner's cycles, not ic-git's.
`create_app_canister(repo, cycles)` spends `cycles` from the owner's balance
to create a canister with the owner and ic-git as controllers, records it on
the repo, and `set_wasm_deploy(repo, "app", path)` then targets it by name.
`top_up_app_canister(repo, cycles)` moves more balance into it. The owner
can also top it up from any wallet, since it is theirs. One call at a
time creates a repo's app canister or changes its controllers, and the
first canister recorded is the repo's: until 2026-12 two creations in
flight together each paid for a canister and the later replaced the
earlier on the repo, which might have been governed meanwhile and so
ended governed with a canister its owner still controlled.

A deploy config names its target by id, and any id may be named: ic-git
is a controller of every repo's app canister, the only one of a governed
repo's, so that it can install into a canister says nothing of whose the
canister is. The install asks. As it goes out, the deploy reads the
target's controllers from the IC and installs into the repo's own app
canister; never into another repo's, whoever owns either; and into any
other canister only if the repo's owner is a controller of it (the owner
made ic-git a controller of it and could install into it anyway). What
it refuses, the deploy's status says. An ownerless repo, which only
operators configure, has no owner to ask after and is held to the first
two. A repo deploys into its owner's other canisters only once that
owner has accepted the repo (a transfer is an offer; see Roles), and the
wallet's message on accepting says so.
Until 2026-11 nothing asked, and a repo's deploy could install
into any app canister.

A deploy that cannot finish is its own repo's failed deploy. A queued job
is taken off the queue, charged and marked "deploying" in one message,
and what it builds is read and built in the next: a build that traps
undoes only that, so the job is not put back to trap again in front of
every other repo's. Its status then says it trapped and was abandoned,
it stays charged as any failed deploy is, and the queue goes on to the
next job. `deploy_now` runs the same way. A `.lang` expression may be 64
levels deep, counting parentheses, call arguments, negations and each
operator of a chain (`a + b + c` is two), and a deeper one is a build
error: unbounded, a few hundred kilobytes of `(` overflowed the
compiler's stack. Until 2026-11 that trap took the job's removal back
with it, the job stayed at the head of the queue, and no repo's deploy
ran until an upgrade.

## Governed app canisters

docs/GOVERNANCE.md, section 2. With the owner a controller, the owner can
install code no vote approved. `govern_app_canister(repo)` closes that:
ic-git becomes the app canister's only controller and the owner is
removed, so from then on its code changes only by an approved commit's
deploy. Owner only; refused without an app canister, with required votes
at 0 (a governed repo whose pushes deploy unapproved would lock in
nothing), while the deploy config builds a `.wat` or `.lang` source, or
when already governed. A governed repo deploys committed `.wasm` only, so
the voters approve the exact module and `<repo>#app` records its hash;
nothing compiled here reaches a governed backend. A `WasmDeploy` change
naming a compiled source is refused before any ballot, and the deploy
queue refuses one as it runs, for a job queued before the repo was
governed. The repo is marked governed before
the controller call goes out, so the policy is locked while it is in
flight (the mark comes off only if the call fails). One-way: nothing but
an approved commit can give control back, and that is the point and the
price -- a broken backend is fixed by an approved commit, not directly.
The console puts it behind a typed confirmation like a reinstall.

Governing locks the policy, or the owner could set `k` to 0, or make
themselves sole approver, and push anything:

- `set_required_votes`, adding or removing a voter, `transfer_repo`,
  `set_wasm_deploy`, `set_deploy_mode`, `set_evm_deploy` and `set_site`
  are refused on a governed repo; each names the path that takes it.
  Writers stay the owner's to manage: a writer pushes, and a push deploys
  only once approved. The site root is the voters' because it picks
  which page of an approved tree the site's users load, as the deploy
  config picks which module the backend runs: an owner choosing alone
  could serve a page the voters approved as something else, a test
  fixture or an old copy. Until 2026-12 `set_site` was the owner's on a
  governed repo too. Two site calls stay the owner's: `set_site_domains`
  says where the site is served, not what, and each name it adds is the
  one its DNS points here (no vote binds a domain's DNS, whose holder can
  point it anywhere); `evm_registry_publish_site` records what the git
  side serves, the approved commit at the voted root, and records nothing
  else.
- `propose_policy_change(repo, change, decision, reason)` is that path: a
  ballot on the change itself -- `RequiredVotes { k }`, `AddVoter`,
  `RemoveVoter`, `Transfer { new_owner }`, `WasmDeploy { target,
  source_path }`, `DeployMode { mode }`, `EvmDeploy { source_path,
  gas_limit }` or `SiteRoot { root }` -- under the same rule as a
  commit: approve, reject or object with a reason, counted over the
  current approvers, applied by the approval that finds approvals minus
  objections at `k`. Only an approval applies a change: one that came to
  have its votes without a ballot (the threshold was lowered under it, or
  an objector removed) stays pending until an approver says yes again,
  and a rejection or an objection cast on it meanwhile is recorded and
  applies nothing. Any approver may propose, and proposing is approving: the first
  ballot on a change must be an approval (a rejection of nothing is
  refused), and a pending change whose approvals fall to none -- its
  approvers having replaced theirs with rejections -- is withdrawn,
  ballots and all. Each approver holds at most 8 pending changes that
  way, so one voter can fill no one else's slots. They are kept apart
  from the repo's record, which every call on the repo reads, and the
  rent tick reads for every repo (a page of them a message; until
  2026-12 `create_repo` read them all too, for a label an index now
  holds, as `my_repos`, the check before an install into a canister not
  the repo's own, and a change of operators did, which read indexes of
  a principal's repos and of the app canisters now; and the tick
  rewrote every one in a single message): kept in it until
  2026-12, they let a repo's approvers grow it to some 160 KB for
  nothing. A `SiteRoot` is applied by the git side, which keeps the site
  config: one it did not take (it was away, or frozen for the move)
  stays pending, reported as reached, and the next approval of it
  applies it. Applying clears only the round that reached its votes:
  two approvals may be applying it at once, and once one has cleared
  it the same root proposed again is a new round, which the other,
  answered later, leaves with its ballots. A change nobody could
  apply (`k` of 0 or above the approvers, an unknown mode, an install
  mode with no deploy config, a source that is not `.wasm`, removing a
  non-voter) is refused before any
  ballot; a pending change the policy has since moved under is dropped,
  ballots and all, at the next ballot on it. A repo requiring no votes
  refuses every proposal: under `k` of 0 any ballot would be reached at
  once, so there is nothing to vote on and the owner changes it directly.
  The same change proposed by two approvers is one subject, so approvals
  accumulate; once applied its ballots are cleared, so proposing it again
  starts from nothing. A `Transfer` to a new owner is the one change the
  count does not decide alone: it also takes the owner's own approval
  among its ballots, and until then it stays pending and is reported as
  not reached, whatever its count. The votes decide what the repo deploys
  and who votes on it; they do not hand the owner's seat on without the
  owner. Until 2026-11 they did, and under one required vote a voter
  named themself, was reached by their own ballot, and accepted. No rule
  on the count would hold there, since under one required vote a voter
  adds voters alone and may name a principal that is not one. A
  `Transfer` naming the owner withdraws an offer, moves nothing, and
  goes by its votes. When the owner changes, every pending `Transfer` is
  dropped, ballots and all: they were cast under the last owner, and an
  approval the new owner cast as a voter is not the owner's. The same
  holds on a repo that is not governed but
  requires votes. `get_policy_proposals(repo)` and `GET /api/<repo>/proposals`
  list what is pending, with ballots and count. The console shows them
  with approve, reject and object controls, and a form to propose.
- `k` can never return to 0 on a governed repo, by vote or otherwise.

Every install into a governed app canister is recorded on chain: the
deploy queue publishes `<repo>#app` -- the commit and the sha256 of the
module it installed, which is the module hash the IC certifies for the
canister -- the way `evm_registry_publish_site` publishes `<repo>#site`,
charging one `evm_action` with the deploy (refunded if the publish fails
before broadcast; a failed install publishes nothing, since the canister
still runs what the last record says). A verifier that reads the
canister's certified module hash (docs/CERTIFIED.md) can thus check it is
an approved commit's build without asking ic-git. The record follows what
runs: a rollback after an objection installs the earlier commit and
records that. On a network with no registry configured the deploy says
nothing of it. The deploy status carries the transaction hash at
broadcast (`app record tx 0x...`); the record exists once the chain
includes the transaction, which `evm_receipt` shows and the backend check
(docs/EXTENSION.md) reads. A first record creates storage, which the
chain prices far above an overwrite, so registry writes carry a 1M gas
limit. Unused gas is refunded on chain to the canister's EOA (the
`evm_action` charge is unchanged either way), but the EOA must hold the
whole limit times the fee cap when it sends.

`/api/<repo>/info` reports `governed`. ic-vote's poll canister is the first
intended user (docs/GOVERNANCE.md, section 7).

## Large files and deep links

What a site serves is the files of its served commit, each with the
headers that bind it to the commit (`X-Ic-Git-Repo`, `X-Ic-Git-Commit`,
`X-Ic-Git-Path`). Two things a whole web app needs come with it
(docs/LARGE_SITES.md, sections 2 and 4).

Every answer of a site also says `X-Content-Type-Options: nosniff`
(since 2026-12), at the canister's host and at a site's domain: a page,
a chunk, the redirect to a site's root, a miss, a refusal. It is among
the headers each certificate covers (crates/serve `CERTIFIED_HEADERS`),
so a replica cannot leave it off. A browser then takes a file for what
its content type says, and the types are by file name (crates/serve
`content_type`): a script is `.js` or `.mjs`, a stylesheet `.css`, and
one served under another name is not run or applied. The git canister
reads no `_headers`, so a site that needs another value for a path has
it at a site host (section "Site hosts").

A file past one answer, 1,900,000 bytes (crates/git/src/site.rs
`MAX_BODY`), is served in chunks of that size, each certified on its
own, as DFINITY's asset certification serves them: the first chunk as a
206 with its `Content-Range`, to a request without `Range`; each next
one to the request `Range: bytes=<n>-` that starts where the last
ended, certified with that `Range` (and the Host) among the request's
certified headers and its `Content-Range` among the response's. The
verifying gateway asks for the chunks in turn, checks each, and gives
the browser the file whole, with status 200; a client that asks for a
range itself (a media player's `bytes=0-`, say) gets the chunk, as
certified. A chunk given for another chunk's request, or with another's
place in the file, fails the check. The raw host joins the chunks too.
A file of more than 32 MiB (`MAX_FILE`) is answered 413: a chunk's
answer inflates the whole file it is cut from, which the store keeps
deflated, and 32 MiB is about 2.7 billion of a query's 5 billion
instructions at worst. Each chunk counts as a file against the
certification's caps (2,000 at the canister host, 6,000 entries at the
domains), and is one entry for each host and method. Until 2026-12 a
file past 1.9 MB was answered 413.

A bundle with a `200.html` at its root (the site's root, where
`set_site` puts it) answers every path it has no file at with that page,
status 200, its `X-Ic-Git-Path` naming it: a single-page app's deep
link loads the app, which routes it. The convention is that of static
hosts that serve single-page apps; a build copies its `index.html` to
`200.html`, which git stores once. It is certified where the 404 was:
at the site's wildcard under `/site/<repo>` and at the root wildcard of
each of its domains. Every miss gets it, a missing script among them,
since a certificate's path is a prefix and cannot tell a page from an
asset. A `200.html` larger than one answer is not a fallback. It is in
the commit, so on a governed repo it is approved with the rest of the
commit, and a verifier reads it there as it reads any page. Without
one, a miss is the 404 it always was.

## Site hosts

A site can also be served from a canister of its own, a site host, at
`<host-id>.icp0.io/` from its root: an origin no other site shares, with
no sandbox, so a page there keeps cookies, storage and service workers,
and a wallet connects to it as to any site (docs/LARGE_SITES.md, section
1). Nothing about it touches DNS.

`set_site_host(repo, on)` on the authority turns one on or off: the owner
or an operator, as `set_site_domains` goes, on a governed repo too. It
chooses where the site is served, not what: the commit a site host serves
is the one `/site/<repo>/` serves, the approved one on a governed repo,
so it needs no vote of its own. The repo must serve a site (`set_site`)
first. The console has it beside the site's domains.

The git canister makes and keeps it:

- **Create.** It creates the canister with itself as the only controller
  and installs the site host module it carries (`canisters/site`, built
  first in the release, `ic-git#site-host` below). The answer names the
  canister. Asked again, the authority answers from its own record: the
  same canister is named, nothing is charged and nothing sent.
- **Copy.** At each commit the site serves, on a timer, it sends the
  host the blobs the host says it does not hold, inflated, in pieces
  under 2 MiB; then the commit's manifest whole, each page's URL, tree
  path, git blob id and size; then the commit, with the manifest's hash.
  The host checks each blob against its id as it completes, keeps it raw
  so that a chunk of a large file is a slice of it, and certifies the new
  commit beside the one it serves, in steps of a few billion
  instructions, and then serves it. Until then it serves the commit
  before, whole. What a copy sent, and what it cost the git canister in
  instructions, is in `get_site_host(repo)`, with the commit the host
  serves and any error.

  A copy goes in steps, and the git canister's worker gives each site
  due one step in turn (its first finds what the host lacks, each next
  sends up to 16 MiB of blobs, the last stages the pages and names the
  commit), so a large copy holds up no other site's by more than a step
  at a time. The owner pays for every byte before it is sent (below,
  "Cycles"). A copy that fails is tried again after a minute, then two,
  doubling up to an hour; a host the IC shows with no module (it ran
  dry, and the IC took its code) is installed again and sent the site
  whole. A repo's host is begun at most 96 copies a day (UTC): one past
  that waits for the next day, and `get_site_host` says so.
- **Serve.** As `/site/<repo>/` does, chunks and the `200.html` fallback
  included (section "Large files and deep links"), each answer certified,
  plus `/.well-known/ic-git-site`: `{"repo", "commit", "git_canister"}`,
  certified, which says what it serves and who copied it. That path and
  `/.well-known/ic-domains` are the host's own answers: a file the
  commit has at either, or under either, is no page of the site at a
  host. The git canister does not send it and the host leaves it out of
  what it serves and certifies, whatever it is sent, so the only
  certified answers there are the host's. (Until 2026-12 such a file
  was certified at its path beside the host's answer, where a replica
  that lies could show it and a verifier read another repo's name: an
  audit medium. At a site's domains on the git canister the same two
  paths have no entry of the site's either; under `/site/<repo>/` the
  files are pages as any other.) A `_headers`
  file at the site's root sets headers by path, in the form static hosts
  use (`/<path>` or `/<prefix>*` on a line, `  Name: value` under it), for
  these names only: `Cache-Control`, `Content-Security-Policy` and its
  `-Report-Only`, `Strict-Transport-Security`, `Permissions-Policy`,
  `Referrer-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, the
  three `Cross-Origin-*` policies and `Access-Control-Allow-Origin`. They
  are certified with the answer. A file out of that form is refused
  whole, the commit is not served, and the error says why. `_headers`
  itself is not served. The git canister's `/site/` ignores it: it
  shares an origin. See "A site host's headers" below for what is sent
  without one and what an app should set.
- **Upgrade.** After the git canister is upgraded, a timer upgrades each
  site host to the module the new build carries, one at a time, and
  copies its site again if anything changed.
- **Delete.** Off, the host sends the cycles it holds to the git
  canister, less what it must keep against freezing and 100 billion for
  the call (which the IC holds back until the call is answered); the git
  canister keeps them owed to the repo, stops and deletes the host, and
  hands them to the authority in a call that carries them
  (`site_host_returned`). The authority credits the owner what arrives,
  up to what its record says the owner paid in for the host (below). A
  host too short of cycles to send any is deleted all the same. A
  turn-off that fails part way, or whose answer is lost, is made again:
  what was drained stays owed until the authority has taken it, and is
  credited once.

Only its controllers write to a site host, and the git canister is its
only one: no person, not the operator, can change what it serves but by
a push the site serves.

**Cycles** are the owner's (section "Money"), and every movement of
them goes by the authority's own record of the repo's host
(`get_site_host_record(repo)` on the authority: the canister, what the
owner has paid in and not had back, the top-ups), never by what the git
canister says. Until 2026-12-22 the top-up and both refunds went by the
git canister's word (an audit high).

- **On** charges 1.5 trillion (`SITE_HOST_CYCLES`: the IC's creation
  fee, 500 billion on a 13-node subnet, and the rest for the host), sent
  with the call. What the git canister did not keep of them is refunded,
  by the IC's own count of what came back with the answer; cycles a
  refused creation sends back are credited as they arrive. What was
  kept is on the record as paid in.
- **The top-up.** The rent timer asks the git canister what the hosts on
  the authority's record hold, 25 repos a call, up to 200 a tick and on
  from there at the next (the git canister, their controller, reads each
  from the IC's `canister_status`, which answers for a frozen host too,
  all of a page at once). One under 0.5 trillion (`SITE_HOST_FLOOR`)
  gets 1 trillion (`SITE_HOST_TOP_UP`), charged to the owner and counted
  as paid in: only the canister on record, once a tick, once a day at
  most (a trillion holds 90 GiB for a day; no host burns that), only
  after the IC's `canister_info` shows the git canister as its one
  controller, and never when it would leave the authority's own liquid
  balance under its floor. An answer that names a repo with no host on
  record, another canister, or a repo twice is ignored, and
  `get_git_funding().site_hosts_failure` says so, as it says a read or a
  deposit that failed. An owner who cannot pay is skipped, and a host
  never topped up eventually freezes and serves nothing until it is, at
  the next timer after the owner pays.
- **A copy** is charged to the owner by the byte, at the push prices
  (100 million a charge and 5,000 cycles a byte), before the bytes go:
  the git canister inflates and sends each one, and pays the IC for the
  call that carries it (on a 13-node subnet the IC's published fee is
  260,000 cycles a call and 1,000 a byte of its payload). Only what is
  sent: the host is asked which blobs it lacks, so a file that did not
  change is neither sent nor charged, and the pages staged (a page's URL
  and path, and 64 bytes). The fee comes out of the owner's hourly
  allowance of push fees (section "Money"); a step that does not fit it,
  or that the balance does not cover, is not sent, `get_site_host` says
  why, and it is tried again (above). Whatever began the copy pays the
  same way: a push or an approval that moved the site, a new root, the
  host turned on (the whole site), a copy tried again (what has not
  arrived yet; bytes charged and not sent are not charged twice), the
  git canister's upgrade (nothing, for a host that is current). Until
  2026-12-22 nobody was charged, and a branch moved back and forth
  between two large trees had the git canister send a whole tree each
  time at its own cost (an audit medium). What the git canister still
  pays itself is what begins a copy: the walk of the bundle and the
  asks, which the 96 copies a day bound.
- **Off** credits the owner what arrives at the authority, up to what
  the record says they paid in and have not had back: the creation and
  the top-ups, less earlier returns. Nothing is credited by what the
  turn-off answers.
- An operator's call and an exempt repo pay nothing, and nothing is
  counted as paid in: those cycles are the authority's own, at most two
  top-ups a tick, and come back to it.

A host made before 2026-12-22 has no record: at its first tick after
the upgrade the authority adopts, once, each host the git canister
lists for a repo it knows, if the IC shows the git canister as its one
controller, with nothing paid in. Its creation is not counted: until
then an operator's call and an exempt repo made a host from the
authority's own cycles, and nothing says which host was paid for by
whom, so turning an adopted host off credits its owner only the top-ups
charged since. The cycles still come back to the authority, and an
operator who knows the owner paid can deposit them for the owner (`deposit_for`).

A host's own costs are its storage (about 4 trillion cycles a GiB a
year on a 13-node subnet) and the certification at each commit; queries
are free.

**Domains.** A site with a host is served at its domains (section
"Custom domains") by the host, not by the git canister. The list is the
same one, named, proven and held as ever with `set_site_domains`; with
each copy the git canister sends it to the host (`set_domains`, which
only its controllers may call), and the host lists it at
`/.well-known/ic-domains`, certified, and answers every Host with the
site, as it answers its own. The git canister then leaves the site's
domains out of its own domains file, certifies nothing of the site at
them, and answers a request at one as at a domain no site holds (a
404). So the caps on a site at a domain there (`SITE_FILE_CAP`,
`DOMAIN_ENTRY_CAP`) do not apply: a site of any size the host serves is
served at its domains too. Turning the host on moves the domains to it
at once, and turning it off moves them back, where they are certified
again if they fit; either way the domain's `_canister-id` record names
the canister that serves it, and is changed with the move (section
"Custom domains", "A domain at a site host"). A domain is still the
site's, held in the git canister's site config: another site takes it
only with its proof.

**A site host's headers.** Every answer of a site host carries
`X-Content-Type-Options: nosniff`, certified, whether or not the site
has a `_headers` (since 2026-12; before, a site that named no headers
was sent none). A browser then takes a file for what its content type
says, and the types are by file name (crates/serve `content_type`): a
script is `.js` or `.mjs`, a stylesheet `.css`. A site that serves
either under another name sets `X-Content-Type-Options` for that path in
`_headers` to a value of its own, which replaces the default there.
Nothing else is sent unasked: the origin is the site's, and what may
frame it is the site's to say. A default that refused framing would
break an app that a wallet's own pages frame (Safe loads its apps in a
frame), so there is none.

An app that signs transactions should say it. A `_headers` to start
from, at the site's root:

```text
/*
  Strict-Transport-Security: max-age=31536000
  Content-Security-Policy: frame-ancestors 'self'
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
```

`frame-ancestors 'self'` keeps every other site from framing the app (a
page laid over it to steer a signature); an app meant to run inside a
wallet names that wallet's origin beside `'self'`, for example
`frame-ancestors 'self' https://app.safe.global`, and no more.
`Strict-Transport-Security` matters most at a custom domain, where a
first request may be made in the clear. Add `includeSubDomains` only if
every name under the domain is served over HTTPS. A gateway may send a
`Strict-Transport-Security` of its own in place of the site's: the local
verifying gateway does (`max-age=31536000; includeSubDomains`, dfx
0.31), at the raw host too, so the site's value is what a reader of the
canister's own answer sees, and what the IC's boundary nodes send at a
custom domain is theirs to say. A fuller
`Content-Security-Policy` (`default-src`, `connect-src` for the RPC and
API hosts the app calls) is the app's own to write, in the same header.

Write these under `/*`. The answer at a path the site has no file at,
its `200.html` or its 404, is one answer, certified once at the root
wildcard for every such path: its headers are the ones the rules give
`/200.html`, not the ones they give the path asked for. A rule for
`/app/*` does not reach a deep link under `/app/` that the fallback
answers, and a rule for `/*` does. A certificate's wildcard entry is a
single response, so this cannot vary by path; headers that must hold on
every page of a single-page app belong under `/*`.

The verifier's judgement of a site host is docs/LARGE_SITES.md, leg 4. A copy of the git canister (docs/
CANISTER_SPLIT.md, step 13) carries no site hosts, which stay the old
canister's: turn them off before a move, and on again after.

## Custom domains

A site is served at `/site/<repo>/` on the canister's own host. It can
also be served at a domain of the tenant's own, where the whole origin is
the site: `GET /` is the bundle's root, `GET /<path>` the blob at that
path, and nothing else of the canister (no git, no `/api/`, no other
site) is reached there. The bytes, and the `X-Ic-Git-*` headers that bind
them to their commit, are the same as at `/site/<repo>/`.

On the canister's own host every site is at one origin, the host's, with
every other site there and with the canister's own pages. So every answer
of the `/site` family there carries a sandbox, certified with the rest of
the answer (`crates/git/src/site.rs`, `SITE_SANDBOX`):

    Content-Security-Policy: sandbox allow-scripts allow-forms allow-modals
      allow-popups allow-popups-to-escape-sandbox allow-downloads

Without `allow-same-origin`, each page there has an origin of its own
that no other page shares: a page of one site cannot script a page of
another, nor read what it keeps in the browser. Until 2026-12 it could
(audit 2026-12-05, H3b). What a page gives up at the shared host:
cookies, `localStorage`, `sessionStorage` and IndexedDB (each throws),
service workers, a wallet or an Internet Identity login that asks for the
page's origin, and `history.pushState` to another path. Scripts, forms,
dialogs, downloads and popups run; a popup opens outside the sandbox, and
a site page it opens is sandboxed by its own answer. A site that needs
any of what it gives up has it at a domain of its own, whose origin is
the site's and is not sandboxed, as the console is kept apart at one
(see "Console" below). The extensions keep the sandbox in the policy
they pin on a checked page (docs/EXTENSION.md). The shared host keeps one
more thing apart: `/site/<repo>` without the
trailing slash answers with a redirect to `/site/<repo>/` (308), never
with the root itself. That URL's directory is `/site/`, every site's, so
a script answered there could be registered as a service worker for all of
them (a site whose root is `sw.js`), and a page answered there would
resolve its relative URLs against other repos' sites (`app.js` is
`/site/app.js`, the root of a repo by that name). A browser registers no
service worker from behind a redirect. The redirect is certified as one,
so it is the same for every query: the query is dropped, the fragment
kept.

`set_site_domains(repo, domains)` names them: owner or operator, the whole
list each time (empty takes the site off every domain). The git side
checks each name and keeps the list in the site config, which `get_site`
shows and the console edits. A domain is a DNS name as it would be looked
up (lowercase, no trailing dot) of at least two labels, not an IP address,
and not under the IC's own domains (`icp0.io`, `ic0.app`, `icp-api.io`,
`icp.net`, `localhost` and the like), where a host names a canister by
its id; nor, wherever it is, a name with a canister id for a label (alone
or after a `--`, which a gateway takes as a prefix and drops), since the
gateways add domains and a site holding `<this canister>.<one of
them>` would be served there in the canister's place, index, git and
API. One
repo holds a domain at a time: another repo of the same account names
it with the domain's proof (below), which moves it there in the one
call; another account's does not ("Whose a held domain is", below); and
an operator may take it off any repo. A site has at most eight. Naming a
domain does not turn serving on: `set_site` first.

A domain is a site's only with its proof: a TXT record at
`_ic-git.<domain>` whose text is the repo's name (for the repo `my-app`
at `app.example`, `_ic-git.app.example TXT "my-app"`), which only the
domain's owner can write. For each name a list adds, the authority looks
the record up at two public DNS-over-HTTPS resolvers, `dns.google` and
`cloudflare-dns.com`, through the IC's HTTPS outcalls, so every replica
asks and the subnet agrees on the answer (crates/authority/src/
dns_proof.rs). Both must find it: neither alone can give a domain away,
and a record one has and the other not yet is refused, to be asked
again a few minutes later. An operator's call is proven as an owner's
is. A name the site holds already is not looked up again, and taking
names off needs no proof; the record may stay while the repo keeps the
domain, and nothing reads it again unless another list names the domain.
Once the domain is another repo's, the record that reads the old repo's
name should go: while it stays, that repo, of the same account, can
take the domain back as below. One change of a site's domains runs at a time. Until 2026-12 a
domain was the first
repo's to name it (an audit medium): a repo could take a domain its
owner had not named yet, keeping it from them, and where the domain's
DNS already led to the git canister (records written before the domain
was named, or left after it was given up) have the boundary nodes
register it, which they do for anyone who asks, and serve its own site
there under a certificate the IC had issued for the domain. The two
domains held then, `ic-git.com` and `evm-test.jesse.glass`, are held
still.

Whose a held domain is. The proof says who holds the domain's DNS
today, and nothing more: whoever takes a domain's DNS over -- at its
registrar, as the Curve frontend's was in 2022 -- can write the record.
So the proof alone names only a domain that is nobody's yet. Before the
authority charges or looks anything up, it asks the git side whose each
name a list adds is (`get_domain_site`, a public query of the git
canister: the repo that holds the name, the nearest domain above it
that a site holds, and the names under it that sites hold), and refuses
the list unless (tenancy.rs `may_name`):

- a name a site holds is held by a site of the same account as the repo
  naming it. Another account's site names it once its holder has given
  it up (a list without it) or an operator has taken it off;
- a name under a domain a site holds (`app.example.com` under
  `example.com`, at any depth, the nearest held) is named by a site of
  that holder's account. The holder of a domain so holds every name
  under it: a hijacker of its DNS can move none of them and make no new
  one. The verifying extensions lean on this where they learn a name's
  site from its host (docs/EXTENSION.md, "Zones");
- a domain above a name a site holds (`example.com` above
  `app.example.com`) is named by a site of that holder's account.
  Otherwise a hijacker of the domain's DNS would name it, nobody's as it
  was, and by the rule before hold every name under it from then on: the
  holder of `app.example.com` could name no other, nor its own apex.
  Until 2026-12 the proof alone named such a domain. The git side lists
  the sites with names under a domain, 32 at most; above that many an
  operator names it, since a full list may leave another account's out.

What is judged must still hold when the domains change, since the proofs
are looked up in between and other calls land meanwhile. The authority
judges the names again, as the accounts are then, in the message that
sends the list; and it sends whose each name was when it asked, which
the git side holds to what is so in the message that changes the domains
(git site.rs `set_domains_as_seen`), refusing the list if a name, the
nearest held domain above it, or the held names under it changed hands. So of two accounts that
name one free domain at the same time, the first to land keeps it. A
list refused so is refunded its fee, not its lookups, and may be sent
again.

An operator's call may do either, proven as any call is, as an operator
may take a domain off any site: it is how a domain whose holder is gone
is handed on, and how a name under ic-git's own domain is given to a
tenant's site. A repo with no owner is of no account: only an operator
names a held name, or a name under or above one, for it. If whose a name is
cannot be read (a git canister from before `get_domain_site`), the list
is refused and nothing charged. Until 2026-12 a held domain moved to
any site with its proof, and anyone named a name under one: a domain's
DNS, once taken over, gave its site away, here as anywhere.

A domain moves from one site to another of the same account in one
call. Its owner makes the
TXT record at `_ic-git.<domain>` read the new repo's name (and drops the
one that reads the old repo's), and the new repo's owner names the
domain in its list: the authority proves it as it proves any name a list
adds, and sends the git side the names it proved with the list. A name
another site holds moves when it is among them, and the holder loses
that name and nothing else: its other domains, its root and its pages
stay as they are (git site.rs `set_domains`). In the same message the
git canister certifies the holder's entries at the domain away and the
new site's in (certify.rs `domains_taken`), so the domain is served as
the one site or the other, certified as that site, and never as neither.
A site too large for one message's certification goes on in the steps
after it (certify.rs, `IN_UPDATE`), as when a domain is named anew. The
git side refuses a list that names a domain the site does not hold when
the list lands and the call did not prove, whether another site holds it
or none does: a name the site held when the authority read its list is
not looked up again, so if another site takes it before the list lands
(and even if that site gives it up again), the list fails rather than
taking it back unproven. One call takes from one other site at a time,
so the holder's entries it removes are at most one site's
(`DOMAIN_ENTRY_CAP`) and fit the message beside the new site's. Until
2026-12 a move was two calls, the holder's giving the domain up and the
new site's naming it, and the domain answered the 404 below between
them.

A domain no site holds is served nothing. At a Host that could be a
domain and that no site here holds -- one a site gave up, which the
boundary nodes may still route to the git canister -- every path
answers 404 but `/.well-known/ic-domains` (site.rs `host_of`). Until
2026-12 such a Host was the canister's own, and any site here, the
index and the API were served on that domain's origin (an audit
medium). No entry is made for such a Host, so the verifying gateway
refuses the 404 and shows an error page of its own: nothing of the
canister either way.

The canister's own answers are certified for its own host alone. The
entries made for it cover the request's Host and method, as a domain's
do, for the one host a browser reaches it at, `<id>.icp0.io`
(certify.rs `here`); `/.well-known/ic-domains` alone, the same answer
on every host, covers the response and not the Host. So a replica or
boundary node that lies cannot pass at a site's domain an answer
certified for the canister host at the same path: its index, its 404,
or another repo's page at `/site/<repo>/...`. Until 2026-12 those
entries covered the response alone, at any Host, and it could (audit
2026-12-05, a medium). A Host `here` does not name -- the canister's id
under another gateway domain (`icp1.io`, `icp.net`) or with a prefix
(`x--<id>`) -- has no entry, and the verifying gateway refuses what is
served there; the raw host serves it all, as before. Until 2026-12 the
root wildcard also declared no certification, for every Host, so such a
replica could pass anything at all at a domain's path that no entry
covered more closely; nothing is declared now (below).

The owner pays a push's base fee for each call the git side takes, as
for a push that stores nothing: like a push, it has the git canister
certify the site again, here at every domain, and the fee goes to the
git canister's pool. A call the git side refuses, or that does not reach
it, is refunded; an operator's call and an exempt repo pay nothing. A
call that moves a domain is the new site's, paid for by its owner as
any other: the holder's owner pays nothing for the name it loses. A
list of more than eight is refused by both sides before anything else is
done with it, a repeat counting, and the list the site already has is
taken without certifying anything. Until 2026-11 the call was free and
the list unbounded: the limit was checked last, after every site's
config had been read once for each element. The owner also pays for the
lookups of the names a list adds, two a name at the price of an HTTPS
outcall that reads at most 4 KiB (about 92M cycles on a 13-node subnet),
whatever they find: the asking ends at the first name not proven, and
the lookups not made are refunded. A name that is no domain, by the git
side's rule, is refused before anything is charged.

Reaching the canister at the domain is the IC's own custom-domain
procedure, which the tenant drives (the boundary nodes' side is documented
at docs.internetcomputer.org under "custom domains", and is theirs to
change: what follows is what it was on 2026-11-18). In order:

1. The proof, a TXT record at `_ic-git.<domain>` reading the repo's name,
   where the domain's nameservers are (below); then, once both resolvers
   answer it (`curl -s 'https://dns.google/resolve?name=_ic-git.<domain>&type=TXT'`,
   and the same at `https://cloudflare-dns.com/dns-query` with
   `-H 'accept: application/dns-json'`), `set_site_domains` with the
   domain. That puts it in
   `GET /.well-known/ic-domains` on the canister: every domain any site
   here is served at, one per line. The boundary nodes read that file and
   refuse a domain it does not list.
2. Three DNS records, where the domain's nameservers are (which need not
   be the registrar):

   | name | type | value |
   |---|---|---|
   | `<domain>` | CNAME (ALIAS or ANAME at a zone's apex) | `icp1.io` |
   | `_canister-id.<domain>` | TXT | `34koz-jyaaa-aaaab-ahejq-cai` |
   | `_acme-challenge.<domain>` | CNAME | `_acme-challenge.<domain>.icp2.io` |

   The IC's page now writes the first value as `<domain>.icp1.io`; the
   two resolve alike, and the plain one is accepted. One `_canister-id`
   record only: a second fails the validation. A DNS host that proxies
   or issues certificates of its own has to do neither for the name.
3. Ask whether the boundary nodes would take it, which registers nothing:
   `curl -sL https://icp.net/custom-domains/v1/<domain>/validate`.
4. Register it: `curl -sL -X POST https://icp.net/custom-domains/v1/<domain>`.
5. `curl -sL https://icp.net/custom-domains/v1/<domain>` reports
   `registration_status`: `registering`, then `registered` (or `failed`
   with the reason, or `expired`, which a second POST renews). The
   gateways present the domain's certificate some minutes after
   `registered`; until then a TLS client is refused the name.

To take a domain down: `set_site_domains` without it, remove the
`_canister-id`, `_acme-challenge` and `_ic-git` records, and
`curl -sL -X DELETE https://icp.net/custom-domains/v1/<domain>`, after
which the status request answers 404.

The canister to name is the one serving the site: the git canister,
`34koz-jyaaa-aaaab-ahejq-cai`, since the cut (docs/CANISTER_SPLIT.md,
step 16); a domain registered to umobs before it has to be registered
again. For a site with a site host, it is the host (`get_site_host`
names it): see below.

**A domain at a site host.** The steps above, with the host's id in the
`_canister-id` record. The host lists the domain once the git canister
has sent it the list, a few seconds after `set_site_domains` or after the
host is turned on (`get_site_host` shows `domains` once it has been
taken; `curl -s https://<host-id>.icp0.io/.well-known/ic-domains` shows
the file). A domain registered to the git canister before the host was
turned on moves with two steps after it: the `_canister-id` record
changed to the host's id, then
`curl -sL -X PATCH https://icp.net/custom-domains/v1/<domain>`, which
asks the boundary nodes to read the record again (the IC's custom-domain
guide, 2026-12-20). Between the host's turning on and the PATCH taking
effect the domain answers the git canister's 404. Turning the host off is
the same in reverse: the record back to the git canister's id, then
PATCH.
There is no domain for the canister itself, only for sites: a domain a
tenant names is that tenant's until an operator clears it, so an
operator who wants one holds it on a repo of their own. The console's
domain, `ic-git.com`, is held that way, on the `ic-git` repo (see
"Console").

A custom domain is reached through the IC's verifying gateway alone
(there is no `.raw` form of it), which passes a response only with the
subnet's certificate over it. The git canister certifies every response at
`/site/<repo>/...` on its own host (crates/git/src/certify.rs; VISION.md
F0.5; live since v0.3.12, 2026-11-17) and every response at a site's
own domains (live since v0.3.13, the same day): there the URL is the
site's own, `/` and `/<path>`, which names no repo, and the certification tree is one tree for every host,
so each such entry is certified with the request's Host and method
(GET and HEAD), and a domain's `/` is told from another's, and from
the canister host's own index at `/`, by the Host the certificate
covers. The canister host's answers at the paths a domain's site took
(its index, its 404) are certified beside them, and so is every other
domain's 404, so no host loses a path: a path with an entry for one
host and none for another cannot be witnessed for the other. The edges
of one tree: at a domain page under `/api/`, `/feed/` or a `.git/`
path the canister host's answer has no entry, and is refused there as
it is at every path (below); under `/site/`, where the canister
host holds its sites, a domain's 404 is certified at each of the
canister host's entries, the wildcards over the sites and every URL of
every site. These 404s beside other hosts' entries number every domain
times every such path, and an entry costs about a million instructions
to make, so certify.rs's `CROSS_CAP` (4,000) bounds them for the
canister as a whole, whoever's domains and files they come from. What
does not fit is left out by kind, each as a whole: first the 404s at the
URLs of the canister host's sites, then those at the paths of other
domains' sites, then those at the wildcards. A domain's 404 at a path
left out fails the gateway's check rather than passing certified; its
pages are not touched. And the Host a certificate covers is the domain
as it is written, which is what a browser sends, so a request
whose Host spells it otherwise (a port, capitals, a trailing dot) is
answered without one, and fails the gateway's check. A site past
certify.rs's caps (2,000 files; 6,000 entries at its domains, one for
each page, domain and method) is not served at its domains: every path
there answers one certified 404 that says so, and a list that adds a
domain to such a site is refused. It is served at `/site/<repo>/` on the
canister's raw host still.

Nothing the git canister answers is declared uncertified. The
protocol's declaration of no certification holds for every Host: the
gateway passes anything at that path, at the canister's host and at
every domain alike, where the origin is a site's and is not sandboxed.
So what has no answer to certify ahead, the API and the git protocol,
has no entry, and the verifying gateway refuses it at every host,
`<id>.icp0.io` included; it is read at the raw host, as every client
reads it (the console, core/verifier.js, a git remote). The canister's
index at `/` and its 404 at every other path are certified at its host.
Until 2026-12 the API, the git protocol, the index, the root wildcard, a
site past the caps and a site a rebuild had not reached were declared
uncertified, and the gateway passed them unverified, at the domains
too.

The tree is heap state, so an upgrade of the git canister builds it
again from stable memory: every file of every site, read and hashed.
No one message holds that for any number of sites (measured, a site of
2,000 small files is about 4 billion instructions, and 20 MB of bodies
about 3.5 billion more), so the rebuild has a budget: 100 billion
instructions of the upgrade's own message, and after that 20 billion a
message, one after another on a timer, until every site is in. A
canister whose sites fit the first is whole when the upgrade ends. A
site the rebuild has not reached has no entries: the verifying gateway
refuses its pages until its turn, at the canister host and at its
domains, while the raw host serves them. A domain has no raw host, so
the sites with domains are first. A site that is pushed to, or whose
config changes, while it waits is certified in that message. The git
canister's public query `sites_to_certify` says how many wait: 0 once
the tree is whole, and it is worth reading after an upgrade.

Finding a site's pages is a walk of its tree, and a pushed tree can
name one directory at many paths: forty small trees, each naming the
one below twice, are a trillion directories to a walk that follows
paths, with no file in any of them. So the walk is bounded by what it
opens, not only by the pages it finds (crates/git/src/tree_walk.rs, the
same bounds the API's diff keeps to): 4,000 directories opened (one at
two paths counts twice), 8 MiB of tree read, 128 deep, and paths of
4,096 bytes. A
site past any of them has no entries, as a site past the cap of files
has none: the verifying gateway refuses its pages, the raw host serves
them, and the verifying clients check them by hash as ever; at its
domains it answers the 404 that says it is too large. Before 2026-12 the walk had no
such bound, and a site whose tree doubled took every upgrade's rebuild
past its message's instructions: the upgrade trapped, and so would
every later one, until a module with the bound.

The domain form was first served by the real gateways on 2026-11-18, at
`evm-test.jesse.glass` for the `evm-demo` repo (v0.3.15): registered 45
seconds after the request, and reachable a few minutes later. Each of
these came back through the verifying gateway with a certificate: a file
of the site, GET and HEAD, 200 with the bytes and `X-Ic-Git-Commit` of
`/site/evm-demo/` at the canister host; a path nobody has, 404; under
`/site/`, a 404 at a site file's URL, under a site's wildcard, at
`/site/<no such repo>/` and at `/site/` itself; and a 404 at `/api/` and
at a repo's git URL, so nothing of the canister but the site is reached
there. The canister host answered as before at its index, its sites,
their 404s and the API. The domain's `/` was a 404 too, that repo having
no `index.html`: a page at a domain's root is the one case still seen
only by the e2e.

A domain is reached through the DNS its registrar serves, which nothing
here checks. The clients (docs/EXTENSION.md) verify a site on the
canister's own hosts only, so a page at a custom domain is loaded
unchecked until they know the domain: a pinned list of domain to repo
in the shared core, the next leg.

## Console

The repo browser page gains a signed-in mode: connect a wallet, see balance
and repos, create repos, mint, list and revoke push tokens, manage members and votes, deposit,
hold and withdraw gas for EVM transactions,
and set what a push deploys (`set_wasm_deploy`, into the repo's app
canister) and what is served as a site (`set_site`), run the configured
deploy without a push (`deploy_now`), name the site's own domains
(`set_site_domains`), reinstall, and govern the backend.
That is the whole tenant flow: nothing between a funded wallet and a
deployed push needs dfx.

After the canister split (docs/CANISTER_SPLIT.md, step 14c) the console
talks to both canisters. The page is served by the git canister (by
ic-git itself before the cut of 2026-11-16, whose host now redirects
there). Git reads (`/api/repos`, refs, trees, blobs, commits) go to that
canister's `/api`: the page's own origin on the canister's host, its raw
host from a domain; the tenancy reads (`/api/pricing`, `account`, a
repo's `info`, `votes`, `proposals` and `deploys`) go to the authority's
host, which the gateway serves with `access-control-allow-origin: *`
(the IC's and the local replica's both; the e2e checks the header). Push
tokens and the site config are the git canister's, by query and by
signed call, and so are the git objects the commit view checks
(`get_object`, below); every other call, and the spender a deposit approves on a
ledger, is the authority's. On mainnet the console pins both ids, as the
verifier core does: the canister a page approves as a spender is not
learned from the canister that served the page. On a replica or another
deployment it asks the serving canister (`get_authority`, the git
canister's), and a canister without that method is the one-canister
build and the authority itself. `tools/console-routes-test.mjs` checks
the routing offline, against the two `.did` files, and the e2e runs it;
the e2e's console reads learn the authority the same way.

Where the console signs. On a canister's own host the page shares its
origin with every site that canister serves, and any of them can open
it, script it, read what it keeps, and ask the wallet for a signature
under the origin the user approved for the console. A canister has many
such hosts: every gateway domain (`icp0.io`, `ic0.app`, `icp1.io`,
`icp.net`, ...), raw or not, and any prefix up to a `--`
(`x--<id>.icp0.io`), which a gateway drops. So the console asks a wallet
to sign only at its home, exactly: `https://ic-git.com`, a domain whose
whole origin is the `ic-git` repo's site, pinned in the page as the
canister ids are (a deployment of its own sets its own). Not in a frame
there either, whose buttons another page could steer. At home it talks
to the pinned canisters, the git reads crossing to the git canister's
raw host. Cross-origin the gateway exposes none of the `X-Ic-Git-*`
headers (its `access-control-expose-headers` is its own list), so the
page takes the commit from the API's bodies: a file is read at the
commit `/api/<repo>/commit/<rev>` names. On a canister's host -- any
spelling of mainnet's `/site/ic-git/`, a replica, another deployment --
the page browses and shows the panels' reads, drops a principal stored
there before, and on mainnet's hosts points to `ic-git.com`. The page
reads by its base URL, so when the loader runs it from a file (its
`<base>` naming the canister) it reads that canister, and signs
nothing. Anywhere else -- another domain, a bare localhost, plain http
-- it has no canister to talk to and says so. A user who connected
OISY to the console at `/site/ic-git/` before 2026-11 granted that
origin, which every site there shares: any page there can ask OISY under
it, so nothing OISY shows for that origin is the console's to approve.

The console carries a policy of its own, in a `<meta
http-equiv="Content-Security-Policy">` at the top of the page (since
2026-12): each of its scripts and its style by the hash of its text, no
object, frame or `<base>`, and no form sent to another origin. So markup
that reached the page through a sink that missed its escaping runs
nothing and styles nothing, with or without an extension; until then the
escaping was the only layer for a browser without one. It is exactly the
policy the core's `derivePolicy` gives for the file, which is what the
extensions pin on the page, so the two cannot disagree:
`tools/sync-core.mjs` writes the line (its `--check`, which CI runs,
fails when a script changed and the line did not), and
`tools/console-policy-test.mjs` holds them equal, and with `--chrome`
runs the console under it in a browser. What the policy does not say:
which hosts the page may read from (no `connect-src`, as in every pinned
policy: docs/EXTENSION.md), and who may frame it. `frame-ancestors` is
read from a header only, and the git canister sends a site at its domain
no header of the site's (it reads no `_headers`; a site host does:
"A site host's headers"). The console signs nothing in a frame, which is
the page's own answer to that; a header would take the console at a site
host, or the git canister sending one at a domain.

Putting the console at its domain (operator steps; the domain procedure
is under "Custom domains"):

1. `set_site_domains("ic-git", vec { "ic-git.com" })` as an operator, on
   the authority; `GET /.well-known/ic-domains` on the git canister then
   lists it. Done 2026-11, while a domain was still the first repo's to
   name it; since 2026-12 an operator's call needs the proof as an
   owner's does, the TXT record `_ic-git.ic-git.com` reading `ic-git`
   (above, "Custom domains"), and a site keeps what it held.
2. The three DNS records for `ic-git.com`, the `validate` request, and
   the registration.
3. The console that signs only there is what the `ic-git` repo serves:
   push main to it and publish its record (README, the repo browser's
   steps).
4. `curl -s https://ic-git.com/ | shasum -a 256` is the record's
   `bundleHash`, as `tools/verify.mjs ic-git index.html` finds it at
   `/site/ic-git/`: the domain serves the same bytes, certified.

The extensions check the console at `ic-git.com` as at `/site/ic-git/`:
the core pins the domain to the `ic-git` repo, and the page a tab there
may show is the page as the git canister serves it on its own host. The
domain's headers, a service worker there and a redirect away are held to
less (docs/EXTENSION.md, the pinned domains). That takes the release of a package that carries
the pin; until users have it, the console at `ic-git.com` loads
unchecked by the extensions. Its responses are certified, and the
verifying gateway is the only way to the domain.

A wallet that signs for its user asks this canister, before signing, for a
readable description of the call (ICRC-21, `icrc21_canister_call_consent_
message`; advertised through ICRC-10) and refuses to sign without one. The
canister answers for every method the console signs, with the call's
actual arguments decoded into the text -- the amount of a deposit, the
repository a token is minted for, the words WIPE ALL STATE on a reinstall
-- and refuses any other method rather than describe it vaguely, so a
wallet never signs this canister blind. Until this existed, no console
write to the canister could be signed at all: the wallet asked, got "no
such method", and stopped.

The arguments are the asking dapp's to choose, so the text shown of them
is held to what cannot read as words of the canister's own. The
authority describes a call only if its repository name is one a repo can
have, its target is `app` or a canister's id, its install mode, role and
domains are ones the call takes, and its path or site root has no
control character, double quote, backslash, or character that breaks or
reorders a line; each path is shown in quotes. A call that fails any of
these gets no description, so the wallet does not sign it, and is still
open to a caller who signs its own calls (dfx, a script). Until 2026-12
a name or a path was shown as it came, and a path with a quote or a
newline in it could close the sentence it was shown in and begin
another.

Reinstall is the one destructive control, and it is built to be hard to
do by accident: a red button opens a box naming the configured deploy
target (which is normally the app canister, but `set_wasm_deploy` takes
any canister's id, so the box names the one the config holds and says so
when it is not the app canister) and what will be wiped, and the run button
stays disabled until the owner has typed the repository name. Because the
install mode is a setting rather than an action, the control switches to
reinstall, deploys, and switches back to upgrade, and reports in red if
the switch back did not happen.

A deploy runs every configured leg, and `deploy_now` does not dedupe: a
repo with an EVM leg broadcasts a new CREATE transaction each time, a
fresh contract at a new address, paid for in ic-git's `evm_action` fee and
in gas on the other chain. That is the right behavior (the contract is
meant to track the app), but it is money outside cycles, so both the
deploy-now line and the reinstall box say what the deploy charges and
that the EVM contract will be redeployed, before the owner signs.
Reads go through the canister's `/api` routes; every write is a canister call
the wallet signs, so the page never holds a key. It stays one self-contained
file, so its attestation still covers every byte that runs.

The panel also shows what the wallet holds on the ICP and cycles ledgers, and
on the gas ledger, so a tenant can see what there is to deposit. These ledger
reads cannot go through `/api` (a query cannot make inter-canister calls), so
the page posts anonymous queries straight to the IC HTTP API at `icp-api.io`
and takes the boundary node's reply as is: `icrc1_balance_of` on each ledger,
and on the gas ledger also `icrc1_fee`. Which ledger the authority holds gas
in comes from `get_gas_ledger`, another query no certificate covers, and a
gas deposit signs `icrc2_approve` on that ledger, in amounts read in its
units. So the console takes the gas ledger only if it is one it pins, ckETH
or ckSepoliaETH (the authority's defaults, `gas.rs`), and reads its amounts
in the decimals and symbol it pins for it, never in what `icrc1_decimals` or
`icrc1_symbol` answer: a lying answer could otherwise have the wallet
approve on another ledger, or a thousand times the amount it was shown. Any
other gas ledger gets a line naming it and no deposit or withdrawal. The fee
is read, since a ledger's fee can change; a deposit must be ten fees or
more, so what the approve adds for the fee is at most a tenth of the amount.
A balance that does not answer shows as `?`, and a gas ledger whose fee does
not answer leaves the gas section saying it could not be read; nothing else
on the page depends on them.

The `/api` JSON is no more certified than those replies. The page writes
what it reads there as escaped text, and a field it shows as a count (a
balance in cycles, a price per byte, storage, required votes, ballots, how
far two branches part) only if it is a number, `?` otherwise: a lying answer
cannot put markup into the page that signs (`tools/console-escape-test.mjs`).

A ballot is the one signature whose meaning is what the page showed: the
wallet signs `cast_ballot(repo, <commit id>, Approve)`, and the voter
knows what that id holds only from the changes listed above the form.
Until 2026-12 those came from `/api/<repo>/diff` and `/blob`: a writer of
a governed repo, with a lying boundary node or replica on a voter's
path, could show a harmless change under the id of another commit, and
the approval deployed the other. So the page now reads what it shows
there from git objects and checks each against its id (the "objects"
block of `browser/index.html`; `tools/console-objects-test.mjs`):

- The commit is read with the git canister's `get_object` query and
  taken only if its bytes hash (SHA-1, as git does) to the id the ballot
  names; then its tree, the base commit and its tree, and every
  directory along a changed path, each by the id the one above it names.
  The list of changed files is the comparison of the two trees, as
  `/diff` makes it and within its bounds (1000 changes, 4000 directories
  read), and the lines under a file are from its two blobs, hashed to the
  ids the trees name as they are read. Nothing of `/diff` or `/blob` is
  shown there.
- The approvals panel has a line, in the page's own words: `verified in
  your browser against <id>`, with the base in full and how it was
  chosen, or `too large to verify in the browser`, or `NOT verified
  against <id>` and why (an object refused, a read that did not arrive).
  The approve button is live only on the first. On the others it takes a
  tick on "I have read `git show <id>` in a clone of my own, after `git
  fetch`, and approve from that, not from this page": past the bounds,
  or with a canister that will not give the objects, a local clone is
  the way to read the commit, and git checks the same ids there. Reject
  and object are not held back; they deploy nothing.
- An approval is of the whole commit. In the commit view the changes are
  from its first parent, which the commit itself names. In a pull
  request they are from the merge base, which is the canister's
  unchecked reading of where the branches part: it is named in full on
  the line, and a voter who does not know that commit as one already
  approved has not seen what the head adds to what is served. Which
  commit is served now is not something the page can check (SECURITY.md,
  the residuals).
- The check is as strong as the ids: git's SHA-1.

A ballot on a policy change is a call that carries the change itself
(`propose_policy_change`, above), not the number of a row, so what is
signed is what is voted whatever the list of pending changes said. That
list is `/api/<repo>/proposals`, unchecked, and it used to print a
principal as its first five characters and last three, which a co-voter
can grind a second principal to match. The rows now print every
principal and canister id whole. And before the wallet is asked, a box
shows the call as it will be sent: the canister, the repository, the
change with each field the call encodes, the ballot and the reason,
written from the arguments themselves, each principal as its bytes read.
The button in the box sends those arguments. A change the page cannot
show in full (a kind or a field the call has none for) gets no signature
request. What stays the list's word is the count and who has voted.

## Operator notes

- The canister now custodies tenant balances. That raises the stakes on the
  controller and the attestation work, and is the strongest argument yet for
  docs/CANISTER_SPLIT.md: the ledger belongs in the small, stable canister.
- Every operator-only endpoint uses the one guard, `is_admin`: the admin
  API, pricing and ledgers, the names hook, the compiler workers, the
  build spike's bench (`compile_*`, `link_module_objects`,
  `measure_compile`, `run_wasm`, `run_wat`: they compile and run what
  the caller sends on the canister's cycles, and until 2026-11 anyone
  could call them; a worker authorizes its coordinator for
  `compile_module`; from 2026-12 the bench and the compiler workers are
  in a build with the `bench` cargo feature only, which no release is,
  so a released authority has none of these methods), and the EVM and
  Solana operator calls
  (`evm_set_config`, `evm_send`, `evm_deploy`, `sol_set_config`, ...). Before
  v0.3.1 the bench, the EVM and Solana calls and the seeding calls that
  wrote objects and refs by hand (`put_object`, `set_ref`; removed
  2026-12, above) checked the allowlist alone, so a controller not on
  the allowlist was refused there and nowhere else. The billing
  exemption had the same gap: a controller off the allowlist created repos
  free but was then billed for them (rent, pushes, deploy actions). It now
  uses the same rule, `tenancy::is_operator`.
- Operators keep the allowlist: any operator may add a principal
  (`authorize`) or remove one (`deauthorize`), though never the
  anonymous principal and never the last one. So a stolen operator key
  can add principals that outlast the key's rotation, until an operator
  removes them. That stays for now (an audit medium, 2026-12): the one
  operator key on umobs is also an approver of both governors, at 1 of
  2, and a voted upgrade by that key can do more. Once the approvers
  are more than the operators, the allowlist should change only by a
  voted upgrade.
- The ingress filter (`canister_inspect_message`: ic-dev-kit-rs's
  `ingress`, with ic-git's bounds in `ic_git_common::ingress` and each
  side's rules in its `ingress.rs`):
  a canister pays for each signed message it takes in, by its bytes,
  whether or not the call then does anything, so until 2026-11 anyone
  could send any method an argument of 2 MiB and have the canister pay
  for it, as often as the subnet allowed. Each canister now refuses,
  before that charge: a method only the other canister calls, from
  everyone; an operator's method from anyone else; a tenant's call from
  the anonymous principal, with an argument over 16 KiB, or from a
  caller it could not be for (below); a query sent as an update with
  more than 1 KiB, and a consent message with more than 8 KiB; `deposit`
  and `deposit_for`, since a
  signed message carries no cycles to deposit; a method with no rule;
  and on the git canister anything sent to `http_request_update` but a
  push with a push token that authorizes it, whose owner's balance
  covers its bytes (above, "who pays"), read without its pack, and not
  at a site's own domain. A push
  whose token stopped authorizing between the advertisement and the
  pack therefore gets the gateway's own error page in place of the 401;
  git asks for the token at the advertisement, so a push without one
  does not get that far. Each method's rule is one line in its side's
  `ingress.rs`, and a canister's tests fail when its `.did` has a
  method with none. The filter saves cycles and decides nothing: a call
  from another canister never passes through it and one replica alone
  runs it, so every guard stays as it was. An operator is bound by none
  of the sizes. A tenant's call is taken only from a caller it could be
  for, asked of the canister's own state: a call on a repo (named by
  its first argument) from its owner, a member, or the one it is
  offered to; `create_repo` from an account that covers the fee, or
  holds the name reserved; `finish_icp_deposit` from the deposit's
  maker; a push token minted or revoked by a writer of its repo. A
  stranger is left the calls that are anyone's, each small: a first
  deposit from a ledger (64 bytes), a query sent as an update, the
  consent message. What remains is the price of a message that is
  taken, its fixed part and its bytes up to those bounds, which no
  filter removes. A query is taken as an update, for a certified answer, only when it reads one record (`get_repo_info`, `get_pricing`, `get_site`). One that reads more (a list, a history, `http_request`) is taken as an update from operators alone, and its own guard refuses it from a canister, whose call no filter sees: run as an update it runs on every replica at the canister's cost, and until 2026-12 an anonymous `http_request` of a hundred bytes, sent as an update, built a repo's whole pack each time (`QUERY_ONLY` in ic_git_common::ingress; each canister's tests hold its queries to the rule). The filter routes a push as `http_request_update`
  does, by its Host too: a push at a site's own domain, which the update
  refuses uncharged, is not taken in (until 2026-11 it was).
- The gas float (docs/EVM_GAS.md, section 5): `get_gas_float` gives
  the EOA's balance as last read against its target, floor and margin,
  and the sum of open holds, with no outcall; `gas_float_refresh`
  (operators) reads it now. The six-hourly watch
  (`tools/check-module-hash.sh`) reads the balance from the chain at the
  finalized block and fails under the floor, or under the open holds
  and the margin. It learns the EOA's address from the canister's last
  read, so after the release that brings it, one `gas_float_refresh`
  lets it check. The refill runs hourly; `gas_refill_now`
  runs one on demand and `get_gas_refills` lists every refill as the
  minter reports it. `gas_credit_surplus` credits the markup's surplus
  back to the balances it came from, and is refused while a refill is
  under way. `gas_release_hold(id)` gives back the hold of a
  transaction that never landed; a send that finds the hold blocking
  it does so itself once a finalized transaction has used its nonce.
  `gas_settle_hold(id, gas_used, effective_gas_price)` settles the hold
  of one that landed but whose receipt no read brings back (its logs
  are more than a provider's reply may hold), at what a block explorer
  shows it cost: charged as its receipt would have charged it, never
  more than the hold.
  `gas_resolve_failed(id, happened)` settles a transfer in
  `failed_gas_transfers` by what its ledger shows, and
  `cycles_resolve_failed(id, happened)` a deposit in
  `failed_cycles_deposits`. `set_gas_ledger`
  names a gas ledger other than the chain's ck ledger (the local e2e
  names a stand-in); a balance stays on the ledger it was deposited on.
- Stored streams (audit item 6): an object's stored value carries the
  zlib stream a fetch sends git, as it is. Until 2026-11 a pack's whole
  entries were stored with the stream the client sent, and the inflate
  here (flate2's, a stream at a time) reads a match that reaches back
  past the start of the output as zeros, where zlib refuses the stream
  ("invalid distance too far back"). Such an object was taken in, its
  oid computed over the zeros, and every clone of a repo that held it
  failed in git, for good: the first value stored for an oid is the one
  kept, and the oid of a file that is built (an app's wasm) is known
  before it is pushed, so anyone could push it first, to a repo of their
  own. Now every object is stored with a stream deflated here.
  `restream_objects` (operators) repairs what was stored before: it
  walks the store a page at a time, from `(null)` and then after the oid
  each page names as `next`, until a page names none, and gives each
  object whose stream zlib refuses (by miniz's inflate into one buffer,
  which agrees with zlib where the streaming inflate does not) a stream
  deflated here, at the fastest level, of the content the store reads in
  it. A page lists the objects it restreamed, and those whose stream
  does not inflate even here to content of their oid, left as they are.
  It stops between objects once it has taken 10 billion instructions,
  so that with the object it is on it stays within a message (one object
  of 64 MiB takes at most about 7 billion at that level, measured, where
  zlib's default level took up to 20 billion for 12.9 MB of two
  letters), and names without reading any object of more than 64 MiB,
  which only a push before 2026-11 could store. Run it once after the
  release that brings it. It changes no stream git accepts, since a
  fetch being streamed is rebuilt from the stored streams a chunk at a
  time.
- `charge_rent_now` runs a rent tick on demand; the timer runs hourly and is
  re-armed on every upgrade.
- Existing repos (`evm-demo`, `registry`, `ic-git`) are ownerless and exempt.
  `transfer_repo` can hand any of them to a paying owner.
- Repo names and labels: a repo name is `[A-Za-z0-9._-]+`, at most 100
  characters (so the name service always accepts it), and it also
  maps to a lower-kebab label (lowercased, `.` and `_` as `-`, runs of `-`
  collapsed, ends trimmed; 1 to 63 bytes). The label is unique: once
  `my-app` exists, `My_App` and `my.app` are refused. Repos from before
  labels were indexed at the upgrade that introduced them. The authority
  makes the label from the name itself, and refuses a name whose label a
  repo or a creation still waiting holds, whatever the git canister
  answers (2026-11, audit item 7): the name service announces a repo
  under its label.
- ic-name-service hook: `names_set_config(canister, handle)` (operators:
  controllers or the admin allowlist) turns on an
  announce after every successful install, naming the repo
  `<handle>/<label>` with its commit and module hash; the handle follows
  the same lower-kebab rule. `names_clear_config` turns it off. The call
  waits at most 60 seconds, and a failed or refused announce only
  annotates the deploy status. This canister's principal must be on the
  name service's deployer list.
