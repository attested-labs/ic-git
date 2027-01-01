//! The git side's copy of what the authority decides about a repo
//! (docs/CANISTER_SPLIT.md, section 4 and phase 2 step 5): who may push,
//! whether pushes must be signed, which commits the voters approve, and
//! (phase 3 step 6) the deploy configs.
//! Push authorization and site serving read these and nothing of tenancy,
//! so phase 3 replaces the calls that keep them current with messages and
//! leaves the readers alone.
//!
//! The authority writes them (its mirrors.rs, for tenancy.rs and
//! configs.rs) whenever what they reflect changes: a repo's metadata, a
//! ballot on one of its commits, or a deploy config.
//! Operators are not mirrored: each canister keeps its own.
//!
//! One more mirror is a payer's, not a repo's: what the balance of each
//! repo owner covers (`set_cover`), by which a push nobody will pay for is
//! refused before this side pays to take it in (2026-11; audit item 5).
//!
//! Each write carries a sequence number from one counter per repo at the
//! authority (phase 3, step 8), and one per payer for a cover. A write older than the newest this side
//! holds for that mirror is ignored: a retry that lands after a later write
//! cannot roll the mirror back. The writers below take the number and say
//! whether they applied the write.

use crate::store;
use candid::Principal;
use ic_multisig::Subject;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub use ic_git_types::git_side::{Cover, DeployConfigs, Payer, PushPolicy};

fn push_key(repo: &str) -> String {
    format!("mirror:push:{repo}")
}

fn deploy_key(repo: &str) -> String {
    format!("mirror:deploy:{repo}")
}

fn approved_key(repo: &str) -> String {
    format!("mirror:approved:{repo}")
}

fn seq_key(repo: &str) -> String {
    format!("mirror:seq:{repo}")
}

/// The newest write each mirror of a repo has taken.
#[derive(Serialize, Deserialize, Default)]
struct Seqs {
    push: Option<u64>,
    approved: Option<u64>,
    deploy: Option<u64>,
}

/// Take a write of `seq` for the mirror `pick` names, unless a newer one
/// landed: then it is stale and `false`.
fn admit(repo: &str, seq: u64, pick: impl Fn(&mut Seqs) -> &mut Option<u64>) -> bool {
    let mut seqs: Seqs = crate::kv::get_json(&seq_key(repo)).unwrap_or_default();
    let held = pick(&mut seqs);
    if held.is_some_and(|h| h >= seq) {
        return false;
    }
    *held = Some(seq);
    crate::kv::set_json(&seq_key(repo), &seqs);
    true
}

/// Record a repo's push policy. A push token lasts only as long as its
/// minter may write, so when the writers change, the repo's tokens minted
/// by anyone no longer among them (and not an operator, by `is_operator`,
/// the canister's own rule) are revoked. A first write changes no writers:
/// there were none to compare, and the tokens a git canister imported at
/// the cut (docs/CANISTER_SPLIT.md, step 16.4) were minted under umobs'
/// policy and operators, which its own operator rule does not know, so
/// revoking by it would delete tokens for good. They are the tokens
/// umobs' own revocations left at the freeze, so keeping them keeps its
/// rule; the next change of writers revokes as ever. Returns whether the
/// write was applied (see `admit`).
pub fn set_push_policy(repo: &str, seq: u64, policy: PushPolicy, is_operator: impl Fn(&Principal) -> bool) -> bool {
    if !admit(repo, seq, |s| &mut s.push) {
        return false;
    }
    let prev: Option<PushPolicy> = crate::kv::get_json(&push_key(repo));
    let writers_changed = prev.as_ref().is_some_and(|p| p.writers != policy.writers);
    crate::kv::set_json(&push_key(repo), &policy);
    if writers_changed {
        crate::tokens::revoke_unless(repo, |p| is_operator(p) || policy.writers.contains(p));
    }
    true
}

fn push_policy(repo: &str) -> PushPolicy {
    crate::kv::get_json(&push_key(repo)).unwrap_or_default()
}

/// May `p` push to `repo`? The owner, a writer, or an operator.
pub fn may_write(repo: &str, p: &Principal, operator: bool) -> Result<(), String> {
    if !store::repo_exists(repo) {
        return Err(format!("no such repo: {repo}"));
    }
    if operator || push_policy(repo).writers.contains(p) {
        Ok(())
    } else {
        Err(format!("{p} may not write to repo {repo}"))
    }
}

pub fn requires_signed_push(repo: &str) -> bool {
    push_policy(repo).require_signed_push
}

// --- who pays for a push --------------------------------------------------------
//
// A canister pays for every ingress message it takes in, by its bytes, and
// this side reads a push's pack before it is charged (its deltas decide the
// charge). A push the authority then refused was all this side's cost: up
// to 2 MiB of message and the pack read, some 5 to 10 billion cycles, as
// often as a writer of a repo whose owner held nothing cared to send one.
// So this side holds what each owner's balance covers, as the authority
// last wrote it (`Cover`), and takes a push only when that covers it: the
// ingress filter asks first (`payable`), then the push itself, which holds
// the fee against the cover while the authority is asked (`hold`).
//
// What is left of a cover: its cycles, less what this side saw charged
// since the authority took it, less the pushes being charged now. A write
// says how much the authority had charged in all when it took the cover,
// and this side counts what it saw charged the same way, so a charge is
// taken off once, whichever lands first, the write or the charge's
// answer. A push being charged is held until its answer settles it, or
// for HOLD_NS at most: a push whose message traps after its charge leaves
// a hold nothing settles.

fn cover_key(payer: &Principal) -> String {
    format!("mirror:cover:{payer}")
}

/// Longer than any push's calls to the authority can wait (two calls of a
/// bounded wait each, five minutes at most).
pub const HOLD_NS: u64 = 20 * 60 * 1_000_000_000;

/// A payer's cover as this side holds it: the authority's last write, what
/// this side saw charged in all (counted as `Cover::charged` is), and the
/// pushes being charged now.
#[derive(Serialize, Deserialize)]
struct Held {
    seq: u64,
    cover: Cover,
    seen: u64,
    holds: Vec<Pending>,
    next: u64,
}

/// A push being charged: its fee, and when it was held.
#[derive(Serialize, Deserialize)]
struct Pending {
    id: u64,
    fee: u64,
    at_ns: u64,
}

impl Held {
    /// What the cover has left, as of `now`.
    fn left(&self, now: u64) -> u64 {
        let since = self.seen.saturating_sub(self.cover.charged);
        let holding = self.holds.iter().filter(|h| live(h, now)).fold(0u64, |a, h| a.saturating_add(h.fee));
        self.cover.cycles.saturating_sub(since).saturating_sub(holding)
    }
}

fn live(h: &Pending, now: u64) -> bool {
    h.at_ns.saturating_add(HOLD_NS) > now
}

fn held(payer: &Principal) -> Option<Held> {
    crate::kv::get_json(&cover_key(payer))
}

/// Record what a payer's balance covers. A write older than the newest
/// held is ignored, as the repo mirrors' are. A newer one keeps the pushes
/// being charged, and what this side saw charged unless the authority
/// counted more: a charge whose answer was lost. At new prices the count
/// starts again from the authority's, since the two were counted at
/// different prices. Returns whether the write was applied.
pub fn set_cover(payer: &Principal, seq: u64, cover: Cover) -> bool {
    let held = match held(payer) {
        Some(h) if h.seq >= seq => return false,
        Some(h) => {
            // The charges this side has seen, the authority's count taken
            // when it is ahead (a charge whose answer was lost). That counts
            // a charge once if its answer arrives before the next cover, as
            // the authority writes covers from a timer after it answers; a
            // cover that overtook an answer would count that one twice, and
            // leave the cover short by its fee (refusing early, never
            // paying for more) until the prices next change.
            let prices = |c: &Cover| (c.push_base, c.push_per_byte);
            let seen = if prices(&h.cover) == prices(&cover) { h.seen.max(cover.charged) } else { cover.charged };
            Held { seq, cover, seen, ..h }
        }
        None => Held {
            seq,
            cover,
            seen: cover.charged,
            holds: Vec::new(),
            next: 0,
        },
    };
    crate::kv::set_json(&cover_key(payer), &held);
    true
}

/// Who the repo's push policy names as paying for its pushes.
pub fn payer_of(repo: &str) -> Option<Principal> {
    push_policy(repo).payer.map(|p| p.owner)
}

/// Would a push of `bytes` to the repo be paid for, as far as this side
/// knows? Always, for a repo whose pushes nobody pays for (no payer named,
/// as an authority from before 2026-11 names none). `Err` is the refusal,
/// as the pusher reads it.
pub fn payable(repo: &str, bytes: u64) -> Result<(), String> {
    match push_policy(repo).payer {
        None => Ok(()),
        Some(payer) => afford(repo, &payer, bytes, crate::clock::now_ns()).map(|_| ()),
    }
}

fn afford(repo: &str, payer: &Payer, bytes: u64, now: u64) -> Result<(Held, u64), String> {
    let owner = payer.owner;
    if payer.delinquent {
        return Err(format!("repo {repo} is behind on storage rent; deposit cycles to resume"));
    }
    let Some(held) = held(&owner) else {
        return Err(format!(
            "the git canister has not yet heard what the balance of {owner}, who pays for repo {repo}, covers; push again in a minute"
        ));
    };
    let fee = held.cover.fee(bytes);
    let left = held.left(now);
    if left < fee {
        let cost = match bytes {
            0 => format!("a push costs at least {fee} cycles"),
            _ => format!("{bytes} bytes cost {fee} cycles"),
        };
        return Err(format!(
            "insufficient balance for push: {cost}, and the balance of {owner} covers {left} as the git canister last heard (rounded down); deposit cycles to push"
        ));
    }
    Ok((held, fee))
}

/// A push's fee, held against its payer's cover while the authority is
/// asked to charge it. Settle it with what was charged (`settle`).
#[must_use = "a hold is settled with what the push was charged"]
pub struct Hold(Option<Holding>);

struct Holding {
    owner: Principal,
    id: u64,
    /// The cover's prices, and what it had left before this push.
    cover: Cover,
    left: u64,
}

/// What a push was charged: for `bytes`, a read of `read` cycles, and a
/// deploy job of `job` bytes handed to the authority
/// (`Cover::charge_job`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Charged {
    pub bytes: u64,
    pub read: u64,
    pub job: u64,
}

/// Hold the fee of a push of `bytes` to the repo against what its payer's
/// balance covers, or refuse the push as `payable` would. A repo nobody
/// pays for holds nothing.
pub fn hold(repo: &str, bytes: u64) -> Result<Hold, String> {
    let Some(payer) = push_policy(repo).payer else {
        return Ok(Hold(None));
    };
    let now = crate::clock::now_ns();
    let (mut held, fee) = afford(repo, &payer, bytes, now)?;
    let left = held.left(now);
    let id = held.next;
    held.next += 1;
    held.holds.retain(|h| live(h, now));
    held.holds.push(Pending { id, fee, at_ns: now });
    let cover = held.cover;
    crate::kv::set_json(&cover_key(&payer.owner), &held);
    Ok(Hold(Some(Holding {
        owner: payer.owner,
        id,
        cover,
        left,
    })))
}

/// Hold a push's fee whatever its payer's cover has left: for a push the
/// filter took in on a cover that other pushes have since spent (sent
/// together, all seen by the filter as it was), which is charged as
/// refused, what the balance holds up to its fee. Nothing is held for a
/// repo nobody pays for, or a payer this side has heard nothing of.
pub fn hold_refused(repo: &str, bytes: u64) -> Hold {
    let Some(payer) = push_policy(repo).payer else {
        return Hold(None);
    };
    let Some(mut held) = held(&payer.owner) else {
        return Hold(None);
    };
    let now = crate::clock::now_ns();
    let (fee, left) = (held.cover.fee(bytes), held.left(now));
    let id = held.next;
    held.next += 1;
    held.holds.retain(|h| live(h, now));
    held.holds.push(Pending { id, fee, at_ns: now });
    let cover = held.cover;
    crate::kv::set_json(&cover_key(&payer.owner), &held);
    Hold(Some(Holding {
        owner: payer.owner,
        id,
        cover,
        left,
    }))
}

impl Hold {
    /// Who the hold is of: the payer the push's charges name, so that the
    /// authority counts them to the one this side counts them to, though
    /// the repo's payer change while the push waits.
    pub fn payer(&self) -> Option<Principal> {
        self.0.as_ref().map(|h| h.owner)
    }

    /// May a pack's read go on, for a push of `bytes`? Only while what it
    /// would be charged now stays within what the cover had left: the read
    /// is charged as it went, whether it finishes or not (`Charged`), and
    /// the payer pays for it. The work since the last check (64 KiB of it
    /// at most, pack::Progress) may take it past by that much: then the
    /// authority finds the fee more than the balance, and the push is
    /// refused and charged what the balance holds.
    pub fn check(&self, bytes: u64, stored_bytes: u64, instructions: u64) -> Result<(), String> {
        let Some(h) = &self.0 else { return Ok(()) };
        let read = instructions.saturating_mul(ic_git_types::git_side::CYCLES_PER_INSTRUCTION);
        let cost = h.cover.charge(bytes.max(stored_bytes), read);
        if cost > h.left {
            return Err(format!(
                "insufficient balance for push: the pack would store {stored_bytes} bytes and its read has cost {read} cycles so far, more than the {} the balance of {} covers as the git canister last heard (rounded down); deposit cycles to push",
                h.left, h.owner
            ));
        }
        Ok(())
    }

    /// Does what the cover had left pay for `charged`, a push that hands
    /// the authority a deploy job as well (`Charged::job`)? Asked once the
    /// push is read, before it is charged, since only then is the job
    /// known: `check` held the read to the cover without it.
    /// A push with no job is held to the cover by `check` alone.
    pub fn covers(&self, charged: Charged) -> Result<(), String> {
        let Some(h) = self.0.as_ref().filter(|_| charged.job > 0) else { return Ok(()) };
        let cost = h.cover.charge_job(charged.bytes, charged.read, charged.job);
        if cost > h.left {
            return Err(format!(
                "insufficient balance for push: it moves the deploy branch, and with the {} bytes its deploy job carries to the authority it costs {cost} cycles, more than the {} the balance of {} covers as the git canister last heard (rounded down); deposit cycles to push",
                charged.job, h.left, h.owner
            ));
        }
        Ok(())
    }

    /// The push's charge got no answer: it may have been made. Its fee
    /// stays held until the hold lapses (HOLD_NS), so a payer cannot have
    /// more pushes read meanwhile than its cover pays for (the authority
    /// stopped for an upgrade answers none); the next cover counts it if
    /// it was made.
    pub fn keep(self) {}

    /// The push is to be charged `charged`: hold that, in place of its
    /// request's fee, until it is settled.
    pub fn raise(&self, charged: Charged) {
        let Some(h) = &self.0 else { return };
        let Some(mut held) = held(&h.owner) else { return };
        let fee = h.cover.charge_job(charged.bytes, charged.read, charged.job);
        if let Some(p) = held.holds.iter_mut().find(|p| p.id == h.id) {
            p.fee = p.fee.max(fee);
        }
        crate::kv::set_json(&cover_key(&h.owner), &held);
    }

    /// The push was charged `Some(..)`, or nothing: the hold is released,
    /// and the charge counted seen.
    pub fn settle(self, charged: Option<Charged>) {
        let Some(h) = self.0 else { return };
        let Some(mut held) = held(&h.owner) else { return };
        held.holds.retain(|p| p.id != h.id);
        if let Some(c) = charged {
            held.seen = held.seen.saturating_add(held.cover.charge_job(c.bytes, c.read, c.job));
        }
        crate::kv::set_json(&cover_key(&h.owner), &held);
    }
}

/// The key a commit's ballots are stored under, which is how the approved
/// set names it: the authority lists approved commits by these keys, since
/// they are what its ballot store holds, and the git side derives the same
/// key for each commit it walks.
pub fn commit_key(oid: &[u8]) -> String {
    Subject::of_short_hash("commit", oid).key()
}

/// Record which commits of a repo reach its vote threshold, by
/// `commit_key`. `None` when the repo requires no votes: then the tip is
/// served and deploys on push. Returns whether the write was applied.
pub fn set_approved(repo: &str, seq: u64, approved: Option<Vec<String>>) -> bool {
    if !admit(repo, seq, |s| &mut s.approved) {
        return false;
    }
    crate::kv::set_json(&approved_key(repo), &approved);
    true
}

/// Has the authority written the repo's approved set at all? A repo it has
/// not is one this side cannot yet say is ungated: a git canister that
/// imported umobs' store holds repos but no mirrors (docs/CANISTER_SPLIT.md,
/// step 13), and serves none of them until the authority rewrites every
/// mirror at the cut (step 16.4).
pub fn approvals_written(repo: &str) -> bool {
    crate::kv::get_bytes(&approved_key(repo)).is_some()
}

/// For tests: the authority's first word on a repo that requires no votes,
/// as its repo creation sends. Sequence 0, so any write a test makes after
/// it is newer.
#[cfg(any(test, feature = "testing"))]
pub fn ungated_for_tests(repo: &str) {
    assert!(set_approved(repo, 0, None), "{repo}: the approved set was already written");
}

/// The approved set, or `None` when the repo requires no votes, or when
/// the set was never written (`approvals_written` tells which).
pub fn approved(repo: &str) -> Option<Approved> {
    crate::kv::get_json::<Option<Vec<String>>>(&approved_key(repo))
        .flatten()
        .map(|keys| Approved(keys.into_iter().collect()))
}

/// A repo's approved commits, by `commit_key`.
pub struct Approved(BTreeSet<String>);

impl Approved {
    pub fn contains(&self, oid: &store::Oid) -> bool {
        self.0.contains(&commit_key(oid.as_slice()))
    }
}

/// Record a repo's deploy configs, as the authority holds them. Returns
/// whether the write was applied.
pub fn set_deploy_configs(repo: &str, seq: u64, configs: DeployConfigs) -> bool {
    if !admit(repo, seq, |s| &mut s.deploy) {
        return false;
    }
    crate::kv::set_json(&deploy_key(repo), &configs);
    true
}

/// A repo's deploy configs: what a job proves (`jobs::resolve`), whether a
/// push queues one, and which artifact a registry record hashes.
pub fn deploy_configs(repo: &str) -> DeployConfigs {
    crate::kv::get_json(&deploy_key(repo)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A write older than the newest a mirror holds is ignored, each mirror
    /// by its own count, so a retry that lands late cannot roll a mirror
    /// back; a newer one is taken.
    #[test]
    fn an_older_mirror_write_is_ignored() {
        store::create_repo("seq").unwrap();
        let w = Principal::from_slice(&[1; 8]);
        let policy = |writers: &[Principal]| PushPolicy {
            writers: writers.to_vec(),
            require_signed_push: false,
            payer: None,
        };
        assert!(set_push_policy("seq", 2, policy(&[w]), |_| false));
        assert!(!set_push_policy("seq", 1, policy(&[]), |_| false), "older");
        assert!(!set_push_policy("seq", 2, policy(&[]), |_| false), "the same write again");
        assert!(may_write("seq", &w, false).is_ok());
        // Another mirror of the repo has its own count: the push policy's
        // 2 does not make an approved set at 1 stale.
        assert!(set_approved("seq", 1, Some(Vec::new())));
        assert!(approved("seq").is_some());
        assert!(!set_approved("seq", 1, None));
        assert!(set_approved("seq", 3, None));
        assert!(approved("seq").is_none());
        assert!(set_deploy_configs("seq", 1, DeployConfigs::default()));
        assert!(!set_deploy_configs("seq", 0, DeployConfigs::default()));
        // A newer push policy is taken, and only the writers it drops lose
        // their tokens, as before.
        assert!(set_push_policy("seq", 3, policy(&[]), |_| false));
        assert!(may_write("seq", &w, false).is_err());
    }

    fn paid_by(owner: Principal, delinquent: bool) -> PushPolicy {
        PushPolicy {
            writers: vec![owner],
            require_signed_push: false,
            payer: Some(Payer { owner, delinquent }),
        }
    }

    /// A push is taken when its payer's cover pays for it, and the fee it
    /// holds while it is charged is off the cover until it is settled: a
    /// second push cannot be paid from it meanwhile. A charge is taken off
    /// once, whether the authority's write or the charge's answer lands
    /// first.
    #[test]
    fn a_push_is_taken_only_as_far_as_its_payer_covers() {
        let t0 = crate::clock::now_ns();
        store::create_repo("paid").unwrap();
        let owner = Principal::from_slice(&[41; 8]);
        let cover = |cycles, charged| Cover { cycles, charged, push_base: 100, push_per_byte: 1 };
        // Before the authority names a payer: every push, as before.
        assert_eq!(payable("paid", 1 << 20), Ok(()));
        assert!(set_push_policy("paid", 1, paid_by(owner, false), |_| false));
        let e = payable("paid", 10).unwrap_err();
        assert!(e.contains("not yet heard") && e.contains("push again"), "{e}");
        // 1_000 cycles at 100 a push and 1 a byte: 900 bytes.
        assert!(set_cover(&owner, 1, cover(1_000, 0)));
        assert_eq!(payable("paid", 900), Ok(()));
        let e = payable("paid", 901).unwrap_err();
        assert!(e.contains("insufficient balance for push: 901 bytes cost 1001 cycles") && e.contains("covers 1000"), "{e}");
        let first = hold("paid", 600).unwrap();
        assert!(payable("paid", 300).is_err(), "700 held, 300 left");
        assert_eq!(payable("paid", 200), Ok(()));
        // A write that came before the charge (it counts none of it) keeps
        // the hold: the charge is still to come.
        assert!(set_cover(&owner, 2, cover(1_000, 0)));
        assert!(payable("paid", 201).is_err(), "still held");
        // Charged for more than it held (its pack stored more): counted.
        first.settle(Some(Charged { bytes: 650, read: 0, job: 0 }));
        assert!(payable("paid", 151).is_err(), "750 seen, 250 left");
        assert_eq!(payable("paid", 150), Ok(()));
        // Charged for nothing: free again.
        hold("paid", 100).unwrap().settle(None);
        assert_eq!(payable("paid", 150), Ok(()));
        // The authority's write after the charge counts it in both: once.
        assert!(set_cover(&owner, 3, cover(250, 750)));
        assert_eq!(payable("paid", 150), Ok(()));
        assert!(payable("paid", 151).is_err());
        // An older write changes nothing.
        assert!(!set_cover(&owner, 3, cover(5_000, 750)), "the same number again");
        // A write that came after a charge whose answer was lost counts it.
        let lost = hold("paid", 50).unwrap();
        assert!(set_cover(&owner, 4, cover(5_000, 900)));
        lost.settle(None);
        assert_eq!(payable("paid", 4_900), Ok(()));
        // A hold nothing settles (its message trapped) lapses.
        std::mem::forget(hold("paid", 4_000).unwrap());
        assert!(payable("paid", 1_000).is_err());
        crate::clock::set_test_now(t0 + HOLD_NS);
        assert_eq!(payable("paid", 4_900), Ok(()));
        // New prices: counted from the authority's again.
        hold("paid", 0).unwrap().settle(Some(Charged { bytes: 0, read: 0, job: 0 }));
        assert!(set_cover(&owner, 5, Cover { push_base: 200, ..cover(1_000, 900) }));
        assert_eq!(payable("paid", 800), Ok(()));
        // A read goes on while what the push would then be charged stays
        // within what the cover had left, and is held at that charge.
        let reading = hold("paid", 100).unwrap();
        assert_eq!(reading.payer(), Some(owner));
        assert_eq!(reading.check(100, 0, 600), Ok(()), "200 + 600 of 1000");
        assert_eq!(reading.check(100, 700, 0), Ok(()), "stores 700: 900");
        let e = reading.check(100, 0, 801).unwrap_err();
        assert!(e.contains("insufficient balance for push") && e.contains("its read has cost 801"), "{e}");
        reading.raise(Charged { bytes: 100, read: 600, job: 0 });
        assert!(payable("paid", 1).is_err(), "800 held, 200 left");
        assert_eq!(payable("paid", 0), Ok(()));
        reading.settle(Some(Charged { bytes: 100, read: 600, job: 0 }));
        assert!(payable("paid", 1).is_err(), "800 seen, 200 left");
        assert_eq!(payable("paid", 0), Ok(()));
        // A push that hands over a deploy job pays for its bytes too, at
        // the per-byte price: taken only if the cover pays for them, then
        // held and counted with them.
        assert!(set_cover(&owner, 6, Cover { push_base: 200, ..cover(1_000, 1_700) }));
        let deploying = hold("paid", 100).unwrap();
        let e = deploying.covers(Charged { bytes: 100, read: 0, job: 701 }).unwrap_err();
        assert!(e.contains("701 bytes its deploy job carries") && e.contains("costs 1001 cycles"), "{e}");
        let charged = Charged { bytes: 100, read: 0, job: 700 };
        assert_eq!(deploying.covers(charged), Ok(()));
        deploying.raise(charged);
        assert!(payable("paid", 0).is_err(), "1000 held");
        deploying.settle(Some(charged));
        assert!(payable("paid", 0).is_err(), "1000 seen");
        assert!(set_cover(&owner, 7, Cover { push_base: 200, ..cover(200, 2_700) }));
        assert_eq!(payable("paid", 0), Ok(()));
        // A push the filter took in on a cover others spent since is held
        // all the same, to be charged as refused; a lost answer keeps its
        // hold until it lapses.
        let spent = hold_refused("paid", 1_000);
        assert!(payable("paid", 0).is_err(), "1300 more held");
        spent.settle(None);
        assert_eq!(payable("paid", 0), Ok(()));
        hold("paid", 0).unwrap().keep();
        assert!(payable("paid", 0).is_err(), "kept");
        crate::clock::set_test_now(t0 + 2 * HOLD_NS);
        assert_eq!(payable("paid", 0), Ok(()));
        // Behind on rent: nothing, whatever the cover.
        assert!(set_push_policy("paid", 2, paid_by(owner, true), |_| false));
        assert!(payable("paid", 1).unwrap_err().contains("behind on storage rent"));
        // Nobody pays (an operator's repo): everything.
        assert!(set_push_policy("paid", 3, PushPolicy { payer: None, ..paid_by(owner, false) }, |_| false));
        assert_eq!(payable("paid", 1 << 30), Ok(()));
        hold("paid", 1 << 30).unwrap().settle(None);
    }

    /// The first push policy a repo's mirror takes revokes no token: the
    /// tokens a git canister imported at the cut were minted under umobs'
    /// rule, by minters this canister's operator rule may not know. A
    /// change of writers after it revokes as ever.
    #[test]
    fn a_first_push_policy_revokes_no_token() {
        store::create_repo("first").unwrap();
        let (admin, w) = (Principal::from_slice(&[2; 8]), Principal::from_slice(&[3; 8]));
        crate::tokens::mint("first", "tok-admin", admin, None, None).unwrap();
        crate::tokens::mint("first", "tok-w", w, None, None).unwrap();
        let policy = |writers: &[Principal]| PushPolicy {
            writers: writers.to_vec(),
            require_signed_push: false,
            payer: None,
        };
        assert!(set_push_policy("first", 1, policy(&[w]), |_| false));
        assert_eq!(crate::tokens::list("first").len(), 2, "the first write keeps both");
        assert!(set_push_policy("first", 2, policy(&[]), |_| false));
        assert!(crate::tokens::list("first").is_empty(), "a change of writers revokes");
    }
}
