//! The authority's side of the git side's mirrors (docs/CANISTER_SPLIT.md,
//! phase 3 step 8): which of a repo's mirrors have changed and not yet been
//! taken by the git side, and the writes that bring them up to date.
//!
//! Whatever changes what a mirror reflects `mark`s it: a repo's metadata
//! (tenancy.rs), a ballot, a deploy config (configs.rs). The flow that made
//! the change then awaits `flush`, which sends each marked mirror's whole
//! current state under a fresh sequence number, one counter per repo, and
//! clears the mark once the git side has answered. A write the git side
//! does not answer leaves its mark, and a timer tries again. The marks are
//! in stable memory, so an upgrade loses none: `resume` picks them up.
//!
//! Full state and a fresh number on every send is what makes a retry safe:
//! a retry carries what the mirror should hold now, and the git side
//! ignores a write older than the newest it holds.
//!
//! One mirror is a payer's, not a repo's (2026-11, audit item 5): what
//! each repo owner's balance covers (`Cover`), by which the git side
//! refuses a push nobody would pay for before it pays to take it in. A
//! balance changes in flows that await no flush (a deposit, a refund, the
//! rent timer, a charge the git side is waiting on), so marking a cover
//! arms the retry at once, and the timer writes it; a repo's flush writes
//! its payer's marked cover first, so a push policy naming a payer finds
//! the git side knowing what the payer covers. Its own counter per payer
//! numbers the writes. An unanswered cover holds back no repo's writes:
//! until it lands, the git side refuses the payer's pushes, which is the
//! safe way to be behind.
//!
//! The approved set's write carries one more thing (phase 3, step 9): a
//! ballot asks the git side, which follows the approvals once it has the
//! write, to submit the served commit's job even when nothing moved
//! (`mark_ballot`). The ask stays with the mark until the git side has
//! taken a write that carried it.
//!
//! And every write of the approved set says what this side takes of the
//! repo's deploy jobs now (2026-12, `deploy::takes`, `deploy::moot`), so
//! the git side builds and carries none that would be refused or
//! dropped; the retry ask is left off a write that takes none. A ballot
//! is free to cast, and until then each one on a repo whose deploy kept
//! failing had a job of up to 32 MiB built and carried across for
//! nothing.

use candid::Principal;
use ic_git_types::git_side::{Deploys, Retry};
use ic_git_types::side::Reply;
use serde::{Deserialize, Serialize};
use std::cell::Cell;

thread_local! {
    /// True while a retry timer is armed, so an outage arms one, not one
    /// per unanswered write (each retry would otherwise arm more). Heap
    /// state: an upgrade clears it, and `resume` arms again.
    static RETRY_ARMED: Cell<bool> = const { Cell::new(false) };
}

/// The git side's mirrors of this side's decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mirror {
    /// Who may push, and whether pushes must be signed (tenancy).
    PushPolicy,
    /// The commits that reach the vote threshold (tenancy's ballots).
    Approved,
    /// The deploy configs (configs.rs).
    DeployConfigs,
}

/// The order a flush writes them in: the deploy configs before the approved
/// set, since the git side follows an approved set it takes by submitting
/// the served commit's job under the configs it holds then. Written the
/// other way round, a copy that has no configs yet (the cut, step 16.4)
/// would follow a newly approved commit with no job, and the app would
/// stay behind the site.
pub const ALL: [Mirror; 3] = [Mirror::PushPolicy, Mirror::DeployConfigs, Mirror::Approved];

/// How long after an unanswered write the marks are flushed again.
pub const RETRY_SECS: u64 = 30;

fn seq_key(repo: &str) -> String {
    format!("mirrors:seq:{repo}")
}

fn pending_key(repo: &str) -> String {
    format!("mirrors:pending:{repo}")
}

const PENDING_PREFIX: &str = "mirrors:pending:";

fn cover_seq_key(payer: &Principal) -> String {
    format!("mirrors:cover-seq:{payer}")
}

const COVER_PENDING_PREFIX: &str = "mirrors:cover-pending:";

fn cover_pending_key(payer: &Principal) -> String {
    format!("{COVER_PENDING_PREFIX}{payer}")
}

/// A repo's marks: for each mirror, the sequence number current when it was
/// last marked, so a flush can tell whether the state it sent was the
/// newest.
#[derive(Serialize, Deserialize, Default, Clone, PartialEq)]
struct Pending {
    push: Option<u64>,
    approved: Option<u64>,
    deploy: Option<u64>,
    /// A ballot since the git side last took the approved set: its write
    /// asks for the served commit's deploy to be retried.
    #[serde(default)]
    retry: bool,
}

impl Pending {
    fn slot(&mut self, m: Mirror) -> &mut Option<u64> {
        match m {
            Mirror::PushPolicy => &mut self.push,
            Mirror::Approved => &mut self.approved,
            Mirror::DeployConfigs => &mut self.deploy,
        }
    }

    fn marked(&self, m: Mirror) -> Option<u64> {
        match m {
            Mirror::PushPolicy => self.push,
            Mirror::Approved => self.approved,
            Mirror::DeployConfigs => self.deploy,
        }
    }

    /// The git side took the mirror's write: clear its mark, and with the
    /// approved set's the retry ask that rode on it.
    fn clear(&mut self, m: Mirror) {
        *self.slot(m) = None;
        if m == Mirror::Approved {
            self.retry = false;
        }
    }

    /// No mark: nothing to flush. A retry ask has no write to ride on
    /// without the approved set's mark, so it does not count.
    fn is_empty(&self) -> bool {
        ALL.iter().all(|m| self.marked(*m).is_none())
    }
}

fn load(repo: &str) -> Pending {
    crate::kv::get_json(&pending_key(repo)).unwrap_or_default()
}

fn save(repo: &str, p: &Pending) {
    if p.is_empty() {
        crate::kv::remove(&pending_key(repo));
    } else {
        crate::kv::set_json(&pending_key(repo), p);
    }
}

fn next_seq(repo: &str) -> u64 {
    let n: u64 = crate::kv::get_json(&seq_key(repo)).unwrap_or(0) + 1;
    crate::kv::set_json(&seq_key(repo), &n);
    n
}

/// The sequence number the repo's last write carried.
fn last_seq(repo: &str) -> u64 {
    crate::kv::get_json(&seq_key(repo)).unwrap_or(0)
}

/// Record that a mirror no longer matches this side. The flow that changed
/// it awaits `flush` next; whatever it does, the mark stays until the git
/// side has taken the write.
pub fn mark(repo: &str, m: Mirror) {
    let mut p = load(repo);
    *p.slot(m) = Some(last_seq(repo));
    save(repo, &p);
}

/// A ballot: mark the approved set, and have its write ask the git side
/// to retry the served commit's deploy, so voters can get an app whose
/// deploy failed back in step with the site.
pub fn mark_ballot(repo: &str) {
    let mut p = load(repo);
    *p.slot(Mirror::Approved) = Some(last_seq(repo));
    p.retry = true;
    save(repo, &p);
}

/// Record that a payer's cover no longer matches this side, and arm the
/// retry to write it: the flows that change a balance await no flush.
pub fn mark_cover(payer: &Principal) {
    let seq: u64 = crate::kv::get_json(&cover_seq_key(payer)).unwrap_or(0);
    crate::kv::set_json(&cover_pending_key(payer), &seq);
    arm_retry(std::time::Duration::ZERO);
}

/// Every payer with a marked cover.
pub fn covers_pending() -> Vec<Principal> {
    crate::kv::keys_with_prefix(COVER_PENDING_PREFIX)
        .into_iter()
        .filter_map(|k| Principal::from_text(&k[COVER_PENDING_PREFIX.len()..]).ok())
        .collect()
}

/// Write a payer's marked cover, as `flush` writes a repo's mirrors: the
/// whole cover now under a fresh number, the mark cleared once taken
/// unless it was marked again meanwhile. `false` when the write was not
/// answered: the mark stays, and the retry is armed.
pub async fn flush_cover(payer: &Principal) -> bool {
    let Some(marked) = crate::kv::get_json::<u64>(&cover_pending_key(payer)) else {
        return true;
    };
    let seq: u64 = crate::kv::get_json(&cover_seq_key(payer)).unwrap_or(0) + 1;
    crate::kv::set_json(&cover_seq_key(payer), &seq);
    match crate::to_git::set_cover(*payer, seq, crate::tenancy::cover_of(payer)).await {
        Ok(()) => {
            if crate::kv::get_json::<u64>(&cover_pending_key(payer)) == Some(marked) {
                crate::kv::remove(&cover_pending_key(payer));
            }
            first_cover_answered();
            true
        }
        Err(_) => {
            arm_retry(std::time::Duration::from_secs(RETRY_SECS));
            false
        }
    }
}

/// Mark the cover of every repo's payer: a price change moves them all,
/// and the cut and the first upgrade with covers write them all.
pub fn mark_all_covers() {
    for payer in crate::tenancy::payers() {
        mark_cover(&payer);
    }
}

/// The first post_upgrade of a build with covers: the git side holds no
/// cover, so every payer's cover is marked, once. A build that has run it
/// skips it. The push policies, which name the payers, are marked when
/// the git side first answers a cover (`first_cover_answered`).
pub fn mark_covers_once() {
    const DONE: &str = "mirrors:covers-written";
    if crate::kv::get_bytes(DONE).is_some() {
        return;
    }
    mark_all_covers();
    crate::kv::set_json(DONE, &true);
}

const COVERS_ANSWERED: &str = "mirrors:covers-answered";

/// Whether the git side has answered a cover: it is a build that knows
/// payers (`first_cover_answered`).
pub fn covers_answered() -> bool {
    crate::kv::get_bytes(COVERS_ANSWERED).is_some()
}

/// The git side answered a cover for the first time: it is a build that
/// knows payers, so every push policy is marked, once, and written with
/// its payer. Until then a policy written was taken by a git canister
/// from before covers, which keeps none of a payer (the authority
/// upgraded first), and once the git canister is upgraded nothing else
/// would write it again until the repo's writers change.
fn first_cover_answered() {
    if covers_answered() {
        return;
    }
    crate::kv::set_json(COVERS_ANSWERED, &true);
    for repo in crate::records::repo_meta_names() {
        mark(&repo, Mirror::PushPolicy);
    }
    arm_retry(std::time::Duration::ZERO);
}

/// Which of a repo's mirrors are marked.
pub fn pending(repo: &str) -> Vec<Mirror> {
    let p = load(repo);
    ALL.into_iter().filter(|m| p.marked(*m).is_some()).collect()
}

/// Every repo with a marked mirror.
pub fn repos_pending() -> Vec<String> {
    crate::kv::keys_with_prefix(PENDING_PREFIX)
        .into_iter()
        .map(|k| k[PENDING_PREFIX.len()..].to_string())
        .collect()
}

/// Send one mirror's current state. A repo this side has no record of has
/// nothing to send, and nothing to mark. A ballot's retry ask rides on the
/// approved set's write with what the app runs as far as this side's
/// deploys say (`deploy::running`); which commit is served only the git
/// side knows, so it decides whether there is anything to retry, and is
/// spared building a job the intake would drop when the app runs it.
///
/// The write says what the intake takes as of this message
/// (`deploy::takes`: the day's jobs, the payer's balance), and carries
/// no retry ask when that is nothing, which a git side from before
/// `deploys` heeds too. What it says may be out of date by the time a
/// job arrives; the intake asks again then, and charges what was carried.
async fn send(repo: &str, m: Mirror, seq: u64, retry: bool) -> Reply<()> {
    match m {
        Mirror::PushPolicy => match crate::tenancy::push_policy_of(repo) {
            Some(policy) => crate::to_git::set_push_policy(repo, seq, policy).await,
            None => Ok(()),
        },
        Mirror::Approved => match crate::tenancy::approved_of(repo) {
            Some(approved) => {
                let carries = crate::deploy::takes(repo).unwrap_or(0);
                let retry = (retry && carries > 0).then(|| Retry {
                    running: crate::deploy::running(repo),
                });
                let deploys = Deploys {
                    carries,
                    moot: crate::deploy::moot(repo),
                };
                crate::to_git::set_approved(repo, seq, approved, retry, Some(deploys)).await
            }
            None => Ok(()),
        },
        Mirror::DeployConfigs => crate::to_git::set_deploy_configs(repo, seq, crate::configs::get(repo)).await,
    }
}

/// Write every marked mirror of the repo and clear the marks the git side
/// answered. A mark made while a write was in flight (by another call of
/// this canister) is newer than what was sent and stays, and so does a
/// ballot's retry ask. An unanswered write leaves its mark, arms the
/// retry, and ends the repo's flush: the mirrors after it in `ALL` stay
/// marked and go with the retry, in order, so the approved set never
/// lands ahead of deploy configs the git side did not take (the git side
/// would follow it under the configs it held, and the deploy it should
/// have submitted would be lost).
pub async fn flush(repo: &str) {
    // The payer's cover first, so the push policy naming them finds the
    // git side knowing what they cover. Unanswered, it holds back none of
    // the repo's own writes: the git side refuses the payer's pushes
    // until it has a cover, and a git canister from before covers has no
    // such method, and must not stop the writes it does take.
    if let Some(payer) = crate::tenancy::payer_of(repo) {
        flush_cover(&payer).await;
    }
    for m in ALL {
        let sent = load(repo);
        let Some(marked) = sent.marked(m) else { continue };
        let seq = next_seq(repo);
        match send(repo, m, seq, sent.retry).await {
            Ok(()) => {
                let mut p = load(repo);
                if p.marked(m) == Some(marked) {
                    p.clear(m);
                    save(repo, &p);
                }
            }
            Err(_) => {
                arm_retry(std::time::Duration::from_secs(RETRY_SECS));
                return;
            }
        }
    }
}

/// Flush every marked cover, then every repo with a marked mirror: the
/// retry, and post_upgrade's catch-up.
pub async fn flush_all() {
    // One unanswered cover stops the covers, not the repos' mirrors: a
    // retry then costs one call, not one a payer.
    for payer in covers_pending() {
        if !flush_cover(&payer).await {
            break;
        }
    }
    for repo in repos_pending() {
        flush(&repo).await;
    }
}

/// Arm the retry when anything is marked, for a flow that marks mirrors
/// and awaits no flush (the rent timer, an operator change).
pub fn flush_soon() {
    if !repos_pending().is_empty() || !covers_pending().is_empty() {
        arm_retry(std::time::Duration::ZERO);
    }
}

/// The cut (docs/CANISTER_SPLIT.md, step 16.4): the git canister just
/// named holds umobs' repos as the import copied them, and none of the
/// mirrors, which the copy leaves out. Until it has a repo's approved set
/// it serves none of its site, rather than a tip the voters may never
/// have approved, and with no push policy only its operators push. So
/// every mirror of every repo this side holds is marked, and all of them
/// written; a write the git canister does not answer stays marked for the
/// retry, and `repos_pending` says when none is left, which is when the
/// git canister may thaw (step 16.5). Each write carries a fresh number
/// from the counters this side kept, so a second rewrite is as safe as
/// the first.
///
/// The marks come first and at once (`mark_all`), before anything is
/// awaited: from the moment the git canister is named, `repos_pending`
/// says what it has not taken, and an upgrade landing before the writes
/// are through leaves marks for post_upgrade's `resume` rather than a
/// named git canister with nothing to retry.
pub async fn rewrite_all() {
    mark_all();
    flush_all().await;
}

/// Mark every mirror of every repo this side holds, with no write: the
/// first half of `rewrite_all`, for a caller with something to await
/// between naming the git canister and writing to it.
pub fn mark_all() {
    for repo in crate::records::repo_meta_names() {
        for m in ALL {
            mark(&repo, m);
        }
    }
    mark_all_covers();
}

/// For post_upgrade: timers do not survive an upgrade, so the marked
/// mirrors are written again as soon as the canister is idle, as the git
/// side's outbox is (outbox::resume). Never in post_upgrade itself: a
/// write to the git canister is a call, which the IC refuses there, so
/// the upgrade would trap; and any tenant can keep a mark pending (a
/// ballot or a writer changed while the last write is out keeps it), so
/// they could block every install.
pub fn resume() {
    flush_soon();
}

#[cfg(not(any(test, feature = "testing")))]
fn arm_retry(delay: std::time::Duration) {
    if RETRY_ARMED.with(|a| a.replace(true)) {
        return;
    }
    ic_cdk_timers::set_timer(delay, async {
        RETRY_ARMED.with(|a| a.set(false));
        flush_all().await;
    });
}

/// Tests flush themselves; a timer cannot fire outside a canister.
#[cfg(any(test, feature = "testing"))]
fn arm_retry(_delay: std::time::Duration) {
    RETRY_ARMED.with(|a| a.set(true));
}

/// Whether a retry was armed since the last ask, for tests.
#[cfg(test)]
pub fn take_retry_armed() -> bool {
    RETRY_ARMED.with(|a| a.replace(false))
}
