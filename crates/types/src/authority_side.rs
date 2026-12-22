//! Everything the git side tells the authority (docs/CANISTER_SPLIT.md,
//! section 4), as one interface. The authority crate implements it; the git
//! crate holds only this trait. Every call is awaited and answers a `Reply`
//! (side.rs): in one canister a plain function behind a ready future,
//! across the cut a message (phase 3, step 8).
//!
//! The git side sends `submit_job` and `notify` from an outbox it keeps in
//! stable memory, in order and one at a time, and retries each until the
//! authority answers, so each must be safe to receive twice: it carries
//! the outbox's sequence number, and the authority ignores one it has
//! taken. (It dedupes a job by (repo, commit) as well, which covers a job
//! submitted twice by different pushes.) `charge_push` is asked from the
//! push itself, which waits for the answer.
//!
//! `publish_git_record` is asked from the git canister's own
//! `registry_publish_canister`, which its governor calls after an upgrade
//! (step 12d): the git canister holds no keys, so the authority publishes
//! the record, and the caller waits for the answer.

use crate::deploy::Job;
use crate::side::{Fut, Reply};
use candid::{CandidType, Principal};
use serde::Deserialize;

/// A record the authority broadcast: the transaction's hash, which is what
/// a governor keeps in its log.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub struct Published {
    pub tx_hash: String,
}

/// A push to charge (`AuthoritySide::charge_push`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushCharge {
    /// The bytes it is charged for: what it stores, or for a push refused
    /// its request's.
    pub bytes: u64,
    /// What reading its pack took, in cycles (`Cover::charge`).
    pub read: u64,
    /// Who the git side's push policy names as paying (2026-11).
    pub payer: Option<Principal>,
    /// It was refused once taken in (2026-11): it stores nothing, and is
    /// charged what its payer's balance holds, up to its fee, rather than
    /// refused for want of it. This canister paid to take it in and read it.
    pub refused: bool,
    /// The bytes of the deploy job the push hands the authority, which it
    /// is charged for too (`Cover::charge_job`, 2026-12): none for a push
    /// that does not move a configured repo's deploy branch.
    pub job: u64,
}

impl PushCharge {
    /// As a `ChargePush` carries it: one from a git side before 2026-11
    /// read nothing, names nobody, and is never a refusal; one from before
    /// 2026-12 carries no job.
    pub fn from_wire(m: &crate::wire::ChargePush) -> PushCharge {
        PushCharge {
            bytes: m.bytes,
            read: m.read.unwrap_or(0),
            payer: m.payer,
            refused: m.refused.unwrap_or(false),
            job: m.job.unwrap_or(0),
        }
    }
}

/// Something that happened on the git side and the authority's feed tells
/// of. Commits are hex object ids.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq)]
pub enum Event {
    /// A push moved the deploy branch `branch` from `tip_before` to `tip`.
    Pushed {
        repo: String,
        branch: String,
        tip_before: Option<String>,
        tip: String,
    },
}

pub trait AuthoritySide {
    /// Charge the repo's owner for a push (`PushCharge`, `Cover::charge`).
    /// The callee's `Err` refuses the push. The authority counts the fee
    /// as charged to the payer the git side named, who counts it the same
    /// way (`Cover::charged`), and writes the policy again when it names
    /// someone else.
    fn charge_push<'a>(&'a self, repo: &'a str, charge: PushCharge) -> Fut<'a, Reply<Result<(), String>>>;

    /// Hand the authority a commit's deploy job (outbox item `seq`): the
    /// repo's configs as the git side mirrors them and each leg's proven
    /// artifact. The authority queues it unless it took `seq` already or a
    /// job for the same (repo, commit) is waiting. Its `Err` is a job it
    /// will never take (too large to carry across), which it has recorded
    /// as the commit's failed deploy: the outbox drops the item instead of
    /// sending it again.
    fn submit_job<'a>(&'a self, seq: u64, repo: &'a str, commit_hex: &'a str, job: Job) -> Fut<'a, Reply<Result<(), String>>>;

    /// Tell the authority what happened (outbox item `seq`).
    fn notify<'a>(&'a self, seq: u64, event: Event) -> Fut<'a, Reply<()>>;

    /// Publish the git canister's own record (`keys::GIT_CANISTER_KEY`):
    /// the commit it was built from and the sha256 of its installed
    /// module, as its controller states them. The authority reads the
    /// module hash the IC holds for the git canister and refuses a record
    /// that names another; its `Err` says why nothing was published.
    fn publish_git_record<'a>(&'a self, commit_hex: &'a str, module_sha256_hex: &'a str) -> Fut<'a, Reply<Result<Published, String>>>;

    /// Publish the record of the site host module the git canister carries
    /// (`keys::SITE_HOST_KEY`), right after its own, with the same commit
    /// and the sha256 its code computes of that module. An authority from
    /// before 2026-12 has no such method.
    fn publish_site_host_record<'a>(&'a self, commit_hex: &'a str, module_sha256_hex: &'a str) -> Fut<'a, Reply<Result<Published, String>>> {
        let _ = (commit_hex, module_sha256_hex);
        Box::pin(std::future::ready(Ok(Err("this authority publishes no site host record".into()))))
    }

    /// Cycles a site host held, back from the git side: over messages they
    /// come with the call, and the authority counts what it took of them
    /// itself. The repo's owner is credited with them, as far as the
    /// authority's own record says they paid for the repo's host and have
    /// not had back (authority site_hosts.rs); the rest is the authority's
    /// own. The git side keeps what a host returned owed to the repo until
    /// this has answered, so a turn-off whose answer was lost, or that
    /// stopped after the host was drained, still ends in the one credit.
    /// Answers what was credited. An authority from before 2026-12-22 has
    /// no such method.
    fn site_host_returned<'a>(&'a self, repo: &'a str, cycles: u64) -> Fut<'a, Reply<u64>> {
        let _ = (repo, cycles);
        Box::pin(std::future::ready(Err(crate::side::Failure::NotDelivered("this authority takes no site host's cycles back".into()))))
    }

    /// Charge the repo's owner for `bytes` the git side is about to send
    /// the repo's site host (a step of a copy), at the price of a byte
    /// pushed, within the hour's allowance of push fees. `seq` numbers the
    /// charge for the repo: one asked again, its answer lost, is charged
    /// once. The callee's `Err` says why the owner does not pay, and the
    /// git side sends nothing. An authority from before 2026-12-22 has no
    /// such method, and no copy is made until it has.
    fn charge_copy<'a>(&'a self, repo: &'a str, seq: u64, bytes: u64) -> Fut<'a, Reply<Result<(), String>>> {
        let _ = (repo, seq, bytes);
        Box::pin(std::future::ready(Err(crate::side::Failure::NotDelivered("this authority charges no copy".into()))))
    }
}
