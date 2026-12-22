//! The authority's answer to the git side
//! (ic_git_types::authority_side): one implementation of the interface,
//! over tenancy, the deploy queue and the feed. The canister installs it
//! into the git side at init and upgrade. Each call is a plain function
//! behind a ready future (phase 3, step 8): in one canister nothing is
//! lost, so every reply is `Ok`.
//!
//! The outbox items (`submit_job`, `notify`) carry the git side's sequence
//! number. The outbox sends one item at a time and the next only once that
//! one is answered, so an item that arrives again, after a lost answer, is
//! the last one taken: that one is answered and not acted on, and its
//! number is the mark. The mark is the sending git side's own
//! (`inbox_key`).
//!
//! Over messages (phase 3, step 12b) a job arrives in chunks: `stage_job`
//! keeps each until the `submit_job` that names them (`submit_staged`),
//! which takes the item only once every chunk is there. The chunks wait in
//! heap, one item's at a time and at most `MAX_JOB_BYTES` of it, so a git
//! canister can fill nothing more; an upgrade drops them, and the git
//! side's retry stages them again. A job this side will never run -- over
//! the cap, or unreadable once whole -- is taken and refused for good,
//! and the refusal is the commit's deploy status.
//!
//! The git canister's own record (step 12d) is asked and waited for, by
//! the git canister's `registry_publish_canister`, which its governor
//! calls after an upgrade; `publish_git_record` is the receiver. One
//! canister has no git canister to record: `Authority` refuses the call.

use crate::peer::CanisterInfo;
use candid::Principal;
use ic_git_types::authority_side::{AuthoritySide, Event, Published, PushCharge};
use ic_git_types::deploy::Job;
use ic_git_types::oid::parse_oid;
use ic_git_types::side::{ready, Fut, Reply};
use ic_git_types::wire::MAX_JOB_BYTES;
use std::cell::RefCell;
use std::collections::BTreeMap;

/// This crate, as the git side sees it.
pub struct Authority;

/// `AuthoritySide::publish_git_record` over messages: the git canister's
/// record, `ic-git#git`, from the commit and module hash its governor
/// stated. This side reads the module hash the IC holds for the git
/// canister (`canister_info`, the management canister's) and publishes
/// only a record that names it; a stated value that does not parse is
/// refused before anything is asked, and a canister this side cannot
/// publish to (no registry) is refused before the chain is touched. A
/// publish that fails is kept and tried again, the module read again
/// before each try (own_records). Paid by this canister, as its own
/// record is: no repo is being served. Held to
/// `own_records::GIT_SENDS_PER_MODULE` sends per module the git canister
/// runs, for the registry they go to; the record the registry already
/// names, asked again, is answered with the transaction that wrote it,
/// once that transaction's receipt says it succeeded.
pub async fn publish_git_record(
    commit_hex: &str,
    module_sha256_hex: &str,
    canister_info: impl AsyncFn(Principal) -> Result<CanisterInfo, String>,
) -> Result<Published, String> {
    crate::peer::GIT.get().ok_or("no git canister is named")?;
    let record = crate::provenance::git_record(commit_hex, module_sha256_hex)?;
    let out = crate::own_records::ask(record, canister_info).await?;
    Ok(Published { tx_hash: out.tx_hash })
}

/// `AuthoritySide::publish_site_host_record` over messages: the record of
/// the site host module the git canister carries (`ic-git#site-host`),
/// which it asks for right after its own, from its governor's commit and
/// the sha256 its own code computes of the module. The hash is the git
/// canister's word, and so its code's, which `ic-git#git` names: only the
/// git canister may send this (`from_git`), and it sends nothing else
/// here. Paid by this canister, kept and tried again as `ic-git#git` is.
pub async fn publish_site_host_record(
    commit_hex: &str,
    module_sha256_hex: &str,
    canister_info: impl AsyncFn(Principal) -> Result<CanisterInfo, String>,
) -> Result<Published, String> {
    crate::peer::GIT.get().ok_or("no git canister is named")?;
    let record = crate::provenance::site_host_record(commit_hex, module_sha256_hex)?;
    let out = crate::own_records::ask(record, canister_info).await?;
    Ok(Published { tx_hash: out.tx_hash })
}

/// The newest outbox item taken, from the git side that numbered it. Each
/// git side numbers its own outbox from 1, and the cut copied no outbox
/// (docs/CANISTER_SPLIT.md, step 13): the git canister started at 1 while
/// this canister kept the mark its in-process git side had left. Until
/// 2026-12 that one mark served both, so the git canister's items up to
/// it read as taken and were answered and dropped, deploy jobs with them
/// (audit, a medium). The named git canister's mark is its own; the
/// plain key is the one-canister build's, whose git side is in-process
/// and names no git canister.
fn inbox_key() -> String {
    match crate::peer::GIT.get() {
        Some(git) => format!("inbox:last:{git}"),
        None => "inbox:last".to_string(),
    }
}

/// The chunks of the one item being staged.
struct Staging {
    seq: u64,
    chunks: BTreeMap<u32, Vec<u8>>,
    bytes: usize,
}

thread_local! {
    static STAGING: RefCell<Option<Staging>> = const { RefCell::new(None) };
}

/// Was outbox item `seq` the last one taken? The only item the git side
/// sends again is the one whose answer it did not get, and it sends
/// nothing after it until it has: so that one is the last taken. The mark
/// was the highest number seen, and every item at or below it read as
/// taken; until 2026-12 one item numbered u64::MAX -- a git canister not
/// running what it should can send one -- made every later item read as
/// taken, answered and dropped, deploy jobs with them, until this canister
/// was upgraded (audit 2026-12-05, a medium). An item numbered below the
/// mark is taken as new: the git side sends none, but one that numbered
/// its outbox anew would, as the git canister did after the cut.
pub fn taken(seq: u64) -> bool {
    let last: u64 = crate::kv::get_json(&inbox_key()).unwrap_or(0);
    seq == last
}

/// Take outbox item `seq`, unless it was the last one taken.
fn take(seq: u64) -> bool {
    if taken(seq) {
        return false;
    }
    crate::kv::set_json(&inbox_key(), &seq);
    true
}

/// Queue a submitted job, unless the app already runs the commit or a
/// deploy of it is queued or running (deploy::accept). The git side is
/// not told which: a dropped job is one it had no way to know was moot,
/// and the deploy status says what the app runs.
fn queue(repo: &str, commit_hex: &str, job: Job) {
    if let Ok(commit) = parse_oid(commit_hex) {
        let _queued = crate::deploy::accept(repo, commit, job);
    }
}

/// Take item `seq` as a job this side will never run, and say why in the
/// commit's deploy status.
fn refuse(seq: u64, repo: &str, commit_hex: &str, why: String) -> Result<(), String> {
    STAGING.with(|s| *s.borrow_mut() = None);
    take(seq);
    crate::deploy::refuse_submitted(repo, commit_hex, &why);
    Err(why)
}

/// Keep chunk `index` of the job item `seq` will submit for `commit_hex`
/// of `repo`, a body of `total` bytes. One taken already needs no chunks;
/// a chunk of a newer item than the one staged starts over, since the
/// outbox sends one item at a time. A body over `MAX_JOB_BYTES`, or
/// chunks that outrun `total`, is refused for good: taken, with the
/// refusal as the commit's deploy status.
pub fn stage_job(seq: u64, repo: &str, commit_hex: &str, total: u64, index: u32, bytes: Vec<u8>) -> Result<(), String> {
    if taken(seq) {
        return Ok(());
    }
    if total > MAX_JOB_BYTES as u64 {
        return refuse(seq, repo, commit_hex, format!("the job is {total} bytes; at most {MAX_JOB_BYTES} can be carried across"));
    }
    let outrun = STAGING.with(|s| {
        let mut s = s.borrow_mut();
        if !matches!(s.as_ref(), Some(st) if st.seq == seq) {
            *s = Some(Staging {
                seq,
                chunks: BTreeMap::new(),
                bytes: 0,
            });
        }
        let staging = s.as_mut().expect("staging for this item");
        let replaced = staging.chunks.get(&index).map_or(0, Vec::len);
        let bytes_after = staging.bytes - replaced + bytes.len();
        if bytes_after as u64 > total {
            return true;
        }
        staging.bytes = bytes_after;
        staging.chunks.insert(index, bytes);
        false
    });
    if outrun {
        return refuse(seq, repo, commit_hex, format!("the job's chunks outrun its {total} bytes"));
    }
    Ok(())
}

/// The body item `seq` submits: its `staged` chunks, in order, then
/// `tail`. Refused, with nothing taken and nothing dropped, when a chunk
/// is missing: the git side stages them all again. Otherwise the chunks
/// are moved into the body, each freed as it goes, so the cap bounds the
/// heap and not twice it.
fn assemble(seq: u64, staged: u32, tail: Vec<u8>) -> Result<Vec<u8>, String> {
    STAGING.with(|s| {
        let mut s = s.borrow_mut();
        let staging = match s.as_mut() {
            Some(st) if st.seq == seq => st,
            _ if staged == 0 => return Ok(tail),
            _ => return Err(format!("no chunk of item {seq} is staged")),
        };
        if let Some(missing) = (0..staged).find(|i| !staging.chunks.contains_key(i)) {
            return Err(format!("chunk {missing} of item {seq} is not staged"));
        }
        let mut chunks = std::mem::take(&mut staging.chunks);
        let total = staging.bytes + tail.len();
        *s = None;
        let mut body = chunks.remove(&0).unwrap_or_default();
        body.reserve(total - body.len());
        for index in 1..staged {
            body.append(&mut chunks.remove(&index).expect("checked above"));
        }
        body.extend_from_slice(&tail);
        Ok(body)
    })
}

/// `AuthoritySide::submit_job` over messages: the job is the staged
/// chunks and `tail`. Taken once the body is whole, whether or not it
/// decodes: one that does not is refused for good, with the refusal as
/// the commit's deploy status, since left unanswered it would hold every
/// item behind it.
pub fn submit_staged(seq: u64, repo: &str, commit_hex: &str, staged: u32, tail: Vec<u8>) -> Result<(), String> {
    if taken(seq) {
        return Ok(());
    }
    let body = assemble(seq, staged, tail)?;
    take(seq);
    match candid::decode_one::<Job>(&body) {
        Ok(job) => queue(repo, commit_hex, job),
        Err(e) => crate::deploy::refuse_submitted(repo, commit_hex, &format!("the job does not decode: {e}")),
    }
    Ok(())
}

impl AuthoritySide for Authority {
    fn charge_push<'a>(&'a self, repo: &'a str, charge: PushCharge) -> Fut<'a, Reply<Result<(), String>>> {
        crate::tenancy::payer_named(repo, charge.payer);
        ready(Ok(crate::tenancy::charge(repo, charge)))
    }

    fn submit_job<'a>(&'a self, seq: u64, repo: &'a str, commit_hex: &'a str, job: Job) -> Fut<'a, Reply<Result<(), String>>> {
        if take(seq) {
            queue(repo, commit_hex, job);
        }
        ready(Ok(Ok(())))
    }

    /// A push to a vote-gated repo's deploy branch is held: its status
    /// says so (deploy::held), as the git side builds no job for it.
    fn notify<'a>(&'a self, seq: u64, event: Event) -> Fut<'a, Reply<()>> {
        if take(seq) {
            let Event::Pushed { repo, tip, .. } = &event;
            crate::deploy::held(repo, tip);
            crate::feed::notify(event);
        }
        ready(Ok(()))
    }

    /// In one canister no cycles cross: the git side says what the host
    /// sent back to this canister, and it is this canister's own word.
    fn site_host_returned<'a>(&'a self, repo: &'a str, cycles: u64) -> Fut<'a, Reply<u64>> {
        ready(Ok(crate::site_hosts::returned(repo, cycles)))
    }

    fn charge_copy<'a>(&'a self, repo: &'a str, seq: u64, bytes: u64) -> Fut<'a, Reply<Result<(), String>>> {
        ready(Ok(crate::tenancy::charge_copy(repo, seq, bytes)))
    }

    /// One canister is both sides: its record is `ic-git#canister`,
    /// which its controller publishes through `registry_publish_canister`.
    fn publish_git_record<'a>(&'a self, _commit_hex: &'a str, _module_sha256_hex: &'a str) -> Fut<'a, Reply<Result<Published, String>>> {
        ready(Ok(Err("this canister is its own git side; its record is ic-git#canister, which a controller publishes".into())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An outbox item that arrives again -- its answer was lost -- is taken
    /// once; later ones still are.
    #[test]
    fn an_outbox_item_is_taken_once() {
        assert!(take(1));
        assert!(!take(1), "again, after a lost answer");
        assert!(take(2));
        assert!(!take(2));
        assert!(take(5), "a gap: the outbox dropped an item that no longer decoded");
        assert!(!take(5));
    }

    /// An item numbered past every one the git side will send -- u64::MAX,
    /// from a git canister that is not what it should be -- makes no later
    /// item read as taken: a mark kept as the highest number seen did, and
    /// every item after it was answered and dropped, deploy jobs with them,
    /// until this canister was upgraded. Refused for good or taken, it is
    /// the last item taken and nothing more.
    #[test]
    fn one_item_numbered_past_every_other_wedges_nothing() {
        let commit = "0000000000000000000000000000000000000003";
        let refused = stage_job(u64::MAX, "wedge", commit, MAX_JOB_BYTES as u64 + 1, 0, vec![0u8; 4]).unwrap_err();
        assert!(refused.contains("at most"), "{refused}");
        assert!(taken(u64::MAX), "answered again, not acted on again");
        assert!(!taken(1), "the git side's next item is not taken");
        assert!(take(1));
        assert!(!take(1), "again, after a lost answer");
        let pushed = Event::Pushed {
            repo: "wedge".into(),
            branch: "refs/heads/main".into(),
            tip_before: None,
            tip: "0".repeat(40),
        };
        assert!(futures::executor::block_on(Authority.notify(u64::MAX, pushed)).is_ok());
        assert!(take(2), "nor a notification so numbered");
        let job = candid::encode_one(Job { wasm: None, evm: None }).unwrap();
        assert_eq!(submit_staged(u64::MAX, "wedge", commit, 0, job.clone()), Ok(()));
        assert!(!taken(3));
        assert_eq!(submit_staged(3, "wedge", commit, 0, job), Ok(()));
        assert!(taken(3));
    }

    /// The git canister the cut named numbers its outbox from 1, under a
    /// mark of its own: the one the in-process git side left (here 40)
    /// takes nothing of it.
    #[test]
    fn the_git_canister_has_a_mark_of_its_own() {
        assert!(take(40), "the one-canister build's in-process git side");
        assert!(taken(40));
        crate::peer::GIT.set(Principal::from_slice(&[9; 10]));
        assert!(!taken(1), "the git canister's first item");
        let pushed = Event::Pushed {
            repo: "r".into(),
            branch: "refs/heads/main".into(),
            tip_before: None,
            tip: "0".repeat(40),
        };
        assert!(futures::executor::block_on(Authority.notify(1, pushed)).is_ok());
        assert!(taken(1));
        assert!(!take(1), "again, after a lost answer");
        assert!(take(2));
        assert!(!taken(41));
    }

    /// A submit names chunks it staged: one missing refuses the submit
    /// and takes nothing, a newer item's chunk starts the staging over,
    /// a taken item is answered without chunks, and the body is the
    /// chunks in order then the tail.
    #[test]
    fn a_staged_job_is_taken_once_whole() {
        let job = candid::encode_one(Job { wasm: None, evm: None }).unwrap();
        let (head, tail) = job.split_at(job.len() / 2);
        let repo = "stage";
        let commit = "0000000000000000000000000000000000000001";
        let total = job.len() as u64;
        let stage = |seq, index, bytes: &[u8]| stage_job(seq, repo, commit, total, index, bytes.to_vec());

        assert!(stage(10, 0, head).is_ok());
        let refused = submit_staged(10, repo, commit, 2, tail.to_vec()).unwrap_err();
        assert!(refused.contains("chunk 1"), "{refused}");
        assert!(!taken(10));
        STAGING.with(|s| assert!(s.borrow().is_some(), "kept for the retry"));
        // A later item's chunk replaces the staging.
        assert!(stage(11, 0, head).is_ok());
        let refused = submit_staged(10, repo, commit, 1, tail.to_vec()).unwrap_err();
        assert!(refused.contains("no chunk of item 10"), "{refused}");
        assert!(stage(10, 0, head).is_ok());
        assert!(stage(10, 0, head).is_ok(), "the same chunk again");
        assert_eq!(submit_staged(10, repo, commit, 1, tail.to_vec()), Ok(()));
        assert!(taken(10));
        assert_eq!(crate::deploy::get_status(repo).map(|s| s.ok), None, "a job that decodes is not refused");
        assert_eq!(submit_staged(10, repo, commit, 1, tail.to_vec()), Ok(()), "answered, not acted on");
        assert_eq!(stage(10, 0, head), Ok(()), "a taken item needs no chunks");
        STAGING.with(|s| assert!(s.borrow().is_none()));
        // No staging at all is fine for a job that fits in the tail.
        assert_eq!(submit_staged(12, repo, commit, 0, job.clone()), Ok(()));
        assert!(taken(12));
    }

    /// What this side will never run is refused for good: taken, with
    /// the refusal as the commit's deploy status -- a job over the cap at
    /// its first chunk, chunks that outrun the body's length, and a whole
    /// body that does not decode. A deploy that is running keeps its
    /// status.
    #[test]
    fn a_job_this_side_cannot_run_is_refused_for_good() {
        let repo = "refuse";
        // A status is kept only for a repo this side created.
        crate::tenancy::test_repo(repo);
        let commit = "0000000000000000000000000000000000000002";
        let status = || crate::deploy::get_status(repo).expect("a status");

        let refused = stage_job(20, repo, commit, MAX_JOB_BYTES as u64 + 1, 0, vec![0u8; 10]).unwrap_err();
        assert!(refused.contains("at most"), "{refused}");
        assert!(taken(20));
        assert!(!status().ok);
        assert!(status().message.contains(&refused));
        assert_eq!(status().commit, commit);
        STAGING.with(|s| assert!(s.borrow().is_none()));

        assert!(stage_job(21, repo, commit, 10, 0, vec![0u8; 8]).is_ok());
        let refused = stage_job(21, repo, commit, 10, 1, vec![0u8; 8]).unwrap_err();
        assert!(refused.contains("outrun"), "{refused}");
        assert!(taken(21));
        assert!(status().message.contains("outrun"));

        assert_eq!(submit_staged(22, repo, commit, 0, b"not candid".to_vec()), Ok(()));
        assert!(taken(22));
        assert!(status().message.contains("does not decode"), "{}", status().message);

        // Taken and refused is final: the same item again is answered.
        assert_eq!(stage_job(21, repo, commit, 10, 1, vec![0u8; 8]), Ok(()));
    }

    /// The git canister's record: nothing is asked of the management
    /// canister for a stated value that does not parse, or before a git
    /// canister is named; a module hash that is not the one the IC holds
    /// is refused; one that is goes on to the publish, which here has no
    /// registry to go to. In one canister the call is refused outright.
    #[test]
    fn the_git_record_is_checked_against_the_running_module() {
        use futures::executor::block_on;
        let commit = "a23ee3157b7837eaa205cdc9f7f5dbadd243b1ce";
        let hash = "30e76748ddb1487e41ca2718c30aa469c2ffa35f21f4c1936e67509771066d6a";
        let git = Principal::from_slice(&[6; 8]);
        let asks = std::cell::Cell::new(0);
        let running = std::cell::RefCell::new(Some(hex::decode(hash).unwrap()));
        let info = async |p: Principal| {
            asks.set(asks.get() + 1);
            assert_eq!(p, git, "the named git canister is asked about");
            Ok(CanisterInfo {
                controllers: vec![],
                module_hash: running.borrow().clone(),
            })
        };
        crate::kv::remove(crate::peer::GIT.key);
        let e = block_on(publish_git_record(commit, hash, info)).unwrap_err();
        assert!(e.contains("no git canister"), "{e}");
        crate::peer::GIT.set(git);
        let e = block_on(publish_git_record("zz", hash, info)).unwrap_err();
        assert!(e.contains("40 hex"), "{e}");
        assert_eq!(asks.get(), 0, "nothing asked for a value that does not parse");

        *running.borrow_mut() = Some(vec![0xcd; 32]);
        let e = block_on(publish_git_record(commit, hash, info)).unwrap_err();
        assert!(e.contains("runs module cdcd"), "{e}");
        *running.borrow_mut() = None;
        let e = block_on(publish_git_record(commit, hash, info)).unwrap_err();
        assert!(e.contains("runs no code"), "{e}");
        assert_eq!(asks.get(), 2);

        *running.borrow_mut() = Some(hex::decode(hash).unwrap());
        crate::kv::remove("evm:config");
        let e = block_on(publish_git_record(commit, hash, info)).unwrap_err();
        assert!(e.contains("evm_set_config") || e.contains("registry"), "past the check, to the publish: {e}");
        assert_eq!(asks.get(), 3);
        crate::kv::remove(crate::peer::GIT.key);

        let one = block_on(Authority.publish_git_record(commit, hash)).unwrap().unwrap_err();
        assert!(one.contains("ic-git#canister"), "{one}");
    }
}
