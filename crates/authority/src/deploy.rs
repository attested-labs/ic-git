//! Deploy path -- first slice of milestone 4 (see ../../../ARCHITECTURE.md and
//! ROADMAP.md). On a push to the deploy branch, read the configured source out
//! of the pushed commit's tree, build (or validate) it on-chain, and install
//! the resulting wasm into a target canister via the management canister's
//! `install_code`.
//!
//! This closes the loop the ROADMAP calls for: `git push` -> compile -> deploy,
//! entirely on-chain. Pushes enqueue a job; the deploy itself runs from a
//! timer-driven queue, off the push path.

use crate::{compile, evm};
use ic_git_types::oid::{commit20, oid_hex, parse_oid, Oid};
pub use ic_git_types::deploy::{DeployConfig, DeployMode, EvmDeployConfig, Job, SourceKind};
use ic_git_types::deploy::bytecode_of;
use ic_git_types::proof::Artifact;
use candid::{CandidType, Principal};
use ic_dev_kit_rs::intercanister;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

/// Outcome of the most recent deploy attempt for a repo.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct DeployStatus {
    /// Commit that triggered this deploy (hex oid).
    pub commit: String,
    /// Whether install_code succeeded.
    pub ok: bool,
    /// Human-readable result or error.
    pub message: String,
    /// Size of the compiled wasm (0 if compilation was not reached).
    pub wasm_len: u64,
    /// sha256 of the compiled wasm ("" if compilation was not reached).
    pub wasm_sha256: String,
}

/// Turn the committed source blob into deployable wasm. Either way the
/// result is validated before it can be installed. The authority's side of
/// `SourceKind`: it builds, the git side only names the kind.
fn build(kind: SourceKind, path: &str, bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    let source = |bytes: Vec<u8>| {
        String::from_utf8(bytes).map_err(|_| format!("{path} is not valid UTF-8"))
    };
    match kind {
        SourceKind::Wat => compile::compile_wat_checked(&source(bytes)?),
        SourceKind::Lang => crate::lang::compile_checked(&source(bytes)?),
        SourceKind::Wasm => {
            compile::validate_wasm(&bytes)?;
            Ok(bytes)
        }
    }
}

/// Outcome of the most recent EVM deploy attempt for a repo.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct EvmDeployStatus {
    /// Commit that triggered this deploy (hex oid).
    pub commit: String,
    pub ok: bool,
    /// Human-readable result or error.
    pub message: String,
    /// Deterministic CREATE address ("" until a broadcast succeeds).
    pub contract_address: String,
    /// Transaction hash ("" until a broadcast succeeds).
    pub tx_hash: String,
}

// META keys for this module's persisted state (JSON via kv::set_json).
const EVM_STATUS_PREFIX: &str = "deploy_evm_status:";
fn evm_status_key(repo: &str) -> String {
    format!("{EVM_STATUS_PREFIX}{repo}")
}
const STATUS_PREFIX: &str = "deploy_status:";
fn status_key(repo: &str) -> String {
    format!("{STATUS_PREFIX}{repo}")
}
fn log_key(repo: &str) -> String {
    format!("deploy_log:{repo}")
}
const QUEUE_KEY: &str = "deploy_queue";
/// Status message both legs write at job start, before their first await, so
/// a poll during the (tens of seconds) deploy sees progress, not null or a
/// stale result.
const DEPLOYING: &str = "deploying";

pub fn get_evm_status(repo: &str) -> Option<EvmDeployStatus> {
    crate::kv::get_json(&evm_status_key(repo))
}

pub fn get_status(repo: &str) -> Option<DeployStatus> {
    crate::kv::get_json(&status_key(repo))
}

fn put_status(repo: &str, st: &DeployStatus) {
    crate::kv::set_json(&status_key(repo), st);
}

/// One entry in a repo's append-only deploy provenance log: the binding of an
/// on-chain commit to the wasm hash that was deployed from it. Because the
/// commit oid content-addresses the exact source tree and the wasm hash is
/// recorded here, this is a tamper-proof record of "commit C produced binary H"
/// that anyone can re-verify by reproducibly rebuilding commit C.
#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct DeployRecord {
    pub commit: String,
    /// The canister the wasm was installed into (text principal). Records
    /// written before this field existed load as "".
    #[serde(default)]
    pub target: String,
    pub source_path: String,
    pub wasm_sha256: String,
    pub wasm_len: u64,
    pub ok: bool,
    pub message: String,
    /// IC time (nanoseconds since the epoch) when the deploy was recorded.
    pub at_ns: u64,
}

/// Keep the most recent N records per repo to bound stable-memory growth.
const MAX_LOG: usize = 200;

pub fn get_history(repo: &str) -> Vec<DeployRecord> {
    crate::kv::get_json(&log_key(repo)).unwrap_or_default()
}

/// For the canister's tests: record a deploy outcome as the queue would,
/// as the repo's status and in its log.
#[cfg(feature = "testing")]
pub fn record_for_tests(repo: &str, cfg: &DeployConfig, st: &DeployStatus) {
    put_status(repo, st);
    record(repo, cfg, st)
}

/// For the canister's tests: empty the queue, as the drain would have.
#[cfg(feature = "testing")]
pub fn clear_queue_for_tests() {
    queue_save(&[]);
}

/// Append the binding for this deploy to the provenance log.
pub(crate) fn record(repo: &str, cfg: &DeployConfig, st: &DeployStatus) {
    let mut log = get_history(repo);
    let rec = DeployRecord {
        commit: st.commit.clone(),
        target: cfg.target.clone(),
        source_path: cfg.source_path.clone(),
        wasm_sha256: st.wasm_sha256.clone(),
        wasm_len: st.wasm_len,
        ok: st.ok,
        message: st.message.clone(),
        at_ns: crate::clock::now_ns(),
    };
    crate::feed::deployed(repo, &rec);
    log.push(rec);
    if log.len() > MAX_LOG {
        let drop = log.len() - MAX_LOG;
        log.drain(0..drop);
    }
    crate::kv::set_json(&log_key(repo), &log);
}

// --- deploy queue (timer-driven; see ARCHITECTURE.md) ------------------------
// Pushes enqueue a job and return immediately; the deploy runs from a
// zero-delay timer, off the push path, so the push response is not blocked on
// compile + install_code. The queue lives in stable memory (survives upgrades);
// the timer does not, so post_upgrade re-arms it via `resume_pending`.

#[derive(Serialize, Deserialize, Clone)]
struct DeployJob {
    repo: String,
    /// Commit that triggered the deploy, as a hex oid.
    commit: String,
}

/// Where a queued job's payload is stored. A commit is 40 hex digits, so the
/// key cannot be read two ways whatever the repo is called.
fn job_key(repo: &str, commit_hex: &str) -> String {
    format!("{commit_hex}:{repo}")
}

fn job_save(repo: &str, commit: &Oid, job: &Job) {
    // Encoding a struct of blobs, strings and integers cannot fail.
    if let Ok(bytes) = candid::encode_one(job) {
        crate::records::deploy_job_put(&job_key(repo, &oid_hex(commit)), bytes);
    }
}

// Reached only from the drain, which tests never run.
#[cfg_attr(any(test, feature = "testing"), allow(dead_code))]
fn job_take(repo: &str, commit_hex: &str) -> Option<Job> {
    crate::records::deploy_job_take(&job_key(repo, commit_hex))
        .and_then(|bytes| candid::decode_one(&bytes).ok())
}

fn queue_load() -> Vec<DeployJob> {
    crate::kv::get_json(QUEUE_KEY).unwrap_or_default()
}

fn queue_save(jobs: &[DeployJob]) {
    crate::kv::set_json(QUEUE_KEY, &jobs);
}

/// Number of jobs waiting in the queue.
pub fn queue_len() -> usize {
    queue_load().len()
}

/// Take a job the git side submitted (section 4's submit_job): queue it
/// and arm the drain timer, without deploying. The job is dropped when the
/// app already runs the commit (`is_live`, by this side's configs) or a
/// deploy of it is queued or running (`in_flight`), which would install
/// it twice and charge twice; an unapproved commit's job is queued, and
/// the drain refuses it with a status that says so. The git side submits
/// a job whenever what a repo serves moves, and again on a ballot while
/// the app is not in step (phase 3, step 9), so a failed deploy of the
/// approved commit is retried without this side asking the git side
/// anything. A repo takes `SUBMITTED_JOBS_PER_DAY` of them a day; one
/// past that is refused, and its status says why. Returns whether the job
/// was queued.
///
/// The job's bytes were read, proved and carried across by the time it
/// is here, and whoever pays for the repo pays for that as it arrives
/// (2026-12), whatever becomes of the job: a push has paid for the job
/// it hands over, which is drawn on first (`carry_paid`), and the rest
/// is charged as `deploy_now` charges it (`tenancy::charge_carried`). A
/// balance short of it pays what it has and the job is refused. Until
/// then only a push's job was paid for: one built for a ballot, or for
/// an approval given and withdrawn in turn, cost nobody anything, and a
/// ballot is free. The git side is told what would be taken before it
/// builds anything (`takes`, `moot`, on the approved set's write), so
/// what is refused here is a job from a git side that was not told (one
/// from before 2026-12), or one that arrives after things changed.
pub fn accept(repo: &str, commit: Oid, job: Job) -> bool {
    // A job for a repo this side never created is dropped before it
    // leaves a trace (a day's count, a queued job, a status) that a name
    // the git side made up could multiply.
    if !crate::tenancy::repo_exists(repo) {
        return false;
    }
    let hex = oid_hex(&commit);
    let mut jobs = queue_load();
    if dropped(&jobs, repo, &hex) {
        return false;
    }
    // A job the git side did not build, since it came to more than this
    // side said it would have carried (`ic_git_types::deploy::NOT_CARRIED`):
    // nothing to try, and what it says is the deploy's status. It takes
    // none of the day's places and costs its repo nothing.
    let said = |a: &Result<Artifact, String>| a.as_ref().err().and_then(|e| e.strip_prefix(ic_git_types::deploy::NOT_CARRIED)).map(str::to_string);
    let legs: Vec<Option<String>> = job.wasm.iter().map(|(_, a)| said(a)).chain(job.evm.iter().map(|(_, a)| said(a))).collect();
    if !legs.is_empty() && legs.iter().all(Option::is_some) {
        refuse_submitted(repo, &hex, legs[0].as_deref().unwrap_or_default());
        return false;
    }
    // The day's count comes before any charge, and every job charged for
    // is one of the day's, queued or not: this side cannot tell a job the
    // owner's writers caused from one a git canister made up, and the
    // carrying is charged to the owner. A git canister that sent job
    // after job charges them for the day's number and no more; past it a
    // job is refused and costs its repo nothing.
    if let Err(why) = count_submitted(repo) {
        refuse_submitted(repo, &hex, &why);
        return false;
    }
    // Asked before the charge, which moves the balance it reads.
    let covers = covers_deploy(repo);
    let owed = carried(&job).saturating_sub(draw_paid(repo, carried(&job)));
    if owed > 0 {
        if let Err(why) = crate::tenancy::charge_carried(crate::tenancy::payer_of(repo), owed, "deploy job") {
            refuse_submitted(repo, &hex, &why);
            return false;
        }
    }
    if let Err(why) = covers {
        refuse_submitted(repo, &hex, &why);
        return false;
    }
    job_save(repo, &commit, &job);
    jobs.push(DeployJob {
        repo: repo.to_string(),
        commit: hex,
    });
    queue_save(&jobs);
    arm_timer();
    true
}

/// The most jobs the git side's submissions queue for one repo in a day
/// (a day of the IC's clock, from midnight UTC). Each is a deploy charged
/// to the repo's owner, and this side cannot tell a job for a commit the
/// owner's writers pushed from one a git canister made up: for a repo
/// that requires no votes, nothing but this bounds what a git canister
/// that did so could charge them (audit 2026-12-05, a medium, which held
/// no bound until 2026-12). A deploy the owner asks for (`deploy_now`)
/// is not one of them.
pub const SUBMITTED_JOBS_PER_DAY: u32 = 24;

const SUBMITTED_PREFIX: &str = "deploy:submitted:";
const DAY_NS: u64 = 86_400_000_000_000;

/// How many jobs submitted for `repo` were taken in today (queued, or
/// charged their carrying and refused), or why another would be one too
/// many.
fn submitted_today(repo: &str) -> Result<u32, String> {
    let day = crate::clock::now_ns() / DAY_NS;
    let taken = match crate::kv::get_json::<(u64, u32)>(&format!("{SUBMITTED_PREFIX}{repo}")) {
        Some((d, n)) if d == day => n,
        _ => 0,
    };
    if taken >= SUBMITTED_JOBS_PER_DAY {
        return Err(format!(
            "repo {repo} has had {taken} deploy jobs queued from its pushes and approvals today (UTC), the most a day takes; deploy_now deploys its release commit"
        ));
    }
    Ok(taken)
}

/// Count a job submitted for `repo` against the day's, or say why it is
/// one too many.
fn count_submitted(repo: &str) -> Result<(), String> {
    let taken = submitted_today(repo)?;
    let day = crate::clock::now_ns() / DAY_NS;
    crate::kv::set_json(&format!("{SUBMITTED_PREFIX}{repo}"), &(day, taken + 1));
    Ok(())
}

/// Would a job the git side submitted for `repo` now be queued, and of
/// how many bytes at most? The one answer to it: the approved set's
/// write tells the git side, before it builds anything
/// (mirrors.rs, `Deploys::carries`), and `accept` asks again when a job
/// is here, since a balance and a day's count move while one is built
/// and carried. `Err` is why none would be: the repo is not this side's,
/// the day's jobs are used up, or whoever pays for the repo does not
/// cover a deploy at what one costs it now (or is behind on rent).
/// `Ok` is the most bytes of job the payer has paid or would pay to
/// have carried: what pushes paid for and no job has used
/// (`carry_paid`), and what the balance past the deploy's price pays
/// for; any number for a repo nobody pays for.
pub fn takes(repo: &str) -> Result<u64, String> {
    submitted_today(repo)?;
    covers_deploy(repo)
}

/// `takes` but for the day's count, which `accept` takes a place in
/// before it asks this.
fn covers_deploy(repo: &str) -> Result<u64, String> {
    let price = price_now(repo);
    let payer = crate::tenancy::covers(repo, price, "deploy")?;
    Ok(paid(repo).saturating_add(crate::tenancy::pays_to_carry(payer, price)))
}

const CARRY_PAID_PREFIX: &str = "deploy:carry-paid:";

/// The bytes of job the repo's pushes paid to have carried and no job
/// has used.
fn paid(repo: &str) -> u64 {
    crate::kv::get_json(&format!("{CARRY_PAID_PREFIX}{repo}")).unwrap_or(0)
}

/// A push to `repo` was charged for carrying `bytes` of its deploy job
/// (`Cover::charge_job`, tenancy.rs): the job's arrival draws on them
/// (`accept`). With votes required the job is built once its commit is
/// approved, and a tip that never is leaves its bytes for the next job:
/// they were paid for.
pub fn carry_paid(repo: &str, bytes: u64) {
    if bytes > 0 {
        crate::kv::set_json(&format!("{CARRY_PAID_PREFIX}{repo}"), &paid(repo).saturating_add(bytes));
    }
}

/// Use up to `bytes` of what the repo's pushes paid to have carried, and
/// say how many that was.
fn draw_paid(repo: &str, bytes: u64) -> u64 {
    let have = paid(repo);
    let used = have.min(bytes);
    if used > 0 {
        let key = format!("{CARRY_PAID_PREFIX}{repo}");
        if have == used {
            crate::kv::remove(&key);
        } else {
            crate::kv::set_json(&key, &(have - used));
        }
    }
    used
}

/// Would `accept` drop a job for the commit, as one there is nothing to
/// do for? A deploy of it is queued or running, or the app runs it.
fn dropped(jobs: &[DeployJob], repo: &str, commit_hex: &str) -> bool {
    let cfg = crate::configs::get(repo);
    in_queue(jobs, repo, commit_hex)
        || deploying(repo, commit_hex)
        || is_live(repo, commit_hex, cfg.wasm.as_ref().map(|c| c.target.as_str()), cfg.evm.is_some())
}

/// The commits of `repo` a job for which `accept` would drop
/// (`dropped`), for the approved set's write (`Deploys::moot`): the git
/// side, which alone knows the commit a repo serves, builds no job for
/// one of them. Every commit `dropped` could be true of is asked: the
/// ones queued or deploying, the one last installed and, where the
/// chain's leg alone decides, the ones its deploy history holds (at
/// most the log's length). Nothing for a repo with nothing configured,
/// which the git side builds no job for.
pub fn moot(repo: &str) -> Vec<String> {
    let cfg = crate::configs::get(repo);
    if cfg.wasm.is_none() && cfg.evm.is_none() {
        return Vec::new();
    }
    let jobs = queue_load();
    let mut commits: std::collections::BTreeSet<String> = jobs.iter().filter(|j| j.repo == repo).map(|j| j.commit.clone()).collect();
    commits.extend(get_status(repo).map(|s| s.commit));
    commits.extend(latest_install(repo).map(|r| r.commit));
    if cfg.wasm.is_none() {
        commits.extend(evm::history(Some(repo)).into_iter().map(|r| r.commit));
    }
    commits.into_iter().filter(|c| dropped(&jobs, repo, c)).collect()
}

/// A ballot brought `commit_hex` to its votes, and the write that
/// follows asks the git side for no job, because none would be taken
/// (`takes`): the commit's status says why its approval deployed
/// nothing, as the refusal of its job said until 2026-12, when the job
/// was still built and carried here to be refused. Not for a commit
/// there is nothing to do for (`dropped`), a repo with nothing to
/// deploy, or while a deploy runs, whose status is its own.
pub fn not_asked(repo: &str, commit_hex: &str) {
    let cfg = crate::configs::get(repo);
    if cfg.wasm.is_none() && cfg.evm.is_none() {
        return;
    }
    let Err(why) = takes(repo) else { return };
    if dropped(&queue_load(), repo, commit_hex) || get_status(repo).is_some_and(|s| s.message == DEPLOYING) {
        return;
    }
    put_status(
        repo,
        &DeployStatus {
            commit: commit_hex.to_string(),
            ok: false,
            message: format!("no deploy job was asked for: {why}; a ballot asks again, or deploy_now"),
            wasm_len: 0,
            wasm_sha256: String::new(),
        },
    );
}

/// What a commit that waits for its voters' approval says as its deploy
/// status.
const AWAITING: &str = "awaiting voter approval; see get_votes";

/// A push moved a vote-gated repo's deploy branch to `tip_hex`, a commit
/// its voters have not approved (the git side tells of it, `notify`):
/// the status says it waits. The git side builds no job for such a tip
/// (2026-12); until then its job was built, carried across and refused
/// here as awaiting votes, which is how the status said so. Nothing for
/// a repo with nothing to deploy, a tip already approved (its job
/// follows), or while a deploy runs, whose status is its own.
pub fn held(repo: &str, tip_hex: &str) {
    let cfg = crate::configs::get(repo);
    if (cfg.wasm.is_none() && cfg.evm.is_none()) || crate::tenancy::approved(repo, tip_hex) {
        return;
    }
    if get_status(repo).is_some_and(|s| s.message == DEPLOYING) {
        return;
    }
    put_status(
        repo,
        &DeployStatus {
            commit: tip_hex.to_string(),
            ok: false,
            message: AWAITING.into(),
            wasm_len: 0,
            wasm_sha256: String::new(),
        },
    );
}

/// A job the git side submitted that this side will never run -- too
/// large to carry across, or not readable once it arrived -- recorded as
/// the commit's failed deploy, so the status says why nothing happened.
/// Not while a deploy runs: the running one's status is what `accept`
/// reads to queue nothing twice, and it writes its own outcome.
pub fn refuse_submitted(repo: &str, commit_hex: &str, why: &str) {
    // Only a repo this side knows has a status to say it in: a name the
    // git side made up would otherwise be a status kept for good, and
    // every one is read again after an upgrade (`resume_pending`), so a
    // compromised git canister could grow that without end.
    if !crate::tenancy::repo_exists(repo) {
        return;
    }
    if get_status(repo).is_some_and(|s| s.message == DEPLOYING) {
        return;
    }
    put_status(
        repo,
        &DeployStatus {
            commit: commit_hex.to_string(),
            ok: false,
            message: format!("the submitted job was refused: {why}"),
            wasm_len: 0,
            wasm_sha256: String::new(),
        },
    );
}

/// Re-arm the drain timer if jobs are pending. Called from post_upgrade, since
/// timers do not survive upgrades. A payload whose job is gone -- drained by
/// a release that does not know the map, after a rollback -- is dropped, or
/// nothing would ever free it; a job whose payload is gone is left for the
/// drain, which records it as failed.
pub fn resume_pending() {
    let jobs = queue_load();
    let queued: std::collections::BTreeSet<String> =
        jobs.iter().map(|j| job_key(&j.repo, &j.commit)).collect();
    for key in crate::records::deploy_job_keys() {
        if !queued.contains(&key) {
            crate::records::deploy_job_take(&key);
        }
    }
    // A deploy the upgrade interrupted: its job left the queue before it
    // ran, and its status says "deploying" with nothing deploying. Left
    // so, the commit would count as in flight forever and no retry of it
    // would be taken (`accept`). It is recorded as the failure it is, and
    // a ballot retries it.
    const INTERRUPTED: &str = "interrupted by an upgrade; a ballot retries it, or deploy_now";
    for key in crate::kv::keys_with_prefix(STATUS_PREFIX) {
        let repo = &key[STATUS_PREFIX.len()..];
        if let Some(mut st) = get_status(repo).filter(|s| s.message == DEPLOYING && !in_queue(&jobs, repo, &s.commit)) {
            st.message = INTERRUPTED.into();
            put_status(repo, &st);
        }
    }
    for key in crate::kv::keys_with_prefix(EVM_STATUS_PREFIX) {
        let repo = &key[EVM_STATUS_PREFIX.len()..];
        if let Some(mut st) = get_evm_status(repo).filter(|s| s.message == DEPLOYING && !in_queue(&jobs, repo, &s.commit)) {
            st.message = INTERRUPTED.into();
            crate::kv::set_json(&evm_status_key(repo), &st);
        }
    }
    if !jobs.is_empty() {
        arm_timer();
    }
}

/// Arm a zero-delay timer to drain one job. Safe to call redundantly: a timer
/// that fires on an empty queue is a no-op. In ic-cdk-timers 1.0 the timer
/// drives the future directly (its only await is the install_code call).
#[cfg(not(any(test, feature = "testing")))]
fn arm_timer() {
    ic_cdk_timers::set_timer(std::time::Duration::ZERO, drain_one());
}

/// Tests read the queue and never drain it (a deploy is an install_code
/// call); a timer cannot fire outside a canister.
#[cfg(any(test, feature = "testing"))]
fn arm_timer() {}

thread_local! {
    /// True while a drain chain is awaiting a deploy. Every push arms its own
    /// timer, so two rapid pushes would otherwise run two concurrent chains
    /// whose EVM legs race on the EOA nonce; a timer that fires while one is
    /// active bails, and the active chain re-arms for the jobs that remain.
    /// Heap state: an upgrade clears it and resume_pending re-arms.
    static DRAINING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The drain chain's hold on `DRAINING`, given up when it is dropped: at the
/// end of `drain_one`, and when the chain is cancelled because a job
/// trapped after an await (the executor drops a task whose callback
/// trapped, from the call's cleanup, where what is written persists). A
/// flag set and cleared by hand stayed set after such a trap, and no job
/// ran again until an upgrade. Dropping re-arms for what is still queued.
struct Draining(#[allow(dead_code)] crate::turn::Flag);

impl Drop for Draining {
    fn drop(&mut self) {
        // The turn is given back as this ends (the field's own drop); the
        // timer armed here runs in a later message, and finds it free.
        // Re-read the queue rather than trusting a snapshot: a push that
        // arrived during an await armed a timer that bailed on DRAINING,
        // so its job is this chain's to pick up.
        if !queue_load().is_empty() {
            arm_timer();
        }
    }
}

/// Pop the front job, run it, and re-arm if more remain. The removal is
/// saved before the job runs, and `run` puts a message boundary
/// (`commit_point`) between that and anything built from what the repo
/// holds, so a job that traps is not put back at the head of the queue to
/// trap again: it is consumed, recorded as failed (`Unfinished`), and the
/// chain goes on (`Draining`). Before the boundary, a source nested deeply
/// enough to overflow the compiler's stack trapped the timer's whole
/// message, the removal with it, and every later run met the same job.
#[cfg_attr(any(test, feature = "testing"), allow(dead_code))]
async fn drain_one() {
    let Some(turn) = crate::turn::Flag::take(&DRAINING) else { return };
    let _draining = Draining(turn);
    let mut jobs = queue_load();
    if jobs.is_empty() {
        return;
    }
    let job = jobs.remove(0);
    queue_save(&jobs);
    let payload = job_take(&job.repo, &job.commit);

    if let Ok(commit) = parse_oid(&job.commit) {
        match payload {
            Some(payload) => {
                run(&job.repo, commit, payload, false).await;
            }
            // accept writes the payload with the job, so this is one that
            // no longer decodes, or one queued by a release before jobs
            // carried their artifacts (a rollback).
            None => put_status(
                &job.repo,
                &DeployStatus {
                    commit: job.commit,
                    ok: false,
                    message: "the queued job could not be read; deploy_now retries".into(),
                    wasm_len: 0,
                    wasm_sha256: String::new(),
                },
            ),
        }
    }
}

/// A message boundary: what was written before it stays written whatever
/// the code after it does, since a trap undoes only the message it happens
/// in. The call is the cheapest the management canister answers anyone;
/// its reply is not used. An error is the call refused, before it went
/// out or after: the caller gives up either way, and what it then writes
/// is in a message of its own or in the one it began in.
#[cfg(not(any(test, feature = "testing")))]
pub(crate) async fn commit_point() -> Result<(), String> {
    intercanister::call::<(), Vec<u8>>(Principal::management_canister(), "raw_rand", ())
        .await
        .map(|_| ())
}

/// Tests run in one piece; there is no message to end.
#[cfg(any(test, feature = "testing"))]
pub(crate) async fn commit_point() -> Result<(), String> {
    Ok(())
}

const TRAPPED: &str = "the deploy trapped and was abandoned; it was charged as a failed deploy. \
                       Fix what it builds and push again, or deploy_now";

/// A deploy past its commit point. If it is dropped unfinished -- the run
/// trapped after an await, and the executor cancelled it -- whatever leg
/// still says "deploying" for this commit is recorded as failed. Left so,
/// the commit would count as in flight for good and no retry of it would
/// be taken (`accept`), as after an interrupted upgrade (`resume_pending`).
struct Unfinished<'a> {
    repo: &'a str,
    commit: String,
    done: bool,
}

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        if !self.done {
            fail_deploying(self.repo, &self.commit, TRAPPED);
        }
    }
}

/// Record `why` on each leg of `repo` whose status says it is deploying
/// `commit`.
fn fail_deploying(repo: &str, commit: &str, why: &str) {
    if let Some(mut st) = get_status(repo).filter(|s| s.message == DEPLOYING && s.commit == commit) {
        st.message = why.into();
        put_status(repo, &st);
    }
    if let Some(mut st) = get_evm_status(repo).filter(|s| s.message == DEPLOYING && s.commit == commit) {
        st.message = why.into();
        crate::kv::set_json(&evm_status_key(repo), &st);
    }
}

// --- management canister install_code ---------------------------------------
// Minimal candid mirror of the management canister's install_code argument.
// Defined here rather than pulled from a management-types crate to stay
// independent of ic-cdk's module layout. `sender_canister_version` is optional
// on the wire and omitted; a variant with fewer arms/fields is a valid candid
// subtype of the management canister's fuller type.

#[derive(CandidType, Deserialize)]
enum CanisterInstallMode {
    #[serde(rename = "install")]
    Install,
    #[serde(rename = "reinstall")]
    Reinstall,
    #[serde(rename = "upgrade")]
    Upgrade(Option<UpgradeArgs>),
}

#[derive(CandidType, Deserialize)]
struct UpgradeArgs {
    skip_pre_upgrade: Option<bool>,
    wasm_memory_persistence: Option<WasmMemoryPersistence>,
}

#[derive(CandidType, Deserialize)]
enum WasmMemoryPersistence {
    #[serde(rename = "keep")]
    Keep,
    #[serde(rename = "replace")]
    Replace,
}

#[derive(CandidType, Deserialize)]
struct InstallCodeArgument {
    mode: CanisterInstallMode,
    canister_id: Principal,
    wasm_module: Vec<u8>,
    arg: Vec<u8>,
}

#[derive(CandidType)]
struct CanisterIdRecord {
    canister_id: Principal,
}

// Only the fields we need; candid ignores the rest of canister_status's reply.
#[derive(CandidType, Deserialize)]
struct StatusReply {
    module_hash: Option<Vec<u8>>,
    settings: StatusSettings,
}

#[derive(CandidType, Deserialize)]
struct StatusSettings {
    controllers: Vec<Principal>,
}

/// The target as the IC has it now: whether a module is installed, and who
/// controls it. Requires this canister to be a controller of `target` (it
/// must be, to install into it).
async fn target_status(target: Principal) -> Result<(bool, Vec<Principal>), String> {
    let reply: StatusReply = intercanister::call(
        Principal::management_canister(),
        "canister_status",
        (CanisterIdRecord {
            canister_id: target,
        },),
    )
    .await?;
    Ok((reply.module_hash.is_some(), reply.settings.controllers))
}

/// Install `wasm` into `target`. An empty target always gets a plain install;
/// a target that already has a module gets `mode` (Upgrade preserves stable
/// memory, Reinstall discards it). Returns the mode label actually used.
///
/// `allowed` is given the target's controllers as the IC just reported
/// them, and runs after the last await and before `install_code` goes out,
/// with nothing in between: what it checks cannot change between its
/// answer and the install.
async fn install(
    target: Principal,
    wasm: Vec<u8>,
    mode: DeployMode,
    allowed: impl Fn(&[Principal]) -> Result<(), String>,
) -> Result<&'static str, String> {
    let fail = |e: String| format!("install_code failed: {e}");
    let (has_module, controllers) = target_status(target).await.map_err(fail)?;
    let (install_mode, label) = if !has_module {
        (CanisterInstallMode::Install, "install")
    } else {
        match mode {
            DeployMode::Upgrade => (CanisterInstallMode::Upgrade(None), "upgrade"),
            DeployMode::Reinstall => (CanisterInstallMode::Reinstall, "reinstall"),
        }
    };
    let arg = InstallCodeArgument {
        mode: install_mode,
        canister_id: target,
        wasm_module: wasm,
        arg: vec![],
    };
    allowed(&controllers)?;
    // Unbounded wait on purpose: the reply (or reject) is definite, so the
    // deploy log never records an install whose outcome is unknown. The
    // names announce relies on that (see `run`).
    intercanister::call::<(InstallCodeArgument,), ()>(
        Principal::management_canister(),
        "install_code",
        (arg,),
    )
    .await
    .map_err(fail)?;
    Ok(label)
}

/// Whether `commit_hex` may still be installed for `repo`, asked again just
/// before `install_code`: approved when the job started is not approved
/// now if a voter withdrew an approval, or the policy rose, meanwhile.
/// The EVM leg asks the same before it deploys and before it publishes
/// (`run_evm`); `done` is what then did not happen.
fn still_approved(repo: &str, commit_hex: &str, done: &str) -> Result<(), String> {
    if crate::tenancy::approved(repo, commit_hex) {
        Ok(())
    } else {
        Err(format!("{commit_hex} is no longer approved (an approval was withdrawn while it was built), so it was not {done}"))
    }
}

/// The fallible steps of a deploy: resolve the source blob, build it, install
/// it. Fills in `st`'s wasm summary as soon as the build succeeds, so failed
/// installs still record what was built. Returns the success message.
async fn attempt(
    repo: &str,
    cfg: &DeployConfig,
    commit_oid: &Oid,
    artifact: Result<Artifact, String>,
    st: &mut DeployStatus,
) -> Result<String, String> {
    let target =
        Principal::from_text(&cfg.target).map_err(|e| format!("bad target principal: {e}"))?;
    // Checked as the job runs, not only when configured: a job queued
    // before the repo was governed carries the config of that time. And
    // again just before install_code, since the repo can be governed while
    // this job awaits the target's status.
    let kind_now = || SourceKind::for_repo(crate::tenancy::is_governed(repo), &cfg.source_path);
    let kind = kind_now()?;
    let src_bytes = artifact?.verified(&commit20(commit_oid)?, &cfg.source_path)?;
    let wasm = build(kind, &cfg.source_path, src_bytes)
        .map_err(|e| format!("build {}: {e}", cfg.source_path))?;
    let info = compile::info_of(&wasm);
    st.wasm_len = info.wasm_len;
    st.wasm_sha256 = info.sha256_hex;
    // This canister controls every repo's app canister, so that it controls
    // the target says nothing of whose the target is: the repo's own, or
    // one its owner controls, and no other (tenancy::may_install). And the
    // commit is approved still: `run` checked it before the build, but a
    // voter may withdraw an approval (or the policy rise) while this job
    // awaits the commit point and the target's status, and a withdrawn
    // approval stops the install, as it takes a site back.
    let commit_hex = st.commit.clone();
    let label = install(target, wasm, cfg.mode, |controllers| {
        kind_now()?;
        still_approved(repo, &commit_hex, "installed")?;
        crate::tenancy::may_install(repo, &target, controllers)
    })
    .await?;
    Ok(format!("{label} to {}", cfg.target))
}

/// The fallible steps of an EVM deploy: verify and decode the job's hex
/// artifact, then hand the bytes to evm::deploy_bytecode, which signs a CREATE
/// with the commit oid threaded into the provenance record.
///
/// Returns the broadcast outcome together with the artifact's sha256, which is
/// the bundle hash the registry publish then attests -- computed once here,
/// from the exact bytes that were deployed.
async fn attempt_evm(
    repo: &str,
    cfg: &EvmDeployConfig,
    commit_oid: &Oid,
    artifact: Result<Artifact, String>,
    payer: Option<Principal>,
) -> Result<(crate::evm::TxOutcome, [u8; 32]), evm::SendError> {
    // Chain-side preconditions first: an unconfigured canister or an unpayable
    // gas limit should say so before anything about the artifact.
    evm::require_deploy_target(cfg.gas_limit).map_err(evm::SendError::before)?;
    let bytecode = artifact
        .and_then(|a| a.verified(&commit20(commit_oid)?, &cfg.source_path))
        .and_then(|bytes| bytecode_of(&cfg.source_path, bytes))
        .map_err(evm::SendError::before)?;
    let bundle: [u8; 32] = sha2::Sha256::digest(&bytecode).into();
    let out = evm::deploy_bytecode(
        repo.to_string(),
        bytecode,
        cfg.gas_limit,
        oid_hex(commit_oid),
        payer,
    )
    .await?;
    Ok((out, bundle))
}

/// What a deploy's EVM leg is charged in cycles: an EVM action for the
/// deploy, and another for the registry record that follows it when a
/// registry is set to publish to. Each pays its signature and outcalls;
/// the gas of both is the payer's gas balance's (docs/EVM_GAS.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EvmPrices {
    deploy: u64,
    record: Option<u64>,
}

impl EvmPrices {
    fn of(pricing: &crate::tenancy::Pricing, registry: bool) -> Self {
        EvmPrices {
            deploy: pricing.evm_action,
            record: registry.then_some(pricing.evm_action),
        }
    }

    fn total(&self) -> u64 {
        self.deploy.saturating_add(self.record.unwrap_or(0))
    }
}

/// Run a repo's configured EVM deploy and persist its status. Never traps.
/// Unless `force`, a commit the provenance log already shows accepted (and
/// not reverted) is skipped -- the guard against double-push and
/// push-then-impatient-deploy_now duplicates. After a fresh broadcast, the
/// repo's provenance is auto-published to the registry when one is set.
///
/// Also returns how much of what this leg was charged to give back. The
/// leg is two EVM actions when a registry is set, each a transaction the
/// canister's EOA pays the gas of, and each was charged (`EvmPrices`):
/// - of `deploy`: all of it for a skipped commit, and for a failed deploy
///   what `SendError::refundable` says it did not use;
/// - of `record`: all of it when the deploy was skipped or failed, since
///   nothing is published then, and for a failed publish what it did not
///   use.
///
/// Until 2026-11 the leg was charged the deploy alone and sent both: the
/// registry write, a second signature and a second transaction of a
/// million gas, came free with every deploy.
async fn run_evm(
    repo: &str,
    cfg: &EvmDeployConfig,
    commit_oid: &Oid,
    artifact: Result<Artifact, String>,
    force: bool,
    prices: EvmPrices,
    payer: Option<Principal>,
) -> (EvmDeployStatus, u64) {
    let EvmPrices { deploy: price, record: record_price } = prices;
    let commit = oid_hex(commit_oid);
    let mut st = EvmDeployStatus {
        commit: commit.clone(),
        ok: false,
        message: DEPLOYING.into(),
        contract_address: String::new(),
        tx_hash: String::new(),
    };
    if !force {
        if let Some(prev) = evm::latest_deploy(repo, &commit) {
            // An accepted broadcast, or an unknown one whose receipt has since
            // shown it mined, is a deploy; an unknown one not yet seen may be.
            st.ok = prev.ok || prev.receipt_status == evm::RECEIPT_SUCCESS;
            st.contract_address = prev.contract_address;
            st.tx_hash = prev.tx_hash;
            st.message = if st.ok {
                format!(
                    "already deployed at {} (tx {}); skipped (deploy_now redeploys)",
                    st.contract_address, st.tx_hash
                )
            } else {
                format!(
                    "an earlier deploy of this commit may be live at {} (tx {}, broadcast \
                     outcome unknown); skipped. Check evm_receipt; deploy_now redeploys",
                    st.contract_address, st.tx_hash
                )
            };
            crate::kv::set_json(&evm_status_key(repo), &st);
            return (st, prices.total());
        }
    }
    // Approved still, as the wasm leg asks before install_code: this leg
    // runs after it, and a voter may have withdrawn an approval (or the
    // policy risen) while that one was built and installed. Until
    // 2026-12-22 only the install asked again, and the contract of a
    // commit no longer approved was deployed and recorded all the same.
    if let Err(e) = still_approved(repo, &commit, "deployed") {
        st.message = e;
        crate::kv::set_json(&evm_status_key(repo), &st);
        crate::feed::evm_deployed(repo, &commit, st.ok, &st.message);
        return (st, prices.total());
    }
    let mut unused = 0;
    crate::kv::set_json(&evm_status_key(repo), &st);
    match attempt_evm(repo, cfg, commit_oid, artifact, payer).await {
        Ok((out, bundle)) => {
            st.ok = true;
            st.contract_address = out.contract_address.unwrap_or_default();
            st.tx_hash = out.tx_hash;
            st.message = format!("deployed to {} (chain via evm config)", st.contract_address);
            // The record is published when it was charged: a registry set
            // while the deploy ran waits for the next one. One unset since
            // is the publish's own refusal, before any outcall.
            if let Some(Err(e)) = record_price.map(|_| still_approved(repo, &commit, "recorded")) {
                // Withdrawn while the deploy's transaction was sent.
                unused = record_price.unwrap_or(0);
                st.message = format!("{}; registry publish skipped: {e}", st.message);
            } else if let Some(record_price) = record_price {
                // Publish the hash of the bytes this deploy actually sent, not
                // a fresh resolve: re-reading the repo would both redo the tree
                // walk and read the object store this leg never touches.
                match crate::provenance::publish_commit(repo, commit_oid, bundle, payer).await {
                    Ok(reg) => {
                        st.message = format!("{}; registry publish {}", st.message, reg.tx_hash)
                    }
                    Err(e) => {
                        unused = e.refundable(record_price);
                        st.message = format!("{}; registry publish failed: {}", st.message, e.message)
                    }
                }
            }
        }
        Err(e) => {
            unused = e.refundable(price).saturating_add(record_price.unwrap_or(0));
            st.message = e.message;
        }
    }
    crate::kv::set_json(&evm_status_key(repo), &st);
    crate::feed::evm_deployed(repo, &commit, st.ok, &st.message);
    (st, unused)
}

/// Run every deploy leg `job` carries for this commit -- wasm-to-canister,
/// EVM CREATE, or both -- from its verified artifacts alone, once its configs
/// are shown to be the repo's (`configs::check_job`). Each leg
/// persists its own status and provenance; the returned DeployStatus carries
/// the wasm leg's summary plus the EVM leg's outcome folded into the message.
/// Never traps. `force` redeploys a commit the EVM provenance log already
/// shows accepted (deploy_now); the push path passes false and dedupes.
async fn run(repo: &str, commit_oid: Oid, job: Job, force: bool) -> DeployStatus {
    let mut st = DeployStatus {
        commit: oid_hex(&commit_oid),
        ok: false,
        message: String::new(),
        wasm_len: 0,
        wasm_sha256: String::new(),
    };
    // The configs are this side's (configs.rs): a job runs only when the
    // ones it carries are the repo's, so where it installs is the repo's
    // choice and not the job builder's.
    let job = match crate::configs::check_job(repo, job) {
        Ok(job) => job,
        Err(e) => {
            st.message = e;
            put_status(repo, &st);
            return st;
        }
    };
    let (wasm_cfg, wasm_artifact) = job.wasm.unzip();
    let (evm_cfg, evm_artifact) = job.evm.unzip();
    if wasm_cfg.is_none() && evm_cfg.is_none() {
        // Nothing to record against: the logs are keyed to a config's source.
        st.message = "no deploy config for repo".into();
        put_status(repo, &st);
        return st;
    }

    // Tenancy (docs/TENANCY.md): a repo can require voter approval before a
    // commit deploys, and the owner pays for each action up front. Both are
    // recorded as the outcome rather than trapped on; the job is consumed.
    if !crate::tenancy::approved(repo, &st.commit) {
        st.message = AWAITING.into();
        put_status(repo, &st);
        return st;
    }
    // ...and deploys its approved commits in the order they were approved,
    // whatever commit the git side names (tenancy::deploy_in_order).
    if let Err(e) = crate::tenancy::deploy_in_order(repo, &st.commit) {
        st.message = e;
        put_status(repo, &st);
        return st;
    }
    let pricing = crate::tenancy::pricing();
    // A governed repo's install into its app canister is recorded on chain
    // as <repo>#app (docs/GOVERNANCE.md, section 3): one EVM action, charged
    // with the deploy and refunded if the publish fails before broadcast.
    let app_record = wasm_cfg.as_ref().is_some_and(|cfg| crate::tenancy::governed_target(repo, &cfg.target))
        && crate::evm::get_registry().is_some();
    // Each EVM action is charged its signature and outcalls in cycles;
    // the gas is the payer's gas balance's, reserved as each is sent. The
    // EVM leg is the deploy and, with a registry set, the record of it:
    // two transactions, two actions.
    let evm_prices = evm_cfg
        .as_ref()
        .map(|_| EvmPrices::of(&pricing, crate::evm::get_registry().is_some()));
    let record_price = pricing.evm_action;
    let cost = price(&pricing, wasm_cfg.is_some(), evm_prices, app_record);
    let payer = match crate::tenancy::charge_action(repo, cost, "deploy") {
        Ok(payer) => payer,
        Err(e) => {
            st.message = e;
            put_status(repo, &st);
            return st;
        }
    };
    // Counted as started in the message that checked its order, before
    // the first await: deploy_now runs beside the queue, and a deploy
    // counted only once it installed would let an older commit through
    // while this one installs.
    crate::tenancy::deploy_started(repo, &st.commit);

    put_status(
        repo,
        &DeployStatus {
            message: DEPLOYING.into(),
            ..st.clone()
        },
    );

    // Everything up to here is this side's own bookkeeping. What follows
    // reads and builds what the repo holds, which is its owner's to shape,
    // and a build that traps must not take the above back with it: from
    // the queue that is the job's removal, and the job would run again
    // and trap again, in front of every other repo's (`drain_one`). So the
    // message ends here, with the job consumed, the deploy charged and
    // the status "deploying", and a trap from here on is a failed deploy.
    let mut unfinished = Unfinished { repo, commit: st.commit.clone(), done: false };
    if let Err(e) = commit_point().await {
        crate::tenancy::refund_action(payer, cost);
        st.message = format!("the deploy could not start ({e}); nothing was charged, deploy_now retries");
        put_status(repo, &st);
        unfinished.done = true;
        return st;
    }

    match (&wasm_cfg, wasm_artifact) {
        (Some(cfg), Some(artifact)) => {
            match attempt(repo, cfg, &commit_oid, artifact, &mut st).await {
                Ok(message) => {
                    st.ok = true;
                    st.message = message;
                }
                Err(e) => st.message = e,
            }
            put_status(repo, &st);
            record(repo, cfg, &st);
        }
        // EVM-only repo: the wasm leg vacuously succeeds.
        _ => st.ok = true,
    }
    // Whether the wasm leg installed, before the EVM leg folds its outcome
    // into `st.ok`: the announce is about what the canister runs, which the
    // EVM leg does not change.
    let wasm_installed = wasm_cfg.is_some() && st.ok;

    // The backend record, right after the install it describes: the commit
    // and the hash of the module now running. Like the announce below it
    // never affects `ok` -- the install happened -- and its outcome lands in
    // the message. A failed install publishes nothing: the canister still
    // runs what the last record says.
    if app_record {
        if wasm_installed {
            // As for the announce below: deploy_now runs outside the queue,
            // so a newer deploy can write its status during the publish
            // await; annotate only while the status is still this one.
            let before = st.clone();
            let note = match crate::provenance::app_record(repo, &commit_oid, &st.wasm_sha256) {
                Ok(rec) => match crate::provenance::publish(&rec, payer).await {
                    // Broadcast, not mined: the record exists once the
                    // chain includes the transaction (evm_receipt shows
                    // that), and only then does the backend check's read
                    // of the registry see it.
                    Ok(reg) => format!("; app record tx {}", reg.tx_hash),
                    Err(e) => {
                        crate::tenancy::refund_action(payer, e.refundable(record_price));
                        format!("; app record failed: {}", e.message)
                    }
                },
                Err(e) => {
                    crate::tenancy::refund_action(payer, record_price);
                    format!("; app record failed: {e}")
                }
            };
            st.message.push_str(&note);
            if is_current(repo, &before) {
                put_status(repo, &st);
            }
        } else {
            crate::tenancy::refund_action(payer, record_price);
        }
    }

    if let (Some(cfg), Some(artifact), Some(prices)) = (evm_cfg, evm_artifact, evm_prices) {
        let (evm_st, unused) = run_evm(repo, &cfg, &commit_oid, artifact, force, prices, payer).await;
        crate::tenancy::refund_action(payer, unused);
        let leg = if evm_st.ok {
            format!("evm: {} ({})", evm_st.contract_address, evm_st.tx_hash)
        } else {
            format!("evm: {}", evm_st.message)
        };
        st.ok = st.ok && evm_st.ok;
        st.message = if st.message.is_empty() {
            leg
        } else {
            format!("{}; {leg}", st.message)
        };
        // The wasm arm persisted before this fold, and the push path discards
        // the return value: without this write, get_deploy_status would report
        // ok even when the EVM leg failed.
        put_status(repo, &st);
    }

    // Optional ic-name-service hook (names.rs): announce the wasm install
    // whenever it succeeded, whatever the EVM leg did -- the record names
    // the canister and the module it runs, which is true once install_code
    // returns, and a deploy whose EVM leg failed would otherwise leave the
    // name on an older commit than the canister runs, with no later deploy
    // to announce it. It runs last, so the EVM leg never waits on the name
    // service. Never affects `ok`; the note, like any EVM failure, lands in
    // the deploy status message, so what failed is recorded there and only
    // what succeeded reaches the name service.
    //
    // deploy_now runs outside the queue, so a newer deploy of this repo can
    // run while this one awaits. So:
    // - before sending: if a newer deploy has since installed, the target no
    //   longer runs this commit and that deploy owns the announce; skip, or
    //   the name service could end up on an older commit than the target
    //   runs. A newer deploy that was refused or failed its install leaves
    //   the target on this commit, so it does not count. announce() has no
    //   await before its call, so this check and the send are one message
    //   execution, and a deploy installing after it announces later, which
    //   the IC delivers after ours (calls between two canisters stay in
    //   order).
    // - the deploy log's record of each install is definite: install_code
    //   is an unbounded-wait call, which on the IC always gets a reply or a
    //   definite reject, never an unknown outcome (only bounded-wait calls
    //   can time out with SYS_UNKNOWN). So an install logged as failed did
    //   not happen, and cannot leave the target running code that no
    //   announce names. Switching install_code to a bounded-wait call would
    //   break that and must then log an unknown outcome as one.
    // - after the reply: annotate only while the status is still this one.
    if let (Some(cfg), true, Some(names_cfg)) = (&wasm_cfg, wasm_installed, crate::names::get_config()) {
        if !is_latest_install(repo, &cfg.target, &st) {
            unfinished.done = true;
            return st;
        }
        let before = st.clone();
        let note =
            crate::names::announce(&names_cfg, repo, &cfg.target, &st.commit, &st.wasm_sha256)
                .await;
        st.message.push_str(&note);
        if is_current(repo, &before) {
            put_status(repo, &st);
        }
    }
    unfinished.done = true;
    st
}

/// The repo's latest successful install recorded in its deploy log.
fn latest_install(repo: &str) -> Option<DeployRecord> {
    get_history(repo).into_iter().rev().find(|r| r.ok)
}

/// Whether `st`'s install into `target` is still the repo's latest
/// successful one, i.e. no other deploy of the repo has installed since.
/// The target counts too: after a config change, the same commit installed
/// into a new target takes the announce over from the old one.
fn is_latest_install(repo: &str, target: &str, st: &DeployStatus) -> bool {
    latest_install(repo).is_some_and(|r| {
        r.target == target && r.commit == st.commit && r.wasm_sha256 == st.wasm_sha256
    })
}

/// Whether the repo's stored deploy status is still `st`, i.e. no other
/// deploy of the repo has written its status since `st` was stored.
fn is_current(repo: &str, st: &DeployStatus) -> bool {
    get_status(repo).is_some_and(|s| s.commit == st.commit && s.message == st.message)
}

/// deploy_now's job: the git side's release commit -- the deploy-branch
/// tip, or with votes required the approved commit the site serves -- and
/// its job (phase 3, step 10: `release_job`). Nothing here believes it:
/// `run` checks its configs against this side's, its commit against this
/// side's ballots, and each artifact's proof against the commit.
///
/// The job is built by the git side and carried across before `run`
/// charges the deploy, so its owner is asked for both here: a balance
/// that covers the deploy before anything is asked for, and the bytes
/// carried once they are here (`tenancy::charge_carried`), which no
/// refund of a deploy that then fails gives back. Until 2026-12 neither
/// was asked: an owner with no balance, or with an EVM artifact that
/// fails before its broadcast and is refunded whole, had 32 MiB staged
/// and carried on every call.
pub async fn release_job(repo: &str) -> Result<(Oid, Job), String> {
    let payer = crate::tenancy::covers_action(repo, price_now(repo), "deploy")?;
    let r = crate::to_git::release_job(repo)
        .await
        .map_err(|f| format!("the git side did not answer ({f}); nothing was charged, ask again"))??;
    crate::tenancy::charge_carried(payer, carried(&r.job), "deploy job")?;
    Ok((parse_oid(&r.commit)?, r.job))
}

/// The bytes of a job's artifacts and their proofs: what crossed.
fn carried(job: &Job) -> u64 {
    let of = |a: &Result<Artifact, String>| a.as_ref().map_or(0, |a| a.blob.len() + a.proof.iter().map(Vec::len).sum::<usize>());
    (job.wasm.as_ref().map_or(0, |(_, a)| of(a)) + job.evm.as_ref().map_or(0, |(_, a)| of(a))) as u64
}

/// What `run` charges for a deploy of `repo` as it is configured now.
fn price_now(repo: &str) -> u64 {
    let cfg = crate::configs::get(repo);
    let pricing = crate::tenancy::pricing();
    let registry = crate::evm::get_registry().is_some();
    let app_record = cfg.wasm.as_ref().is_some_and(|c| crate::tenancy::governed_target(repo, &c.target)) && registry;
    price(&pricing, cfg.wasm.is_some(), cfg.evm.as_ref().map(|_| EvmPrices::of(&pricing, registry)), app_record)
}

/// A deploy's price: the wasm leg's install, the EVM leg's actions, and
/// the record of a governed repo's install.
fn price(pricing: &crate::tenancy::Pricing, wasm: bool, evm: Option<EvmPrices>, app_record: bool) -> u64 {
    (if wasm { pricing.ic_deploy } else { 0 })
        .saturating_add(evm.map_or(0, |p| p.total()))
        .saturating_add(if app_record { pricing.evm_action } else { 0 })
}

/// Run `job` for `commit` now, without the queue. Always deploys, even if
/// the commit is already in the provenance log -- the explicit-redeploy
/// escape hatch (deploy_now), and the retry for a failed deploy of an
/// approved commit below an unapproved tip.
pub async fn run_now(repo: &str, commit: Oid, job: Job) -> DeployStatus {
    run(repo, commit, job, true).await
}

/// Is the app already running `commit`? The wasm leg is when the latest
/// successful install recorded for the repo is that commit, into the
/// target configured now -- a failed attempt does not count, so a retry is
/// not mistaken for a no-op, and neither does an install into a target the
/// config has since left; the EVM leg is when that commit's contract was
/// deployed. A leg that is not configured has nothing to run.
pub fn is_live(repo: &str, commit_hex: &str, wasm_target: Option<&str>, evm_configured: bool) -> bool {
    let wasm = wasm_target.is_none_or(|target| latest_install(repo).is_some_and(|r| r.commit == commit_hex && r.target == target));
    let evm = !evm_configured || evm::latest_deploy(repo, commit_hex).is_some();
    wasm && evm
}

/// The commits the repo last installed and last deployed on its chain,
/// as its deploy history and its chain's deploy status say. Only a leg
/// that ran writes either, so a job refused before it runs changes
/// neither, unlike the deploy status (`running`), which every refusal
/// overwrites. A vote-gated repo from before the order of its approvals
/// starts from these (tenancy::deploy_in_order).
pub fn last_deployed(repo: &str) -> Vec<String> {
    let installed = latest_install(repo).map(|r| r.commit);
    let on_chain = get_evm_status(repo).filter(|s| s.ok).map(|s| s.commit);
    installed.into_iter().chain(on_chain).collect()
}

fn in_queue(jobs: &[DeployJob], repo: &str, commit_hex: &str) -> bool {
    jobs.iter().any(|j| j.repo == repo && j.commit == commit_hex)
}

fn deploying(repo: &str, commit_hex: &str) -> bool {
    get_status(repo).is_some_and(|s| s.commit == commit_hex && s.message == DEPLOYING)
}

/// Is a deploy of `commit` waiting in the queue or running now? Queueing it
/// again would install it twice and charge twice.
pub fn in_flight(repo: &str, commit_hex: &str) -> bool {
    in_queue(&queue_load(), repo, commit_hex) || deploying(repo, commit_hex)
}

/// What the app runs, as far as this side's deploys say: the commit every
/// configured leg last deployed successfully, the wasm leg's into the
/// target configured now; `None` when a leg failed, never ran, or the
/// legs disagree, or nothing is configured. A ballot's retry ask carries
/// it (mirrors.rs), so the git side, which alone knows the served commit,
/// can tell whether there is anything to retry before it builds a job.
/// The intake (`accept`) still checks the job it is handed.
pub fn running(repo: &str) -> Option<String> {
    let cfg = crate::configs::get(repo);
    let wasm = cfg.wasm.map(|c| {
        let st = get_status(repo).filter(|s| s.ok)?;
        latest_install(repo).filter(|r| r.commit == st.commit && r.target == c.target).map(|r| r.commit)
    });
    let evm = cfg.evm.map(|_| get_evm_status(repo).filter(|s| s.ok).map(|s| s.commit));
    let mut commit: Option<String> = None;
    for leg in [wasm, evm].into_iter().flatten() {
        let c = leg?;
        if commit.as_ref().is_some_and(|x| *x != c) {
            return None;
        }
        commit = Some(c);
    }
    commit
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::{get_config, resolve};
    use crate::store::ObjectType;
    use crate::{gitproof, store};

    /// The config setter (configs.rs), which also writes the git side's
    /// mirror that `resolve` reads.
    fn set_config(repo: &str, target: String, source_path: String) -> Result<(), String> {
        futures::executor::block_on(crate::configs::set_wasm(repo, target, source_path))
    }

    /// A commit whose root tree holds `files` (plain names only).
    fn commit_of(files: &[(&str, &[u8])]) -> Oid {
        let mut root = Vec::new();
        let mut files = files.to_vec();
        files.sort_by_key(|(name, _)| *name);
        for (name, bytes) in files {
            root.extend_from_slice(format!("100644 {name}\0").as_bytes());
            root.extend_from_slice(store::put_object(ObjectType::Blob, bytes).as_slice());
        }
        let tree = store::put_object(ObjectType::Tree, &root);
        let commit = format!("tree {}\n\ncommit\n", store::oid_hex(&tree));
        store::put_object(ObjectType::Commit, commit.as_bytes())
    }

    /// deploy_now asks the git side for the release commit's job: the tip
    /// and the job built for it; an unanswered ask fails with nothing run,
    /// and a job whose artifact is not what the commit holds is refused by
    /// the run, as a queued one is.
    /// The EVM leg is charged for each transaction it sends: the deploy,
    /// and the registry record after it when a registry is set. A leg
    /// that fails before any outcall gives both back, the record's too,
    /// since nothing is published for a deploy that did not happen.
    #[test]
    fn the_evm_leg_is_charged_for_the_deploy_and_for_its_record() {
        let pricing = crate::tenancy::pricing();
        let with = EvmPrices::of(&pricing, true);
        assert_eq!(with.deploy, pricing.evm_action, "the gas is the gas balance's, not cycles");
        assert_eq!(with.record, Some(pricing.evm_action));
        assert_eq!(with.total(), with.deploy + with.record.unwrap());
        let without = EvmPrices::of(&pricing, false);
        assert_eq!((without.record, without.total()), (None, without.deploy));

        // No EVM config on this canister: the deploy is refused before
        // anything is signed or sent.
        let cfg = EvmDeployConfig { source_path: "c.hex".into(), gas_limit: 500_000 };
        let commit = ic_git_types::oid::parse_oid("0123456789abcdef0123456789abcdef01234567").unwrap();
        for prices in [with, without] {
            let (st, unused) = futures::executor::block_on(run_evm("evm-prices", &cfg, &commit, Err("no artifact".into()), false, prices, None));
            assert!(!st.ok, "{}", st.message);
            assert_eq!(unused, prices.total());
        }
    }

    #[test]
    fn deploy_now_asks_the_git_side_for_the_release_job() {
        use crate::to_git::flaky::{Flaky, Inject};
        crate::tenancy::test_repo("released");
        set_config("released", "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        let tip = store::commit_file_for_tests("released", "app.wasm", b"\0asm\x01\0\0\0", None);
        let git = std::rc::Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        git.inject("release_job", Inject::Lost);
        let e = futures::executor::block_on(release_job("released")).err().unwrap();
        assert!(e.contains("ask again"), "{e}");
        let (commit, mut job) = futures::executor::block_on(release_job("released")).unwrap();
        assert_eq!(commit, tip);
        crate::to_git::set_test_side(None);
        // A forged blob: the run refuses it, as it refuses a queued one.
        let Some((_, Ok(a))) = job.wasm.as_mut() else { panic!("the release job carries the wasm leg") };
        a.blob = b"\0asm\x01\0\0\0forged".to_vec();
        let st = futures::executor::block_on(run_now("released", commit, job));
        assert!(!st.ok);
        assert!(st.message.contains("refused"), "{}", st.message);
    }

    /// deploy_now's job is asked of the git side only for an owner whose
    /// balance covers the deploy, and the bytes it carries are charged
    /// once they are here and not given back: until 2026-12 an owner with
    /// no balance had a job of up to 32 MiB built and carried on every
    /// call, for nothing.
    #[test]
    fn deploy_now_s_job_is_paid_for() {
        use crate::to_git::flaky::Flaky;
        use futures::executor::block_on;
        let repo = "paidjob";
        crate::tenancy::test_repo(repo);
        let owner = Principal::from_slice(&[73; 8]);
        block_on(crate::tenancy::transfer_repo(repo, &owner, true, owner)).unwrap();
        set_config(repo, "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        let module = [b"\0asm\x01\0\0\0".as_slice(), &[0u8; 1000]].concat();
        store::commit_file_for_tests(repo, "app.wasm", &module, None);
        let git = std::rc::Rc::new(Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let pr = crate::tenancy::pricing();
        assert_eq!(price_now(repo), pr.ic_deploy);

        // A balance short of the deploy: nothing is asked for.
        crate::tenancy::credit(&owner, pr.ic_deploy - 1);
        let e = block_on(release_job(repo)).err().unwrap();
        assert!(e.contains("insufficient balance for deploy") && e.contains("nothing was asked of the git side"), "{e}");
        assert!(!git.calls.borrow().contains(&"release_job"), "asked for nothing");
        assert_eq!(crate::tenancy::balance(&owner), pr.ic_deploy - 1);

        // One that covers it: the bytes carried are charged once they
        // are here, and the deploy is charged after, as before.
        crate::tenancy::credit(&owner, 1);
        let before = crate::tenancy::balance(&owner);
        let (_, job) = block_on(release_job(repo)).unwrap();
        let weighs = carried(&job);
        assert!(weighs > module.len() as u64, "the module and its proof");
        assert_eq!(before - crate::tenancy::balance(&owner), pr.push_per_byte * weighs);
        crate::to_git::set_test_side(None);

        // A balance short of what was carried: what it has is taken, and
        // the action is refused.
        let have = crate::tenancy::balance(&owner);
        let e = crate::tenancy::charge_carried(Some(owner), have / pr.push_per_byte + 1, "deploy job").unwrap_err();
        assert!(e.contains("carried from the git side") && e.contains("were taken"), "{e}");
        assert_eq!(crate::tenancy::balance(&owner), 0);

        // An operator's repo pays for neither.
        crate::tenancy::test_repo("freejob");
        assert_eq!(crate::tenancy::covers_action("freejob", u64::MAX, "deploy"), Ok(None));
        assert_eq!(crate::tenancy::charge_carried(None, u64::MAX, "deploy job"), Ok(()));

        // The payer is the owner when the job was asked for: a repo that
        // changed hands while the git side answered leaves its new owner's
        // balance alone.
        let next = Principal::from_slice(&[74; 8]);
        crate::tenancy::credit(&owner, pr.ic_deploy);
        crate::tenancy::credit(&next, pr.ic_deploy);
        let payer = crate::tenancy::covers_action(repo, pr.ic_deploy, "deploy").unwrap();
        assert_eq!(payer, Some(owner));
        block_on(crate::tenancy::transfer_repo(repo, &owner, false, next)).unwrap();
        crate::tenancy::charge_carried(payer, 1000, "deploy job").unwrap();
        assert_eq!(crate::tenancy::balance(&next), pr.ic_deploy, "the new owner paid nothing");
        assert_eq!(crate::tenancy::balance(&owner), pr.ic_deploy - pr.push_per_byte * 1000);
    }

    /// A configured repo requiring one vote, its owner, and two commits
    /// of a module, `old` approved before `new`. The ballots reach the git
    /// side, which submits each approved commit's job back to this side:
    /// the caller sets the test side back to `None` when done.
    fn gated_with_two_approvals(repo: &str, seed: u8) -> (Principal, Oid, Oid) {
        use futures::executor::block_on;
        ic_git_git::to_authority::set_test_side(Some(std::rc::Rc::new(crate::for_git::Authority)));
        let owner = Principal::from_slice(&[seed; 8]);
        crate::tenancy::credit(&owner, 10_000_000_000);
        crate::tenancy::test_repo(repo);
        block_on(crate::tenancy::transfer_repo(repo, &owner, true, owner)).unwrap();
        set_config(repo, "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        block_on(crate::tenancy::set_required_votes(repo, &owner, false, 1)).unwrap();
        let old = store::commit_file_for_tests(repo, "app.wasm", b"\0asm\x01\0\0\0", None);
        let new = store::commit_file_for_tests(repo, "app.wasm", b"\0asm\x01\0\0\0\0", Some(old));
        for (s, c) in [(1, old), (2, new)] {
            crate::clock::set_test_now(1_800_000_000_000_000_000 + s);
            block_on(crate::tenancy::vote(repo, &owner, &oid_hex(&c), true)).unwrap();
        }
        (owner, old, new)
    }

    /// This side as the git side reaches it, counting what crosses: each
    /// job handed over, and the bytes it encodes to.
    #[derive(Default)]
    struct Counted {
        jobs: std::cell::Cell<u32>,
        bytes: std::cell::Cell<usize>,
    }

    impl ic_git_types::authority_side::AuthoritySide for Counted {
        fn charge_push<'a>(&'a self, repo: &'a str, charge: ic_git_types::authority_side::PushCharge) -> ic_git_types::side::Fut<'a, ic_git_types::side::Reply<Result<(), String>>> {
            crate::for_git::Authority.charge_push(repo, charge)
        }

        fn submit_job<'a>(&'a self, seq: u64, repo: &'a str, commit_hex: &'a str, job: Job) -> ic_git_types::side::Fut<'a, ic_git_types::side::Reply<Result<(), String>>> {
            self.jobs.set(self.jobs.get() + 1);
            self.bytes.set(self.bytes.get() + candid::encode_one(&job).unwrap().len());
            crate::for_git::Authority.submit_job(seq, repo, commit_hex, job)
        }

        fn notify<'a>(&'a self, seq: u64, event: ic_git_types::authority_side::Event) -> ic_git_types::side::Fut<'a, ic_git_types::side::Reply<()>> {
            crate::for_git::Authority.notify(seq, event)
        }

        fn publish_git_record<'a>(&'a self, commit_hex: &'a str, module_sha256_hex: &'a str) -> ic_git_types::side::Fut<'a, ic_git_types::side::Reply<Result<ic_git_types::authority_side::Published, String>>> {
            crate::for_git::Authority.publish_git_record(commit_hex, module_sha256_hex)
        }
    }

    /// A repo of `owner`'s, who pays for it, requiring one vote, with a
    /// wasm deploy configured and a commit holding a module of `len`
    /// bytes that no push paid for; both sides counted. The caller sets
    /// the test sides back to `None` when done.
    fn gated_and_counted(repo: &str, seed: u8, len: usize) -> (Principal, Oid, std::rc::Rc<Counted>, std::rc::Rc<crate::to_git::flaky::Flaky>) {
        use futures::executor::block_on;
        crate::clock::set_test_now(20_000 * DAY_NS + 5);
        let counted = std::rc::Rc::new(Counted::default());
        ic_git_git::to_authority::set_test_side(Some(counted.clone()));
        let git = std::rc::Rc::new(crate::to_git::flaky::Flaky::new());
        crate::to_git::set_test_side(Some(git.clone()));
        let owner = Principal::from_slice(&[seed; 8]);
        crate::tenancy::test_repo(repo);
        block_on(crate::tenancy::transfer_repo(repo, &owner, true, owner)).unwrap();
        set_config(repo, "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        block_on(crate::tenancy::set_required_votes(repo, &owner, false, 1)).unwrap();
        let mut module = b"\0asm\x01\0\0\0".to_vec();
        module.resize(len, 0);
        let commit = store::commit_file_for_tests(repo, "app.wasm", &module, None);
        (owner, commit, counted, git)
    }

    fn sides_off() {
        ic_git_git::to_authority::set_test_side(None);
        crate::to_git::set_test_side(None);
    }

    /// A ballot costs its caster nothing, so it has no job built that
    /// nobody pays for (2026-12, a medium): on a repo whose payer does
    /// not cover a deploy, ballot after ballot builds no job and carries
    /// no byte, the write asks for no retry, and the status says why the
    /// approval deployed nothing. Until then each one had the commit's
    /// job read, proved and carried across, to be refused at its charge.
    /// A balance that covers the deploy and not the carrying of the job
    /// gets none either; one that covers both gets the job, once, and
    /// pays for what was carried as it arrives.
    #[test]
    fn a_ballot_has_no_job_built_that_nobody_pays_for() {
        use futures::executor::block_on;
        let repo = "drain";
        let (owner, c, counted, git) = gated_and_counted(repo, 110, 100_000);
        let hex = oid_hex(&c);
        let pr = crate::tenancy::pricing();
        let ballot = || block_on(crate::tenancy::vote(repo, &owner, &hex, true)).unwrap();
        let said = || git.deploys.borrow().last().cloned().flatten().unwrap();

        // Short of a deploy: nothing is asked for, however often.
        crate::tenancy::credit(&owner, pr.ic_deploy - 1);
        for _ in 0..5 {
            ballot();
            assert_eq!(git.retries.borrow().last(), Some(&None), "no retry is asked for");
            assert_eq!(said().carries, 0);
        }
        assert_eq!((counted.jobs.get(), counted.bytes.get()), (0, 0));
        assert_eq!(queue_len(), 0);
        assert_eq!(crate::tenancy::balance(&owner), pr.ic_deploy - 1, "and nothing is charged");
        assert_eq!(ic_git_git::site::served_commit(repo).unwrap(), c, "the site follows the approval all the same");
        let st = get_status(repo).unwrap();
        assert_eq!(st.commit, hex);
        assert!(st.message.contains("no deploy job was asked for") && st.message.contains("insufficient balance for deploy"), "{}", st.message);

        // The deploy covered, and 1000 bytes of a job of 100,000: the
        // write says so, and the git side builds none.
        crate::tenancy::credit(&owner, 1 + 1000 * pr.push_per_byte);
        ballot();
        assert_eq!(said().carries, 1000);
        assert!(git.retries.borrow().last().unwrap().is_some(), "a job would be taken: the retry is asked for");
        // No artifact is read or carried: a few bytes say why, nothing is
        // queued or charged, and the status says what to do.
        assert!(counted.jobs.get() == 1 && counted.bytes.get() < 1_000, "{}", counted.bytes.get());
        assert_eq!(queue_len(), 0);
        assert_eq!(crate::tenancy::balance(&owner), pr.ic_deploy + 1000 * pr.push_per_byte);
        let st = get_status(repo).unwrap();
        assert!(st.message.contains("the deploy job comes to") && st.message.contains("covers 1000") && st.message.contains("deploy_now"), "{}", st.message);

        // Both covered: the job is built, carried once and queued, and
        // its bytes are paid for. A ballot while it waits builds none.
        crate::tenancy::credit(&owner, 200_000 * pr.push_per_byte);
        let before = crate::tenancy::balance(&owner);
        ballot();
        assert_eq!(counted.jobs.get(), 2);
        assert_eq!(queue_len(), 1);
        let paid = before - crate::tenancy::balance(&owner);
        assert!(paid >= 100_000 * pr.push_per_byte && paid <= counted.bytes.get() as u64 * pr.push_per_byte, "{paid}");
        ballot();
        assert_eq!(said().moot, vec![hex.clone()]);
        assert_eq!(counted.jobs.get(), 2, "a deploy of it is queued");
        assert_eq!(crate::tenancy::balance(&owner), before - paid);
        sides_off();
    }

    /// The day's jobs used up, a ballot has none built: the write says
    /// none is taken, as `accept` would refuse it; the next day it is
    /// built. Until 2026-12 the cap was asked only once the job was
    /// here.
    #[test]
    fn a_ballot_has_no_job_built_past_the_days() {
        use futures::executor::block_on;
        let repo = "drain-day";
        let (owner, c, counted, git) = gated_and_counted(repo, 111, 1_000);
        let hex = oid_hex(&c);
        crate::tenancy::credit(&owner, 100_000_000_000);
        crate::kv::set_json(&format!("{SUBMITTED_PREFIX}{repo}"), &(20_000u64, SUBMITTED_JOBS_PER_DAY));
        assert!(takes(repo).unwrap_err().contains("a day"));
        for _ in 0..3 {
            block_on(crate::tenancy::vote(repo, &owner, &hex, true)).unwrap();
        }
        assert_eq!((counted.jobs.get(), counted.bytes.get()), (0, 0));
        assert_eq!(git.deploys.borrow().last().cloned().flatten().unwrap().carries, 0);
        assert!(get_status(repo).unwrap().message.contains("a day"));
        // And a job that arrives all the same is refused, as before.
        assert!(!accept(repo, c, resolve(repo, &c)));
        assert_eq!(queue_len(), 0);
        crate::clock::set_test_now(20_001 * DAY_NS);
        block_on(crate::tenancy::vote(repo, &owner, &hex, true)).unwrap();
        assert_eq!(counted.jobs.get(), 1);
        assert_eq!(queue_len(), 1);
        sides_off();
    }

    /// A git side from before it is told what is taken (the authority
    /// upgraded first) builds as before: a ballot's retry it is not
    /// asked for, and a job it builds because the served commit moved
    /// is charged as it arrives, with what the balance has when that is
    /// short, and refused.
    #[test]
    fn a_job_from_a_git_side_not_told_is_charged_as_it_arrives() {
        use futures::executor::block_on;
        let repo = "drain-old";
        let (owner, c, counted, git) = gated_and_counted(repo, 112, 2_000_000);
        git.before_deploys.set(true);
        let hex = oid_hex(&c);
        let pr = crate::tenancy::pricing();
        // The deploy covered, the carrying not: the first approval moves
        // what is served, and the old git side builds its job.
        crate::tenancy::credit(&owner, pr.ic_deploy + 1000 * pr.push_per_byte);
        block_on(crate::tenancy::vote(repo, &owner, &hex, true)).unwrap();
        assert_eq!(counted.jobs.get(), 1);
        assert_eq!(queue_len(), 0, "refused");
        assert_eq!(crate::tenancy::balance(&owner), 0, "what the balance had was taken");
        let st = get_status(repo).unwrap();
        assert!(st.message.contains("the submitted job was refused") && st.message.contains("carried from the git side"), "{}", st.message);
        // From here the payer covers no deploy: no retry is asked for,
        // and the old git side builds nothing on a ballot.
        for _ in 0..5 {
            block_on(crate::tenancy::vote(repo, &owner, &hex, true)).unwrap();
            assert_eq!(git.retries.borrow().last(), Some(&None));
        }
        assert_eq!(counted.jobs.get(), 1);
        sides_off();
    }

    /// The carrying is charged for the day's number of jobs and no more:
    /// a git canister that sends job after job, each for a commit it made
    /// up, charges the repo's payer for those, and each one past them is
    /// refused with the balance as it was.
    #[test]
    fn the_carrying_is_charged_for_the_days_jobs_and_no_more() {
        let repo = "drain-made-up";
        let (owner, c, _counted, _git) = gated_and_counted(repo, 114, 50_000);
        crate::tenancy::credit(&owner, 1_000_000_000_000_000);
        let made_up = |n: u8| -> Oid { let mut o = [0xee; 20]; o[0] = n; Oid::try_from(&o[..]).unwrap() };
        for n in 0..SUBMITTED_JOBS_PER_DAY as u8 {
            let before = crate::tenancy::balance(&owner);
            accept(repo, made_up(n), resolve(repo, &c));
            assert!(crate::tenancy::balance(&owner) < before, "job {n} is charged its carrying");
        }
        let before = crate::tenancy::balance(&owner);
        for n in 100..110 {
            assert!(!accept(repo, made_up(n), resolve(repo, &c)));
        }
        assert_eq!(crate::tenancy::balance(&owner), before, "past the day's, nothing is charged");
        assert!(get_status(repo).unwrap().message.contains("the most a day takes"));
        sides_off();
    }

    /// A push pays for the job it hands over (`Cover::charge_job`), and
    /// the job's arrival draws on that before the balance: the tip of a
    /// vote-gated repo, paid for when it was pushed, is not charged
    /// again when its approval has it built. The next job, which no
    /// push paid for, is charged.
    #[test]
    fn a_job_a_push_paid_for_is_not_charged_again() {
        let repo = "paid-once";
        let (owner, c, _counted, _git) = gated_and_counted(repo, 113, 50_000);
        let pr = crate::tenancy::pricing();
        crate::tenancy::credit(&owner, 100_000_000_000);
        let job = resolve(repo, &c);
        let bytes = candid::encode_one(&job).unwrap().len() as u64;
        let push = ic_git_types::authority_side::PushCharge { bytes: 10, read: 0, payer: Some(owner), refused: false, job: bytes };
        crate::tenancy::charge(repo, push).unwrap();
        assert_eq!(paid(repo), bytes);
        let before = crate::tenancy::balance(&owner);
        assert_eq!(takes(repo), Ok(bytes + (before - pr.ic_deploy) / pr.push_per_byte));
        assert!(accept(repo, c, job));
        assert_eq!(crate::tenancy::balance(&owner), before, "the push paid");
        assert!(paid(repo) < 1_000, "what the job carried is used up: {}", paid(repo));
        // A job for another commit: nothing is left of what was paid.
        let left = paid(repo);
        let next = store::commit_file_for_tests(repo, "app.wasm", &[1u8; 50_000], Some(c));
        let job = resolve(repo, &next);
        let owed = carried(&job) - left;
        assert!(accept(repo, next, job));
        assert_eq!(crate::tenancy::balance(&owner), before - owed * pr.push_per_byte);
        assert_eq!(paid(repo), 0);
        // A refused push pays for no job.
        let refused = ic_git_types::authority_side::PushCharge { bytes: 10, read: 0, payer: Some(owner), refused: true, job: 0 };
        crate::tenancy::charge(repo, refused).unwrap();
        assert_eq!(paid(repo), 0);
        sides_off();
    }

    /// A refusal names a repo this side knows, or is not kept: a status for
    /// a name the git side made up would outlive it, and post_upgrade reads
    /// them all (SECURITY.md, "Known residuals").
    #[test]
    fn a_refusal_for_a_repo_nobody_created_is_not_kept() {
        crate::tenancy::test_repo("known-refused");
        refuse_submitted("known-refused", &"1".repeat(40), "too big");
        assert!(get_status("known-refused").is_some_and(|s| s.message.contains("too big")));
        refuse_submitted("made-up-name", &"1".repeat(40), "too big");
        assert!(get_status("made-up-name").is_none());
        let job = Job { wasm: None, evm: None };
        assert!(!accept("made-up-name", parse_oid(&"2".repeat(40)).unwrap(), job));
        assert!(get_status("made-up-name").is_none() && queue_load().iter().all(|j| j.repo != "made-up-name"));
        assert!(crate::kv::get_json::<(u64, u32)>(&format!("{SUBMITTED_PREFIX}made-up-name")).is_none());
        // Nor is a commit of it approved to install, should a job of one
        // ever get that far.
        assert!(still_approved("made-up-name", &"2".repeat(40), "installed").is_err());
        held("made-up-name", &"2".repeat(40));
        assert!(get_status("made-up-name").is_none());
    }

    /// An approval withdrawn after a deploy started stops its install: the
    /// check just before install_code asks again (SECURITY.md, "Known
    /// residuals").
    #[test]
    fn a_withdrawn_approval_stops_the_install() {
        use futures::executor::block_on;
        let (owner, _, new) = gated_with_two_approvals("withdrawn", 101);
        let hex = oid_hex(&new);
        assert!(still_approved("withdrawn", &hex, "installed").is_ok());
        crate::clock::set_test_now(1_800_000_000_000_000_000 + 3);
        block_on(crate::tenancy::vote("withdrawn", &owner, &hex, false)).unwrap();
        let e = still_approved("withdrawn", &hex, "installed").unwrap_err();
        assert!(e.contains("no longer approved"), "{e}");
        ic_git_git::to_authority::set_test_side(None);
    }

    /// The EVM leg asks again too, before it deploys: a commit whose
    /// approval was withdrawn while the wasm leg ran is not deployed, the
    /// status says why, and the whole of the leg's charge is to give back.
    #[test]
    fn a_withdrawn_approval_stops_the_evm_leg() {
        use futures::executor::block_on;
        let (owner, _, new) = gated_with_two_approvals("withdrawn-evm", 102);
        let hex = oid_hex(&new);
        crate::clock::set_test_now(1_800_000_000_000_000_000 + 3);
        block_on(crate::tenancy::vote("withdrawn-evm", &owner, &hex, false)).unwrap();
        let cfg = EvmDeployConfig { source_path: "app.hex".into(), gas_limit: 1_000_000 };
        let prices = EvmPrices { deploy: 7, record: Some(5) };
        let (st, unused) = block_on(run_evm("withdrawn-evm", &cfg, &new, Err("the artifact is not read".into()), true, prices, Some(owner)));
        assert!(!st.ok);
        assert!(st.message.contains("no longer approved") && st.message.contains("not deployed"), "{}", st.message);
        assert_eq!(unused, 12, "nothing was sent: the deploy's charge and the record's");
        ic_git_git::to_authority::set_test_side(None);
    }

    /// The git side's submissions queue so many jobs a day for a repo, and
    /// no more (audit 2026-12-05): each is a deploy charged to the repo's
    /// owner, and a git canister that submitted jobs for commits nobody
    /// pushed could otherwise run its owner's balance down. One past it
    /// is refused, its status says why, and the next day takes more;
    /// another repo is not held to this one's count.
    #[test]
    fn a_repo_takes_so_many_submitted_jobs_a_day() {
        let day = 86_400_000_000_000u64;
        crate::clock::set_test_now(20_000 * day + 5);
        let repo = "capped";
        crate::tenancy::test_repo(repo);
        crate::tenancy::test_repo("uncapped");
        set_config(repo, "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        set_config("uncapped", "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        let job = || Job { wasm: None, evm: None };
        let commit = |i: u32| parse_oid(&format!("{i:040x}")).unwrap();
        for i in 0..SUBMITTED_JOBS_PER_DAY {
            assert!(accept(repo, commit(i), job()), "job {i}");
        }
        // One already queued is dropped, and not counted.
        assert!(!accept(repo, commit(0), job()));
        let over = SUBMITTED_JOBS_PER_DAY;
        assert!(!accept(repo, commit(over), job()), "one past the day's");
        let st = get_status(repo).unwrap();
        assert_eq!(st.commit, oid_hex(&commit(over)));
        assert!(!st.ok && st.message.contains("a day"), "{}", st.message);
        assert!(accept("uncapped", commit(over), job()), "another repo");
        crate::clock::set_test_now(20_001 * day);
        assert!(accept(repo, commit(over), job()), "the next day");
    }

    /// A push to a vote-gated repo's deploy branch is held, and its status
    /// says so: the git side builds no job for a tip nobody approved, and
    /// tells of the push, so the status is written from that (until
    /// 2026-12 it came from refusing the job the git side built and
    /// carried across for nothing).
    #[test]
    fn a_push_to_a_gated_repo_is_held_in_its_status() {
        use futures::executor::block_on;
        use ic_git_types::authority_side::{AuthoritySide, Event};
        let (_, _, new) = gated_with_two_approvals("held-push", 71);
        let tip = store::commit_file_for_tests("held-push", "app.wasm", b"\0asm\x01\0\0\0\0\0", Some(new));
        let pushed = Event::Pushed {
            repo: "held-push".into(),
            branch: "refs/heads/main".into(),
            tip_before: Some(oid_hex(&new)),
            tip: oid_hex(&tip),
        };
        block_on(crate::for_git::Authority.notify(1_000, pushed)).unwrap();
        let st = get_status("held-push").unwrap();
        assert_eq!((st.commit.as_str(), st.ok), (oid_hex(&tip).as_str(), false));
        assert!(st.message.contains("awaiting voter approval"), "{}", st.message);
        ic_git_git::to_authority::set_test_side(None);
    }

    /// The queue holds a vote-gated repo to the order of its approvals
    /// (tenancy::deploy_in_order): a job for a commit approved before one
    /// that has deployed since is refused, and nothing is charged.
    #[test]
    fn a_gated_repo_is_not_rolled_back_to_an_older_approval() {
        use futures::executor::block_on;
        let (owner, old, new) = gated_with_two_approvals("rollback", 81);
        crate::tenancy::deploy_started("rollback", &oid_hex(&new));
        let before = crate::tenancy::balance(&owner);
        let st = block_on(run_now("rollback", old, resolve("rollback", &old)));
        assert!(!st.ok);
        assert!(st.message.contains("was approved before"), "{}", st.message);
        assert_eq!(get_status("rollback").unwrap().message, st.message);
        assert_eq!(crate::tenancy::balance(&owner), before, "nothing is charged");
        ic_git_git::to_authority::set_test_side(None);
    }

    /// A vote-gated repo with no record of its approved set (one from
    /// before the order) starts from what its deploy history says it
    /// installed. A refused job overwrites the deploy status and never the
    /// history, so no refused job, an unapproved commit's or the older
    /// approval's own, clears the way for the older approval.
    #[test]
    fn a_repo_from_before_the_order_starts_from_its_install_history() {
        use futures::executor::block_on;
        let (_, old, new) = gated_with_two_approvals("legacy-order", 91);
        let cfg = crate::configs::get("legacy-order").wasm.unwrap();
        let installed = DeployStatus {
            commit: oid_hex(&new),
            ok: true,
            message: "installed".into(),
            wasm_len: 9,
            wasm_sha256: "00".into(),
        };
        put_status("legacy-order", &installed);
        record("legacy-order", &cfg, &installed);
        crate::tenancy::forget_entered("legacy-order");
        let unapproved = store::commit_file_for_tests("legacy-order", "app.wasm", b"\0asm\x01\0\0\0\0\0", Some(new));
        let st = block_on(run_now("legacy-order", unapproved, resolve("legacy-order", &unapproved)));
        assert!(st.message.contains("awaiting voter approval"), "{}", st.message);
        assert_eq!(running("legacy-order"), None, "the refusal took the deploy status");
        for _ in 0..2 {
            let st = block_on(run_now("legacy-order", old, resolve("legacy-order", &old)));
            assert!(st.message.contains(&format!("was approved before {}", oid_hex(&new))), "{}", st.message);
        }
        ic_git_git::to_authority::set_test_side(None);
    }

    /// A queued job keeps the config and bytes it was queued with, and a
    /// module of megabytes survives the trip through its stable map. Editing
    /// the config afterwards changes nothing it would deploy: the queue
    /// refuses it instead (configs::check_job), and deploy_now runs the
    /// current config.
    #[test]
    fn a_job_is_fixed_when_queued() {
        crate::tenancy::test_repo("fixed");
        let module = vec![7u8; 3 << 20];
        let commit = commit_of(&[("app.wasm", &module), ("other.wasm", b"other")]);
        set_config("fixed", "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        job_save("fixed", &commit, &resolve("fixed", &commit));
        set_config("fixed", "aaaaa-aa".into(), "other.wasm".into()).unwrap();

        let hex = store::oid_hex(&commit);
        let job = job_take("fixed", &hex).expect("the job decodes");
        assert!(job.evm.is_none());
        assert_eq!(job.wasm.as_ref().unwrap().0.source_path, "app.wasm");
        assert!(job_take("fixed", &hex).is_none(), "taking a job removes it");
        let e = crate::configs::check_job("fixed", job).err().unwrap();
        assert!(e.contains("the job installs app.wasm") && e.contains("other.wasm"), "{e}");

        set_config("fixed", "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        job_save("fixed", &commit, &resolve("fixed", &commit));
        let job = crate::configs::check_job("fixed", job_take("fixed", &hex).unwrap()).unwrap();
        let (cfg, artifact) = job.wasm.unwrap();
        assert_eq!(artifact.unwrap().verified(&c20(&commit), &cfg.source_path).unwrap(), module);
    }

    /// The drain deploys only bytes whose proof checks against the job's
    /// commit and path; what could not be resolved is carried as the reason.
    #[test]
    fn a_job_deploys_only_proven_bytes() {
        crate::tenancy::test_repo("proven");
        let commit = commit_of(&[("app.wasm", b"good"), ("c.hex", b"0x6001")]);
        let other = commit_of(&[("app.wasm", b"evil")]);
        let a = || resolve_one(&commit, "app.wasm");

        let mut swapped = a();
        swapped.blob = b"evil".to_vec();
        let refused = swapped.verified(&c20(&commit), "app.wasm").unwrap_err();
        assert!(refused.starts_with("proof of app.wasm refused"), "{refused}");
        assert!(a().verified(&c20(&other), "app.wasm").is_err(), "another commit");
        assert!(a().verified(&c20(&commit), "c.hex").is_err(), "another path");
        assert_eq!(a().verified(&c20(&commit), "/app.wasm").unwrap(), b"good");

        set_config("proven", "aaaaa-aa".into(), "missing.wasm".into()).unwrap();
        let (_, missing) = resolve("proven", &commit).wasm.unwrap();
        assert!(missing.err().unwrap().starts_with("resolve missing.wasm: "));
    }

    /// A payload whose job was drained without it (a rollback to a release
    /// that does not know the map) is freed on the next upgrade.
    #[test]
    fn an_upgrade_frees_payloads_no_job_names() {
        crate::records::deploy_job_put(&job_key("gone", &"ab".repeat(20)), vec![1, 2, 3]);
        resume_pending();
        assert!(crate::records::deploy_job_keys().is_empty());
    }

    fn c20(commit: &Oid) -> [u8; 20] {
        ic_git_types::oid::commit20(commit).unwrap()
    }

    fn resolve_one(commit: &Oid, path: &str) -> Artifact {
        let (blob, proof) = gitproof::prove(commit, path).unwrap();
        Artifact { blob, proof }
    }

    /// Only .wasm passes for a governed repo; an ungoverned one may still
    /// compile .wat and .lang.
    #[test]
    fn governed_sources_are_wasm_only() {
        for path in ["a.wat", "a.lang", "a.wasm"] {
            assert!(SourceKind::for_repo(false, path).is_ok(), "{path}");
        }
        assert_eq!(SourceKind::for_repo(true, "a.wasm"), Ok(SourceKind::Wasm));
        for path in ["a.wat", "a.lang"] {
            let e = SourceKind::for_repo(true, path).unwrap_err();
            assert!(e.contains(".wasm only"), "{e}");
        }
        assert!(SourceKind::for_repo(true, "a.txt").unwrap_err().contains("must end in"));
    }

    fn status(commit: &str, ok: bool, message: &str) -> DeployStatus {
        DeployStatus {
            commit: commit.into(),
            ok,
            message: message.into(),
            wasm_len: 0,
            wasm_sha256: String::new(),
        }
    }

    /// What the app runs is the latest *successful* install: a failed
    /// attempt at a commit must not read as live, or an approval could
    /// never retry it. Rolling back to an older commit is not live until it
    /// is installed again.
    #[test]
    fn live_means_last_successful_install() {
        crate::tenancy::test_repo("live");
        let t = Some("aaaaa-aa");
        // Nothing configured: nothing to run, so any commit is live.
        assert!(is_live("live", "c1", None, false));
        set_config("live", "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        let cfg = get_config("live").unwrap();
        assert!(!is_live("live", "c1", t, false));
        record("live", &cfg, &status("c1", true, "installed"));
        assert!(is_live("live", "c1", t, false));
        record("live", &cfg, &status("c2", false, "install_code failed"));
        assert!(!is_live("live", "c2", t, false));
        assert!(is_live("live", "c1", t, false));
        record("live", &cfg, &status("c2", true, "installed"));
        assert!(is_live("live", "c2", t, false));
        assert!(!is_live("live", "c1", t, false));
        // The target moved: the install into the old one does not count.
        assert!(!is_live("live", "c2", Some("2vxsx-fae"), false));
    }

    /// What the app runs is the commit every configured leg last deployed
    /// successfully, the wasm leg's into the target configured now, and
    /// nothing this side can vouch for otherwise.
    #[test]
    fn running_is_the_last_successful_deploy_at_the_target() {
        crate::tenancy::test_repo("step");
        assert_eq!(running("step"), None, "nothing configured");
        set_config("step", "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        let cfg = get_config("step").unwrap();
        assert_eq!(running("step"), None, "never deployed");
        put_status("step", &status("c1", false, "install_code failed"));
        record("step", &cfg, &status("c1", false, "install_code failed"));
        assert_eq!(running("step"), None);
        put_status("step", &status("c1", true, "installed"));
        record("step", &cfg, &status("c1", true, "installed"));
        assert_eq!(running("step").as_deref(), Some("c1"));
        put_status("step", &status("c2", false, DEPLOYING));
        assert_eq!(running("step"), None, "deploying: the retry is dropped as in flight instead");
        put_status("step", &status("c1", true, "installed"));
        set_config("step", "2vxsx-fae".into(), "app.wasm".into()).unwrap();
        assert_eq!(running("step"), None, "the target moved");
        // Both legs configured: they must agree. (The EVM config is written
        // as its setter would, which needs a chain configured first.)
        set_config("step", "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        crate::kv::set_json(
            "deploy_evm:step",
            &ic_git_types::deploy::EvmDeployConfig {
                source_path: "c.hex".into(),
                gas_limit: 1_000_000,
            },
        );
        assert!(crate::configs::get("step").evm.is_some());
        assert_eq!(running("step"), None, "the EVM leg never ran");
        let evm = |commit: &str, ok: bool| EvmDeployStatus {
            commit: commit.into(),
            ok,
            message: String::new(),
            contract_address: String::new(),
            tx_hash: String::new(),
        };
        crate::kv::set_json(&evm_status_key("step"), &evm("c2", true));
        assert_eq!(running("step"), None, "the legs disagree");
        crate::kv::set_json(&evm_status_key("step"), &evm("c1", true));
        assert_eq!(running("step").as_deref(), Some("c1"));
    }

    /// A deploy an upgrade interrupted is recorded as a failure, so the
    /// commit is not in flight forever and a ballot can retry it; one
    /// whose job still waits in the queue is left deploying.
    #[test]
    fn an_upgrade_records_an_interrupted_deploy_as_failed() {
        put_status("cut", &status("c1", false, DEPLOYING));
        crate::kv::set_json(&evm_status_key("cut"), &EvmDeployStatus {
            commit: "c1".into(),
            ok: false,
            message: DEPLOYING.into(),
            contract_address: String::new(),
            tx_hash: String::new(),
        });
        put_status("still", &status("c2", false, DEPLOYING));
        queue_save(&[DeployJob { repo: "still".into(), commit: "c2".into() }]);
        crate::records::deploy_job_put(&job_key("still", "c2"), vec![1]);
        resume_pending();
        assert!(!in_flight("cut", "c1"));
        assert!(get_status("cut").unwrap().message.contains("interrupted"));
        assert!(get_evm_status("cut").unwrap().message.contains("interrupted"));
        assert!(in_flight("still", "c2"));
        assert_eq!(get_status("still").unwrap().message, DEPLOYING);
        queue_save(&[]);
    }

    /// A deploy dropped unfinished -- its run trapped past the commit
    /// point -- is recorded as failed on each leg still deploying that
    /// commit, so the commit is not in flight for good. A leg that already
    /// has its outcome, another commit's status, and a deploy that
    /// finished are left as they are.
    #[test]
    fn a_deploy_dropped_unfinished_is_recorded_as_failed() {
        let evm = |commit: &str, message: &str| EvmDeployStatus {
            commit: commit.into(),
            ok: false,
            message: message.into(),
            contract_address: String::new(),
            tx_hash: String::new(),
        };
        put_status("trap", &status("c1", false, DEPLOYING));
        crate::kv::set_json(&evm_status_key("trap"), &evm("c1", DEPLOYING));
        drop(Unfinished { repo: "trap", commit: "c1".into(), done: false });
        assert!(!in_flight("trap", "c1"));
        assert_eq!(get_status("trap").unwrap().message, TRAPPED);
        assert_eq!(get_evm_status("trap").unwrap().message, TRAPPED);

        // The wasm leg installed and the EVM leg trapped: only the EVM
        // leg's status changes.
        put_status("trap", &status("c2", true, "installed"));
        crate::kv::set_json(&evm_status_key("trap"), &evm("c2", DEPLOYING));
        drop(Unfinished { repo: "trap", commit: "c2".into(), done: false });
        assert_eq!(get_status("trap").unwrap().message, "installed");
        assert_eq!(get_evm_status("trap").unwrap().message, TRAPPED);

        // A newer commit's deploy is not this one's to fail.
        put_status("trap", &status("c3", false, DEPLOYING));
        drop(Unfinished { repo: "trap", commit: "c2".into(), done: false });
        assert_eq!(get_status("trap").unwrap().message, DEPLOYING);
        // Nor is a finished one failed.
        drop(Unfinished { repo: "trap", commit: "c3".into(), done: true });
        assert_eq!(get_status("trap").unwrap().message, DEPLOYING);
    }

    /// The drain chain's hold is given up when it is dropped, however the
    /// chain ended.
    #[test]
    fn dropping_the_drain_chain_frees_the_queue() {
        drop(Draining(crate::turn::Flag::take(&DRAINING).expect("free")));
        assert!(!crate::turn::Flag::held(&DRAINING));
    }

    /// The announce guard: a newer deploy that failed or was refused leaves
    /// the target on the older install, which is still announced; a newer
    /// successful install takes the announce over.
    #[test]
    fn a_newer_install_takes_the_announce_over() {
        crate::tenancy::test_repo("ann");
        set_config("ann", "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        let cfg = get_config("ann").unwrap();
        let older = status("c1", true, "installed");
        assert!(!is_latest_install("ann", &cfg.target, &older));
        record("ann", &cfg, &older);
        assert!(is_latest_install("ann", &cfg.target, &older));
        put_status("ann", &status("c2", false, "awaiting voter approval; see get_votes"));
        record("ann", &cfg, &status("c2", false, "install_code failed"));
        assert!(is_latest_install("ann", &cfg.target, &older));
        record("ann", &cfg, &status("c2", true, "installed"));
        assert!(!is_latest_install("ann", &cfg.target, &older));
        // The same commit installed into a new target takes it over too.
        record("ann", &cfg, &older);
        assert!(is_latest_install("ann", &cfg.target, &older));
        set_config("ann", "2vxsx-fae".into(), "app.wasm".into()).unwrap();
        let moved = get_config("ann").unwrap();
        record("ann", &moved, &older);
        assert!(!is_latest_install("ann", &cfg.target, &older));
        assert!(is_latest_install("ann", &moved.target, &older));
    }

    /// A deploy already queued or running is not queued again.
    #[test]
    fn in_flight_covers_queued_and_running() {
        assert!(!in_flight("fly", "c1"));
        queue_save(&[DeployJob { repo: "fly".into(), commit: "c1".into() }]);
        assert!(in_flight("fly", "c1"));
        assert!(!in_flight("fly", "c2"));
        queue_save(&[]);
        put_status("fly", &status("c2", false, DEPLOYING));
        assert!(in_flight("fly", "c2"));
        put_status("fly", &status("c2", false, "install_code failed"));
        assert!(!in_flight("fly", "c2"));
    }

    /// A job the git side submitted is queued once: not again while it
    /// waits or runs, and not at all once the app runs the commit. A
    /// failed attempt is not running it, so a ballot's retry (the git side
    /// submits the served commit's job again) is queued.
    #[test]
    fn a_submitted_job_is_queued_unless_live_or_in_flight() {
        crate::tenancy::test_repo("accept");
        set_config("accept", "aaaaa-aa".into(), "app.wasm".into()).unwrap();
        let cfg = get_config("accept").unwrap();
        let commit = commit_of(&[("app.wasm", b"v1")]);
        let hex = store::oid_hex(&commit);
        let job = || resolve("accept", &commit);
        let queued = || queue_load().iter().filter(|j| j.repo == "accept").count();

        assert!(accept("accept", commit, job()));
        assert!(in_flight("accept", &hex));
        assert!(!accept("accept", commit, job()), "waiting already");
        assert_eq!(queued(), 1);
        // Running now: not queued again.
        queue_save(&[]);
        put_status("accept", &status(&hex, false, DEPLOYING));
        assert!(!accept("accept", commit, job()));
        // It failed: the app is not running it, so a retry is queued.
        put_status("accept", &status(&hex, false, "install_code failed"));
        record("accept", &cfg, &status(&hex, false, "install_code failed"));
        assert!(accept("accept", commit, job()));
        assert_eq!(queued(), 1);
        // It installed: nothing to queue.
        queue_save(&[]);
        put_status("accept", &status(&hex, true, "installed"));
        record("accept", &cfg, &status(&hex, true, "installed"));
        assert!(!accept("accept", commit, job()));
        assert_eq!(queued(), 0);
        // Another commit is not live, whatever this one did.
        let next = commit_of(&[("app.wasm", b"v2")]);
        assert!(accept("accept", next, resolve("accept", &next)));
    }
}
