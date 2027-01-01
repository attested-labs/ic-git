//! The governor canister: a target canister's only controller
//! (docs/GOVERNANCE.md, section 5; docs/GOVERNOR.md).
//!
//! The rules are ic-governor's (crates/governor): proposals of an upgrade,
//! a policy or a handover, K-of-N ballots, the ingress filter and what an
//! approver may send in a day. This file is what only a canister can do:
//! the management canister's calls that carry a reached proposal out, and
//! the endpoints.
//!
//! The canister never upgrades, so its state lives on the heap.

use candid::{CandidType, Principal};
use ic_cdk::call::Call;
use ic_dev_kit_rs::ingress;
use ic_governor::{
    policy_of, Change, Decision, Executed, Info, Ingress, InitArgs, LogPage, Proposal, ProposalPage, ProposalView,
    StageStatus, State, VoteOutcome, CHUNK_BYTES,
};
use serde::Deserialize;
use std::cell::RefCell;

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(s.borrow_mut().as_mut().expect("initialized")))
}

// --- the management canister ------------------------------------------------------
// Minimal candid mirrors, as in the git canister's deploy.rs: a record or
// variant with fewer fields is a valid subtype of the management canister's.

#[derive(CandidType)]
struct UploadChunkArgs {
    canister_id: Principal,
    chunk: Vec<u8>,
}

#[derive(CandidType, Deserialize, Clone)]
struct ChunkHash {
    hash: Vec<u8>,
}

#[derive(CandidType)]
struct CanisterIdRecord {
    canister_id: Principal,
}

#[derive(CandidType, Deserialize)]
enum InstallMode {
    #[serde(rename = "upgrade")]
    Upgrade(Option<UpgradeFlags>),
}

#[derive(CandidType, Deserialize)]
struct UpgradeFlags {
    skip_pre_upgrade: Option<bool>,
}

#[derive(CandidType)]
struct InstallChunkedCodeArgs {
    mode: InstallMode,
    target_canister: Principal,
    store_canister: Option<Principal>,
    chunk_hashes_list: Vec<ChunkHash>,
    wasm_module_hash: Vec<u8>,
    arg: Vec<u8>,
}

#[derive(CandidType)]
struct Settings {
    controllers: Option<Vec<Principal>>,
}

#[derive(CandidType)]
struct UpdateSettingsArgs {
    canister_id: Principal,
    settings: Settings,
}

/// The parts of ic-git's registry_publish_canister reply the log keeps.
#[derive(CandidType, Deserialize)]
struct TxOutcome {
    tx_hash: String,
}

#[derive(CandidType, Deserialize)]
enum PublishResult {
    Ok(TxOutcome),
    Err(String),
}

async fn management<A: CandidType, R: CandidType + for<'de> Deserialize<'de>>(
    method: &str,
    arg: A,
) -> Result<R, String> {
    let reply = Call::unbounded_wait(Principal::management_canister(), method)
        .with_arg(arg)
        .await
        .map_err(|e| format!("{method}: {e}"))?;
    reply.candid::<R>().map_err(|e| format!("{method}: {e}"))
}

/// Install `module` into `target` in upgrade mode, through the target's own
/// chunk store (the governor controls it; the governor itself, having no
/// controllers, could not upload chunks to its own).
///
/// The target is stopped for the install and started after it, whatever
/// the install came to (`Change::Upgrade`): a canister stops once none of
/// its calls waits on an answer, so no answer arrives at code that did
/// not send the call, which an install into a running canister allows
/// (the answer runs the new module's code at the old one's table index,
/// over state the new one may have laid out anew). The module is
/// uploaded first, while the target still runs, so it is stopped for the
/// install alone. `running` leaves it running throughout.
async fn install(target: Principal, module: &[u8], sha: &[u8], arg: Vec<u8>, running: bool) -> Result<(), String> {
    let id = || CanisterIdRecord { canister_id: target };
    let _: () = management("clear_chunk_store", id()).await?;
    let mut hashes = Vec::new();
    for chunk in module.chunks(CHUNK_BYTES) {
        let h: ChunkHash = management(
            "upload_chunk",
            UploadChunkArgs { canister_id: target, chunk: chunk.to_vec() },
        )
        .await?;
        hashes.push(h);
    }
    if !running {
        // A target that does not stop (the IC gives up after some minutes,
        // and leaves it stopping) is started again, and nothing is
        // installed.
        if let Err(e) = management::<_, ()>("stop_canister", id()).await {
            let started = start_target(target).await.map_or_else(|e| format!("; and {e}"), |()| "; it runs again".into());
            let _: Result<(), String> = management("clear_chunk_store", id()).await;
            return Err(format!(
                "{e}{started}. Nothing was installed. A target stops once none of its calls waits on an answer: execute again later, or, for one that will not stop, propose the upgrade with running = opt true"
            ));
        }
    }
    let installed: Result<(), String> = management(
        "install_chunked_code",
        InstallChunkedCodeArgs {
            mode: InstallMode::Upgrade(Some(UpgradeFlags { skip_pre_upgrade: Some(false) })),
            target_canister: target,
            store_canister: None,
            chunk_hashes_list: hashes,
            wasm_module_hash: sha.to_vec(),
            arg,
        },
    )
    .await;
    // Started whatever the install came to: the old module runs again
    // after one that failed. A target left stopped fails the proposal,
    // installed or not, so `execute` tries again: an install of the same
    // module over itself, and the start.
    let started = if running { Ok(()) } else { start_target(target).await };
    // Free the target's chunk storage either way; a failure here costs only
    // storage until the next install clears it.
    let _: Result<(), String> = management("clear_chunk_store", id()).await;
    match (installed, started) {
        (installed, Ok(())) => installed,
        (Ok(()), Err(e)) => Err(format!("the module is installed and the target is stopped: {e}. Execute again to start it")),
        (Err(i), Err(e)) => Err(format!("{i}; and the target is stopped: {e}. Execute again to start it")),
    }
}

/// Start `target`, asked a few times: a target left stopped answers
/// nobody. Starting one that runs is no error.
async fn start_target(target: Principal) -> Result<(), String> {
    let mut last = String::new();
    for _ in 0..3 {
        match management::<_, ()>("start_canister", CanisterIdRecord { canister_id: target }).await {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Run a reached proposal. The result says what happened, for the log.
async fn execute_change(target: Principal, after_upgrade: Option<String>, p: &Proposal) -> Result<Executed, String> {
    let note = |note: String| Executed { note, policy: None };
    match &p.change {
        Change::Upgrade { commit, module_sha256, arg, running } => {
            let sha = hex::decode(module_sha256).map_err(|e| e.to_string())?;
            let running = ic_governor::stays_running(running);
            install(target, &p.module, &sha, arg.clone(), running).await?;
            // The new code is told what it is, to publish it (ic-git's
            // registry_publish_canister writes ic-git#canister). Its
            // failure (no registry, an RPC error, no reply in time) does
            // not undo the install; the log says. The wait is bounded so
            // that code that never replies cannot hold the proposal
            // executing.
            let record = match after_upgrade {
                None => "no call after it".to_string(),
                Some(method) => match Call::bounded_wait(target, &method)
                    .with_args(&(commit.clone(), module_sha256.clone()))
                    .await
                {
                    Ok(r) => match r.candid::<PublishResult>() {
                        Ok(PublishResult::Ok(tx)) => format!("record tx {}", tx.tx_hash),
                        Ok(PublishResult::Err(e)) => format!("record not published: {e}"),
                        Err(e) => format!("{method} answered, not with a record: {e}"),
                    },
                    Err(e) => format!("record not published: {e}"),
                },
            };
            let how = if running { "it ran throughout" } else { "stopped for the install" };
            Ok(note(format!("upgraded {target} to {module_sha256} (commit {commit}), {how}; {record}")))
        }
        Change::Policy { approvers, threshold } => {
            let policy = policy_of(approvers, *threshold)?;
            Ok(Executed {
                note: format!("policy is now {threshold} of {}", policy.approvers.len()),
                policy: Some(policy),
            })
        }
        Change::Handover { successor } => {
            let _: () = management(
                "update_settings",
                UpdateSettingsArgs {
                    canister_id: target,
                    settings: Settings { controllers: Some(vec![*successor]) },
                },
            )
            .await?;
            Ok(note(format!("{target} is now controlled by {successor} alone")))
        }
    }
}

async fn run(who: Principal, id: u64) -> Result<String, String> {
    let started = ic_cdk::api::time();
    let (target, after, p) =
        with(|s| s.begin(who, id, started).map(|p| (s.target(), s.after_upgrade().map(str::to_string), p)))?;
    let result = execute_change(target, after, &p).await;
    let reply = result.as_ref().map(|d| d.note.clone()).map_err(Clone::clone);
    with(|s| s.finish(id, started, result, ic_cdk::api::time()));
    reply
}

// --- endpoints ---------------------------------------------------------------------

fn caller() -> Principal {
    ic_cdk::api::msg_caller()
}

/// The start of a change's method (`State::enter`): the filter's answer
/// again, and the call counted against its sender's day.
fn enter(method: &str) -> Result<(), String> {
    let arg = ic_cdk::api::msg_arg_data();
    with(|s| s.enter(method, caller(), &arg, ic_cdk::api::time()))
}

/// A read is a query. Run as an update it is answered to another canister
/// (ic-git reads `proposals` and `log` for its feed), whose message no
/// filter sees, and to no signed message: the filter refuses those, and
/// one a replica let through is refused here.
fn read(method: &str) {
    if ic_cdk::api::in_replicated_execution() && ingress::taken_in(&caller()) {
        ic_cdk::trap(format!("{method} is a query: send it as one"));
    }
}

#[ic_cdk::init]
fn init(args: InitArgs) {
    let state = State::new(ic_cdk::api::canister_self(), args).unwrap_or_else(|e| ic_cdk::trap(e));
    STATE.with(|s| *s.borrow_mut() = Some(state));
}

/// Which signed messages the governor takes in, before it pays for them
/// (ic-governor's `Ingress`). A canister pays for every message it
/// accepts, by its bytes, whether or not the call then does anything, and
/// nobody can add cycles' worth of care to a governor later: it has no
/// controllers. This saves cycles and decides nothing; every method checks
/// its caller as before. A refusal traps, so the caller reads why.
#[ic_cdk::inspect_message]
fn inspect_message() {
    STATE.with(|s| {
        let s = s.borrow();
        let state = s.as_ref().expect("initialized");
        ingress::inspect_message(&Ingress { state, now_ns: ic_cdk::api::time() });
    });
}

/// Open a proposal. Approvers only. Ballots are separate (`vote`); an
/// upgrade's module must be staged (`stage`) before it can be approved.
#[ic_cdk::update]
fn propose(change: Change) -> Result<u64, String> {
    enter("propose")?;
    with(|s| s.open(caller(), change, ic_cdk::api::time()))
}

/// Write a chunk of an upgrade proposal's module at `offset`, which must be
/// the bytes staged so far (`staged_bytes`). Resending a chunk already
/// held is harmless. Approvers only; nothing extends a module whose staged
/// bytes already hash to the proposal's module_sha256.
#[ic_cdk::update]
fn stage(id: u64, offset: u64, chunk: Vec<u8>) -> Result<StageStatus, String> {
    enter("stage")?;
    with(|s| s.stage(caller(), id, offset, &chunk, ic_cdk::api::time()))
}

/// An open proposal as the governor holds it, to an approver about to
/// vote: an update, so the answer is certified, where the `proposals`
/// query is one replica's word. Approvers only.
#[ic_cdk::update]
fn review(id: u64) -> Result<ProposalView, String> {
    enter("review")?;
    with(|s| s.review(caller(), id))
}

/// Approve, reject or object (with a reason). A later ballot replaces the
/// caller's earlier one. The ballot that brings the proposal to K executes
/// it in the same call.
#[ic_cdk::update]
async fn vote(id: u64, decision: Decision, reason: Option<String>) -> Result<VoteOutcome, String> {
    enter("vote")?;
    let who = caller();
    let c = with(|s| s.cast(who, id, decision, reason, ic_cdk::api::time()))?;
    let executed = if c.reached { Some(run(who, id).await) } else { None };
    Ok(VoteOutcome { count: c, executed })
}

/// Retry a proposal that reached K but failed to execute (or reached it by
/// a policy change). Approvers only.
#[ic_cdk::update]
async fn execute(id: u64) -> Result<String, String> {
    enter("execute")?;
    run(caller(), id).await
}

/// Start the target. Approvers only, and not within half an hour of an
/// execution's beginning, which starts it itself. For a target that an
/// execution left stopped: one lost between its stop and its start holds
/// its proposal for a day, and the target would answer nobody until
/// then. Starting a target that runs changes nothing.
#[ic_cdk::update]
async fn start() -> Result<(), String> {
    enter("start")?;
    let target = with(|s| s.may_start(ic_cdk::api::time()).map(|()| s.target()))?;
    start_target(target).await
}

/// Drop an open proposal: its proposer, or any approver once the approvers
/// have turned it down (more reject or object than N - K).
#[ic_cdk::update]
fn withdraw(id: u64) -> Result<(), String> {
    enter("withdraw")?;
    with(|s| s.withdraw(caller(), id, ic_cdk::api::time()))
}

#[ic_cdk::query]
fn info() -> Info {
    read("info");
    with(|s| s.info())
}

/// What this canister holds in cycles. Public, as nothing else can say:
/// `canister_status` answers controllers alone, and the governor has
/// none. Anyone may add to it (the management canister's
/// `deposit_cycles`).
#[ic_cdk::query]
fn cycle_balance() -> u64 {
    read("cycle_balance");
    u64::try_from(ic_cdk::api::canister_cycle_balance()).unwrap_or(u64::MAX)
}

/// Every open proposal. A governor with many large install arguments
/// open holds more than one reply carries, and this then fails;
/// `proposals_page` always answers.
#[ic_cdk::query]
fn proposals() -> Vec<ProposalView> {
    read("proposals");
    with(|s| s.views())
}

/// Open proposals whose ids are `from` or later, by id: at most `max` per
/// call, and about 1 MiB; `next` is the id the following page starts at.
#[ic_cdk::query]
fn proposals_page(from: u64, max: u32) -> ProposalPage {
    read("proposals_page");
    with(|s| s.views_page(from, max))
}

/// Executed and withdrawn proposals with their ballots, oldest first, from
/// position `from`: at most `max` (and at most 100) per call; `next` is
/// where the following page starts.
#[ic_cdk::query]
fn log(from: u64, max: u32) -> LogPage {
    read("log");
    with(|s| s.log_page(from, max))
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use super::*;
    use ic_governor::RULES;

    #[test]
    fn the_interface_matches_governor_did() {
        let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        let did = include_str!("../governor.did");
        assert_eq!(norm(did), norm(&__export_service()), "regenerate canisters/governor/governor.did");
    }

    /// Every method of the service has a rule, each query the rule of a
    /// read, and no rule names a method the service has not.
    #[test]
    fn the_rules_are_the_services() {
        let did = include_str!("../governor.did");
        assert_eq!(ingress::against_did(did, |m| ingress::find(RULES, m)), Vec::<String>::new());
        assert_eq!(ingress::stale(did, RULES), Vec::<String>::new());
    }
}
