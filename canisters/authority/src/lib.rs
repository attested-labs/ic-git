//! ic-git's authority canister (docs/CANISTER_SPLIT.md, phase 3 step
//! 12c): the build for umobs after the cut. Tenancy, ballots and
//! governance, accounts and payments, the signers, the deploy queue,
//! provenance, names, the feed, and, in a build with the `bench` feature
//! alone, the build spike's compile endpoints. The git side is another
//! canister, reached by messages (ic_git_authority::peer), which an
//! operator names once (`set_git_canister`); what it tells this one
//! arrives at the git-facing endpoints below, from its principal alone.

// The shared crate.
use ic_git_common::httpjson::git_response;
use ic_git_common::{httpjson, ingress, kv};
// The authority (crates/authority).
use ic_git_authority::{api_authority, apps, configs, deploy, evm, feed, for_git, funding, gas, icp, ledger, mirrors, moved, names, own_records, peer, provenance, refill, sol, tenancy, to_git};
use ic_git_types::authority_side::{AuthoritySide, Published};
use ic_git_types::side::Reply;
use ic_git_types::wire;

use ic_dev_kit_rs::auth;
use ic_dev_kit_rs::http::{self, HttpRequest, HttpResponse};

// The build spike's bench: its methods are in a build with the `bench`
// feature only, never a release (bench.rs).
#[cfg(feature = "bench")]
mod bench;
// export_candid! (below) names each method's types as the method's own
// source does, from this file: the bench's are in scope here for it.
#[cfg(feature = "bench")]
use bench::{DistributeReport, JobProgress, MeasureResult, MeteredCompile, RunReport};
#[cfg(feature = "bench")]
use ic_git_compiler::compile;

// --- lifecycle --------------------------------------------------------------

/// The git side is the git canister, by messages to whatever principal
/// `peer::GIT` names. Done first in init and post_upgrade, before anything
/// can ask.
fn install_sides() {
    to_git::install(&peer::GIT_CANISTER);
}

#[ic_cdk::init]
fn init() {
    install_sides();
    auth::init_with_caller();
    tenancy::arm_rent_timer();
    // The indexes of the repos' records, for the repos made before them:
    // made here, since a query that found them missing could not keep
    // what it made.
    tenancy::index_people_once();
    refill::arm_timer();
    feed::arm_governor_timer();
    // A new canister has no mirror to bring up to covers: none is marked
    // at its first upgrade (mirrors::mark_covers_once).
    mirrors::mark_covers_once();
}

#[ic_cdk::pre_upgrade]
fn pre_upgrade() {
    kv::save_auth_snapshot(auth::save_to_bytes());
}

#[ic_cdk::post_upgrade]
fn post_upgrade() {
    install_sides();
    auth::init_from_saved(kv::load_auth_snapshot());
    // Timers do not survive upgrades; re-arm the drain timer if the queue
    // (which does survive, in stable memory) still holds pending deploys.
    deploy::resume_pending();
    // What EVM transactions hold of tenants' gas balances: polled for
    // again, or given back if cut off before they were signed.
    // Holds that cannot be read are left as they are, and the upgrade goes
    // on: gas_holds answers with the same refusal until they are put right.
    if let Err(e) = evm::resume_gas_holds() {
        ic_cdk::println!("gas holds not resumed after the upgrade: {e}");
    }
    tenancy::arm_rent_timer();
    // The indexes of the repos' records, for the repos made before them:
    // made here, since a query that found them missing could not keep
    // what it made.
    tenancy::index_people_once();
    refill::arm_timer();
    feed::arm_governor_timer();
    // The first upgrade to a build with covers marks every payer's, and
    // every push policy, which now names its payer (mirrors.rs).
    mirrors::mark_covers_once();
    // What this side has not yet told the git canister: the mirrors marked
    // before the upgrade. They survive in stable memory; their timer does
    // not.
    mirrors::resume();
}

// --- the git canister -------------------------------------------------------

/// Name the git canister (operators). Checked first, through the
/// management canister: it runs code, one canister alone controls it, and
/// that one runs code and has no controllers -- a governor, as this
/// canister's is -- so nothing but its approvers' votes can change what
/// answers this side; then that it is a git canister answering to this
/// one (its `get_authority`). Named once: a second id is refused, the
/// same one again is fine.
///
/// Named, the git canister is brought up to date (docs/CANISTER_SPLIT.md,
/// step 16.4): every mirror of every repo is marked at once
/// (`mirrors::mark_all`, so `get_mirrors_pending` is true from the naming
/// on, and an upgrade landing mid-way leaves the marks for post_upgrade's
/// retry), its cycles are topped up to the floor (`funding::top_up_git`,
/// a failure on record in `get_git_funding`), then the marked mirrors are
/// written (`mirrors::flush_all`; `get_mirrors_pending` lists what it has
/// not yet taken). Naming the same id again writes them all again. One
/// update awaits three writes a repo: with many repos a client may give
/// up waiting before it ends, and `get_mirrors_pending` says where it
/// got to.
#[ic_cdk::update(guard = "is_admin")]
async fn set_git_canister(git: candid::Principal) -> Result<(), String> {
    peer::name_git(git, ic_cdk::api::canister_self(), peer::canister_info, authority_of).await?;
    // Marked before the first await: nothing is pending until it is, and
    // a poll of get_mirrors_pending in the top-up's window must not say
    // the git canister may thaw.
    mirrors::mark_all();
    // Cycles before the writes: a git canister short of them would refuse
    // every one.
    let _ = funding::top_up_git().await;
    mirrors::flush_all().await;
    Ok(())
}

/// The repos with a mirror the git canister has not yet taken. Empty after
/// the cut's rewrite is the sign the git canister may thaw (step 16.5).
#[ic_cdk::query(guard = "query_only")]
fn get_mirrors_pending() -> Vec<String> {
    mirrors::repos_pending()
}

/// The git canister's `get_authority`: which authority it answers to.
/// A canister without the method answers with the call's rejection.
/// Bounded wait, as the id is whatever the operator typed: an unbounded
/// call to a canister that never answers would hold this one open.
async fn authority_of(id: candid::Principal) -> Result<Option<candid::Principal>, String> {
    let fail = |e: String| format!("get_authority of {id}: {e}");
    ic_cdk::call::Call::bounded_wait(id, "get_authority")
        .await
        .map_err(|e| fail(e.to_string()))?
        .candid::<Option<candid::Principal>>()
        .map_err(|e| fail(e.to_string()))
}

#[ic_cdk::query]
fn get_git_canister() -> Option<candid::Principal> {
    peer::GIT.get()
}

/// What this canister holds in cycles. Public, as the git canister's is:
/// its controller is a governor, and `canister_status` answers controllers
/// alone, so without this nobody could see it running low. It did, at the
/// cut (docs/CANISTER_SPLIT.md, step 16.0): an install failed for want of
/// 8 G that nothing had reported. The watch reads it against a floor.
#[ic_cdk::query]
fn cycle_balance() -> u64 {
    u64::try_from(ic_cdk::api::canister_cycle_balance()).unwrap_or(u64::MAX)
}

/// Guard: the caller is the git canister (peer::GIT).
fn from_git() -> Result<(), String> {
    peer::GIT.check_caller(&caller())
}

/// What this side answers in this canister it answers at once; the
/// `Reply` is the interface's, for the build where it may not.
fn answered<T>(reply: Reply<T>) -> T {
    match reply {
        Ok(v) => v,
        Err(f) => ic_cdk::trap(format!("the authority did not answer itself: {f}")),
    }
}

// The git canister's messages (ic_git_types::wire), each from its
// principal alone: the receivers of for_git.rs.

/// `AuthoritySide::charge_push`: the push's owner pays before the pack is
/// read. `Err` refuses the push.
#[ic_cdk::update(guard = "from_git")]
async fn charge_push(m: wire::ChargePush) -> Result<(), String> {
    answered(for_git::Authority.charge_push(&m.repo, ic_git_types::authority_side::PushCharge::from_wire(&m)).await)
}

/// A chunk of a job ahead of the `submit_job` that names it; `Err` is the
/// job refused for good (for_git::stage_job).
#[ic_cdk::update(guard = "from_git")]
fn stage_job(m: wire::StageJob) -> Result<(), String> {
    for_git::stage_job(m.seq, &m.repo, &m.commit, m.total, m.index, m.bytes)
}

/// `AuthoritySide::submit_job`: the staged chunks and the tail make the
/// job; `Err` says the chunks are gone and nothing was taken.
#[ic_cdk::update(guard = "from_git")]
fn submit_job(m: wire::SubmitJob) -> Result<(), String> {
    for_git::submit_staged(m.seq, &m.repo, &m.commit, m.staged, m.tail)
}

/// `AuthoritySide::notify`: what happened on the git side, for the feed.
#[ic_cdk::update(guard = "from_git")]
async fn notify(m: wire::Notify) {
    answered(for_git::Authority.notify(m.seq, m.event).await)
}

/// `AuthoritySide::publish_git_record`: the git canister's own record,
/// `ic-git#git`, which its governor asks it to publish after an upgrade
/// and it asks of this side, holding no keys. This side reads the module
/// hash the IC holds for it (`canister_info`) and publishes only a record
/// that names it (for_git::publish_git_record). Paid by this canister, as
/// `ic-git#canister` is.
#[ic_cdk::update(guard = "from_git")]
async fn publish_git_record(m: wire::PublishGitRecord) -> Result<Published, String> {
    for_git::publish_git_record(&m.commit, &m.module_sha256, peer::canister_info).await
}

/// `AuthoritySide::publish_site_host_record`: the record of the site host
/// module the git canister carries, `ic-git#site-host`, which it asks for
/// after its own (for_git::publish_site_host_record).
#[ic_cdk::update(guard = "from_git")]
async fn publish_site_host_record(m: wire::PublishSiteHostRecord) -> Result<Published, String> {
    for_git::publish_site_host_record(&m.commit, &m.module_sha256, peer::canister_info).await
}

/// `AuthoritySide::site_host_returned`: cycles a site host of the repo
/// held, with the call. This canister takes them all and counts what it
/// took itself: the repo's owner is credited that much, as far as this
/// canister's record says they paid for the host and have not had back
/// (site_hosts::returned), and the rest is this canister's own. Answers
/// the credit.
#[ic_cdk::update(guard = "from_git")]
fn site_host_returned(m: wire::SiteHostReturned) -> u64 {
    let arrived = ic_cdk::api::msg_cycles_accept(ic_cdk::api::msg_cycles_available());
    ic_git_authority::site_hosts::returned(&m.repo, u64::try_from(arrived).unwrap_or(u64::MAX))
}

/// `AuthoritySide::charge_copy`: the repo's owner pays for the bytes the
/// git canister is about to send the repo's site host. `Err` says why
/// not, and nothing is sent.
#[ic_cdk::update(guard = "from_git")]
fn charge_copy(m: wire::ChargeCopy) -> Result<(), String> {
    tenancy::charge_copy(&m.repo, m.seq, m.bytes)
}

/// Send `cycles` of this canister's own to the git canister (operators):
/// what an operator's repos, which pay nothing, cost it. The timer funds
/// it from what tenants pay (`get_git_funding`).
#[ic_cdk::update(guard = "is_admin")]
async fn top_up_git_canister(cycles: u64) -> Result<(), String> {
    funding::top_up_by_operator(cycles, funding::deposit).await
}

/// The git canister's funding: the pool charged for git-side work and
/// not yet sent, the floor the timer keeps it above, what has been sent.
#[ic_cdk::query]
fn get_git_funding() -> funding::Funding {
    funding::funding()
}

// --- HTTP: the authority's half of /api, and the feeds -----------------------

#[ic_cdk::query(guard = "query_only")]
fn http_request(req: HttpRequest) -> HttpResponse {
    let path = http::extract_path(&req.url);
    let host = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str());
    // The old URLs of sites and remotes, once the git canister is named
    // (docs/CANISTER_SPLIT.md, step 16.6).
    if let Some(git) = peer::GIT.get() {
        if let Some(to) = moved::location(&req.method, &req.url, host, ic_cdk::api::canister_self(), git) {
            return redirect(&to);
        }
    }
    if path == "/" {
        return git_response(
            200,
            "text/plain",
            b"ic-git authority\n\nfeeds (Atom): /feed/<repo>, and /feed for ic-git itself\n".to_vec(),
        );
    }
    if path.starts_with("/api/") {
        if req.method != "GET" {
            return git_response(404, "text/plain", b"not found\n".to_vec());
        }
        return api_route(&req.url);
    }
    if path == "/feed" || path.starts_with("/feed/") {
        if req.method != "GET" {
            return git_response(404, "text/plain", b"not found\n".to_vec());
        }
        let repo = path["/feed".len()..].trim_matches('/');
        return feed::serve((!repo.is_empty()).then_some(repo), host);
    }
    git_response(404, "text/plain", b"not found\n".to_vec())
}

/// A permanent redirect that keeps the method (308): a site or a remote
/// that moved to the git canister.
fn redirect(to: &str) -> HttpResponse {
    let mut res = git_response(308, "text/plain", format!("moved to {to}\n").into_bytes());
    res.headers.push(("Location".to_string(), to.to_string()));
    res
}

/// The authority's routes of /api, answered from this canister's own
/// state; the git canister answers the rest (step 14 points clients at
/// each).
fn api_route(url: &str) -> HttpResponse {
    let path = http::extract_path(url);
    match httpjson::ApiPath::parse(path) {
        Some(req) => api_authority::handle(&req).unwrap_or_else(|| httpjson::error(404, "not found")),
        None => httpjson::error(404, "not found"),
    }
}

// --- repos ------------------------------------------------------------------

/// Anyone signed in with a funded account may create a repo and becomes its
/// owner; operators pay nothing. See tenancy.rs.
#[ic_cdk::update]
async fn create_repo(name: String) -> Result<(), String> {
    tenancy::create_repo(&name, &caller(), operator()).await
}

// --- admin allowlist management ---------------------------------------------
//
// The allowlist that guards the admin API is seeded with the principal that
// ran the first install and survives upgrades via the stable snapshot. Until
// these endpoints existed nothing could change it, so the canister's operator
// was permanently whoever deployed it -- a controller cutover could hand over
// the upgrade key but not the admin API. Controllers can already reinstall the
// canister, so they are trusted at least as much as an allowlisted principal;
// letting them manage the list makes the cutover a settings change.

/// The one operator rule, `tenancy::is_operator`: controllers and the admin
/// allowlist, never this canister. `operator()` and the `is_admin` guard
/// apply it to the caller; the push-token checks apply it to a token's
/// minter; tenancy applies it to a repo's owner to decide who pays.
fn is_operator(p: &candid::Principal) -> bool {
    tenancy::is_operator(p)
}

/// Guard: the caller is an operator (`is_operator`).
fn is_admin() -> Result<(), String> {
    let c = caller();
    if is_operator(&c) {
        Ok(())
    } else {
        Err(format!("{c} is not an operator (a controller or on the admin allowlist)"))
    }
}

fn caller() -> candid::Principal {
    ic_cdk::api::msg_caller()
}

/// Operators (`is_operator`) may act on any repo and pay nothing; everyone
/// else is a tenant.
fn operator() -> bool {
    is_operator(&caller())
}

/// Guard: a query answered as a query alone (ic_git_common::ingress,
/// `QUERY_ONLY`). Run as an update it is refused, from a canister too,
/// which no ingress filter sees; an operator's is not.
fn query_only() -> Result<(), String> {
    ingress::query_only(operator)
}

// --- the ingress filter (ic_git_common::ingress) ------------------------------

/// Which signed messages this canister takes in, before it pays for them:
/// each method by its rule. It guards cycles, not access: every method
/// checks its caller as before, and a canister's call never comes through
/// here. A refusal traps, so the caller reads why.
#[ic_cdk::inspect_message]
fn inspect_message() {
    ingress::inspect_message(&Ingress);
}

/// This canister's side of the filter: the authority's rules and answers,
/// and this canister's operators.
struct Ingress;

impl ingress::Filter for Ingress {
    fn rule(&self, method: &str) -> Option<ingress::Rule> {
        ic_git_authority::ingress::rule(method)
    }
    fn is_operator(&self, who: &candid::Principal) -> bool {
        is_operator(who)
    }
    fn signed_in(&self, method: &str, who: &candid::Principal, arg: &[u8]) -> Result<(), String> {
        ic_git_authority::ingress::signed_in(method, who, arg)
    }
    fn member(&self, method: &str, who: &candid::Principal, repo: &str) -> Result<(), String> {
        ic_git_authority::ingress::member(method, who, repo)
    }
}

#[ic_cdk::update(guard = "is_admin")]
fn authorize(principal: candid::Principal) -> Result<(), String> {
    // The anonymous principal is refused by the list itself (ic-dev-kit-rs
    // 0.5.0), which also answers no for it whatever it holds.
    auth::add_principal(principal)?;
    // Their repos pay nothing from now on (tenancy::operator_changed).
    tenancy::operator_changed(&principal);
    Ok(())
}

/// Refuses to empty the list: an allowlist with no members would leave the
/// admin API reachable only by controllers, which is a state nobody chose.
#[ic_cdk::update(guard = "is_admin")]
fn deauthorize(principal: candid::Principal) -> Result<(), String> {
    let current = auth::list_principals()?;
    if !current.contains(&principal) {
        return Err(format!("{principal} is not authorized"));
    }
    if current.len() == 1 {
        return Err("refusing to remove the last authorized principal".to_string());
    }
    auth::remove_principal(principal)?;
    tenancy::operator_changed(&principal);
    Ok(())
}

/// Public, like the controller list is: who may operate this canister is part
/// of what a verifier should be able to see.
#[ic_cdk::query]
fn list_authorized() -> Vec<candid::Principal> {
    auth::list_principals().unwrap_or_default()
}

/// Require every push to the repo to be signed: a push with a token that
/// is not bound to an SSH key is refused (signed_push.rs). Owner or
/// operator.
#[ic_cdk::update]
async fn set_require_signed_push(repo: String, on: bool) -> Result<(), String> {
    tenancy::set_require_signed_push(&repo, &caller(), operator(), on).await
}

// --- tenancy: accounts, ownership, membership, votes (docs/TENANCY.md) --------

/// Fund the caller's account with the cycles attached to this call.
#[ic_cdk::update]
fn deposit() -> Result<tenancy::Account, String> {
    let who = caller();
    if who == candid::Principal::anonymous() {
        return Err("sign in first: the anonymous principal cannot hold a balance".into());
    }
    let available = ic_cdk::api::msg_cycles_available();
    tenancy::check_deposit(available)?;
    let accepted = ic_cdk::api::msg_cycles_accept(available);
    Ok(tenancy::credit(&who, accepted.min(u64::MAX as u128) as u64))
}

/// Fund `beneficiary`'s account with the cycles attached to this call. For
/// deposits that arrive through a proxy -- a cycles wallet canister, another
/// canister paying on a user's behalf -- where the caller is not the tenant.
#[ic_cdk::update]
fn deposit_for(beneficiary: candid::Principal) -> Result<tenancy::Account, String> {
    if beneficiary == candid::Principal::anonymous() {
        return Err("the anonymous principal cannot hold a balance".into());
    }
    let available = ic_cdk::api::msg_cycles_available();
    tenancy::check_deposit(available)?;
    let accepted = ic_cdk::api::msg_cycles_accept(available);
    Ok(tenancy::credit(&beneficiary, accepted.min(u64::MAX as u128) as u64))
}

/// Fund the caller's account from cycles they approved to this canister on
/// the cycles ledger (icrc2_approve). Returns the new balance.
#[ic_cdk::update]
async fn deposit_from_cycles_ledger(amount: u64) -> Result<u64, String> {
    ledger::deposit_from_cycles_ledger(caller(), amount).await
}

/// Finish pending cycles deposit `id` (see pending_cycles_deposits) whose
/// outcome was unknown: its replay is one the ledger takes only once. For
/// the depositor or an operator; returns the depositor's balance.
#[ic_cdk::update]
async fn finish_cycles_deposit(id: u64) -> Result<u64, String> {
    ledger::finish(caller(), operator(), id).await
}

/// Settle failed cycles deposit `id` (see failed_cycles_deposits) once the
/// cycles ledger shows whether it happened, by the transfer whose
/// `created_at_time` is `id`: one that did is credited. Operators only.
/// Returns the depositor's balance.
#[ic_cdk::update(guard = "is_admin")]
async fn cycles_resolve_failed(id: u64, happened: bool) -> Result<u64, String> {
    ledger::resolve_failed(id, happened).await
}

/// What a query of a stored list answers with: the list, or, if what is
/// stored does not decode, a reject that says which key it is under. Never
/// an empty list in its place (until 2026-12 it was): money held or on its
/// way would read as none. A query, so the trap changes nothing.
fn listed<T>(list: Result<Vec<T>, String>) -> Vec<T> {
    list.unwrap_or_else(|e| ic_cdk::trap(&e))
}

/// Cycles deposits not yet settled.
#[ic_cdk::query(guard = "query_only")]
fn pending_cycles_deposits() -> Vec<ledger::PendingCyclesDeposit> {
    listed(ledger::pending())
}

/// Cycles deposits no replay can settle, for the operators to resolve
/// (cycles_resolve_failed).
#[ic_cdk::query(guard = "query_only")]
fn failed_cycles_deposits() -> Vec<ledger::FailedCyclesDeposit> {
    listed(ledger::failed())
}

/// Fund your balance with ICP: approve this canister on the ICP ledger for
/// `e8s` plus one fee, then call this. The ICP goes to the cycles minting
/// canister, which turns it into cycles for this canister; you are credited
/// exactly those cycles. Returns your new balance. See icp.rs.
#[ic_cdk::update]
async fn deposit_from_icp(e8s: u64) -> Result<u64, String> {
    icp::deposit_from_icp(caller(), e8s).await
}

/// Finish pending ICP deposit `id` (see pending_icp_deposits): replay its
/// transfer if the outcome was unknown, then have the cycles minting
/// canister convert it and credit the cycles. For the depositor or an
/// operator; credits the depositor and returns their new balance.
#[ic_cdk::update]
async fn finish_icp_deposit(id: u64) -> Result<u64, String> {
    icp::finish_icp_deposit(caller(), operator(), id).await
}

/// Your gas balance (docs/EVM_GAS.md): approve this canister on the gas
/// ledger (`get_gas_ledger`) for `amount` plus one fee, then call this.
/// The amount is pulled into ic-git's account and credited whole, in the
/// ledger's base units (wei, on the ck ledgers). Returns what is available.
#[ic_cdk::update]
async fn deposit_gas(amount: candid::Nat) -> Result<candid::Nat, String> {
    let amount = u128::try_from(amount.0).map_err(|_| "the amount is more than any balance holds".to_string())?;
    gas::deposit(caller(), amount).await.map(candid::Nat::from)
}

/// Send `amount` of your gas balance, less one ledger fee, to your own
/// account on the gas ledger. Returns what is left available.
#[ic_cdk::update]
async fn withdraw_gas(amount: candid::Nat) -> Result<candid::Nat, String> {
    let amount = u128::try_from(amount.0).map_err(|_| "the amount is more than any balance holds".to_string())?;
    gas::withdraw(caller(), amount).await.map(candid::Nat::from)
}

/// Finish pending gas transfer `id` (see pending_gas_transfers) whose
/// outcome was unknown: its replay is one the ledger takes only once. For
/// the one it is for, or an operator.
#[ic_cdk::update]
async fn finish_gas_transfer(id: u64) -> Result<candid::Nat, String> {
    gas::finish(caller(), operator(), id).await.map(candid::Nat::from)
}

/// The ledger gas balances are held on.
#[ic_cdk::query]
fn get_gas_ledger() -> Result<candid::Principal, String> {
    gas::ledger()
}

/// `principal`'s gas balance on the ledger in force.
#[ic_cdk::query]
fn get_gas_account(principal: candid::Principal) -> Result<gas::GasAccount, String> {
    gas::account(&principal)
}

/// `principal`'s most recent settled gas charges on the ledger in force,
/// newest last: what each transaction cost on the chain, and the markup.
#[ic_cdk::query(guard = "query_only")]
fn get_gas_charges(principal: candid::Principal) -> Result<Vec<gas::GasCharge>, String> {
    gas::charges(&principal)
}

/// What EVM transactions hold of their payers' gas balances until their
/// receipts settle them.
#[ic_cdk::query(guard = "query_only")]
fn gas_holds() -> Vec<gas::GasHold> {
    listed(gas::holds())
}

/// What every payer's settled transactions on the ledger in force came
/// to: what the EOA spent for them, and what the markup collected.
#[ic_cdk::query(guard = "query_only")]
fn get_gas_totals() -> Result<gas::GasTotals, String> {
    gas::totals(&gas::ledger()?)
}

/// Give back hold `id` whole, for a transaction that never landed (dropped
/// from every mempool). Operators only: a transaction that is merely slow
/// would then be paid for by the EOA's float alone.
#[ic_cdk::update(guard = "is_admin")]
fn gas_release_hold(id: u64) -> Result<gas::GasHold, String> {
    gas::release_hold(id)
}

/// Settle hold `id` at what its transaction cost on the chain, for one
/// that landed but whose receipt cannot be read (its logs are more than a
/// provider's reply may hold): `gas_used` and `effective_gas_price` as the
/// chain shows them. Charged as its receipt would have charged it, never
/// more than the hold, and the rest given back. Operators only.
#[ic_cdk::update(guard = "is_admin")]
fn gas_settle_hold(id: u64, gas_used: u128, effective_gas_price: u128) -> Result<gas::GasCharge, String> {
    gas::settle_hold(id, gas_used, effective_gas_price)
}

/// Settle failed gas transfer `id` (see failed_gas_transfers) once its
/// ledger shows whether it happened, by the transfer whose
/// `created_at_time` is `id`: a deposit that did is credited, a withdrawal
/// that did not is given back. Operators only. Returns the account it is
/// for.
#[ic_cdk::update(guard = "is_admin")]
fn gas_resolve_failed(id: u64, happened: bool) -> Result<gas::GasAccount, String> {
    gas::resolve_failed(id, happened)
}

/// ic-git's float on the chain (docs/EVM_GAS.md, section 5): the EOA's
/// balance as last read, against the target, floor and margin in wei.
#[ic_cdk::query]
fn get_gas_float() -> Result<evm::GasFloat, String> {
    evm::gas_float()
}

/// Read the EOA's balance now. Operators only: it pays for outcalls.
#[ic_cdk::update(guard = "is_admin")]
async fn gas_float_refresh() -> Result<evm::GasFloat, String> {
    evm::gas_float_refresh().await
}

/// The refill of ic-git's EOA through the ckETH minter: the last tick's
/// report and the refills the minter has made (docs/EVM_GAS.md, section 5).
#[ic_cdk::query(guard = "query_only")]
fn get_gas_refills() -> Result<refill::RefillStatus, String> {
    refill::status()
}

/// Run the refill tick now rather than at the hour. Operators only: it
/// pays for outcalls and moves ckETH.
#[ic_cdk::update(guard = "is_admin")]
async fn gas_refill_now() -> Result<refill::RefillReport, String> {
    refill::tick().await
}

/// Credit the markup's surplus back to the balances it came from, in
/// proportion to the markup each paid and has not had back. Operators
/// only. Returns what was credited, in the ledger's smallest unit.
#[ic_cdk::update(guard = "is_admin")]
fn gas_credit_surplus() -> Result<candid::Nat, String> {
    gas::credit_surplus().map(candid::Nat::from)
}

/// Gas transfers not yet settled.
#[ic_cdk::query(guard = "query_only")]
fn pending_gas_transfers() -> Vec<gas::PendingGasTransfer> {
    listed(gas::pending())
}

/// Gas transfers no replay can settle, for the operators to resolve
/// (gas_resolve_failed).
#[ic_cdk::query(guard = "query_only")]
fn failed_gas_transfers() -> Vec<gas::FailedGasTransfer> {
    listed(gas::failed())
}

/// ICP deposits not yet credited or settled.
#[ic_cdk::query(guard = "query_only")]
fn pending_icp_deposits() -> Vec<icp::PendingIcpDeposit> {
    listed(icp::pending())
}

/// ICP deposits no retry can finish, for the operator to resolve by hand.
#[ic_cdk::query(guard = "query_only")]
fn failed_icp_deposits() -> Vec<icp::FailedIcpDeposit> {
    listed(icp::failed())
}

#[ic_cdk::query]
fn get_account(principal: candid::Principal) -> tenancy::Account {
    tenancy::get_account(&principal)
}

/// Repos a principal owns or is a member of.
#[ic_cdk::query(guard = "query_only")]
fn my_repos(principal: candid::Principal) -> Vec<String> {
    tenancy::repos_of(&principal)
}

#[ic_cdk::query]
fn get_repo_info(repo: String) -> Option<tenancy::RepoInfo> {
    tenancy::repo_info(&repo)
}

// Whatever changes which commits of a repo are approved -- its voters, its
// owner, its threshold, a ballot -- reaches the git side as a write of the
// approved-set mirror, and the git side follows it (jobs::follow_approvals):
// the site moves to the newest approved commit and its deploy is queued
// (phase 3, step 9). Nothing here has to ask.

/// Grant a principal a role on a repo: "writer" (push, tokens, config) or
/// "voter" (approve commits for deploy). Owner or operator only.
#[ic_cdk::update]
async fn add_member(repo: String, principal: candid::Principal, role: String) -> Result<Vec<tenancy::Member>, String> {
    // A voter added back brings their earlier ballots back into the count.
    // Re-adding a writer as a voter is a demotion, which revokes their push
    // tokens (mirror::set_push_policy).
    tenancy::add_member(&repo, &caller(), operator(), principal, tenancy::Role::parse(&role)?).await
}

#[ic_cdk::update]
async fn remove_member(repo: String, principal: candid::Principal) -> Result<Vec<tenancy::Member>, String> {
    tenancy::remove_member(&repo, &caller(), operator(), principal).await
}

/// Offer a repo to a new owner, who owns and pays for it once they take
/// it (`accept_transfer`); until then nothing changes. A caller naming
/// themself takes it at once.
#[ic_cdk::update]
async fn transfer_repo(repo: String, new_owner: candid::Principal) -> Result<(), String> {
    tenancy::transfer_repo(&repo, &caller(), operator(), new_owner).await?;
    // Taken at once (a caller naming themself): the app canister follows.
    apps::settle_app_controllers(&repo).await
}

/// Take a repo offered to the caller.
#[ic_cdk::update]
async fn accept_transfer(repo: String) -> Result<(), String> {
    // The owner is an approver, so a new owner changes whose ballots count.
    // The previous owner's push tokens go with the repo, unless they can
    // still write as an operator (mirror::set_push_policy). The app
    // canister's controllers follow: the new owner's, not the old one's.
    tenancy::accept_transfer(&repo, &caller()).await?;
    apps::settle_app_controllers(&repo).await
}

/// Withdraw a repo's offer: the one it was made to, or its owner.
#[ic_cdk::update]
async fn cancel_transfer(repo: String) -> Result<(), String> {
    tenancy::cancel_transfer(&repo, &caller(), operator()).await
}

/// Approvals a commit needs from voters before the deploy queue runs it, and
/// before a site serves it (see `site::served_commit`): raising it from 0 on
/// a live site takes the site down until a commit is approved.
#[ic_cdk::update]
async fn set_required_votes(repo: String, k: u32) -> Result<(), String> {
    tenancy::set_required_votes(&repo, &caller(), operator(), k).await
}

/// What a ballot did to its commit's count.
#[derive(candid::CandidType)]
struct BallotTally {
    approvals: u32,
    objections: u32,
    required: u32,
    reached: bool,
}

/// Cast (or change) a ballot on a commit: approve, reject (a "no", or an
/// approval withdrawn) or object with a reason. An objection counts -1: the
/// commit passes when approvals minus objections reach the threshold.
/// When the ballot changes which commit is the newest approved one -- tip
/// or not, approving, withdrawing or objecting -- the site moves to it and
/// its deploy is queued. Any ballot also retries the approved commit's
/// deploy if the app is not running it (an earlier attempt failed), so
/// voters can get the app back in step with the site without first taking
/// the site down.
#[ic_cdk::update]
async fn cast_ballot(
    repo: String,
    commit: String,
    decision: tenancy::Vote,
    reason: Option<String>,
) -> Result<BallotTally, String> {
    let cast = tenancy::cast_ballot(&repo, &caller(), &commit, decision, reason.clone()).await?;
    let t = cast.tally;
    feed::ballot(&repo, &caller(), &commit, decision, reason.as_deref(), &t, cast.was_reached);
    Ok(BallotTally {
        approvals: t.approvals,
        objections: t.objections,
        required: t.required,
        reached: t.reached,
    })
}

/// The two-way form of `cast_ballot`, kept for clients that predate
/// objections. Returns (approvals, required).
#[ic_cdk::update]
async fn vote(repo: String, commit: String, approve: bool) -> Result<(u32, u32), String> {
    let cast = tenancy::vote(&repo, &caller(), &commit, approve).await?;
    let t = cast.tally;
    let decision = if approve { tenancy::Vote::Approve } else { tenancy::Vote::Reject };
    feed::ballot(&repo, &caller(), &commit, decision, None, &t, cast.was_reached);
    Ok((t.approvals, t.required))
}

#[ic_cdk::query(guard = "query_only")]
fn get_votes(repo: String, commit: String) -> Vec<tenancy::Ballot> {
    tenancy::votes(&repo, &commit)
}

#[ic_cdk::query]
fn get_pricing() -> tenancy::Pricing {
    tenancy::pricing()
}

#[ic_cdk::update(guard = "is_admin")]
fn set_pricing(p: tenancy::Pricing) -> Result<(), String> {
    tenancy::check_pricing(&p)?;
    tenancy::set_pricing(p);
    // What every payer covers is priced in it (mirrors::mark_cover).
    mirrors::mark_all_covers();
    Ok(())
}

/// Operator only: settle rent now instead of waiting for the hourly timer,
/// and fund the git canister as the timer would (`get_git_funding` says
/// what was sent). Returns (repos charged, cycles collected).
#[ic_cdk::update(guard = "is_admin")]
async fn charge_rent_now() -> (u32, u64) {
    let rent = tenancy::charge_rent().await;
    let _ = funding::top_up_git().await;
    let _ = funding::top_up_site_hosts().await;
    rent
}

#[ic_cdk::update(guard = "is_admin")]
fn set_cycles_ledger(principal: candid::Principal) -> Result<(), String> {
    ledger::set_ledger_id(principal);
    Ok(())
}

/// Hold gas balances on `ledger`, or with none on the ck ledger of the
/// configured EVM chain (ckETH, ckSepoliaETH). Balances are kept per
/// ledger, so a change leaves what is held on the old one where it is.
#[ic_cdk::update(guard = "is_admin")]
fn set_gas_ledger(ledger: Option<candid::Principal>) -> Result<(), String> {
    gas::set_ledger(ledger);
    Ok(())
}

/// Point ICP deposits at another ICP ledger and cycles minting canister
/// (local testing; mainnet ids are the defaults).
#[ic_cdk::update(guard = "is_admin")]
fn set_icp_ledgers(ledger: candid::Principal, cmc: candid::Principal) -> Result<(), String> {
    icp::set_ids(ledger, cmc);
    Ok(())
}

/// Create the repo's app canister from the owner's balance, with the owner
/// and this canister as controllers. Then `set_wasm_deploy(repo, "app", ...)`.
#[ic_cdk::update]
async fn create_app_canister(repo: String, cycles: u64) -> Result<candid::Principal, String> {
    apps::create_app_canister(&repo, &caller(), operator(), cycles).await
}

/// Move cycles from the owner's balance into the repo's app canister.
#[ic_cdk::update]
async fn top_up_app_canister(repo: String, cycles: u64) -> Result<(), String> {
    apps::top_up_app_canister(&repo, &caller(), operator(), cycles).await
}

/// Govern the repo's app canister (docs/GOVERNANCE.md): this canister
/// becomes its only controller and the owner is removed, so its code
/// changes only by an approved commit's deploy; the repo's required votes,
/// voters, owner and deploy config become votes too (propose_policy_change),
/// and required votes can no longer be 0. One-way. Owner only, with votes
/// required and an app canister. Returns the governed canister.
#[ic_cdk::update]
async fn govern_app_canister(repo: String) -> Result<candid::Principal, String> {
    apps::govern_app_canister(&repo, &caller()).await
}

/// Cast a ballot on a change to the repo's policy or deploy config, under
/// the same rule as a commit: approve, reject or object with a reason, and
/// the change applies the moment approvals minus objections reach the
/// required votes. Any voter may. On a governed repo this is the only way
/// to make such a change; on another, the owner could also make it directly.
/// A Transfer to a new owner also takes the owner's own approval, and is
/// reported as not reached until it has it.
#[ic_cdk::update]
async fn propose_policy_change(
    repo: String,
    change: tenancy::PolicyChange,
    decision: tenancy::Vote,
    reason: Option<String>,
) -> Result<BallotTally, String> {
    let described = change.describe();
    let (t, apply) = tenancy::propose_policy_change(&repo, &caller(), change, decision, reason.clone()).await?;
    feed::policy_ballot(&repo, &caller(), &described, decision, reason.as_deref(), &t);
    // The deploy configs live in configs.rs; tenancy decided, this applies.
    // A changed threshold or voter set reaches the git side as the
    // approved-set mirror's write, which it follows; a writer re-added as a
    // voter, or a transferred-away owner, loses their push tokens as the
    // change is saved (mirror::set_push_policy).
    match apply {
        Some(tenancy::PolicyChange::WasmDeploy { target, source_path }) => configs::set_wasm(&repo, target, source_path).await?,
        Some(tenancy::PolicyChange::DeployMode { mode }) => configs::set_mode(&repo, deploy::DeployMode::parse(&mode)?).await?,
        Some(tenancy::PolicyChange::EvmDeploy { source_path, gas_limit }) => configs::set_evm(&repo, source_path, gas_limit).await?,
        // The site config is the git side's: the change stays pending
        // until it has taken it.
        Some(c @ tenancy::PolicyChange::SiteRoot { .. }) => tenancy::apply_site_root(&repo, &c).await?,
        _ => {}
    }
    Ok(BallotTally {
        approvals: t.approvals,
        objections: t.objections,
        required: t.required,
        reached: t.reached,
    })
}

/// Policy changes proposed on the repo and not yet applied, with their
/// ballots and count.
#[ic_cdk::query(guard = "query_only")]
fn get_policy_proposals(repo: String) -> Vec<tenancy::Proposal> {
    tenancy::proposals(&repo)
}

/// Deposits whose cycles reached this canister's ledger account but could
/// not be withdrawn into it; the tenant was credited, the operator sweeps.
#[ic_cdk::query(guard = "query_only")]
fn stranded_deposits() -> Vec<ledger::Stranded> {
    ledger::stranded()
}

// --- deploy-on-push (first slice of m4; see ARCHITECTURE.md / ROADMAP.md) ----

/// Configure compile-and-deploy for a repo: on push to the deploy branch, the
/// source at `source_path` (.wat or .lang, compiled here, or a committed
/// .wasm, validated) is installed into `target`. A governed repo deploys
/// .wasm only. This canister must be a controller of `target`, and `target`
/// the repo's own app canister or a canister the repo's owner controls:
/// asked when the install goes out (tenancy::may_install), so any id is
/// taken here. Install mode defaults to upgrade; change it with
/// set_deploy_mode.
#[ic_cdk::update]
async fn set_wasm_deploy(repo: String, target: String, source_path: String) -> Result<(), String> {
    let m = tenancy::can_admin(&repo, &caller(), operator())?;
    // Governed: what the queue installs is the voters' decision.
    tenancy::locked(&m, "the deploy config", Some("WasmDeploy"))?;
    // "app" names the repo's own app canister (create_app_canister).
    let target = if target == "app" {
        m.app_canister
            .ok_or_else(|| format!("repo {repo} has no app canister; call create_app_canister"))?
            .to_text()
    } else {
        target
    };
    configs::set_wasm(&repo, target, source_path).await
}

/// Set a repo's install mode: "upgrade" (default; preserves target state) or
/// "reinstall" (wipes target state).
#[ic_cdk::update]
async fn set_deploy_mode(repo: String, mode: String) -> Result<(), String> {
    let m = tenancy::can_admin(&repo, &caller(), operator())?;
    tenancy::locked(&m, "the install mode", Some("DeployMode"))?;
    configs::set_mode(&repo, deploy::DeployMode::parse(&mode)?).await
}

/// Run the configured deploy now against the repo's release commit -- the
/// deploy-branch tip, or with votes required the approved commit the site
/// serves -- without waiting for a push. Returns the outcome. Redeploys even
/// when the commit is already in the EVM provenance log (the push path
/// dedupes).
#[ic_cdk::update]
async fn deploy_now(repo: String) -> Result<deploy::DeployStatus, String> {
    tenancy::can_admin(&repo, &caller(), operator())?;
    let (commit, job) = deploy::release_job(&repo).await?;
    // Asked again after the wait: the caller may have lost the repo.
    tenancy::can_admin(&repo, &caller(), operator())?;
    Ok(deploy::run_now(&repo, commit, job).await)
}

#[ic_cdk::query]
fn get_deploy_config(repo: String) -> Option<deploy::DeployConfig> {
    configs::get_wasm(&repo)
}

#[ic_cdk::query]
fn get_deploy_status(repo: String) -> Option<deploy::DeployStatus> {
    deploy::get_status(&repo)
}

/// Append-only provenance log for a repo: each deploy's binding of on-chain
/// commit to deployed wasm hash. Immutable record, independently re-verifiable
/// by reproducibly rebuilding the commit.
#[ic_cdk::query(guard = "query_only")]
fn get_deploy_history(repo: String) -> Vec<deploy::DeployRecord> {
    deploy::get_history(&repo)
}

/// Number of deploy jobs waiting in the timer-driven queue.
#[ic_cdk::query]
fn deploy_queue_len() -> u64 {
    deploy::queue_len() as u64
}

/// E2: configure push-to-EVM for a repo. On push to the deploy branch, the
/// committed hex artifact at `source_path` (.hex, creation bytecode) is
/// deployed as a CREATE transaction on the chain in the global EVM config,
/// with the commit oid recorded in the provenance log. Coexists with
/// set_wasm_deploy: a repo can deploy to a canister and an EVM chain from the
/// same push.
#[ic_cdk::update]
async fn set_evm_deploy(repo: String, source_path: String, gas_limit: u64) -> Result<(), String> {
    let m = tenancy::can_admin(&repo, &caller(), operator())?;
    // Governed: what a push deploys is the voters' decision, on this
    // chain as in the app canister.
    tenancy::locked(&m, "the EVM deploy config", Some("EvmDeploy"))?;
    // One definition of "could this canister deploy at all", shared with the
    // deploy leg and with the evm_deploy endpoint, so a config accepted here
    // cannot be rejected at drain time for a reason this check missed.
    configs::set_evm(&repo, source_path, gas_limit).await
}

#[ic_cdk::query]
fn get_evm_deploy_config(repo: String) -> Option<deploy::EvmDeployConfig> {
    configs::get_evm(&repo)
}

#[ic_cdk::query]
fn get_evm_deploy_status(repo: String) -> Option<deploy::EvmDeployStatus> {
    deploy::get_evm_status(&repo)
}

/// Turn on bundle serving for a repo: GET /site/<repo>/<path> serves blobs
/// from `root` (a directory in the repo tree; "" = repo root) at the served
/// commit (the deploy-branch tip, or with votes required the newest approved
/// commit), each response bound to its commit via X-Ic-Git-Commit. The
/// authority decides; the git side keeps the config (phase 3, step 12c).
/// On a governed repo the root is a vote (`SiteRoot`, propose_policy_change).
#[ic_cdk::update]
async fn set_site(repo: String, root: String) -> Result<(), String> {
    tenancy::set_site(&repo, &caller(), operator(), root).await
}

/// Replace a repo's history (docs/TENANCY.md, "Replacing a repo's
/// history"): the deploy branch is set to `commit`, which another branch
/// of the repo holds, and the commits left behind are read by no one from
/// then on. The owner alone, or an operator for a repo with no owner;
/// refused while the repo requires votes or is governed. The answer is
/// how many commits were withdrawn (`tenancy::reset_history`).
#[ic_cdk::update]
async fn reset_history(repo: String, commit: String) -> Result<u64, String> {
    tenancy::reset_history(&repo, &caller(), operator(), &commit).await
}

/// Name the site's own domains (docs/TENANCY.md, "Custom domains"): the
/// git canister serves a request whose Host is one of them as the site
/// from its root, and lists them at /.well-known/ic-domains for the
/// boundary nodes. The whole list each time; empty takes the site off
/// every domain. Owner or operator; the owner pays a push's base fee, a
/// list of more than eight is refused, and the git side checks the names
/// and refuses one another repo holds (`tenancy::set_site_domains`).
#[ic_cdk::update]
async fn set_site_domains(repo: String, domains: Vec<String>) -> Result<(), String> {
    tenancy::set_site_domains(&repo, &caller(), operator(), domains).await
}

/// Turn the repo's site host on or off (docs/LARGE_SITES.md, section 1):
/// a canister of the site alone, at an origin of its own, which the git
/// side creates, copies the site to at each change, and alone controls.
/// Owner or operator, on a governed repo too. On, the owner pays its
/// creation and its first cycles; off, what it holds comes back to the
/// owner's balance (`tenancy::set_site_host`). The answer names it, on.
#[ic_cdk::update]
async fn set_site_host(repo: String, on: bool) -> Result<Option<candid::Principal>, String> {
    tenancy::set_site_host(&repo, &caller(), operator(), on).await
}

/// What this canister has on record of the repo's site host: the
/// canister it tops up, what the owner has paid in for it and not had
/// back (the most a turn-off credits), and its top-ups.
#[ic_cdk::query]
fn get_site_host_record(repo: String) -> Option<ic_git_authority::site_hosts::HostRecord> {
    ic_git_authority::site_hosts::get(&repo)
}

// --- Track A: EVM deployment (phases E0/E1; see ROADMAP.md) ------------------

/// Configure EVM signing and broadcast: the EVM RPC canister principal, the
/// threshold ECDSA key name (dfx_test_key locally, test_key_1/key_1 on ICP),
/// the target chain id, and optional custom JSON-RPC URLs (required for chains
/// without an EVM RPC preset, e.g. a local anvil or Base Sepolia).
#[ic_cdk::update(guard = "is_admin")]
fn evm_set_config(
    evm_rpc: String,
    key_name: String,
    chain_id: u64,
    rpc_urls: Vec<String>,
) -> Result<(), String> {
    evm::set_config(evm_rpc, key_name, chain_id, rpc_urls)
}

#[ic_cdk::query]
fn evm_get_config() -> Option<evm::EvmConfig> {
    evm::get_config()
}

/// What a send caps its fees at when the fee-history read fails outcall
/// consensus (crates/authority, `evm::fees`): a max fee and a tip in gwei,
/// or none to let such a send fail. Kept across evm_set_config.
#[ic_cdk::update(guard = "is_admin")]
fn evm_set_fee_fallback(fallback: Option<evm::FeeFallback>) -> Result<(), String> {
    evm::set_fee_fallback(fallback)
}

/// What the chain's fees are held to before a send is signed at them
/// (crates/evm-signer, `FeeBounds`): the least tip a send offers, in wei,
/// and the most its fee cap and tip may be, in gwei. None is a floor of
/// 1 gwei and no ceiling, as before 2026-12. Kept across evm_set_config.
#[ic_cdk::update(guard = "is_admin")]
fn evm_set_fee_bounds(bounds: Option<evm::FeeBounds>) -> Result<(), String> {
    evm::set_fee_bounds(bounds)
}

// --- ic-name-service hook (names.rs) -----------------------------------------

/// Turn on the announce hook: after each successful install, tell the
/// name service canister `canister` about it under `<handle>/<label>`.
/// Operators: controllers or the admin allowlist, like set_pricing.
#[ic_cdk::update(guard = "is_admin")]
fn names_set_config(canister: String, handle: String) -> Result<(), String> {
    names::set_config(canister, handle)
}

#[ic_cdk::update(guard = "is_admin")]
fn names_clear_config() {
    names::clear_config()
}

#[ic_cdk::query]
fn names_get_config() -> Option<names::NamesConfig> {
    names::get_config()
}

// --- Activity feeds (docs/GOVERNANCE.md, section 6; feed.rs) ------------------

/// Mirror the governor's proposals, ballots and outcomes into this
/// canister's own feed (`GET /feed`), polled every few minutes. The
/// governor must control this canister: the feed says who governs ic-git,
/// so it cannot be pointed at a canister that does not. `None` stops it.
#[ic_cdk::update(guard = "is_admin")]
fn feed_set_governor(governor: Option<candid::Principal>) -> Result<(), String> {
    if let Some(p) = &governor {
        if !ic_cdk::api::is_controller(p) {
            return Err(format!("{p} does not control this canister, so it is not its governor"));
        }
    }
    feed::set_governor(governor);
    Ok(())
}

#[ic_cdk::query]
fn feed_governor() -> Option<candid::Principal> {
    feed::governor()
}

/// Ask the governor what changed now rather than at the next poll. Returns
/// how many events that added to the feed.
#[ic_cdk::update(guard = "is_admin")]
async fn feed_poll_governor() -> Result<u64, String> {
    feed::poll_governor().await
}

/// The canister's own EOA (EIP-55). Derived from the threshold ECDSA public
/// key on first call, cached after. Fund this address with native gas on the
/// target chain; the canister pays for its own deploys.
#[ic_cdk::update(guard = "is_admin")]
async fn evm_address() -> Result<String, String> {
    evm::address().await
}

/// E0 signing spine: send a plain value transfer from the canister EOA.
/// `value_wei` is a decimal string. Returns the tx hash.
#[ic_cdk::update(guard = "is_admin")]
async fn evm_send(to: String, value_wei: String) -> Result<evm::TxOutcome, String> {
    evm::send_value(to, value_wei).await
}

/// E1: deploy init bytecode as a CREATE transaction from the canister EOA.
/// Returns the deterministic contract address immediately (no receipt wait);
/// confirm with evm_receipt. Appends to the EVM provenance log.
#[ic_cdk::update(guard = "is_admin")]
async fn evm_deploy(bytecode_hex: String, gas_limit: u64) -> Result<evm::TxOutcome, String> {
    // Hex in, bytes out: the signing side takes decoded bytecode, so this
    // endpoint decodes on the way in. The candid signature is unchanged.
    let bytecode = ic_git_types::deploy::decode_bytecode_hex(&bytecode_hex)?;
    Ok(evm::deploy_bytecode(String::new(), bytecode, gas_limit, String::new(), None).await?)
}

/// Poll a transaction receipt. None while still pending. A found receipt is
/// folded into any matching deploy record's receipt_status, same as the
/// automatic post-broadcast poll.
#[ic_cdk::update(guard = "is_admin")]
async fn evm_receipt(tx_hash: String) -> Result<Option<evm::ReceiptSummary>, String> {
    evm::receipt(tx_hash).await
}

/// The EVM provenance log: (repo, commit, chain, address, tx, bytecode
/// hash, ok) per deploy attempt. Repo and commit are empty for direct-hex
/// deploys. An ok record means the broadcast was accepted; receipt_status
/// carries the mined outcome once the automatic receipt poll (or an
/// evm_receipt call) has seen it. With a repo named, that repo's records,
/// its newest 200, oldest first; with none, the newest 200 across every
/// repo. Until 2026-11 it took no argument and answered with every record
/// of every repo.
#[ic_cdk::query(guard = "query_only")]
fn evm_deploy_history(repo: Option<String>) -> Vec<evm::EvmDeployRecord> {
    evm::history(repo.as_deref())
}

/// The stored next EVM nonce: the nonce after the last broadcast a provider
/// accepted. Sends use the higher of this and the confirmed count.
#[ic_cdk::query]
fn evm_next_nonce() -> Option<u64> {
    evm::next_nonce()
}

/// Forget the stored next nonce. Only for a transaction that was accepted
/// and then dropped from every mempool, which leaves a gap every later send
/// waits behind; on a merely slow one, the next send would replace it.
/// A send of the git canister's record never seen to land may then go out
/// again, as one of its module's sends (own_records).
#[ic_cdk::update(guard = "is_admin")]
fn evm_reset_nonce() {
    evm::reset_next_nonce()
}

/// Point the canister at its deployed ProvenanceRegistry contract.
#[ic_cdk::update(guard = "is_admin")]
fn evm_set_registry(address: String) -> Result<(), String> {
    evm::set_registry(address)
}

#[ic_cdk::query]
fn evm_get_registry() -> Option<String> {
    evm::get_registry()
}

/// Write a repo's provenance to the on-chain registry: set(repo, tip commit,
/// sha256 of its EVM artifact). The canister's EOA is the registry's owner, so
/// this transaction is the canister's own attestation.
#[ic_cdk::update]
async fn evm_registry_publish(repo: String) -> Result<evm::TxOutcome, String> {
    tenancy::can_admin(&repo, &caller(), operator())?;
    // Resolve the record before charging the publish: one that cannot
    // happen costs the bytes its artifact carried across, and no more
    // (provenance::resolve).
    evm::require_publish_target()?;
    let record = provenance::tip_record(&repo).await?;
    publish_checked(&repo, &record).await
}

/// Write a *site* repo's provenance to the registry under the key
/// `<repo>#site` -- NOT the bare repo name, which belongs to the repo's
/// deploy-artifact record: set("<repo>#site", served commit, sha256 of the served
/// entrypoint blob). Read it back with `get("<repo>#site")`; `get("<repo>")`
/// returns the deploy record, or an all-zero struct if there is none.
/// No EVM deploy config needed -- the attested artifact is the frontend file
/// itself, so a client can verify a served page against the canister's own
/// on-chain attestation.
#[ic_cdk::update]
async fn evm_registry_publish_site(repo: String) -> Result<evm::TxOutcome, String> {
    tenancy::can_admin(&repo, &caller(), operator())?;
    evm::require_publish_target()?;
    let record = provenance::site_record(&repo).await?;
    publish_checked(&repo, &record).await
}

/// Publish `ic-git#canister`: the commit this canister was built from and
/// the sha256 of its installed module. A controller only -- the governor
/// calls it right after it installs an upgrade (docs/GOVERNANCE.md,
/// section 5). Paid by the canister, as no repo is being served. A
/// publish that fails is kept and tried again until it lands
/// (own_records), and the answer says so.
#[ic_cdk::update]
async fn registry_publish_canister(
    commit: String,
    module_sha256: String,
) -> Result<evm::TxOutcome, String> {
    if !ic_cdk::api::is_controller(&caller()) {
        return Err("only a controller of this canister can publish its record".to_string());
    }
    let record = provenance::canister_record(&commit, &module_sha256)?;
    own_records::ask(record, ic_git_authority::peer::canister_info).await
}

/// What the replicas compare of a DNS lookup's answer (dns_proof): the
/// lookups prove a repo may hold the domains its site names.
#[ic_cdk::query]
fn dns_transform(args: ic_git_authority::dns_proof::TransformArgs) -> ic_git_authority::dns_proof::HttpRequestResult {
    ic_git_authority::dns_proof::transform(args)
}

/// ic-git's own records whose publish has not landed (own_records): the
/// last that each governor asked for, and why it waits. Public, as the
/// records are.
#[ic_cdk::query(guard = "query_only")]
fn registry_pending_records() -> Vec<own_records::PendingRecord> {
    own_records::pending()
}

/// Publish a record asked of the git side, once the checks made before the
/// ask hold again: the caller may have lost the repo, or the registry been
/// unset, while it waited.
async fn publish_checked(repo: &str, record: &provenance::Record) -> Result<evm::TxOutcome, String> {
    tenancy::can_admin(repo, &caller(), operator())?;
    evm::require_publish_target()?;
    publish_charged(repo, record).await
}

/// Charge the repo for a registry publish, and give back what a failed one
/// did not use: all of it when it failed before any outcall, the price less
/// the outcalls it made when no provider can hold the transaction (a read,
/// the signature, or a definite refusal failed). When a provider may hold it,
/// the gas may be spent and the full charge stays.
async fn publish_charged(
    repo: &str,
    record: &provenance::Record,
) -> Result<evm::TxOutcome, String> {
    let cost = tenancy::pricing().evm_action;
    let payer = tenancy::charge_action(repo, cost, "registry publish")?;
    provenance::publish(record, payer).await.map_err(|e| {
        tenancy::refund_action(payer, e.refundable(cost));
        e.message
    })
}

// --- Track S: Solana signing spine (phase S0; see VISION.md section 4) -------

/// Configure Solana signing and broadcast: the SOL RPC canister principal
/// (mainnet: tghme-zyaaa-aaaar-qarca-cai), the threshold Schnorr key name
/// (dfx_test_key locally, test_key_1/key_1 on ICP), the target cluster
/// ("mainnet" / "devnet" / "testnet"), and optional custom JSON-RPC URLs.
#[ic_cdk::update(guard = "is_admin")]
fn sol_set_config(
    sol_rpc: String,
    key_name: String,
    cluster: String,
    rpc_urls: Vec<String>,
) -> Result<(), String> {
    sol::set_config(sol_rpc, key_name, cluster, rpc_urls)
}

#[ic_cdk::query]
fn sol_get_config() -> Option<sol::SolConfig> {
    sol::get_config()
}

/// The canister's own Solana address (base58 of its threshold Ed25519 public
/// key). Derived on first call, cached after. Fund it (devnet: airdrop) and
/// the canister pays its own fees.
#[ic_cdk::update(guard = "is_admin")]
async fn sol_address() -> Result<String, String> {
    sol::address().await
}

/// Lamport balance of the canister's own address (finalized commitment).
#[ic_cdk::update(guard = "is_admin")]
async fn sol_balance() -> Result<u64, String> {
    sol::balance().await
}

/// S0 signing spine: send a system transfer from the canister's address.
/// Returns the transaction signature; confirm with sol_signature_status.
#[ic_cdk::update(guard = "is_admin")]
async fn sol_send(to: String, lamports: u64) -> Result<sol::SolTxOutcome, String> {
    sol::send_lamports(to, lamports).await
}

/// Confirmation status of a transaction signature: null while the cluster
/// does not know it, otherwise the confirmation level, slot, and whether the
/// transaction succeeded on-chain. The sol analog of evm_receipt.
#[ic_cdk::update(guard = "is_admin")]
async fn sol_signature_status(signature: String) -> Result<Option<sol::SolSigStatus>, String> {
    sol::signature_status(signature).await
}

// --- wallet standards: ICRC-10 and ICRC-21 -----------------------------------
//
// A wallet signing for a user asks the target canister for a readable
// description of the call first, and refuses to sign without one. See
// ic_git_common::consent for the answer and this side's consent.rs for the
// messages; a method absent there is refused, not signed blind.

#[ic_cdk::query]
fn icrc10_supported_standards() -> Vec<ic_git_common::consent::Standard> {
    ic_git_common::consent::supported_standards()
}

#[ic_cdk::update]
fn icrc21_canister_call_consent_message(req: ic_git_common::consent::ConsentMessageRequest) -> ic_git_common::consent::ConsentMessageResponse {
    ic_git_common::consent::consent_message(req, &[ic_git_authority::consent::describe])
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use ic_git_authority::ingress::{rule, RULES};
    use ic_git_common::ingress;

    /// A method without a rule is refused at ingress: the list is held to
    /// the service, and the service to the list.
    #[test]
    fn every_method_has_its_ingress_rule() {
        let did = &did();
        assert_eq!(ingress::against_did(did, rule), Vec::<String>::new());
        assert_eq!(ingress::stale(did, RULES), Vec::<String>::new());
    }

    /// The candid of this build. A release's is `authority.did`, and the
    /// tests of a default build hold that file alone to the Rust and to
    /// the rules: a bench method left in it, or a bench rule left on,
    /// fails them. A build with the `bench` feature has the bench's
    /// methods too (bench.did), and its candid is the two files together
    /// as tools/bench-did.sh writes them; ci.yml runs these tests both
    /// ways.
    #[cfg(not(feature = "bench"))]
    fn did() -> String {
        include_str!("../authority.did").to_string()
    }

    #[cfg(feature = "bench")]
    fn did() -> String {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/bench-did.sh");
        let out = std::process::Command::new("bash").arg(script).output().expect("tools/bench-did.sh runs");
        assert!(out.status.success(), "tools/bench-did.sh: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).expect("candid is text")
    }

    /// The bench's candid names no method of a release's, and a release's
    /// none of the bench's: each file is the whole of its own.
    #[test]
    fn the_bench_is_in_its_own_file() {
        let release = include_str!("../authority.did");
        let bench = include_str!("../bench.did");
        let methods: Vec<&str> = bench.lines().filter(|l| l.starts_with("  ") && l.contains(" : (")).map(|l| l.trim().split(' ').next().unwrap()).collect();
        assert_eq!(methods.len(), 18, "bench.did's methods, one to a line");
        for name in methods {
            assert!(!release.contains(&format!("\n  {name} : ")), "{name} is in bench.did and in authority.did");
            assert_eq!(rule(name).is_some(), cfg!(feature = "bench"), "{name}: a bench method has a rule in a bench build alone");
        }
    }

    /// The methods the Rust exports and `authority.did` leaves out on purpose,
    /// each with its reason. None today: every method is in the file.
    const HIDDEN: &[&str] = &[];

    /// `authority.did` is written by hand, and it is what dfx, tools/governor.sh,
    /// the console and a wallet encode with: it says what the Rust says,
    /// method for method and type for type. Until 2026-12 only its method
    /// names were held to anything (the ingress rules, above), so a type
    /// changed in the Rust and not in the file passed.
    #[test]
    fn the_did_is_the_service() {
        let drift = did_drift(&did(), &super::__export_service(), HIDDEN);
        assert_eq!(drift, Vec::<String>::new(), "canisters/authority/authority.did (with bench.did, in a bench build) is not what the Rust exports");
    }

    /// Where the service the Rust exports and the committed `.did` part:
    /// a method one side has and the other has not, a method whose type
    /// is not the same on both, the init argument. `hidden` names the
    /// methods the Rust exports and the `.did` leaves out on purpose;
    /// one that is listed there and is not such a method is reported
    /// too, so the list cannot go stale. The types are compared as
    /// candid compares them (candid::types::subtype::equal, what
    /// candid_parser's service_equal runs), each method by itself so
    /// that every difference is named, not the first alone.
    fn did_drift(did: &str, rust: &str, hidden: &[&str]) -> Vec<String> {
        use candid::types::{subtype::equal, Type, TypeInner};
        use candid_parser::utils::CandidSource;
        use std::collections::{BTreeMap, HashSet};
        let (mut env, theirs) = CandidSource::Text(did).load().expect("the .did parses");
        let (env2, ours) = CandidSource::Text(rust).load().expect("the export parses");
        let theirs = theirs.expect("the .did has a service");
        let ours = env.merge_type(env2, ours.expect("the export has a service"));
        let split = |t: &Type| match env.trace_type(t).expect("a service").as_ref() {
            TypeInner::Class(args, service) => (args.clone(), service.clone()),
            _ => (Vec::new(), t.clone()),
        };
        let methods = |t: &Type| env.as_service(t).expect("a service").iter().cloned().collect::<BTreeMap<String, Type>>();
        let ((init_did, service_did), (init_rust, service_rust)) = (split(&theirs), split(&ours));
        let (in_did, in_rust) = (methods(&service_did), methods(&service_rust));
        let same = |a: &Type, b: &Type| equal(&mut HashSet::new(), &env, a, b);
        let mut out = Vec::new();
        if init_did.len() != init_rust.len() || init_did.iter().zip(&init_rust).any(|(a, b)| same(a, b).is_err()) {
            out.push(format!("init: the .did takes ({}), the Rust ({})", list(&init_did), list(&init_rust)));
        }
        for (name, t) in &in_rust {
            match in_did.get(name) {
                Some(_) if hidden.contains(&name.as_str()) => out.push(format!("{name}: listed as hidden, and in the .did")),
                Some(d) => {
                    if let Err(e) = same(d, t) {
                        out.push(format!("{name}: the .did says {d}, the Rust {t} ({e})"));
                    }
                }
                None if hidden.contains(&name.as_str()) => {}
                None => out.push(format!("{name}: in the Rust, not in the .did")),
            }
        }
        for name in in_did.keys().filter(|n| !in_rust.contains_key(*n)) {
            out.push(format!("{name}: in the .did, not in the Rust"));
        }
        for name in hidden.iter().filter(|n| !in_rust.contains_key(**n)) {
            out.push(format!("{name}: listed as hidden, not in the Rust"));
        }
        out
    }

    fn list(types: &[candid::types::Type]) -> String {
        types.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(", ")
    }

    /// A query that reads more than one record has the guard that keeps
    /// it from running as an update.
    #[test]
    fn a_query_answered_as_a_query_alone_is_guarded() {
        assert_eq!(ingress::unguarded(include_str!("lib.rs"), rule), Vec::<String>::new());
        #[cfg(feature = "bench")]
        assert_eq!(ingress::unguarded(include_str!("bench.rs"), rule), Vec::<String>::new());
        for m in ["http_request", "my_repos", "get_votes", "evm_deploy_history"] {
            assert_eq!(rule(m), Some(ingress::QUERY_ONLY), "{m}");
        }
    }
}
